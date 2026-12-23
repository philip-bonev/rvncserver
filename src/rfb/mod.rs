// Copyright 2026 Philip Bonev
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://apache.org
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! RFB 3.3/3.8 server: protocol flow, client sessions, and wire I/O.
//!
//! The module is split by responsibility:
//!
//! - [`auth`] loads credentials, TLS identities, and certificate summaries.
//! - [`security`] performs security negotiation and authentication crypto.
//! - [`pixel`] describes client pixel formats.
//! - [`damage`] accumulates and merges damaged framebuffer regions.
//! - [`hextile`] and [`zrle`] implement the tile-based encodings.
//! - [`encoding`] encodes framebuffer updates and schedules updates.
//! - [`listener`] manages the TCP listener and per-client worker threads.

mod apple_clipboard;
mod apple_record;
mod auth;
mod damage;
mod encoding;
mod hextile;
mod listener;
pub(crate) mod media_negotiation;
mod pixel;
mod security;
mod tight;
mod zrle;

pub mod apple_discover;

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;

use crate::cli::{RfbEncoding, ScaleFilter};
use crate::framebuffer::{DamageRect, FrameStore};
use crate::input::ClientEvent;

use apple_record::{AppleRecordKeys, AppleRecordLayer};
use encoding::{
    ClientUpdateState, Encoding, EncodingPreferences, PendingUpdate, StreamCompressor,
    handle_update_request, select_encodings_with_allowlist, service_pending_update,
    sync_session_size,
};
use pixel::{PixelFormat, server_pixel_format};
use security::{
    AppleSessionKey, AuthLimiter, SECURITY_TYPE_NONE, negotiate_apple_dh, negotiate_vencrypt,
    negotiate_vnc_auth, negotiate_vnc_tls_with_fallback,
};
use tight::TightState;

pub use auth::{
    AuthenticationConfig, load_apple_dh_authentication, load_authentication,
    load_vnc_authentication, load_vnc_tls_authentication,
};
pub use listener::spawn;

const RFB_VERSION: &[u8; 12] = b"RFB 003.008\n";

/// Apple Remote Desktop's non-standard version token.
const APPLE_RFB_VERSION: &[u8; 12] = b"RFB 003.889\n";

const MAX_ENCODINGS: u16 = 1024;

const MAX_CUT_TEXT: u32 = 1024 * 1024;

/// Socket read timeout for the client loop. Each timeout wakes the loop so a
/// pending update can pick up new damage, so this bounds how late an update
/// is delivered while the client sends no messages. Mid-message reads retry
/// through the same timeout and are unaffected.
const READ_POLL_INTERVAL: Duration = Duration::from_millis(25);

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time a client may take to send one complete RFB message body.
///
/// The socket read timeout is only a poll interval and the read helpers retry
/// forever, so without a deadline a client can hold its connection
/// indefinitely by trickling bytes of a single message. A healthy viewer
/// sends a message body in well under a second; 60 seconds leaves ample room
/// for slow links, including a 1 MiB clipboard paste.
const MESSAGE_READ_TIMEOUT: Duration = Duration::from_secs(60);

const INITIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

const WAIT_SLICE: Duration = Duration::from_millis(250);

/// How often keyboard events are summarized in the log. Individual key events
/// are never logged at unbounded rates because typing would flood the log.
const KEY_EVENT_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Window for the per-client remote clipboard rate limit.
const CUT_TEXT_WINDOW: Duration = Duration::from_secs(10);

/// Remote clipboard messages one client may deliver per [`CUT_TEXT_WINDOW`].
const MAX_CUT_TEXT_PER_WINDOW: usize = 16;

/// Remote clipboard bytes one client may deliver per [`CUT_TEXT_WINDOW`].
const MAX_CUT_TEXT_BYTES_PER_WINDOW: usize = 4 * 1024 * 1024;

/// Protocol settings and optional capability gates for an RFB listener.
pub struct RfbConfig {
    /// Framebuffer dimensions.
    pub width: u16,
    /// Framebuffer height.
    pub height: u16,
    /// Name announced during ServerInit.
    pub name: String,
    /// Whether keyboard and pointer input are enabled.
    pub input_enabled: bool,
    /// Whether separately rendered cursor pseudo-encodings are enabled.
    pub cursor_enabled: bool,
    /// Whether clipboard messages are enabled.
    pub clipboard_enabled: bool,
    /// Experimental: advertise Apple's High Performance media capability and
    /// trace unknown Apple client messages instead of closing the session.
    pub enable_apple_media: bool,
    /// Maximum number of simultaneous clients.
    pub max_clients: usize,
    /// Disconnect clients with no messages and no pending update request
    /// after this duration; zero disables the timeout.
    pub client_timeout: Duration,
    /// Authentication and initialization timeout.
    pub handshake_timeout: Duration,
    /// Deflate compression level for Zlib and ZRLE (0-9).
    pub compression_level: u32,
    /// Resampling filter for the scaled framebuffer (`SetServerScaling`).
    pub scale_filter: ScaleFilter,
    /// Optional allowlist; Raw remains a required fallback.
    pub encodings: Option<Vec<RfbEncoding>>,
    /// Optional TLS/VeNCrypt authentication settings.
    pub authentication: Option<Arc<AuthenticationConfig>>,
}

enum ClientTransport {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for ClientTransport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for ClientTransport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

struct ClientStream {
    transport: ClientTransport,
    apple_record: Option<AppleRecordLayer>,
}

impl ClientStream {
    fn plain(stream: TcpStream) -> Self {
        Self {
            transport: ClientTransport::Plain(stream),
            apple_record: None,
        }
    }

    fn tls(stream: rustls::StreamOwned<rustls::ServerConnection, TcpStream>) -> Self {
        Self {
            transport: ClientTransport::Tls(Box::new(stream)),
            apple_record: None,
        }
    }

    fn install_apple_record(&mut self, keys: AppleRecordKeys) -> io::Result<()> {
        if self.apple_record.is_some() || !matches!(&self.transport, ClientTransport::Plain(_)) {
            return Err(invalid_data(
                "Apple record layer cannot be installed in this state",
            ));
        }
        self.apple_record = Some(AppleRecordLayer::new(keys));
        Ok(())
    }

    fn decrypt_apple_input(
        &self,
        wrap_key: &AppleSessionKey,
        block: &mut [u8; 16],
    ) -> io::Result<()> {
        if let Some(record) = &self.apple_record {
            record.decrypt_input_block(block)
        } else {
            wrap_key.decrypt_block(block)
        }
    }

    fn enable_apple_record_read(&mut self) -> io::Result<()> {
        self.apple_record
            .as_mut()
            .ok_or_else(|| invalid_data("Apple record keys have not been installed"))?
            .enable_read()
    }

    /// The unread remainder of the current Apple record's body, which clients
    /// write as exactly one RFB message. `None` outside the record layer.
    fn take_apple_record_remainder(&mut self) -> Option<Vec<u8>> {
        let record = self.apple_record.as_mut()?;
        if !record.read_enabled() {
            return None;
        }
        Some(record.take_record_remainder())
    }

    #[cfg(test)]
    fn is_plain(&self) -> bool {
        matches!(self.transport, ClientTransport::Plain(_))
    }
}

impl Read for ClientStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(record) = self.apple_record.as_mut()
            && record.read_enabled()
        {
            return record.read(&mut self.transport, buffer);
        }
        self.transport.read(buffer)
    }
}

impl Write for ClientStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if let Some(record) = self.apple_record.as_mut() {
            return record.write(&mut self.transport, buffer);
        }
        self.transport.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.transport.flush()
    }
}

/// Read/write passthrough that fails reads once its deadline passes.
///
/// Message bodies are read through this wrapper so a client cannot hold its
/// connection by trickling bytes: the socket read timeout is only a poll
/// interval, and the read helpers would otherwise retry forever.
struct DeadlineStream<'a, S> {
    inner: &'a mut S,
    deadline: Instant,
}

impl<'a, S> DeadlineStream<'a, S> {
    fn new(inner: &'a mut S, deadline: Instant) -> Self {
        Self { inner, deadline }
    }
}

impl<S: Read> Read for DeadlineStream<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            // The kind is deliberately not one the read helpers retry.
            return Err(io::Error::other("client did not send its message in time"));
        }
        self.inner.read(buffer)
    }
}

impl<S: Write> Write for DeadlineStream<'_, S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// The parameters are the per-client session context, gathered from the
// listener; a wrapper struct would only obscure them.
#[allow(clippy::too_many_arguments)]
fn handle_client(
    stream: TcpStream,
    store: &Arc<FrameStore>,
    config: &RfbConfig,
    shutdown: &Arc<AtomicBool>,
    input_tx: Option<&tokio::sync::mpsc::Sender<ClientEvent>>,
    remote_clipboard_tx: Option<&tokio::sync::mpsc::Sender<Vec<u8>>>,
    clipboard_rx: &mut tokio::sync::broadcast::Receiver<Vec<u8>>,
    handshake_done: Option<&listener::HandshakeCompletion>,
    auth_limiter: &AuthLimiter,
) -> io::Result<()> {
    let mut tcp_stream = stream;
    let apple_auth = matches!(
        config.authentication.as_deref(),
        Some(AuthenticationConfig::AppleDh { .. })
    );
    write_all_interruptible(
        &mut tcp_stream,
        if apple_auth {
            APPLE_RFB_VERSION
        } else {
            RFB_VERSION
        },
        shutdown,
    )?;

    let mut version = [0u8; 12];
    read_exact_interruptible(&mut tcp_stream, &mut version, shutdown)?;
    let version = parse_client_version(&version)?;

    let peer = tcp_stream.peer_addr().ok().map(|address| address.ip());
    if config.authentication.is_some()
        && let Some(ip) = peer
        && auth_limiter.is_blocked(ip)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "too many failed authentication attempts",
        ));
    }
    let authentication = negotiate_authentication(tcp_stream, version, config, shutdown);
    if let Some(ip) = peer {
        match &authentication {
            Ok(_) => auth_limiter.succeeded(ip),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                auth_limiter.failed(ip);
            }
            Err(_) => {}
        }
    }
    let (mut stream, apple_key) = authentication?;

    // ClientInit: shared flag plus Apple RFB 3.889's extended-ServerInit
    // request (0x80). Clients are always served concurrently, so the shared
    // flag does not disconnect existing clients.
    let client_init = read_u8(&mut stream, shutdown)?;
    let extended_server_init = client_init & 0x80 != 0;
    if client_init & 0x40 != 0 {
        crate::log_debug!("rfb: client asked for Apple session-select; not supported");
    }

    // The session is established once the client has authenticated and sent
    // ClientInit, so only now does it count against `max_clients`. Completing
    // before ServerInit keeps the listener's counts accurate by the time the
    // client can act on the session.
    if let Some(done) = handshake_done {
        done.complete();
    }

    write_server_init(
        &mut stream,
        config.width,
        config.height,
        &config.name,
        extended_server_init,
        config.input_enabled,
        config.clipboard_enabled,
        config.enable_apple_media,
        shutdown,
    )?;

    let mut update_state = ClientUpdateState {
        encoding: Encoding::Raw,
        copy_rect_enabled: false,
        pixel_format: PixelFormat::DEFAULT,
        last_sequence: 0,
        pending_damage: Vec::new(),
        pending_update: None,
        full_refresh_allowed_at: None,
        zrle_compressor: StreamCompressor::new(Compression::new(config.compression_level)),
        zlib_compressor: StreamCompressor::new(Compression::new(config.compression_level)),
        tight: TightState::new(config.compression_level),
        client_pixels: None,
        cursor_enabled: config.cursor_enabled,
        rich_cursor_enabled: false,
        pointer_pos_enabled: false,
        pointer_pos_encoding: encoding::ENCODING_POINTER_POS,
        cursor_snapshot: crate::cursor::CursorSnapshot::default(),
        sent_cursor_shape_sequence: 0,
        sent_cursor_position_sequence: 0,
        drawn_cursor: None,
        desktop_size_enabled: false,
        armed: None,
        media_streaming: false,
        repaint_owed: true,
        scale: 1.0,
        scale_filter: config.scale_filter,
        session_size: (config.width, config.height),
    };
    let mut last_client_message = Instant::now();
    let mut keyboard_input_warned = false;
    let mut pointer_input_warned = false;
    let mut observe_only = false;
    let mut received_button_mask = 0u8;
    let mut key_events: usize = 0;
    let mut key_event_report = Instant::now();
    let mut cut_text = CutTextLimiter::new();
    let mut apple_misc_status_supported = false;
    let mut apple_pasteboard_started = false;
    let mut latest_local_clipboard: Option<Vec<u8>> = None;
    let mut apple_clipboard_session_id = [0u8; 4];
    let mut apple_promise_retry_sent = false;
    let mut apple_record_enabled = false;
    // The screen Apple's display layout reports as being sent; SetDisplay
    // switches it, and the layout echoes it back as the confirmation.
    let mut apple_current_display = 1u32;
    // The virtual display's pixels over the captured frame's: the client
    // addresses the virtual display, and the rendered scale is its factor
    // applied to that display. Pointer coordinates arrive in the virtual
    // display's own pixels and map by this ratio alone.
    let mut apple_virtual_ratio = 1.0f64;
    let mut apple_virtual_points: Option<(u16, u16)> = None;
    let mut apple_client_scale = 1.0f64;
    // The media stream of a High Performance session, when one was started.
    // Dropping the guard (on every exit path) stops its thread.
    let mut media_stream: Option<crate::media_rtp::StreamGuard> = None;
    let mut held_input = if config.input_enabled {
        input_tx.map(|sender| ClientInputGuard::new(sender, shutdown))
    } else {
        None
    };

    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }

        // While the media stream carries the picture, the framebuffer
        // channel stays silent the way a macOS server's does.
        update_state.media_streaming = media_stream.is_some();

        if update_state.pending_update.is_some() {
            service_pending_update(&mut stream, store, &mut update_state, shutdown)?;
        }
        // Apple RFB 3.889 viewers arm server-push updates instead of
        // keeping a request pending; feed the machinery with the armed one.
        update_state.arm_push_if_due();

        let Some(message_type) = read_message_type(
            &mut stream,
            shutdown,
            clipboard_rx,
            apple_key.is_some() && config.clipboard_enabled,
            apple_pasteboard_started,
            apple_misc_status_supported,
            &mut latest_local_clipboard,
        )?
        else {
            // A healthy viewer always keeps an incremental request pending,
            // so "no messages and nothing pending" means the client has
            // stopped using the session or is gone.
            if config.client_timeout != Duration::ZERO
                && update_state.pending_update.is_none()
                && last_client_message.elapsed() >= config.client_timeout
            {
                crate::log_warn!(
                    "rfb: disconnecting a client idle for {} seconds",
                    config.client_timeout.as_secs()
                );
                return Ok(());
            }
            continue;
        };
        last_client_message = Instant::now();
        // Every message is worth a line at debug level: the quiet ones (the
        // Apple keepalives) are otherwise invisible, and a session that
        // stops reading looks exactly like a client that went silent.
        crate::log_debug!("rfb: client message type {message_type:#04x}");
        // Everything after the message-type byte must arrive within
        // MESSAGE_READ_TIMEOUT, however slowly the client trickles it.
        let mut message = DeadlineStream::new(&mut stream, Instant::now() + MESSAGE_READ_TIMEOUT);
        match message_type {
            0 => {
                update_state.pixel_format = handle_set_pixel_format(&mut message, shutdown)?;
                update_state.client_pixels = None;
                update_state.sent_cursor_shape_sequence = 0;
                // A pixel format change relabels the client's framebuffer and
                // clears what it holds; the full content follows the next
                // arming, after the setup burst this message belongs to.
                update_state.repaint_owed = true;
                crate::log_debug!(
                    "rfb: client pixel format: {}bpp depth {} {}-endian, RGB max=({},{},{}), shifts=({},{},{})",
                    update_state.pixel_format.bits_per_pixel,
                    update_state.pixel_format.depth,
                    if update_state.pixel_format.big_endian {
                        "big"
                    } else {
                        "little"
                    },
                    update_state.pixel_format.red_max,
                    update_state.pixel_format.green_max,
                    update_state.pixel_format.blue_max,
                    update_state.pixel_format.red_shift,
                    update_state.pixel_format.green_shift,
                    update_state.pixel_format.blue_shift,
                );
            }
            2 => {
                let (preferences, apple_metadata) =
                    handle_set_encodings(&mut message, config.encodings.as_deref(), shutdown)?;
                drop(message);
                update_state.encoding = preferences.preferred;
                if preferences.rich_cursor && !update_state.rich_cursor_enabled {
                    update_state.sent_cursor_shape_sequence = 0;
                }
                if preferences.pointer_pos.is_some() && !update_state.pointer_pos_enabled {
                    update_state.sent_cursor_position_sequence = 0;
                }
                update_state.rich_cursor_enabled = preferences.rich_cursor;
                update_state.pointer_pos_enabled = preferences.pointer_pos.is_some();
                update_state.pointer_pos_encoding = preferences
                    .pointer_pos
                    .unwrap_or(encoding::ENCODING_POINTER_POS);
                update_state.desktop_size_enabled = preferences.desktop_size;
                if update_state.copy_rect_enabled != preferences.copy_rect {
                    update_state.client_pixels = None;
                }
                update_state.copy_rect_enabled = preferences.copy_rect;
                update_state
                    .tight
                    .set_jpeg_quality(preferences.jpeg_quality);
                update_state
                    .tight
                    .set_compression_level(preferences.compression_level, config.compression_level);
                crate::log_debug!(
                    "rfb: selected framebuffer encoding: {:?}, CopyRect {}, RichCursor {}, PointerPos {}, JpegQuality {:?}, CompressionLevel {:?}",
                    preferences.preferred,
                    if preferences.copy_rect {
                        "enabled"
                    } else {
                        "not offered"
                    },
                    if preferences.rich_cursor {
                        "enabled"
                    } else {
                        "not offered"
                    },
                    if preferences.pointer_pos.is_some() {
                        "enabled"
                    } else {
                        "not offered"
                    },
                    preferences.jpeg_quality,
                    preferences.compression_level,
                );
                // macOS reports its displays again after every SetEncodings
                // that lists DisplayInfo or the layout encoding.
                if apple_metadata && apple_record_enabled {
                    let (width, height) = update_state.session_size;
                    let layout = apple_layout_for(
                        store,
                        &update_state,
                        apple_current_display,
                        (apple_virtual_points, apple_virtual_ratio),
                    )?;
                    write_all_interruptible(&mut stream, &layout, shutdown)?;
                    crate::log_debug!("rfb: sent Apple display layout {width}x{height}");
                    update_state.repaint_owed = true;
                    queue_full_refresh(store, &mut update_state);
                }
            }
            3 => {
                handle_update_request(&mut message, store, &mut update_state, shutdown)?;
            }
            4 => {
                let down = read_u8(&mut message, shutdown)? != 0;
                let mut padding = [0u8; 2];
                read_exact_interruptible(&mut message, &mut padding, shutdown)?;
                let keysym = read_u32(&mut message, shutdown)?;
                // Avoid logging keysyms or typed values. Keyboard events are
                // summarized at a bounded rate so typing cannot flood the
                // log; modifiers and control characters are rare and are
                // logged individually for input diagnostics.
                key_events += 1;
                if key_event_report.elapsed() >= KEY_EVENT_LOG_INTERVAL {
                    crate::log_debug!(
                        "rfb: received {key_events} keyboard events in the last {} seconds",
                        KEY_EVENT_LOG_INTERVAL.as_secs()
                    );
                    key_events = 0;
                    key_event_report = Instant::now();
                }
                // Special (0xff00+) and control-range (< 0x20) keysyms carry
                // no typed text, so their values are safe to log; doing so
                // also exposes clients that send raw scan codes instead of
                // keysyms.
                if is_special_keysym(keysym) || is_control_range_keysym(keysym) {
                    crate::log_debug!(
                        "rfb: received non-printable keysym {keysym:#x} {}",
                        if down { "down" } else { "up" }
                    );
                }
                if keysym > i32::MAX as u32 {
                    return Err(invalid_data(format!(
                        "RFB keysym {keysym:#x} exceeds the portal keysym range"
                    )));
                }
                if observe_only {
                    if !keyboard_input_warned {
                        crate::log_debug!("rfb: session is observing; keyboard event ignored");
                        keyboard_input_warned = true;
                    }
                } else if let Some(held_input) = &mut held_input {
                    held_input.key(keysym, down)?;
                } else if !keyboard_input_warned {
                    crate::log_debug!("rfb: keyboard input is disabled; event ignored");
                    keyboard_input_warned = true;
                }
            }
            5 => {
                // PointerEvent: button-mask (1), x-position (2), y-position
                // (2) after the message-type byte — six bytes in total, with
                // no padding field.
                let mut event = [0u8; 5];
                read_exact_interruptible(&mut message, &mut event, shutdown)?;
                let buttons = event[0];
                let x = u16::from_be_bytes([event[1], event[2]]);
                let y = u16::from_be_bytes([event[3], event[4]]);
                // Apple's viewer sends the 3.889 positional button mask on
                // every pointer message, plain ones included.
                let buttons = if apple_key.is_some() {
                    map_apple_pointer_mask(buttons)
                } else {
                    buttons
                };
                if buttons != received_button_mask {
                    crate::log_debug!(
                        "rfb: received pointer button mask {received_button_mask:#04x} -> {buttons:#04x}"
                    );
                    received_button_mask = buttons;
                }
                if observe_only {
                    if !pointer_input_warned {
                        crate::log_debug!("rfb: session is observing; pointer event ignored");
                        pointer_input_warned = true;
                    }
                } else if let Some(held_input) = &mut held_input {
                    let (frame_x, frame_y) = to_frame_position(x, y, apple_virtual_ratio);
                    held_input.pointer(frame_x, frame_y, buttons)?;
                } else if !pointer_input_warned {
                    crate::log_debug!("rfb: pointer input is disabled; event ignored");
                    pointer_input_warned = true;
                }
            }
            6 => {
                let mut padding = [0u8; 3];
                read_exact_interruptible(&mut message, &mut padding, shutdown)?;
                let length = read_u32(&mut message, shutdown)?;
                if length > MAX_CUT_TEXT {
                    return Err(invalid_data(format!(
                        "client cut text length {length} exceeds the limit"
                    )));
                }
                if config.clipboard_enabled {
                    // Past the per-client budget the message is read and
                    // discarded: the stream stays synchronized and the text
                    // is neither published nor echoed.
                    if !cut_text.admit(length as usize) {
                        discard_exact(&mut message, length as usize, shutdown)?;
                        cut_text.drop_message();
                        continue;
                    }
                    let clipboard_tx = remote_clipboard_tx.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "clipboard handler unavailable")
                    })?;
                    let mut text = vec![0u8; length as usize];
                    read_exact_interruptible(&mut message, &mut text, shutdown)?;
                    crate::log_info!("rfb: received ClientCutText ({} bytes)", text.len());
                    let text = crate::input::latin1_to_utf8(&text);
                    send_event(clipboard_tx, text, shutdown)?;
                } else {
                    discard_exact(&mut message, length as usize, shutdown)?;
                }
            }
            0x0b if apple_key.is_some() => {
                let mut body = [0u8; 7];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                if body[0] & !1 != 0 || body[1..3] != [0, 0] {
                    return Err(invalid_data("invalid Apple pasteboard fetch flags"));
                }
                if apple_pasteboard_started && config.clipboard_enabled {
                    crate::log_debug!("rfb: received Apple pasteboard fetch");
                    apple_clipboard_session_id.copy_from_slice(&body[3..7]);
                    if let Some(text) = &latest_local_clipboard {
                        let response = if body[0] & 1 != 0 {
                            apple_clipboard::encode_promises(apple_clipboard_session_id)?
                        } else {
                            apple_clipboard::encode(text, apple_clipboard_session_id)?
                        };
                        write_all_interruptible(&mut stream, &response, shutdown)?;
                    }
                }
            }
            0x14 if apple_key.is_some() => {
                // MiscStatus(version 1, command 3) asks us to fulfill the
                // flavor promised in response to a promises-only Fetch.
                let mut body = [0u8; 7];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                if body[0] != 0
                    || u16::from_be_bytes([body[1], body[2]]) != 4
                    || body[3..5] != [0, 1]
                {
                    return Err(invalid_data("invalid Apple MiscStatus header"));
                }
                let command = u16::from_be_bytes([body[5], body[6]]);
                if command == 3 && apple_pasteboard_started && config.clipboard_enabled {
                    if let Some(text) = &latest_local_clipboard {
                        let response = apple_clipboard::encode(text, apple_clipboard_session_id)?;
                        write_all_interruptible(&mut stream, &response, shutdown)?;
                    }
                }
            }
            0x1f if apple_key.is_some() => {
                // Apple pasteboard archive: flags/pad, session id, inflated
                // size, compressed size, then bounded zlib data.
                let mut header = [0u8; 15];
                read_exact_interruptible(&mut message, &mut header, shutdown)?;
                if header[0] != 0 || header[1] & !1 != 0 || header[2] != 0 {
                    return Err(invalid_data("invalid Apple clipboard archive flags"));
                }
                let uncompressed =
                    u32::from_be_bytes(header[7..11].try_into().map_err(|_| {
                        invalid_data("invalid Apple clipboard uncompressed length")
                    })?);
                let compressed_len = u32::from_be_bytes(
                    header[11..15]
                        .try_into()
                        .map_err(|_| invalid_data("invalid Apple clipboard compressed length"))?,
                ) as usize;
                if compressed_len > apple_clipboard::MAX_ARCHIVE_BYTES {
                    return Err(invalid_data(
                        "Apple clipboard compressed archive exceeds limit",
                    ));
                }
                let mut compressed = vec![0u8; compressed_len];
                read_exact_interruptible(&mut message, &mut compressed, shutdown)?;
                if config.clipboard_enabled && apple_pasteboard_started {
                    if !cut_text.admit(uncompressed as usize) {
                        cut_text.drop_message();
                        continue;
                    }
                    let decoded = apple_clipboard::decode(uncompressed, &compressed)?;
                    if header[1] & 0x01 != 0 {
                        // Ask once for the promised flavors' contents. Apple's
                        // MiscStatus command 3 is the request for promised data;
                        // a Fetch here makes Screen Sharing close the session.
                        if !apple_promise_retry_sent {
                            send_apple_clipboard_request(&mut stream, shutdown)?;
                            apple_promise_retry_sent = true;
                            crate::log_debug!(
                                "rfb: requested data for promised Apple clipboard flavors"
                            );
                        } else {
                            crate::log_debug!("rfb: ignoring repeated Apple clipboard promise");
                        }
                        continue;
                    }
                    apple_promise_retry_sent = false;
                    if let Some(text) = decoded {
                        let clipboard_tx = remote_clipboard_tx.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "clipboard handler unavailable",
                            )
                        })?;
                        crate::log_info!(
                            "rfb: received Apple clipboard text ({} bytes)",
                            text.len()
                        );
                        send_event(clipboard_tx, text, shutdown)?;
                    }
                }
            }
            // Apple RFB 3.889 client messages (cleartext session).
            APPLE_MSG_AUTO_FB_UPDATE => {
                // type, pad, u16 version, u32 interval in microseconds, and
                // the armed rectangle.
                let mut body = [0u8; 15];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                let version = u16::from_be_bytes([body[1], body[2]]);
                if version != 1 {
                    return Err(invalid_data(format!(
                        "unsupported Apple AutoFrameBufferUpdate version {version}"
                    )));
                }
                let interval_us = u32::from_be_bytes([body[3], body[4], body[5], body[6]]);
                let x = u16::from_be_bytes([body[7], body[8]]);
                let y = u16::from_be_bytes([body[9], body[10]]);
                let rect_width = u16::from_be_bytes([body[11], body[12]]);
                let rect_height = u16::from_be_bytes([body[13], body[14]]);
                let (width, height) = update_state.session_size;
                let rect = clamp_damage_rect(x, y, rect_width, rect_height, (width, height))?;
                // The arming rectangle is in the scaled framebuffer the
                // client addresses; the damage it covers is in the frame's
                // own pixels.
                let rect = to_frame_rect(rect, update_state.scale);
                if interval_us == u32::MAX {
                    // An all-ones interval means the session is paused.
                    update_state.disarm_push();
                    crate::log_debug!("rfb: Apple update pushes paused");
                } else {
                    update_state.arm_push(Duration::from_micros(u64::from(interval_us)), rect);
                    crate::log_debug!(
                        "rfb: Apple update pushes armed (interval {interval_us}us, {rect:?})"
                    );
                }
            }
            APPLE_MSG_SET_MODE => {
                // type, pad, u16 mode: 0 observe, 1 control, 2 control with
                // the remote machine's own keyboard and mouse inhibited (a
                // distinction this server has no use for).
                let mut body = [0u8; 3];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                let mode = u16::from_be_bytes([body[1], body[2]]);
                if mode > 2 {
                    return Err(invalid_data(format!("invalid Apple session mode {mode}")));
                }
                observe_only = mode == 0;
                crate::log_debug!(
                    "rfb: Apple session mode {mode} ({})",
                    if observe_only { "observe" } else { "control" }
                );
            }
            APPLE_MSG_VIEWER_INFO => {
                // 66 bytes of numbers: a pad byte, the viewer's class, id
                // and version numbers, and a 32-byte capability bitmap. None
                // of it changes how this server behaves.
                let mut body = [0u8; 65];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                // ViewerInfo is pad + u16 payload length + 62-byte payload.
                if u16::from_be_bytes([body[1], body[2]]) != 62 {
                    return Err(invalid_data("invalid Apple ViewerInfo length"));
                }
                let capabilities = &body[33..65];
                let misc_status_supported =
                    capabilities.get(2).is_some_and(|byte| byte & 0x08 != 0);
                apple_misc_status_supported = misc_status_supported;
                crate::log_debug!("rfb: received Apple ViewerInfo");
            }
            APPLE_MSG_AUTO_PASTEBOARD => {
                let mut body = [0u8; 7];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                if body[0] != 0 || body[3..] != [0, 0, 0, 0] {
                    return Err(invalid_data("invalid Apple AutoPasteboard padding"));
                }
                let command = u16::from_be_bytes([body[1], body[2]]);
                match command {
                    1 => {
                        apple_pasteboard_started = config.clipboard_enabled;
                        if let Some(text) = &latest_local_clipboard
                            && apple_pasteboard_started
                        {
                            if apple_misc_status_supported {
                                send_apple_clipboard_changed(&mut stream, shutdown)?;
                            } else {
                                let utf8 = crate::input::latin1_to_utf8(text);
                                let update = apple_clipboard::encode(&utf8, [0; 4])?;
                                write_all_interruptible(&mut stream, &update, shutdown)?;
                            }
                        }
                    }
                    2 => apple_pasteboard_started = false,
                    _ => return Err(invalid_data("invalid Apple AutoPasteboard command")),
                }
            }
            APPLE_MSG_ENCRYPTED_INPUT => {
                // type, flags byte, and one AES-128-ECB block under the Apple
                // DH login key. Byte 0 of the block is 0xff for a key event
                // and byte 10 is 0xff for a pointer event; any other marker
                // means the block did not decrypt as expected.
                let mut body = [0u8; 17];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                let mut block = [0u8; 16];
                block.copy_from_slice(&body[1..]);
                let key = apple_key
                    .as_ref()
                    .ok_or_else(|| invalid_data("Apple encrypted input without a session key"))?;
                stream.decrypt_apple_input(key, &mut block)?;
                match (block[0], block[10]) {
                    (0xff, 0x00) => {
                        let down = block[1] != 0;
                        let keysym = u32::from_be_bytes([block[2], block[3], block[4], block[5]]);
                        if keysym > i32::MAX as u32 {
                            return Err(invalid_data(format!(
                                "Apple keysym {keysym:#x} exceeds the portal keysym range"
                            )));
                        }
                        if observe_only {
                            if !keyboard_input_warned {
                                crate::log_debug!(
                                    "rfb: session is observing; keyboard event ignored"
                                );
                                keyboard_input_warned = true;
                            }
                        } else if let Some(held_input) = &mut held_input {
                            held_input.key(keysym, down)?;
                        } else if !keyboard_input_warned {
                            crate::log_debug!("rfb: keyboard input is disabled; event ignored");
                            keyboard_input_warned = true;
                        }
                    }
                    (0x00, 0xff) => {
                        let buttons = map_apple_pointer_mask(block[11]);
                        let x = u16::from_be_bytes([block[12], block[13]]);
                        let y = u16::from_be_bytes([block[14], block[15]]);
                        if observe_only {
                            if !pointer_input_warned {
                                crate::log_debug!(
                                    "rfb: session is observing; pointer event ignored"
                                );
                                pointer_input_warned = true;
                            }
                        } else if let Some(held_input) = &mut held_input {
                            let (frame_x, frame_y) = to_frame_position(x, y, apple_virtual_ratio);
                            held_input.pointer(frame_x, frame_y, buttons)?;
                        } else if !pointer_input_warned {
                            crate::log_debug!("rfb: pointer input is disabled; event ignored");
                            pointer_input_warned = true;
                        }
                    }
                    _ => {
                        return Err(invalid_data(
                            "Apple encrypted input block has invalid markers",
                        ));
                    }
                }
            }
            APPLE_MSG_SET_SERVER_SCALING => {
                // type, a pad byte, and the factor as a big-endian f64.
                let mut body = [0u8; 9];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                drop(message);
                if body[0] != 0 {
                    return Err(invalid_data("invalid Apple SetServerScaling padding"));
                }
                let scale = f64::from_be_bytes(
                    body[1..9]
                        .try_into()
                        .map_err(|_| invalid_data("invalid Apple SetServerScaling factor"))?,
                );
                if !scale.is_finite() || scale <= 0.0 || scale > 1.0 {
                    return Err(invalid_data("invalid Apple SetServerScaling factor"));
                }
                // macOS renders the framebuffer at the factor before encoding
                // it: the client's framebuffer shrinks to it and the layout
                // reports the applied factor. The factor applies to the
                // display's points; the pixel density is only for the media
                // streams and the pointer coordinates.
                apple_client_scale = scale;
                update_state.scale = scale * apple_virtual_ratio;
                update_state.repaint_owed = true;
                crate::log_info!("rfb: Apple SetServerScaling {scale}");
                let (_, frame) = store
                    .latest()
                    .ok_or_else(|| invalid_data("framebuffer is unavailable"))?;
                sync_session_size(&mut stream, &mut update_state, &frame, shutdown)?;
                let (width, height) = update_state.session_size;
                let layout = apple_layout_for(
                    store,
                    &update_state,
                    apple_current_display,
                    (apple_virtual_points, apple_virtual_ratio),
                )?;
                write_all_interruptible(&mut stream, &layout, shutdown)?;
                crate::log_debug!("rfb: sent Apple display layout {width}x{height}");
                queue_full_refresh(store, &mut update_state);
            }
            APPLE_MSG_SET_DISPLAY => {
                // type, a combine-all flag, a reserved u16 and a display id.
                let mut body = [0u8; 7];
                read_exact_interruptible(&mut message, &mut body, shutdown)?;
                drop(message);
                let combine_all = body[0] != 0;
                if body[1..3] != [0, 0] {
                    return Err(invalid_data("invalid Apple SetDisplay padding"));
                }
                let id = u32::from_be_bytes(
                    body[3..7]
                        .try_into()
                        .map_err(|_| invalid_data("invalid Apple SetDisplay id"))?,
                );
                if combine_all {
                    apple_current_display = u32::MAX;
                } else if id == 1 || (config.enable_apple_media && id == 2) {
                    // Display 2 is the virtual display this server announced
                    // in its SetDisplayConfiguration answer.
                    apple_current_display = id;
                } else {
                    return Err(invalid_data(format!(
                        "Apple SetDisplay named display {id}; this server has display 1"
                    )));
                }
                crate::log_debug!("rfb: Apple SetDisplay current {apple_current_display:#x}");
                // No layout is sent here: macOS names the selection in the
                // next layout whenever it reports, and answering at once
                // starts a report loop with the viewer's re-sent setup.
            }
            APPLE_MSG_SET_ENCRYPTION if apple_key.is_some() => {
                let mut header = [0u8; 3];
                read_exact_interruptible(&mut message, &mut header, shutdown)?;
                if header[0] != 0 {
                    return Err(invalid_data("invalid Apple SetEncryption padding"));
                }
                let command = u16::from_be_bytes([header[1], header[2]]);
                match command {
                    1 => {
                        if apple_record_enabled {
                            return Err(invalid_data(
                                "a second Apple record rekey is not supported",
                            ));
                        }
                        let version = read_u16(&mut message, shutdown)?;
                        let method_count = usize::from(read_u16(&mut message, shutdown)?);
                        if version != 1 || method_count == 0 || method_count > 100 {
                            return Err(invalid_data("invalid Apple SetEncryption method list"));
                        }
                        let mut supports_cbc = false;
                        for _ in 0..method_count {
                            supports_cbc |= read_u32(&mut message, shutdown)? == 1;
                        }
                        drop(message);
                        if !supports_cbc {
                            return Err(invalid_data(
                                "Apple client does not offer the supported CBC record method",
                            ));
                        }
                        let wrap_key = apple_key
                            .as_ref()
                            .ok_or_else(|| invalid_data("Apple DH wrap key is unavailable"))?;
                        let (rekey, keys) = wrap_key.create_record_rekey()?;
                        let update = apple_rekey_update(&rekey);
                        // The rekey goes out as soon as the client asks for it:
                        // it waits for the rekey before it sends command 2, and
                        // it is the last cleartext server message.
                        write_all_interruptible(&mut stream, &update, shutdown)?;
                        stream.install_apple_record(keys)?;
                        apple_record_enabled = true;
                        crate::log_info!("rfb: enabled Apple encrypted record output");
                    }
                    2 => {
                        // A toggle and a pad. A toggle of 1 means the client
                        // encrypts everything it sends from here on; any other
                        // value leaves the client's half in cleartext.
                        let decrypt_input = read_u16(&mut message, shutdown)? == 1;
                        let pad = read_u16(&mut message, shutdown)?;
                        drop(message);
                        if pad != 0 {
                            return Err(invalid_data("invalid Apple SetEncryption padding"));
                        }
                        if !apple_record_enabled {
                            return Err(invalid_data(
                                "Apple SetEncryption command 2 before command 1",
                            ));
                        }
                        if decrypt_input {
                            stream.enable_apple_record_read()?;
                            crate::log_info!("rfb: enabled Apple encrypted record input");
                        }
                        // macOS follows the rekey with a metadata burst, and the
                        // viewer waits for the display layout before it continues
                        // its setup. Send it as the first record-layer message,
                        // before any pixels. With the media advertisement the
                        // eager repaint is held back: the viewer's setup burst
                        // must be read first, and pushing megabytes of pixels
                        // here leaves its messages sitting unread.
                        let (width, height) = update_state.session_size;
                        let layout = apple_layout_for(
                            store,
                            &update_state,
                            apple_current_display,
                            (apple_virtual_points, apple_virtual_ratio),
                        )?;
                        write_all_interruptible(&mut stream, &layout, shutdown)?;
                        crate::log_debug!("rfb: sent Apple display layout {width}x{height}");
                        update_state.repaint_owed = true;
                        if !config.enable_apple_media {
                            queue_full_refresh(store, &mut update_state);
                        }
                    }
                    _ => {
                        return Err(invalid_data(format!(
                            "unsupported Apple SetEncryption command {command}"
                        )));
                    }
                }
            }
            APPLE_MSG_SET_ENCRYPTION => {
                return Err(invalid_data("Apple SetEncryption used outside Apple DH"));
            }
            APPLE_MSG_MEDIA_OFFER if apple_key.is_some() => {
                // The media negotiation of a High Performance session: the
                // viewer's SRTP keys and its two stream plists. The answer
                // carries this server's keys and the canvas the video is
                // rendered at; the RTP streams follow.
                let mut head = [0u8; 3];
                read_exact_interruptible(&mut message, &mut head, shutdown)?;
                let size = usize::from(u16::from_be_bytes([head[1], head[2]]));
                if size > 64 * 1024 {
                    return Err(invalid_data(format!(
                        "Apple media offer size {size} exceeds the limit"
                    )));
                }
                let mut body = vec![0u8; size + 3];
                body[..3].copy_from_slice(&head);
                read_exact_interruptible(&mut message, &mut body[3..], shutdown)?;
                drop(message);
                let offer = media_negotiation::MediaOffer::parse(&body)?;
                if let Err(error) = std::fs::write("/tmp/opencode/session-offer.bin", &body) {
                    crate::log_warn!("rfb: cannot keep the media offer: {error}");
                }
                crate::log_debug!(
                    "rfb: Apple media offer: flags {:#x}, audio plist {} B, video plist {} B",
                    offer.flags,
                    offer.audio_plist.len(),
                    offer.video_plist.len()
                );
                if !config.enable_apple_media {
                    continue;
                }
                let (_, frame) = store
                    .latest()
                    .ok_or_else(|| invalid_data("framebuffer is unavailable"))?;
                // The video canvas is what this server streams: the captured
                // framebuffer split into the tiles the negotiation
                // announces. The answer is a media metadata update (the
                // pseudo-encoding a macOS server answers with), and the
                // streams are protected with the offer's own master keys.
                let tiles = media_negotiation::TILES_PER_FRAME;
                let answer = media_negotiation::MediaAnswer::new(frame.width, frame.height, tiles)?;
                let message = apple_metadata_update(0x3f2, &answer.payload());
                write_all_interruptible(&mut stream, &message, shutdown)?;
                crate::log_debug!(
                    "rfb: sent the Apple media answer for {}x{} ({} tiles, audio ssrc {:#x}, video ssrc {:#x})",
                    frame.width,
                    frame.height,
                    answer.tiles,
                    answer.audio_ssrc,
                    answer.video_ssrc
                );
                // A re-offer (after a resize) restarts the stream: drop the
                // previous guard so its thread stops and the ports are free.
                drop(media_stream.take());
                match peer {
                    Some(peer) => {
                        match crate::media_rtp::start_video_stream(
                            Arc::clone(store),
                            offer.keys,
                            answer.audio_ssrc,
                            answer.video_ssrc,
                            frame.width,
                            frame.height,
                            tiles,
                            crate::media_rtp::VIDEO_FPS,
                            peer,
                            Arc::clone(shutdown),
                        ) {
                            Ok(guard) => {
                                media_stream = Some(guard);
                            }
                            Err(error) => {
                                crate::log_warn!(
                                    "rfb: the Apple media stream did not start: {error}"
                                );
                            }
                        }
                    }
                    None => {
                        crate::log_warn!(
                            "rfb: the peer address is unknown; the Apple media stream did not start"
                        );
                    }
                }
            }
            APPLE_MSG_SET_DISPLAY_CONFIG if apple_key.is_some() => {
                // type, pad byte, u16 payload length, payload: the viewer's
                // virtual display request (it names the display "Screen
                // Sharing Virtual Display") with its mode list. The display
                // itself is not created — the session streams the captured
                // framebuffer in its place — but the request is read in full
                // so the message framing stays intact.
                let mut header = [0u8; 3];
                read_exact_interruptible(&mut message, &mut header, shutdown)?;
                if header[0] != 0 {
                    return Err(invalid_data(
                        "invalid Apple SetDisplayConfiguration padding",
                    ));
                }
                let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
                if length > 4096 {
                    return Err(invalid_data(format!(
                        "Apple SetDisplayConfiguration payload {length} exceeds the limit"
                    )));
                }
                let mut payload = vec![0u8; length];
                read_exact_interruptible(&mut message, &mut payload, shutdown)?;
                let name = payload
                    .get(10..138)
                    .map(|field| field.split(|byte| *byte == 0).next().unwrap_or_default())
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .unwrap_or("");
                crate::log_debug!(
                    "rfb: Apple SetDisplayConfiguration {length} bytes, display {name:?}: {}",
                    hex_head(&payload, 320)
                );
                drop(message);
                // Answer with the layout for the virtual display: the first
                // (selected) mode at its own pixel size, on a screen of its
                // own and off the console session. The captured frame stands
                // in for the virtual display: the client's factor applies to
                // the requested mode and the frame is rendered at the ratio
                // between them. macOS answers the same request the same way —
                // the viewer follows with its media offer once the display
                // exists. Without the experimental advertisement there is no
                // virtual display to announce.
                if !config.enable_apple_media {
                    continue;
                }
                // The selected mode record: u16 flags, u16 id, then the pixel
                // and point sizes and the refresh rate.
                let mode = payload.get(160..188).map(|record| {
                    let u32_at = |at: usize| {
                        u32::from_be_bytes([
                            record[at],
                            record[at + 1],
                            record[at + 2],
                            record[at + 3],
                        ])
                    };
                    (u32_at(4), u32_at(8), u32_at(12), u32_at(16))
                });
                let (_, frame) = store
                    .latest()
                    .ok_or_else(|| invalid_data("framebuffer is unavailable"))?;
                let mut logical = update_state.session_size;
                if let Some((px_w, px_h, pt_w, pt_h)) = mode {
                    let ratio_x = f64::from(px_w) / f64::from(frame.width);
                    let ratio_y = f64::from(px_h) / f64::from(frame.height);
                    // A uniform ratio between the requested pixels and the
                    // captured frame; any other mode keeps the honest size.
                    if px_w > 0
                        && px_h > 0
                        && pt_w > 0
                        && pt_h > 0
                        && px_w <= u32::from(u16::MAX)
                        && px_h <= u32::from(u16::MAX)
                        && pt_w <= u32::from(u16::MAX)
                        && pt_h <= u32::from(u16::MAX)
                        && ratio_x > 0.0
                        && (ratio_x - ratio_y).abs() <= ratio_x * 0.01
                    {
                        apple_virtual_ratio = ratio_x;
                        apple_virtual_points = Some((pt_w as u16, pt_h as u16));
                        // The client's factor applies to the display's
                        // pixels; the frame stands in for them at the
                        // display ratio, so the rendered scale is the
                        // factor times the ratio.
                        update_state.scale = apple_client_scale * apple_virtual_ratio;
                        // The client addresses the display's points from
                        // here on; the size follows without a DesktopSize
                        // resize, which the layout report above announces.
                        update_state.session_size =
                            encoding::scaled_size(&frame, update_state.scale)?;
                        logical = (pt_w as u16, pt_h as u16);
                    }
                }
                apple_current_display = 2;
                let framebuffer = encoding::scaled_size(&frame, update_state.scale)?;
                let layout = apple_display_layout_update(
                    logical,
                    framebuffer,
                    2,
                    apple_client_scale,
                    0,
                    2,
                    apple_virtual_ratio,
                )?;
                write_all_interruptible(&mut stream, &layout, shutdown)?;
                crate::log_debug!(
                    "rfb: answered SetDisplayConfiguration with the virtual display {}x{} ({}x{} px, ratio {})",
                    logical.0,
                    logical.1,
                    framebuffer.0,
                    framebuffer.1,
                    apple_virtual_ratio
                );
                // The media announcements a macOS server sends right after
                // the display layout: where the session's RTP streams live
                // (1010), the tile stream ids (0x453), the keyboard layout
                // (0x455) and the machine's identity (0x456). Reproduced
                // byte for byte from a macOS server's own High Performance
                // session; the viewer answers with its media offer.
                for update in [
                    apple_media_streams_update(
                        crate::media_rtp::AUDIO_PORT,
                        crate::media_rtp::VIDEO_PORT,
                    ),
                    apple_stream_ids_update(&[0x1008fd00, 0x1008fd01, 0x1008fd02, 0x1008fd03]),
                    apple_keyboard_layout_update("com.apple.keylayout.ABC"),
                    apple_system_info_update("LinuxPC", "unknown", "unknown"),
                ] {
                    write_all_interruptible(&mut stream, &update, shutdown)?;
                }
                crate::log_debug!("rfb: sent the Apple media announcements");
            }
            // With the experimental Apple media advertisement the viewer
            // may send message types this server does not implement — the
            // High Performance media negotiation among them. Clients
            // write one message per record, so the rest of the record is
            // the rest of the message: trace it and keep the session,
            // which is how the negotiation is observed in the clear.
            other if config.enable_apple_media && apple_record_enabled => {
                drop(message);
                // Only inside the record layer is the message boundary
                // known; a plaintext message of unknown length cannot be
                // skipped without losing the framing.
                if let Some(remainder) = stream.take_apple_record_remainder() {
                    crate::log_debug!(
                        "rfb: traced unknown Apple client message type {other:#04x} ({} bytes): {}",
                        remainder.len(),
                        hex_head(&remainder, 4096)
                    );
                    continue;
                }
                return Err(invalid_data(format!(
                    "unsupported client message type {other}"
                )));
            }
            other => {
                return Err(invalid_data(format!(
                    "unsupported client message type {other}"
                )));
            }
        }
    }
}

/// A bounded lower-case hex view of `bytes` for protocol tracing.
fn hex_head(bytes: &[u8], max: usize) -> String {
    use std::fmt::Write as _;
    let shown = bytes.len().min(max);
    let mut out = String::with_capacity(shown * 2 + 3);
    for byte in &bytes[..shown] {
        let _ = write!(out, "{byte:02x}");
    }
    if bytes.len() > shown {
        out.push_str("...");
    }
    out
}

/// Apple RFB 3.889 client message: arm or pause server-push updates.
const APPLE_MSG_AUTO_FB_UPDATE: u8 = 0x09;

/// Apple RFB 3.889 client message: ask for a server-side framebuffer scale.
const APPLE_MSG_SET_SERVER_SCALING: u8 = 0x08;

/// Apple RFB 3.889 client message: select the display being sent.
const APPLE_MSG_SET_DISPLAY: u8 = 0x0d;

/// Apple RFB 3.889 client message: observe or control the session.
const APPLE_MSG_SET_MODE: u8 = 0x0a;

/// Apple RFB 3.889 client message: the viewer's virtual display request.
const APPLE_MSG_SET_DISPLAY_CONFIG: u8 = 0x1d;

/// Apple RFB 3.889 message: the media streams of a High Performance session
/// (`0x1c`, the `avcMediaStreamNegotiator` offer or answer).
const APPLE_MSG_MEDIA_OFFER: u8 = 0x1c;

/// Apple RFB 3.889 client message: the viewer's identity and capabilities.
const APPLE_MSG_VIEWER_INFO: u8 = 0x21;

/// Apple RFB 3.889 client message: pasteboard sync on/off (8 bytes).
const APPLE_MSG_AUTO_PASTEBOARD: u8 = 0x15;

/// Apple RFB 3.889 client message: an AES-encrypted key or pointer event.
const APPLE_MSG_ENCRYPTED_INPUT: u8 = 0x10;

/// Apple RFB 3.889 client message: negotiate the encrypted record layer.
const APPLE_MSG_SET_ENCRYPTION: u8 = 0x12;

/// Apple RFB 3.889 `AppleDisplayLayout` metadata update: the session's one
/// display. macOS sends its metadata burst with this right after the rekey,
/// and the viewer waits for the layout before it continues its setup.
///
/// `logical` is the desktop in points and `framebuffer` the pixels the client
/// addresses: the frame rendered at the applied `SetServerScaling` factor,
/// which the display record reports as the viewer's scale.
/// A one-rectangle metadata update: Apple's own display and media metadata
/// travels as a zero-geometry rectangle with the pseudo-encoding as its
/// type and a u16-prefixed payload.
fn apple_metadata_update(encoding: u32, payload: &[u8]) -> Vec<u8> {
    let mut update = Vec::with_capacity(4 + 8 + 4 + 2 + payload.len());
    update.extend_from_slice(&[0, 0, 0, 1]); // one rectangle
    update.extend_from_slice(&[0; 8]); // zero geometry
    update.extend_from_slice(&encoding.to_be_bytes());
    update.extend_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
    update.extend_from_slice(payload);
    update
}

/// The media stream announcement (pseudo-encoding 1010): where the session's
/// audio and video RTP streams live. Reproduced byte for byte from a macOS
/// server's own High Performance session.
fn apple_media_streams_update(audio_port: u16, video_port: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(36);
    payload.extend_from_slice(&1u16.to_be_bytes()); // version
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&audio_port.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&video_port.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&[0u8; 16]);
    apple_metadata_update(0x3f2, &payload)
}

/// The video tile stream ids (pseudo-encoding 0x453): the session streams
/// the display as several tiles, one stream each.
fn apple_stream_ids_update(ids: &[u32]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + ids.len() * 4);
    payload.extend_from_slice(&1u16.to_be_bytes()); // version
    payload.extend_from_slice(&u16::try_from(ids.len()).unwrap_or(0).to_be_bytes());
    for id in ids {
        payload.extend_from_slice(&id.to_be_bytes());
    }
    apple_metadata_update(0x453, &payload)
}

/// The keyboard layout the session types with (pseudo-encoding 0x455). The
/// string travels without a terminator, its length prefixed.
fn apple_keyboard_layout_update(layout: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + layout.len());
    payload.extend_from_slice(&1u16.to_be_bytes()); // version
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&u16::try_from(layout.len()).unwrap_or(0).to_be_bytes());
    payload.extend_from_slice(layout.as_bytes());
    apple_metadata_update(0x455, &payload)
}

/// The machine's identity for the session (pseudo-encoding 0x456): the
/// model identifier and two device strings, then a trailing zero word.
fn apple_system_info_update(model: &str, device: &str, graphics: &str) -> Vec<u8> {
    let strings = [model, device, graphics];
    let mut payload = Vec::with_capacity(16 + strings.len() * 2 + 25);
    payload.extend_from_slice(&2u16.to_be_bytes()); // version
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    for string in strings {
        payload.extend_from_slice(&u16::try_from(string.len() + 1).unwrap_or(0).to_be_bytes());
    }
    for string in strings {
        payload.extend_from_slice(string.as_bytes());
        payload.push(0);
    }
    payload.extend_from_slice(&0u32.to_be_bytes());
    apple_metadata_update(0x456, &payload)
}

fn apple_display_layout_update(
    logical: (u16, u16),
    framebuffer: (u16, u16),
    current: u32,
    viewer_scale: f64,
    session_flags: u32,
    display_id: u32,
    density: f64,
) -> io::Result<Vec<u8>> {
    const LAYOUT_HEAD: usize = 0x14;
    const LAYOUT_RECORD: usize = 0x38;
    let mut payload = vec![0u8; LAYOUT_HEAD];
    payload[0..2].copy_from_slice(&5u16.to_be_bytes());
    payload[2..4].copy_from_slice(&logical.0.to_be_bytes());
    payload[4..6].copy_from_slice(&logical.1.to_be_bytes());
    payload[6..8].copy_from_slice(&framebuffer.0.to_be_bytes());
    payload[8..10].copy_from_slice(&framebuffer.1.to_be_bytes());
    // The screen being sent (`0xffffffff` for all of them), the session flags
    // (bit 2: on console) and the display count.
    let current_be = current.to_be_bytes();
    payload[10..14].copy_from_slice(current_be.as_slice());
    payload[14..18].copy_from_slice(&session_flags.to_be_bytes());
    payload[18..20].copy_from_slice(&1u16.to_be_bytes());

    let mut display = vec![0u8; LAYOUT_RECORD];
    // Native density and the server-side scale applied to it.
    display[0x00..0x08].copy_from_slice(&density.to_be_bytes());
    display[0x08..0x10].copy_from_slice(&viewer_scale.to_be_bytes());
    display[0x10..0x14].copy_from_slice(&display_id.to_be_bytes());
    // Logical and backing bounds as (top, left, bottom, right) edges.
    display[0x18..0x1a].copy_from_slice(&logical.1.to_be_bytes());
    display[0x1a..0x1c].copy_from_slice(&logical.0.to_be_bytes());
    display[0x20..0x22].copy_from_slice(&framebuffer.1.to_be_bytes());
    display[0x22..0x24].copy_from_slice(&framebuffer.0.to_be_bytes());
    // Main display, then its pixel format.
    display[0x24..0x28].copy_from_slice(&1u32.to_be_bytes());
    display[0x28..0x38].copy_from_slice(&apple_pixel_format());
    payload.extend_from_slice(&display);

    let mut update = Vec::with_capacity(4 + 8 + 4 + 2 + payload.len());
    update.extend_from_slice(&[0, 0, 0, 1]); // one rectangle
    update.extend_from_slice(&[0; 8]); // zero geometry
    update.extend_from_slice(&0x451u32.to_be_bytes());
    update.extend_from_slice(
        &u16::try_from(payload.len())
            .map_err(|_| invalid_data("Apple display layout exceeds the protocol limit"))?
            .to_be_bytes(),
    );
    update.extend_from_slice(&payload);
    Ok(update)
}

/// The layout report for the session's one display, sized as the client
/// addresses it: the frame rendered at the applied scale. A virtual display
/// answers in its own points and density.
fn apple_layout_for(
    store: &FrameStore,
    state: &ClientUpdateState,
    current: u32,
    virtual_display: (Option<(u16, u16)>, f64),
) -> io::Result<Vec<u8>> {
    let (_, frame) = store
        .latest()
        .ok_or_else(|| invalid_data("framebuffer is unavailable"))?;
    let logical = virtual_display.0.unwrap_or((
        u16::try_from(frame.width).map_err(|_| invalid_data("desktop width exceeds RFB limits"))?,
        u16::try_from(frame.height)
            .map_err(|_| invalid_data("desktop height exceeds RFB limits"))?,
    ));
    let framebuffer = encoding::scaled_size(&frame, state.scale)?;
    // The viewer scale applies to the display's points, which the frame
    // stands in for; the density carries the pixel ratio for the media
    // streams.
    apple_display_layout_update(
        logical,
        framebuffer,
        current,
        state.scale,
        4,
        current,
        virtual_display.1,
    )
}

/// The 16-byte RFB pixel format this server announces in ServerInit.
fn apple_pixel_format() -> [u8; 16] {
    [32, 24, 0, 1, 0, 0xff, 0, 0xff, 0, 0xff, 16, 8, 0, 0, 0, 0]
}

/// A layout relabels the client's framebuffer, so the full content follows it
/// — the update a resize earns — instead of waiting for damage. The request
/// is in the frame's own pixels: the session size is the frame rendered at
/// the applied scale, and the update machinery does the scaling.
fn queue_full_refresh(store: &FrameStore, update_state: &mut ClientUpdateState) {
    let (width, height) = store
        .latest()
        .map(|(_, frame)| (frame.width, frame.height))
        .unwrap_or_else(|| {
            let (width, height) = update_state.session_size;
            (u32::from(width), u32::from(height))
        });
    update_state.pending_update = Some(PendingUpdate {
        rect: DamageRect {
            x: 0,
            y: 0,
            width,
            height,
        },
        full: true,
    });
}

fn apple_rekey_update(payload: &[u8; 36]) -> [u8; 52] {
    let mut update = [0u8; 52];
    update[2..4].copy_from_slice(&1u16.to_be_bytes());
    // Zero-size rectangle with Apple's EncodeEncryptionInfo pseudo-encoding.
    update[12..16].copy_from_slice(&0x44fu32.to_be_bytes());
    update[16..].copy_from_slice(payload);
    update
}

fn write_server_init(
    stream: &mut (impl Read + Write),
    width: u16,
    height: u16,
    name: &str,
    extended: bool,
    input_enabled: bool,
    clipboard_enabled: bool,
    enable_apple_media: bool,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    write_all_interruptible(stream, &width.to_be_bytes(), shutdown)?;
    write_all_interruptible(stream, &height.to_be_bytes(), shutdown)?;
    write_all_interruptible(stream, &server_pixel_format(), shutdown)?;

    let mut payload = Vec::with_capacity(name.len() + 22);
    if extended {
        // Apple RFB 3.889's extended ServerInit: the "name" is 22 bytes of
        // structure before the UTF-8 name — a zero u16, a u32 of server
        // flags, and a 16-byte bitmap of the client message types this
        // server accepts. Only the messages implemented here are listed:
        // the viewer falls back to plain RFB for anything else. With
        // `enable_apple_media` the server mirrors a macOS server's wider
        // advertisement, flag bit 0x40 included, so the viewer attempts its
        // High Performance media session.
        payload.extend_from_slice(&0u16.to_be_bytes());
        let flags = 0x10u32
            | if input_enabled {
                0x02 // the user holds the control privilege
            } else {
                0x01 // observe only; control is refused
            }
            | if enable_apple_media { 0x40 } else { 0x00 };
        payload.extend_from_slice(&flags.to_be_bytes());
        payload.extend_from_slice(&apple_client_message_bitmap(
            clipboard_enabled,
            enable_apple_media,
        ));
    }
    payload.extend_from_slice(name.as_bytes());
    let name_len = u32::try_from(payload.len())
        .map_err(|_| invalid_data("server name is too long for RFB"))?;
    write_all_interruptible(stream, &name_len.to_be_bytes(), shutdown)?;
    write_all_interruptible(stream, &payload, shutdown)?;
    Ok(())
}

/// Apple's revision numbers the pointer mask's buttons positionally, as
/// macOS button numbers: bit 1 is right and bit 2 is middle — the reverse of
/// the RFB convention every other server follows. Swap the two bits so the
/// rest of the pipeline sees standard RFB buttons; the wheel bits are
/// untouched.
/// Pointer coordinates arrive in the display's own pixels — the virtual
/// display's when one was announced — even where `SetServerScaling` shrinks
/// the picture: only the picture is rendered at the factor, never the
/// coordinates. The frame stands in for the virtual display, so the
/// coordinates map by the display ratio alone.
fn to_frame_position(x: u16, y: u16, ratio: f64) -> (u16, u16) {
    if ratio == 1.0 {
        (x, y)
    } else {
        ((f64::from(x) / ratio) as u16, (f64::from(y) / ratio) as u16)
    }
}

/// A client rectangle in the scaled framebuffer mapped back to the
/// framebuffer's own pixels.
fn to_frame_rect(rect: DamageRect, scale: f64) -> DamageRect {
    if scale == 1.0 {
        return rect;
    }
    let map = |value: u32| (f64::from(value) / scale).round() as u32;
    DamageRect {
        x: map(rect.x),
        y: map(rect.y),
        width: map(rect.width).max(1),
        height: map(rect.height).max(1),
    }
}

/// A client rectangle clamped to the framebuffer it addresses. A resize and
/// the client's re-sent arming cross in flight, and the larger rectangle of
/// the two is then served on the region it covers rather than refused.
fn clamp_damage_rect(
    x: u16,
    y: u16,
    width: u16,
    height: u16,
    framebuffer: (u16, u16),
) -> io::Result<DamageRect> {
    if x >= framebuffer.0 || y >= framebuffer.1 || width == 0 || height == 0 {
        return Err(invalid_data(
            "requested rectangle is outside the framebuffer",
        ));
    }
    let right = u32::from(x) + u32::from(width);
    let bottom = u32::from(y) + u32::from(height);
    let width = right.min(u32::from(framebuffer.0)) - u32::from(x);
    let height = bottom.min(u32::from(framebuffer.1)) - u32::from(y);
    Ok(DamageRect {
        x: u32::from(x),
        y: u32::from(y),
        width,
        height,
    })
}

fn map_apple_pointer_mask(mask: u8) -> u8 {
    let right = mask & 0x02 != 0;
    let middle = mask & 0x04 != 0;
    (mask & !0x06) | if right { 0x04 } else { 0 } | if middle { 0x02 } else { 0 }
}

/// Bitmap of the Apple RFB 3.889 client message types this server accepts:
/// type `t` is bit `7 - t % 8` of byte `t / 8`. Message types left out are
/// never sent by the viewer — notably the scroll/gesture message (0x17).
///
/// With `enable_apple_media` the bitmap covers everything a macOS server
/// advertises (its first five bytes are `bf ee e7 2f ec`), minus the pasteboard
/// messages when the clipboard is disabled; this server additionally accepts
/// the Apple fetch message (0x0b). The viewer's High Performance media
/// negotiation uses message types this server only traces.
fn apple_client_message_bitmap(clipboard_enabled: bool, enable_apple_media: bool) -> [u8; 16] {
    let mut bitmap = [0u8; 16];
    let mut message_types = vec![
        APPLE_MSG_SET_SERVER_SCALING,
        APPLE_MSG_AUTO_FB_UPDATE,
        APPLE_MSG_SET_MODE,
        APPLE_MSG_SET_DISPLAY,
        APPLE_MSG_VIEWER_INFO,
        APPLE_MSG_ENCRYPTED_INPUT,
        APPLE_MSG_SET_ENCRYPTION,
    ];
    if clipboard_enabled {
        message_types.extend([0x0b, APPLE_MSG_AUTO_PASTEBOARD, 0x1f]);
    }
    if enable_apple_media {
        // The message types a macOS server additionally advertises.
        message_types.extend(
            [0x00u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0c, 0x0e]
                .into_iter()
                .chain(0x11..=0x12)
                .chain([0x16, 0x17])
                .chain([0x1a])
                .chain(0x1c..=0x20)
                .chain([0x22, 0x24, 0x25]),
        );
    }
    for message_type in message_types {
        let index = usize::from(message_type / 8);
        if let Some(byte) = bitmap.get_mut(index) {
            *byte |= 0x80 >> (message_type % 8);
        }
    }
    if !clipboard_enabled && enable_apple_media {
        // Never advertise the pasteboard messages the session will not serve.
        for message_type in [0x0b, APPLE_MSG_AUTO_PASTEBOARD, 0x1f] {
            let index = usize::from(message_type / 8);
            if let Some(byte) = bitmap.get_mut(index) {
                *byte &= !(0x80 >> (message_type % 8));
            }
        }
    }
    bitmap
}

/// Perform the security negotiation for `config` and return the session
/// transport.
fn negotiate_authentication(
    mut tcp_stream: TcpStream,
    version: RfbVersion,
    config: &RfbConfig,
    shutdown: &AtomicBool,
) -> io::Result<(ClientStream, Option<AppleSessionKey>)> {
    let mut apple_key = None;
    let stream = Ok(match config.authentication.as_deref() {
        Some(AuthenticationConfig::VeNCrypt {
            tls,
            username,
            password,
        }) => {
            if version != RfbVersion::V3_8 {
                return Err(invalid_data("VeNCrypt authentication requires RFB 3.8"));
            }
            negotiate_vencrypt(tcp_stream, tls, username, password, shutdown)?
        }
        Some(AuthenticationConfig::Vnc { password }) => {
            negotiate_vnc_auth(&mut tcp_stream, version, password, true, shutdown)?;
            ClientStream::plain(tcp_stream)
        }
        Some(AuthenticationConfig::VncTls { tls, password }) => {
            negotiate_vnc_tls_with_fallback(tcp_stream, version, tls, password, shutdown)?
        }
        Some(AuthenticationConfig::AppleDh { username, password }) => {
            if version != RfbVersion::Apple3_889 {
                return Err(invalid_data("Apple DH authentication requires RFB 3.889"));
            }
            apple_key = Some(negotiate_apple_dh(
                &mut tcp_stream,
                username,
                password,
                shutdown,
            )?);
            ClientStream::plain(tcp_stream)
        }
        None => {
            match version {
                RfbVersion::V3_3 => {
                    write_all_interruptible(
                        &mut tcp_stream,
                        &SECURITY_TYPE_NONE.to_be_bytes(),
                        shutdown,
                    )?;
                }
                RfbVersion::V3_8 => {
                    write_all_interruptible(
                        &mut tcp_stream,
                        &[1, SECURITY_TYPE_NONE as u8],
                        shutdown,
                    )?;
                    let security_type = read_u8(&mut tcp_stream, shutdown)?;
                    if u32::from(security_type) != SECURITY_TYPE_NONE {
                        return Err(invalid_data(format!(
                            "client selected unsupported security type {security_type}"
                        )));
                    }
                    write_all_interruptible(&mut tcp_stream, &0u32.to_be_bytes(), shutdown)?;
                }
                RfbVersion::Apple3_889 => {
                    return Err(invalid_data(
                        "Apple RFB 3.889 requires Apple DH authentication",
                    ));
                }
            }
            ClientStream::plain(tcp_stream)
        }
    });
    stream.map(|stream| (stream, apple_key))
}

/// Reject a connection with a protocol-level failure reason instead of
/// closing it silently: the version exchange is followed by the
/// specification's "connection failed" security negotiation.
pub(super) fn reject_client(
    mut stream: TcpStream,
    address: std::net::SocketAddr,
    reason: &str,
    shutdown: &AtomicBool,
) {
    let result = reject_client_inner(&mut stream, reason, shutdown);
    if let Err(error) = result {
        crate::log_warn!("rfb: could not explain the rejection to {address}: {error}");
    }
}

fn reject_client_inner(
    stream: &mut TcpStream,
    reason: &str,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    write_all_interruptible(stream, RFB_VERSION, shutdown)?;
    // A broken or silent client must not stall the listener, so the version
    // read has its own deadline instead of the interruptible retry loop.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut version = [0u8; 12];
    let mut offset = 0;
    while offset < version.len() {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client did not send its version",
            ));
        }
        match stream.read(&mut version[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client disconnected",
                ));
            }
            Ok(read) => offset += read,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let version = parse_client_version(&version)?;
    let reason = reason.as_bytes();
    let reason_len = u32::try_from(reason.len()).map_err(|_| invalid_data("reason too long"))?;
    match version {
        RfbVersion::V3_3 => {
            // Security-type 0 means the connection failed.
            write_all_interruptible(stream, &0u32.to_be_bytes(), shutdown)?;
            write_all_interruptible(stream, &reason_len.to_be_bytes(), shutdown)?;
        }
        RfbVersion::V3_8 | RfbVersion::Apple3_889 => {
            // Zero security types followed by the failure reason.
            write_all_interruptible(stream, &[0], shutdown)?;
            write_all_interruptible(stream, &reason_len.to_be_bytes(), shutdown)?;
        }
    }
    write_all_interruptible(stream, reason, shutdown)
}

fn handle_set_pixel_format(
    stream: &mut (impl Read + Write),
    shutdown: &AtomicBool,
) -> io::Result<PixelFormat> {
    let mut padding = [0u8; 3];
    read_exact_interruptible(stream, &mut padding, shutdown)?;

    let mut format = [0u8; 16];
    read_exact_interruptible(stream, &mut format, shutdown)?;
    PixelFormat::from_wire(&format)
}

fn handle_set_encodings(
    stream: &mut (impl Read + Write),
    allowed: Option<&[RfbEncoding]>,
    shutdown: &AtomicBool,
) -> io::Result<(EncodingPreferences, bool)> {
    let mut padding = [0u8; 1];
    read_exact_interruptible(stream, &mut padding, shutdown)?;

    let count = read_u16(stream, shutdown)?;
    if count > MAX_ENCODINGS {
        return Err(invalid_data(format!(
            "client advertised {count} encodings; limit is {MAX_ENCODINGS}"
        )));
    }

    let mut encodings = vec![0u8; count as usize * 4];
    read_exact_interruptible(stream, &mut encodings, shutdown)?;

    // The list is bounded by MAX_ENCODINGS and carries no secrets: it is the
    // one place the viewer says which Apple extensions (media encodings
    // included) it wants to use.
    crate::log_debug!(
        "rfb: client encodings: {}{}",
        encodings
            .chunks_exact(4)
            .take(64)
            .map(|encoding| {
                i32::from_be_bytes([encoding[0], encoding[1], encoding[2], encoding[3]]).to_string()
            })
            .collect::<Vec<_>>()
            .join(", "),
        if count > 64 { ", ..." } else { "" }
    );

    // Apple's viewer asks for the display metadata with DisplayInfo (0x44d)
    // and AppleDisplayLayout (0x451); listing either earns a layout report.
    let apple_metadata = encodings
        .chunks_exact(4)
        .any(|encoding| matches!(encoding, [0, 0, 0x04, 0x4d] | [0, 0, 0x04, 0x51]));
    Ok((
        select_encodings_with_allowlist(&encodings, allowed)?,
        apple_metadata,
    ))
}

/// Per-client rate limit for remote clipboard text.
///
/// Every accepted message is published to the local clipboard and echoed to
/// every other client, so beyond the per-message size bound the message
/// *rate* is an amplification vector: a client could otherwise turn a few
/// bytes of request into a continuous stream of local and remote clipboard
/// writes.
struct CutTextLimiter {
    window_start: Instant,
    messages: usize,
    bytes: usize,
    dropped: usize,
}

impl CutTextLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            messages: 0,
            bytes: 0,
            dropped: 0,
        }
    }

    /// Whether a message of `bytes` bytes may still be delivered this window.
    fn admit(&mut self, bytes: usize) -> bool {
        if self.window_start.elapsed() >= CUT_TEXT_WINDOW {
            self.window_start = Instant::now();
            self.messages = 0;
            self.bytes = 0;
            self.dropped = 0;
        }
        if self.messages >= MAX_CUT_TEXT_PER_WINDOW
            || self.bytes.saturating_add(bytes) > MAX_CUT_TEXT_BYTES_PER_WINDOW
        {
            return false;
        }
        self.messages += 1;
        self.bytes += bytes;
        true
    }

    /// Count one dropped message; the notice is logged once per window.
    fn drop_message(&mut self) {
        self.dropped += 1;
        if self.dropped == 1 {
            crate::log_warn!(
                "rfb: remote clipboard rate limit reached; dropping further cut text for {} seconds",
                CUT_TEXT_WINDOW.as_secs()
            );
        }
    }
}

/// Tracks held remote inputs so a client disconnect can release them.
struct ClientInputGuard<'a> {
    sender: &'a tokio::sync::mpsc::Sender<ClientEvent>,
    shutdown: &'a AtomicBool,
    pressed_keys: HashSet<u32>,
    pointer: Option<(u16, u16, u8)>,
}

impl<'a> ClientInputGuard<'a> {
    fn new(sender: &'a tokio::sync::mpsc::Sender<ClientEvent>, shutdown: &'a AtomicBool) -> Self {
        Self {
            sender,
            shutdown,
            pressed_keys: HashSet::new(),
            pointer: None,
        }
    }

    fn key(&mut self, keysym: u32, pressed: bool) -> io::Result<()> {
        send_event(
            self.sender,
            ClientEvent::Key { keysym, pressed },
            self.shutdown,
        )?;
        if pressed {
            self.pressed_keys.insert(keysym);
        } else {
            self.pressed_keys.remove(&keysym);
        }
        Ok(())
    }

    fn pointer(&mut self, x: u16, y: u16, buttons: u8) -> io::Result<()> {
        send_event(
            self.sender,
            ClientEvent::Pointer { x, y, buttons },
            self.shutdown,
        )?;
        self.pointer = Some((x, y, buttons));
        Ok(())
    }
}

/// Special keysyms (0xff00-0xffff: modifiers, arrows, function keys, and
/// editing keys) carry no typed text, so their values are safe to log when
/// diagnosing input problems.
fn is_special_keysym(keysym: u32) -> bool {
    (0xff00..=0xffff).contains(&keysym)
}

/// Control-range values (C0 controls and Delete) are not typed text either;
/// clients that send raw scan codes instead of keysyms land exactly here.
fn is_control_range_keysym(keysym: u32) -> bool {
    keysym < 0x20 || keysym == 0x7f
}

impl Drop for ClientInputGuard<'_> {
    fn drop(&mut self) {
        if let Some((x, y, buttons)) = self.pointer {
            if buttons != 0 {
                try_send_release(self.sender, ClientEvent::Pointer { x, y, buttons: 0 });
            }
        }
        for keysym in self.pressed_keys.drain() {
            try_send_release(
                self.sender,
                ClientEvent::Key {
                    keysym,
                    pressed: false,
                },
            );
        }
    }
}

fn send_empty_update(stream: &mut impl Write, shutdown: &AtomicBool) -> io::Result<()> {
    write_all_interruptible(stream, &[0, 0, 0, 0], shutdown)
}

fn read_message_type(
    stream: &mut (impl Read + Write),
    shutdown: &AtomicBool,
    clipboard_rx: &mut tokio::sync::broadcast::Receiver<Vec<u8>>,
    apple_session: bool,
    apple_pasteboard_started: bool,
    apple_misc_status_supported: bool,
    latest_local_clipboard: &mut Option<Vec<u8>>,
) -> io::Result<Option<u8>> {
    loop {
        loop {
            match clipboard_rx.try_recv() {
                Ok(text) => {
                    if apple_session {
                        *latest_local_clipboard = Some(text);
                        if apple_pasteboard_started {
                            if apple_misc_status_supported {
                                send_apple_clipboard_changed(stream, shutdown)?;
                            } else if let Some(text) = latest_local_clipboard.as_deref() {
                                let message = apple_clipboard::encode(text, [0; 4])?;
                                write_all_interruptible(stream, &message, shutdown)?;
                            }
                        }
                    } else {
                        let latin1 = crate::input::utf8_to_latin1(&text);
                        send_server_cut_text(stream, &latin1, shutdown)?;
                    }
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                // A slow client may miss intermediate clipboard values, but it
                // must keep receiving later updates and client messages.
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
            }
        }
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }

        let mut message_type = [0u8; 1];
        match stream.read(&mut message_type) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client disconnected",
                ));
            }
            Ok(_) => return Ok(Some(message_type[0])),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn send_apple_clipboard_changed(
    stream: &mut (impl Read + Write),
    shutdown: &AtomicBool,
) -> io::Result<()> {
    // MiscStatus(version 1, command 2): the local pasteboard changed.
    write_all_interruptible(stream, &[0x14, 0, 0, 4, 0, 1, 0, 2], shutdown)
}

fn send_apple_clipboard_request(
    stream: &mut (impl Read + Write),
    shutdown: &AtomicBool,
) -> io::Result<()> {
    // MiscStatus(version 1, command 3): request the data for promised flavors.
    write_all_interruptible(stream, &[0x14, 0, 0, 4, 0, 1, 0, 3], shutdown)
}

fn send_server_cut_text(
    stream: &mut (impl Read + Write),
    text: &[u8],
    shutdown: &AtomicBool,
) -> io::Result<()> {
    if text.len() > MAX_CUT_TEXT as usize {
        return Err(invalid_data("server clipboard text exceeds the size limit"));
    }
    crate::log_info!("rfb: sending ServerCutText ({} bytes)", text.len());
    let length = u32::try_from(text.len())
        .map_err(|_| invalid_data("server clipboard text exceeds the RFB limit"))?;
    let mut header = [0u8; 8];
    header[0] = 3; // ServerCutText
    header[4..8].copy_from_slice(&length.to_be_bytes());
    write_all_interruptible(stream, &header, shutdown)?;
    write_all_interruptible(stream, text, shutdown)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RfbVersion {
    V3_3,
    V3_8,
    Apple3_889,
}

fn parse_client_version(version: &[u8; 12]) -> io::Result<RfbVersion> {
    if &version[0..4] != b"RFB " || version[11] != b'\n' {
        return Err(invalid_data("malformed RFB version string"));
    }

    let major = parse_version_component(&version[4..7])
        .ok_or_else(|| invalid_data("malformed RFB major version"))?;
    let minor = parse_version_component(&version[8..11])
        .ok_or_else(|| invalid_data("malformed RFB minor version"))?;

    if major != 3 {
        return Err(invalid_data(format!(
            "unsupported RFB version {major}.{minor}"
        )));
    }

    match minor {
        3 => Ok(RfbVersion::V3_3),
        8 => Ok(RfbVersion::V3_8),
        889 => Ok(RfbVersion::Apple3_889),
        _ => Err(invalid_data(format!(
            "unsupported RFB version {major}.{minor}; supported versions are 3.3, 3.8, and Apple 3.889"
        ))),
    }
}

fn parse_version_component(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }

    Some(
        u32::from(bytes[0] - b'0') * 100
            + u32::from(bytes[1] - b'0') * 10
            + u32::from(bytes[2] - b'0'),
    )
}

fn read_u8(stream: &mut (impl Read + Write), shutdown: &AtomicBool) -> io::Result<u8> {
    let mut byte = [0u8; 1];
    read_exact_interruptible(stream, &mut byte, shutdown)?;
    Ok(byte[0])
}

fn read_u16(stream: &mut (impl Read + Write), shutdown: &AtomicBool) -> io::Result<u16> {
    let mut bytes = [0u8; 2];
    read_exact_interruptible(stream, &mut bytes, shutdown)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(stream: &mut (impl Read + Write), shutdown: &AtomicBool) -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    read_exact_interruptible(stream, &mut bytes, shutdown)?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_exact_interruptible(
    stream: &mut (impl Read + Write),
    buffer: &mut [u8],
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }

        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client disconnected",
                ));
            }
            Ok(read) => offset += read,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

fn write_all_interruptible(
    stream: &mut impl Write,
    mut buffer: &[u8],
    shutdown: &AtomicBool,
) -> io::Result<()> {
    while !buffer.is_empty() {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }

        match stream.write(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "client stopped accepting data",
                ));
            }
            Ok(written) => buffer = &buffer[written..],
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(error);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

fn discard_exact(
    stream: &mut (impl Read + Write),
    mut remaining: usize,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let chunk = remaining.min(buffer.len());
        read_exact_interruptible(stream, &mut buffer[..chunk], shutdown)?;
        remaining -= chunk;
    }
    Ok(())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn shutdown_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "server is shutting down")
}

/// Queue a client event for the portal-side handler without blocking forever.
///
/// The bounded event channel applies backpressure while the consumer is busy,
/// but the wait must stay interruptible: on shutdown the main loop stops
/// draining the channel, so an unconditional `blocking_send` could deadlock
/// the client thread and the shutdown join with it.
fn send_event<T>(
    sender: &tokio::sync::mpsc::Sender<T>,
    event: T,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let mut event = event;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }
        match sender.try_send(event) {
            Ok(()) => return Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "input handler stopped",
                ));
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                event = returned;
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Queue a release event when a client disconnects, bounded so teardown can
/// never hang on a full channel.
fn try_send_release(sender: &tokio::sync::mpsc::Sender<ClientEvent>, event: ClientEvent) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut event = event;
    loop {
        match sender.try_send(event) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
            Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                if Instant::now() >= deadline {
                    return;
                }
                event = returned;
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn is_normal_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
pub(crate) fn test_rfb_config(max_clients: usize) -> RfbConfig {
    RfbConfig {
        width: 2,
        height: 2,
        name: "test".to_string(),
        input_enabled: false,
        cursor_enabled: false,
        clipboard_enabled: false,
        enable_apple_media: false,
        max_clients,
        encodings: None,
        client_timeout: Duration::ZERO,
        handshake_timeout: Duration::from_secs(60),
        compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
        scale_filter: ScaleFilter::default(),
        authentication: None,
    }
}

#[cfg(test)]
mod tests {
    use super::listener::configure_stream;
    use super::security::{SECURITY_TYPE_NONE, SECURITY_TYPE_VNC_AUTH, vnc_auth_response};
    use super::*;
    use crate::framebuffer::{DamageRect, Frame, FrameDamage};
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    /// Drive a full session and validate that a multi-tile ZRLE update is
    /// well formed: every rectangle's chunk decompresses to tile data that
    /// the reference tile walk consumes exactly. A mismatch here is what a
    /// client reports as a decode failure or "EndOfStream" mid-update.
    #[test]
    fn sends_a_well_formed_zrle_update_for_a_multi_tile_frame() {
        let width = 512u32;
        let height = 384u32;
        let mut pixels = vec![0u8; (width * height * 4) as usize];
        let mut seed = 0x1234_5678u32;
        for y in 0..height {
            for x in 0..width {
                let i = ((y * width + x) * 4) as usize;
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if (x / 48 + y / 48) % 3 == 0 {
                    pixels[i] = (seed >> 24) as u8;
                    pixels[i + 1] = (seed >> 16) as u8;
                    pixels[i + 2] = (seed >> 8) as u8;
                } else {
                    let value = (((x / 64 + y / 64) % 2) * 0xAA) as u8;
                    pixels[i] = value;
                    pixels[i + 1] = value;
                    pixels[i + 2] = value;
                }
                pixels[i + 3] = 0xFF;
            }
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(width, height, pixels.clone()).unwrap()));
        store.publish_cursor(crate::cursor::CursorUpdate {
            position: Some((120, 90)),
            shape: Some(crate::cursor::CursorShape {
                width: 16,
                height: 16,
                hotspot: (1, 1),
                pixels: Arc::new(vec![0x80; 16 * 16 * 4]),
            }),
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let (input_tx, _input_rx) = tokio::sync::mpsc::channel(16);
        let (remote_clipboard_tx, _remote_clipboard_rx) = tokio::sync::mpsc::channel(16);
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let result = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: width as u16,
                    height: height as u16,
                    name: "test".to_string(),
                    input_enabled: false,
                    cursor_enabled: true,
                    clipboard_enabled: false,
                    enable_apple_media: false,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: 1,
                    scale_filter: ScaleFilter::default(),
                    authentication: None,
                },
                &server_shutdown,
                Some(&input_tx),
                Some(&remote_clipboard_tx),
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
            if let Err(error) = result {
                eprintln!("SERVER SIDE ERROR: {error:?}");
            }
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        // Version, "None" security, shared-flag, and ServerInit.
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        assert_eq!(security, [1, 1]);
        client.write_all(&[1]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let name_len = u32::from_be_bytes(server_init[20..24].try_into().unwrap()) as usize;
        let mut name = vec![0u8; name_len];
        client.read_exact(&mut name).unwrap();

        // Ask for ZRLE (plus CopyRect and cursor shape) and request the
        // whole framebuffer.
        let mut set_encodings = vec![2u8, 0, 0, 3];
        set_encodings.extend_from_slice(&16i32.to_be_bytes()); // ZRLE
        set_encodings.extend_from_slice(&1i32.to_be_bytes()); // CopyRect
        set_encodings.extend_from_slice(&(-239i32).to_be_bytes()); // cursor shape
        client.write_all(&set_encodings).unwrap();
        let mut request = vec![3u8, 0];
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&(width as u16).to_be_bytes());
        request.extend_from_slice(&(height as u16).to_be_bytes());
        client.write_all(&request).unwrap();

        let mut decompressor = flate2::Decompress::new(true);
        let mut decoded = Vec::new();
        validate_update(&mut client, &mut decompressor, &mut decoded);

        // Stream incremental updates after frame changes, repeating
        // SetEncodings in between the way an encoding-quality change does.
        for round in 0..3u32 {
            let mut changed = pixels.clone();
            let patch_x = (round as usize * 97) % (width as usize - 100);
            let patch_y = (round as usize * 53) % (height as usize - 100);
            for y in patch_y..patch_y + 100 {
                for x in patch_x..patch_x + 100 {
                    let i = (y * width as usize + x) * 4;
                    changed[i] ^= 0xFF;
                    changed[i + 1] ^= 0x55;
                }
            }
            store.publish(Arc::new(Frame::new(width, height, changed).unwrap()));

            let mut set_encodings = vec![2u8, 0, 0, 2];
            set_encodings.extend_from_slice(&16i32.to_be_bytes());
            set_encodings.extend_from_slice(&1i32.to_be_bytes());
            client.write_all(&set_encodings).unwrap();

            let mut request = vec![3u8, 1];
            request.extend_from_slice(&0u16.to_be_bytes());
            request.extend_from_slice(&0u16.to_be_bytes());
            request.extend_from_slice(&(width as u16).to_be_bytes());
            request.extend_from_slice(&(height as u16).to_be_bytes());
            client.write_all(&request).unwrap();

            validate_update(&mut client, &mut decompressor, &mut decoded);
        }

        drop(client);
        server.join().unwrap();
    }

    /// Read one FramebufferUpdate and validate every rectangle in it:
    /// ZRLE chunks must decompress to exactly their tile structure, cursor
    /// and CopyRect rectangles must carry their fixed payloads.
    fn validate_update(
        client: &mut TcpStream,
        decompressor: &mut flate2::Decompress,
        decoded: &mut Vec<u8>,
    ) {
        let mut header = [0u8; 4];
        client.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0, "expected a FramebufferUpdate");
        let rect_count = u16::from_be_bytes([header[2], header[3]]);
        for _ in 0..rect_count {
            let mut rect = [0u8; 12];
            client.read_exact(&mut rect).unwrap();
            let rect_width = u16::from_be_bytes([rect[4], rect[5]]) as usize;
            let rect_height = u16::from_be_bytes([rect[6], rect[7]]) as usize;
            let encoding = i32::from_be_bytes(rect[8..12].try_into().unwrap());
            if encoding == 16 {
                let mut length = [0u8; 4];
                client.read_exact(&mut length).unwrap();
                let length = u32::from_be_bytes(length) as usize;
                let mut chunk = vec![0u8; length];
                client.read_exact(&mut chunk).unwrap();
                let before = decoded.len();
                decoded.reserve(rect_width * rect_height * 3 + 64);
                decompressor
                    .decompress_vec(&chunk, &mut *decoded, flate2::FlushDecompress::Sync)
                    .unwrap();
                let consumed = walk_zrle_tiles(&decoded[before..], rect_width, rect_height, 3)
                    .expect("ZRLE tile data is not self-consistent");
                assert_eq!(
                    consumed,
                    decoded.len() - before,
                    "ZRLE chunk decoded more or less than its tile data"
                );
            } else if encoding == -239 {
                let payload = rect_width * rect_height * 4 + ((rect_width + 7) / 8) * rect_height;
                let mut cursor = vec![0u8; payload];
                client.read_exact(&mut cursor).unwrap();
            } else if encoding == 1 {
                let mut source = [0u8; 4];
                client.read_exact(&mut source).unwrap();
            } else {
                panic!("unexpected rectangle encoding {encoding}");
            }
        }
    }

    /// Consume one ZRLE rectangle's tile data with the reference decoder's
    /// structure (TigerVNC's ZRLEDecoder) and return the consumed bytes.
    fn walk_zrle_tiles(data: &[u8], width: usize, height: usize, cps: usize) -> Option<usize> {
        let mut pos = 0usize;
        for tile_y in (0..height).step_by(64) {
            let th = (height - tile_y).min(64);
            for tile_x in (0..width).step_by(64) {
                let tw = (width - tile_x).min(64);
                let mode = *data.get(pos)?;
                pos += 1;
                let rle = mode & 128 != 0;
                let pal = (mode & 127) as usize;
                pos += pal * cps;
                if pal == 1 {
                    continue;
                }
                if !rle {
                    if pal == 0 {
                        pos += tw * th * cps;
                    } else {
                        let bits = if pal == 2 {
                            1
                        } else if pal <= 4 {
                            2
                        } else if pal <= 16 {
                            4
                        } else {
                            8
                        };
                        for _ in 0..th {
                            pos += (tw * bits + 7) / 8;
                        }
                    }
                    if pos > data.len() {
                        return None;
                    }
                } else {
                    let area = tw * th;
                    let mut got = 0usize;
                    while got < area {
                        if pal == 0 {
                            pos += cps;
                        } else {
                            let index = *data.get(pos)? as usize;
                            pos += 1;
                            if index & 128 == 0 {
                                got += 1;
                                continue;
                            }
                        }
                        got += 1;
                        loop {
                            let byte = *data.get(pos)? as usize;
                            pos += 1;
                            got += byte;
                            if byte != 255 {
                                break;
                            }
                        }
                        if got > area {
                            return None;
                        }
                    }
                }
            }
        }
        Some(pos)
    }

    /// Drive a full session with Tight negotiated and check that every
    /// rectangle is well formed for the method its content selects: the
    /// session covers fill, palette, JPEG and compressed-copy rectangles.
    /// Every compressed chunk must decode to exactly its own filtered data
    /// through its own zlib stream — the discipline TigerVNC's reader
    /// depends on — and every chunk ends at one sync-flush boundary.
    ///
    /// With `RVNC_TIGHT_DUMP` set to a directory, the rectangles are also
    /// written out (`manifest.txt`, `wire.bin`, `expected.bin`) for the
    /// TigerVNC decoder oracle, which replays them through the viewer's own
    /// `TightDecoder`.
    #[test]
    fn sends_well_formed_tight_updates_for_every_method() {
        let width = 512u32;
        let height = 384u32;

        // Unique-ish colours per pixel so no palette fits the noise areas.
        fn noise(seed: &mut u32) -> [u8; 4] {
            *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            [
                (*seed >> 24) as u8,
                (*seed >> 16) as u8,
                (*seed >> 8) as u8,
                0xFF,
            ]
        }
        fn patch(
            pixels: &mut [u8],
            frame_width: u32,
            x0: u32,
            y0: u32,
            w: u32,
            h: u32,
            mut f: impl FnMut(u32, u32) -> [u8; 4],
        ) {
            for y in y0..y0 + h {
                for x in x0..x0 + w {
                    let i = ((y * frame_width + x) * 4) as usize;
                    pixels[i..i + 4].copy_from_slice(&f(x, y));
                }
            }
        }

        let area = (width * height * 4) as usize;
        let mut seed = 0x1234_5678u32;
        let mut pixels = vec![0u8; area];
        for y in 0..height {
            for x in 0..width {
                let i = ((y * width + x) * 4) as usize;
                pixels[i..i + 4].copy_from_slice(&noise(&mut seed));
            }
        }
        // Round 1: new noise in the top-left quadrant (JPEG).
        let mut round1 = pixels.clone();
        patch(&mut round1, width, 0, 0, 256, 192, |_, _| noise(&mut seed));
        // Round 2: solid top-right quadrant (fill).
        let mut round2 = round1.clone();
        patch(&mut round2, width, 256, 0, 256, 192, |_, _| {
            [0, 0, 0xFF, 0xFF]
        });
        // Round 3: two-colour checker in the bottom-left (bit palette).
        let mut round3 = round2.clone();
        patch(&mut round3, width, 0, 192, 256, 192, |x, y| {
            if (x + y) % 2 == 0 {
                [0, 0, 0, 0xFF]
            } else {
                [0xFF, 0xFF, 0xFF, 0xFF]
            }
        });
        // Round 4: eight colours in the bottom-right (byte palette).
        let mut round4 = round3.clone();
        patch(&mut round4, width, 256, 192, 256, 192, |x, _| {
            let v = ((x / 16) % 8) as u8 * 36;
            [v, v, v, 0xFF]
        });
        // Round 5: a structured multi-colour band (compressed copy): more
        // colours than any palette, but patterned enough to compress, which
        // is what the zlib streams carry best.
        let mut round5 = round4.clone();
        patch(&mut round5, width, 0, 96, 512, 192, |x, y| {
            [
                (x % 256) as u8,
                (y % 256) as u8,
                ((x + y) % 256) as u8,
                0xFF,
            ]
        });

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(width, height, pixels.clone()).unwrap()));

        let shutdown = Arc::new(AtomicBool::new(false));
        let (input_tx, _input_rx) = tokio::sync::mpsc::channel(16);
        let (remote_clipboard_tx, _remote_clipboard_rx) = tokio::sync::mpsc::channel(16);
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let result = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: width as u16,
                    height: height as u16,
                    name: "test".to_string(),
                    input_enabled: false,
                    cursor_enabled: false,
                    clipboard_enabled: false,
                    enable_apple_media: false,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: 1,
                    scale_filter: ScaleFilter::default(),
                    authentication: None,
                },
                &server_shutdown,
                Some(&input_tx),
                Some(&remote_clipboard_tx),
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
            if let Err(error) = result {
                eprintln!("SERVER SIDE ERROR: {error:?}");
            }
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        // Version, "None" security, shared-flag, and ServerInit.
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        assert_eq!(security, [1, 1]);
        client.write_all(&[1]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let name_len = u32::from_be_bytes(server_init[20..24].try_into().unwrap()) as usize;
        let mut name = vec![0u8; name_len];
        client.read_exact(&mut name).unwrap();

        // Tight with a JPEG quality hint (level 6) and a compression-level
        // hint (level 3).
        let mut set_encodings = vec![2u8, 0, 0, 3];
        set_encodings.extend_from_slice(&7i32.to_be_bytes()); // Tight
        set_encodings.extend_from_slice(&(-26i32).to_be_bytes()); // quality 6
        set_encodings.extend_from_slice(&(-253i32).to_be_bytes()); // level 3
        client.write_all(&set_encodings).unwrap();

        let mut streams: [flate2::Decompress; 4] =
            std::array::from_fn(|_| flate2::Decompress::new(true));
        let mut methods = [0usize; 4]; // fill, palette, jpeg, copy
        let mut records = Vec::new();

        let request = |incremental: bool| {
            let mut request = vec![3u8, u8::from(incremental)];
            request.extend_from_slice(&0u16.to_be_bytes());
            request.extend_from_slice(&0u16.to_be_bytes());
            request.extend_from_slice(&(width as u16).to_be_bytes());
            request.extend_from_slice(&(height as u16).to_be_bytes());
            request
        };

        // Round 0: full refresh of the noise frame (JPEG).
        client.write_all(&request(false)).unwrap();
        let frame = Arc::new(Frame::new(width, height, pixels.clone()).unwrap());
        validate_tight_update(
            &mut client,
            &frame,
            &mut streams,
            &mut methods,
            &mut records,
        );

        for frame_pixels in [&round1, &round2, &round3, &round4] {
            let frame = Arc::new(Frame::new(width, height, frame_pixels.to_vec()).unwrap());
            store.publish(Arc::clone(&frame));
            client.write_all(&request(true)).unwrap();
            validate_tight_update(
                &mut client,
                &frame,
                &mut streams,
                &mut methods,
                &mut records,
            );
        }

        // Drop both hints: the compression level returns to the configured
        // one, which resets the streams, and the noise band goes out as
        // compressed copy instead of JPEG.
        let mut set_encodings = vec![2u8, 0, 0, 1];
        set_encodings.extend_from_slice(&7i32.to_be_bytes()); // Tight
        client.write_all(&set_encodings).unwrap();
        let frame = Arc::new(Frame::new(width, height, round5.clone()).unwrap());
        store.publish(Arc::clone(&frame));
        client.write_all(&request(true)).unwrap();
        validate_tight_update(
            &mut client,
            &frame,
            &mut streams,
            &mut methods,
            &mut records,
        );

        drop(client);
        server.join().unwrap();

        assert!(methods[0] >= 1, "no fill rectangle was sent");
        assert!(methods[1] >= 2, "no palette rectangles were sent");
        assert!(methods[2] >= 2, "no JPEG rectangles were sent");
        assert!(methods[3] >= 1, "no compressed copy rectangle was sent");

        if let Ok(directory) = std::env::var("RVNC_TIGHT_DUMP") {
            let mut manifest = String::new();
            let mut wire = Vec::new();
            let mut expected = Vec::new();
            for record in &records {
                manifest.push_str(&format!(
                    "{} {} {} {} {} {} {}\n",
                    record.x,
                    record.y,
                    record.width,
                    record.height,
                    record.payload.len(),
                    record.method,
                    if record.lossless { 1 } else { 0 },
                ));
                wire.extend_from_slice(&record.payload);
                expected.extend_from_slice(&record.expected);
            }
            std::fs::write(format!("{directory}/manifest.txt"), manifest).unwrap();
            std::fs::write(format!("{directory}/wire.bin"), wire).unwrap();
            std::fs::write(format!("{directory}/expected.bin"), expected).unwrap();
        }
    }

    /// One rectangle captured from the wire for the decoder oracle.
    struct TightRecord {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        payload: Vec<u8>,
        method: &'static str,
        lossless: bool,
        /// Expected BGRA pixels (first three bytes of each) of the frame the
        /// rectangle was sent from.
        expected: Vec<u8>,
    }

    /// Read one FramebufferUpdate of Tight rectangles and validate each
    /// rectangle's wire structure and stream discipline.
    fn validate_tight_update(
        client: &mut TcpStream,
        frame: &Frame,
        streams: &mut [flate2::Decompress; 4],
        methods: &mut [usize; 4],
        records: &mut Vec<TightRecord>,
    ) {
        let mut header = [0u8; 4];
        client.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0, "expected a FramebufferUpdate");
        let rect_count = u16::from_be_bytes([header[2], header[3]]);
        assert!(rect_count >= 1, "expected at least one rectangle");
        for _ in 0..rect_count {
            let mut rect = [0u8; 12];
            client.read_exact(&mut rect).unwrap();
            let x = u16::from_be_bytes([rect[0], rect[1]]) as u32;
            let y = u16::from_be_bytes([rect[2], rect[3]]) as u32;
            let width = u16::from_be_bytes([rect[4], rect[5]]) as usize;
            let height = u16::from_be_bytes([rect[6], rect[7]]) as usize;
            let encoding = i32::from_be_bytes(rect[8..12].try_into().unwrap());
            assert_eq!(encoding, 7, "expected a Tight rectangle");
            assert!(width <= 2048, "Tight rectangle wider than 2048");

            let mut rec = Recorder {
                client,
                seen: Vec::new(),
            };
            let (method, lossless) = walk_tight_rect(&mut rec, width, height, streams);
            let method_index = match method {
                "fill" => 0,
                "palette" => 1,
                "jpeg" => 2,
                _ => 3,
            };
            methods[method_index] += 1;

            let mut expected = Vec::with_capacity(width * height * 3);
            for row in y as usize..y as usize + height {
                for column in x as usize..x as usize + width {
                    let i = (row * frame.width as usize + column) * 4;
                    expected.extend_from_slice(&frame.data[i..i + 3]);
                }
            }
            records.push(TightRecord {
                x,
                y,
                width: width as u32,
                height: height as u32,
                payload: rec.seen,
                method,
                lossless,
                expected,
            });
        }
    }

    /// Reads rectangle bytes while recording them for the oracle dump.
    struct Recorder<'a> {
        client: &'a mut TcpStream,
        seen: Vec<u8>,
    }

    impl Recorder<'_> {
        fn read_exact(&mut self, buffer: &mut [u8]) {
            self.client.read_exact(buffer).unwrap();
            self.seen.extend_from_slice(buffer);
        }
    }

    /// Consume one Tight rectangle's payload the way TigerVNC's reader does
    /// and return its method ("fill", "palette", "jpeg", "copy") and whether
    /// the pixels survive decoding unchanged.
    fn walk_tight_rect(
        rec: &mut Recorder<'_>,
        width: usize,
        height: usize,
        streams: &mut [flate2::Decompress; 4],
    ) -> (&'static str, bool) {
        let mut control = [0u8; 1];
        rec.read_exact(&mut control);
        let control = control[0];
        for index in 0..4 {
            if control & (1 << index) != 0 {
                streams[index] = flate2::Decompress::new(true);
            }
        }
        match control >> 4 {
            0x8 => {
                let mut pixel = [0u8; 3];
                rec.read_exact(&mut pixel);
                ("fill", true)
            }
            0x9 => {
                let length = read_compact_length(rec);
                let mut jpeg = vec![0u8; length];
                rec.read_exact(&mut jpeg);
                assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "JPEG SOI");
                assert_eq!(&jpeg[length - 2..], &[0xFF, 0xD9], "JPEG EOI");
                ("jpeg", false)
            }
            0xA | 0xE => panic!("basic-without-zlib must not be used"),
            method => {
                let stream_index = (method & 0x03) as usize;
                let filter = if method & 0x04 != 0 {
                    let mut filter = [0u8; 1];
                    rec.read_exact(&mut filter);
                    filter[0]
                } else {
                    0
                };
                assert_ne!(filter, 2, "the gradient filter must not be used");
                let (palette, data_size) = match filter {
                    1 => {
                        let mut count = [0u8; 1];
                        rec.read_exact(&mut count);
                        let colors = count[0] as usize + 1;
                        assert!((2..=256).contains(&colors));
                        let mut entries = vec![0u8; colors * 3];
                        rec.read_exact(&mut entries);
                        let row_size = if colors <= 2 { (width + 7) / 8 } else { width };
                        (Some(colors), height * row_size)
                    }
                    0 => (None, height * width * 3),
                    other => panic!("unknown Tight filter {other}"),
                };
                if data_size < 12 {
                    let mut raw = vec![0u8; data_size];
                    rec.read_exact(&mut raw);
                } else {
                    let length = read_compact_length(rec);
                    let mut chunk = vec![0u8; length];
                    rec.read_exact(&mut chunk);
                    assert!(
                        chunk.ends_with(&[0x00, 0x00, 0xFF, 0xFF]),
                        "chunk must end at one sync-flush boundary"
                    );
                    let mut scratch = vec![0u8; data_size + 64];
                    let before = streams[stream_index].total_out();
                    let mut offset = 0;
                    while offset < chunk.len() {
                        let input_before = streams[stream_index].total_in();
                        streams[stream_index]
                            .decompress(
                                &chunk[offset..],
                                &mut scratch,
                                flate2::FlushDecompress::Sync,
                            )
                            .unwrap();
                        let consumed = (streams[stream_index].total_in() - input_before) as usize;
                        offset += consumed;
                        assert!(consumed > 0, "zlib stream made no progress");
                    }
                    loop {
                        let produced_before = streams[stream_index].total_out();
                        streams[stream_index]
                            .decompress(&[], &mut scratch, flate2::FlushDecompress::Sync)
                            .unwrap();
                        if streams[stream_index].total_out() == produced_before {
                            break;
                        }
                    }
                    let decoded = streams[stream_index].total_out() - before;
                    assert_eq!(
                        decoded as usize, data_size,
                        "chunk must decode to exactly its own data"
                    );
                }
                (if palette.is_some() { "palette" } else { "copy" }, true)
            }
        }
    }

    fn read_compact_length(rec: &mut Recorder<'_>) -> usize {
        let mut first = [0u8; 1];
        rec.read_exact(&mut first);
        if first[0] & 0x80 == 0 {
            return first[0] as usize;
        }
        let mut second = [0u8; 1];
        rec.read_exact(&mut second);
        if second[0] & 0x80 == 0 {
            return ((first[0] & 0x7f) as usize) | ((second[0] as usize) << 7);
        }
        let mut third = [0u8; 1];
        rec.read_exact(&mut third);
        ((first[0] & 0x7f) as usize)
            | (((second[0] & 0x7f) as usize) << 7)
            | ((third[0] as usize) << 14)
    }

    #[test]
    fn accepts_rfb_38_and_sends_raw_update() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        let pixels = vec![
            1, 2, 3, 255, 4, 5, 6, 255, // row 0
            7, 8, 9, 255, 10, 11, 12, 255, // row 1
        ];
        store.publish(Arc::new(Frame::new(2, 2, pixels.clone()).unwrap()));

        let shutdown = Arc::new(AtomicBool::new(false));
        let (input_tx, mut input_rx) = tokio::sync::mpsc::channel(16);
        let (remote_clipboard_tx, mut remote_clipboard_rx) = tokio::sync::mpsc::channel(16);
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let _ = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: 2,
                    height: 2,
                    name: "test".to_string(),
                    input_enabled: true,
                    cursor_enabled: false,
                    clipboard_enabled: true,
                    enable_apple_media: false,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                    scale_filter: ScaleFilter::default(),
                    authentication: None,
                },
                &server_shutdown,
                Some(&input_tx),
                Some(&remote_clipboard_tx),
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        assert_eq!(&version, RFB_VERSION);

        client.write_all(RFB_VERSION).unwrap();

        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        assert_eq!(security, [1, 1]);
        client.write_all(&[1]).unwrap();

        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        assert_eq!(security_result, [0, 0, 0, 0]);

        client.write_all(&[1]).unwrap();

        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        assert_eq!(u16::from_be_bytes([server_init[0], server_init[1]]), 2);
        assert_eq!(u16::from_be_bytes([server_init[2], server_init[3]]), 2);
        assert_eq!(&server_init[4..20], &server_pixel_format());
        let name_len = u32::from_be_bytes([
            server_init[20],
            server_init[21],
            server_init[22],
            server_init[23],
        ]) as usize;
        let mut name = vec![0u8; name_len];
        client.read_exact(&mut name).unwrap();
        assert_eq!(name, b"test");

        let mut set_pixel_format = vec![0u8];
        set_pixel_format.extend_from_slice(&[0, 0, 0]);
        set_pixel_format.extend_from_slice(&server_pixel_format());
        client.write_all(&set_pixel_format).unwrap();

        let mut set_encodings = vec![2u8, 0];
        set_encodings.extend_from_slice(&1u16.to_be_bytes());
        set_encodings.extend_from_slice(&0i32.to_be_bytes());
        client.write_all(&set_encodings).unwrap();

        let mut request = vec![3u8, 0];
        for value in [0u16, 0, 2, 2] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&request).unwrap();

        let mut update_header = [0u8; 16];
        client.read_exact(&mut update_header).unwrap();
        assert_eq!(update_header[0], 0);
        assert_eq!(u16::from_be_bytes([update_header[2], update_header[3]]), 1);
        assert_eq!(u16::from_be_bytes([update_header[4], update_header[5]]), 0);
        assert_eq!(u16::from_be_bytes([update_header[6], update_header[7]]), 0);
        assert_eq!(u16::from_be_bytes([update_header[8], update_header[9]]), 2);
        assert_eq!(
            u16::from_be_bytes([update_header[10], update_header[11]]),
            2
        );
        assert_eq!(&update_header[12..16], &[0, 0, 0, 0]);

        let mut received = vec![0u8; 16];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, pixels);

        // A pointer event must be consumed without desynchronizing the stream.
        client.write_all(&[5, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 0,
                y: 0,
                buttons: 0
            })
        );
        client.write_all(&[4, 1, 0, 0, 0, 0, 0, 0x61]).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: true
            })
        );
        let text = b"hello";
        let mut cut_text = vec![6, 0, 0, 0];
        cut_text.extend_from_slice(&(text.len() as u32).to_be_bytes());
        cut_text.extend_from_slice(text);
        client.write_all(&cut_text).unwrap();
        assert_eq!(remote_clipboard_rx.blocking_recv(), Some(text.to_vec()));

        // A repeated non-incremental request is paced by the full-refresh
        // rate limit instead of forcing another full-frame encode, so this
        // read waits for the interval to pass.
        let refreshed = Instant::now();
        let mut second_request = vec![3u8, 0];
        for value in [0u16, 0, 2, 2] {
            second_request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&second_request).unwrap();

        let mut second_header = [0u8; 16];
        client.read_exact(&mut second_header).unwrap();
        assert_eq!(second_header[0], 0);
        assert_eq!(u16::from_be_bytes([second_header[2], second_header[3]]), 1);
        let mut second_pixels = vec![0u8; 16];
        client.read_exact(&mut second_pixels).unwrap();
        assert_eq!(second_pixels, pixels);
        assert!(
            refreshed.elapsed() >= Duration::from_millis(500),
            "the repeated full refresh must be paced"
        );

        let incremental_request = [3u8, 1, 0, 0, 0, 0, 0, 2, 0, 2];
        client.write_all(&incremental_request).unwrap();

        // Input must keep flowing while an incremental framebuffer request is
        // waiting for new damage.
        client.write_all(&[5, 1, 0, 0, 0, 0]).unwrap(); // left button down
        client.write_all(&[5, 0, 0, 0, 0, 0]).unwrap(); // left button up
        client.write_all(&[4, 1, 0, 0, 0, 0, 0xff, 0xe1]).unwrap(); // Shift_L down
        client.write_all(&[4, 1, 0, 0, 0, 0, 0xff, 0xe3]).unwrap(); // Control_L down
        client.write_all(&[4, 0, 0, 0, 0, 0, 0xff, 0xe3]).unwrap(); // Control_L up
        client.write_all(&[4, 0, 0, 0, 0, 0, 0xff, 0xe1]).unwrap(); // Shift_L up
        for expected in [
            ClientEvent::Pointer {
                x: 0,
                y: 0,
                buttons: 1,
            },
            ClientEvent::Pointer {
                x: 0,
                y: 0,
                buttons: 0,
            },
            ClientEvent::Key {
                keysym: 0xffe1,
                pressed: true,
            },
            ClientEvent::Key {
                keysym: 0xffe3,
                pressed: true,
            },
            ClientEvent::Key {
                keysym: 0xffe3,
                pressed: false,
            },
            ClientEvent::Key {
                keysym: 0xffe1,
                pressed: false,
            },
        ] {
            assert_eq!(input_rx.blocking_recv(), Some(expected));
        }

        let mut changed_pixels = pixels.clone();
        changed_pixels[4..8].copy_from_slice(&[21, 22, 23, 255]);
        let mut changed_frame = Frame::new(2, 2, changed_pixels).unwrap();
        changed_frame.damage = FrameDamage::Regions(vec![DamageRect {
            x: 1,
            y: 0,
            width: 1,
            height: 1,
        }]);
        store.publish(Arc::new(changed_frame));

        let mut incremental_header = [0u8; 16];
        client.read_exact(&mut incremental_header).unwrap();
        assert_eq!(incremental_header[0], 0);
        assert_eq!(
            u16::from_be_bytes([incremental_header[2], incremental_header[3]]),
            1
        );
        assert_eq!(
            u16::from_be_bytes([incremental_header[4], incremental_header[5]]),
            1
        );
        assert_eq!(
            u16::from_be_bytes([incremental_header[6], incremental_header[7]]),
            0
        );
        assert_eq!(
            u16::from_be_bytes([incremental_header[8], incremental_header[9]]),
            1
        );
        assert_eq!(
            u16::from_be_bytes([incremental_header[10], incremental_header[11]]),
            1
        );
        assert_eq!(&incremental_header[12..16], &[0, 0, 0, 0]);
        let mut incremental_pixels = [0u8; 4];
        client.read_exact(&mut incremental_pixels).unwrap();
        assert_eq!(incremental_pixels, [21, 22, 23, 255]);

        drop(client);
        server.join().unwrap();
        assert!(!shutdown.load(Ordering::Acquire));
    }

    #[test]
    fn parses_supported_versions() {
        assert_eq!(APPLE_RFB_VERSION, b"RFB 003.889\n");
        assert_eq!(
            parse_client_version(b"RFB 003.003\n").unwrap(),
            RfbVersion::V3_3
        );
        assert_eq!(
            parse_client_version(b"RFB 003.008\n").unwrap(),
            RfbVersion::V3_8
        );
        assert_eq!(
            parse_client_version(b"RFB 003.889\n").unwrap(),
            RfbVersion::Apple3_889
        );
        assert!(parse_client_version(b"RFB 003.007\n").is_err());
        assert!(parse_client_version(b"RFB 003.009\n").is_err());
        assert!(parse_client_version(b"RFB 004.000\n").is_err());
        assert!(parse_client_version(b"RFB 003.00x\n").is_err());
        assert!(parse_client_version(b"NOT 003.008\n").is_err());
    }

    /// Never delivers bytes, like a client that trickles a partial message.
    struct StalledStream;

    impl Read for StalledStream {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "no bytes yet"))
        }
    }

    impl Write for StalledStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn deadline_stream_passes_message_bytes_through() {
        let shutdown = AtomicBool::new(false);
        let mut source = io::Cursor::new(vec![1u8, 2, 3, 4]);
        let mut message = DeadlineStream::new(&mut source, Instant::now() + Duration::from_secs(5));
        let mut buffer = [0u8; 4];
        read_exact_interruptible(&mut message, &mut buffer, &shutdown).unwrap();
        assert_eq!(buffer, [1, 2, 3, 4]);
    }

    #[test]
    fn deadline_stream_stops_a_stalled_message_read() {
        let shutdown = AtomicBool::new(false);
        let mut stalled = StalledStream;
        let mut message =
            DeadlineStream::new(&mut stalled, Instant::now() + Duration::from_millis(100));
        let started = Instant::now();
        let mut buffer = [0u8; 4];
        let error = read_exact_interruptible(&mut message, &mut buffer, &shutdown).unwrap_err();
        assert!(
            !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ),
            "the deadline error must not be retried: {error}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "the read must wait for the deadline"
        );
    }

    #[test]
    fn queued_events_never_block_shutdown() {
        // A full queue must not wedge the client thread: the shutdown join
        // waits for client threads after the main loop stopped draining.
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        sender.try_send(vec![1u8]).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::Release);
        });
        let error = send_event(&sender, vec![2u8], &shutdown).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        releaser.join().unwrap();
    }

    #[test]
    fn cut_text_limiter_bounds_messages_and_bytes_per_window() {
        let mut limiter = CutTextLimiter::new();
        for _ in 0..MAX_CUT_TEXT_PER_WINDOW {
            assert!(limiter.admit(1024));
        }
        assert!(!limiter.admit(1), "the message budget must hold");
        limiter.drop_message();
        limiter.drop_message();

        // A fresh window admits again.
        limiter.window_start = Instant::now() - CUT_TEXT_WINDOW;
        assert!(limiter.admit(1));

        // The byte budget bounds large messages independently.
        let mut limiter = CutTextLimiter::new();
        assert!(limiter.admit(MAX_CUT_TEXT_BYTES_PER_WINDOW));
        assert!(!limiter.admit(1), "the byte budget must hold");
    }

    #[test]
    fn remote_cut_text_is_rate_limited() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::new(AtomicBool::new(false));
        let (input_tx, mut input_rx) = tokio::sync::mpsc::channel(32);
        let (remote_clipboard_tx, mut remote_clipboard_rx) = tokio::sync::mpsc::channel(32);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let _ = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: 2,
                    height: 2,
                    name: "test".to_string(),
                    input_enabled: true,
                    cursor_enabled: false,
                    clipboard_enabled: true,
                    enable_apple_media: false,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                    scale_filter: ScaleFilter::default(),
                    authentication: None,
                },
                &server_shutdown,
                Some(&input_tx),
                Some(&remote_clipboard_tx),
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        client.write_all(&[1]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();

        // More cut text than the window allows, then a key event. The key
        // event is processed after every cut text before it, so once it is
        // queued the clipboard queue holds everything that was delivered.
        let text = b"hello";
        for _ in 0..MAX_CUT_TEXT_PER_WINDOW + 3 {
            let mut cut_text = vec![6, 0, 0, 0];
            cut_text.extend_from_slice(&(text.len() as u32).to_be_bytes());
            cut_text.extend_from_slice(text);
            client.write_all(&cut_text).unwrap();
        }
        client.write_all(&[4, 1, 0, 0, 0, 0, 0, 0x61]).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: true
            })
        );

        let mut delivered = 0;
        while remote_clipboard_rx.try_recv().is_ok() {
            delivered += 1;
        }
        assert_eq!(
            delivered, MAX_CUT_TEXT_PER_WINDOW,
            "cut text past the rate limit must be dropped"
        );

        // Dropped messages keep the stream synchronized and the session
        // alive.
        client.write_all(&[4, 0, 0, 0, 0, 0, 0, 0x61]).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: false
            })
        );

        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn vnc_auth_accepts_rfb_33_client_handshake() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let server_store = Arc::clone(&store);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let (input_tx, _input_rx) = tokio::sync::mpsc::channel(1);
            let config = RfbConfig {
                width: 2,
                height: 2,
                name: "test".to_string(),
                input_enabled: false,
                cursor_enabled: false,
                clipboard_enabled: false,
                enable_apple_media: false,
                max_clients: 4,
                encodings: None,
                client_timeout: Duration::ZERO,
                handshake_timeout: Duration::from_secs(60),
                compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                scale_filter: ScaleFilter::default(),
                authentication: Some(Arc::new(AuthenticationConfig::Vnc {
                    password: b"password".to_vec(),
                })),
            };
            handle_client(
                stream,
                &server_store,
                &config,
                &Arc::new(AtomicBool::new(false)),
                Some(&input_tx),
                None,
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            )
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(b"RFB 003.003\n").unwrap();
        let mut security_type = [0; 4];
        client.read_exact(&mut security_type).unwrap();
        assert_eq!(
            u32::from_be_bytes(security_type),
            u32::from(SECURITY_TYPE_VNC_AUTH)
        );

        let mut challenge = [0; 16];
        client.read_exact(&mut challenge).unwrap();
        client
            .write_all(&vnc_auth_response(b"password", &challenge).unwrap())
            .unwrap();
        let mut result = [0; 4];
        client.read_exact(&mut result).unwrap();
        assert_eq!(u32::from_be_bytes(result), 0);
        client.write_all(&[1]).unwrap();
        let mut server_init = [0; 24];
        client.read_exact(&mut server_init).unwrap();
        assert_eq!(u16::from_be_bytes([server_init[0], server_init[1]]), 2);
        assert_eq!(u16::from_be_bytes([server_init[2], server_init[3]]), 2);
        drop(client);
        let _ = server.join().unwrap();
    }

    #[test]
    fn accepts_rfb_33_security_none_handshake() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = FrameStore::new();
        let store = Arc::new(store);
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 2 * 2 * 4]).unwrap()));

        let shutdown = Arc::new(AtomicBool::new(false));
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let _ = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: 2,
                    height: 2,
                    name: "test".to_string(),
                    input_enabled: false,
                    cursor_enabled: false,
                    clipboard_enabled: false,
                    enable_apple_media: false,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                    scale_filter: ScaleFilter::default(),
                    authentication: None,
                },
                &server_shutdown,
                None,
                None,
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut server_version = [0u8; 12];
        client.read_exact(&mut server_version).unwrap();
        assert_eq!(&server_version, RFB_VERSION);
        client.write_all(b"RFB 003.003\n").unwrap();

        let mut security_type = [0u8; 4];
        client.read_exact(&mut security_type).unwrap();
        assert_eq!(u32::from_be_bytes(security_type), SECURITY_TYPE_NONE);

        // In RFB 3.3 None security, the next message is ClientInit; there is
        // no client security selection or SecurityResult.
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        assert_eq!(u16::from_be_bytes([server_init[0], server_init[1]]), 2);
        assert_eq!(u16::from_be_bytes([server_init[2], server_init[3]]), 2);
        assert_eq!(&server_init[4..20], &server_pixel_format());

        let name_len = u32::from_be_bytes(server_init[20..24].try_into().unwrap()) as usize;
        let mut name = vec![0u8; name_len];
        client.read_exact(&mut name).unwrap();
        assert_eq!(name, b"test");

        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn sends_server_cut_text_message() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            send_server_cut_text(&mut stream, b"hello", &AtomicBool::new(false)).unwrap();
        });

        let mut client = TcpStream::connect(address).unwrap();
        let mut message = [0u8; 13];
        client.read_exact(&mut message).unwrap();
        assert_eq!(&message[..4], &[3, 0, 0, 0]);
        assert_eq!(u32::from_be_bytes(message[4..8].try_into().unwrap()), 5);
        assert_eq!(&message[8..], b"hello");
        server.join().unwrap();
    }

    #[test]
    fn clients_with_desktop_size_receive_live_resizes() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![1; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let (input_tx, _input_rx) = tokio::sync::mpsc::channel(1);
            let config = RfbConfig {
                width: 2,
                height: 2,
                name: "test".to_string(),
                input_enabled: false,
                cursor_enabled: false,
                clipboard_enabled: false,
                enable_apple_media: false,
                max_clients: 4,
                client_timeout: Duration::ZERO,
                handshake_timeout: Duration::from_secs(60),
                compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                scale_filter: ScaleFilter::default(),
                encodings: None,
                authentication: None,
            };
            handle_client(
                stream,
                &server_store,
                &config,
                &server_shutdown,
                Some(&input_tx),
                None,
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            )
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security_types = [0u8; 2];
        client.read_exact(&mut security_types).unwrap();
        client.write_all(&[SECURITY_TYPE_NONE as u8]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let mut name = [0u8; 4];
        client.read_exact(&mut name).unwrap();
        // Advertise DesktopSize plus raw.
        let mut encodings = vec![2u8, 0];
        encodings.extend_from_slice(&2u16.to_be_bytes());
        encodings.extend_from_slice(&(-223i32).to_be_bytes());
        encodings.extend_from_slice(&0i32.to_be_bytes());
        client.write_all(&encodings).unwrap();

        // First refresh: content at the initial size.
        let mut request = vec![3u8, 0];
        for value in [0u16, 0, 2, 2] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&request).unwrap();
        let mut header = [0u8; 16];
        client.read_exact(&mut header).unwrap();
        let mut content = [0u8; 16];
        client.read_exact(&mut content).unwrap();

        // The desktop grows; the pending request is answered with DesktopSize.
        store.publish(Arc::new(Frame::new(3, 3, vec![2; 36]).unwrap()));
        client.write_all(&[3u8, 1, 0, 0, 0, 0, 0, 2, 0, 2]).unwrap();
        let mut resize = [0u8; 16];
        client.read_exact(&mut resize).unwrap();
        assert_eq!(&resize[8..10], &[0, 3]);
        assert_eq!(&resize[10..12], &[0, 3]);
        assert_eq!(i32::from_be_bytes(resize[12..16].try_into().unwrap()), -223);

        // The follow-up refresh carries the content of the new size.
        let mut request = vec![3u8, 0];
        for value in [0u16, 0, 3, 3] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&request).unwrap();
        let mut header = [0u8; 16];
        client.read_exact(&mut header).unwrap();
        let mut content = vec![0u8; 36];
        client.read_exact(&mut content).unwrap();
        assert_eq!(content, vec![2u8; 36]);

        drop(client);
        let _ = server.join().unwrap();
    }

    #[test]
    fn clients_without_desktop_size_are_disconnected_on_resize() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(2, 2, vec![1; 16]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let (input_tx, _input_rx) = tokio::sync::mpsc::channel(1);
            let config = RfbConfig {
                width: 2,
                height: 2,
                name: "test".to_string(),
                input_enabled: false,
                cursor_enabled: false,
                clipboard_enabled: false,
                enable_apple_media: false,
                max_clients: 4,
                client_timeout: Duration::ZERO,
                handshake_timeout: Duration::from_secs(60),
                compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                scale_filter: ScaleFilter::default(),
                encodings: None,
                authentication: None,
            };
            handle_client(
                stream,
                &server_store,
                &config,
                &server_shutdown,
                Some(&input_tx),
                None,
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            )
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security_types = [0u8; 2];
        client.read_exact(&mut security_types).unwrap();
        client.write_all(&[SECURITY_TYPE_NONE as u8]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let mut name = [0u8; 4];
        client.read_exact(&mut name).unwrap();
        // First refresh: content at the initial size.
        let mut request = vec![3u8, 0];
        for value in [0u16, 0, 2, 2] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&request).unwrap();
        let mut header = [0u8; 16];
        client.read_exact(&mut header).unwrap();
        let mut content = [0u8; 16];
        client.read_exact(&mut content).unwrap();

        store.publish(Arc::new(Frame::new(3, 3, vec![2; 36]).unwrap()));
        client.write_all(&[3u8, 1, 0, 0, 0, 0, 0, 2, 0, 2]).unwrap();
        // Without the pseudo-encoding the connection is closed, as before.
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
        assert!(server.join().unwrap().is_err());
    }

    #[test]
    fn idle_clients_without_a_pending_request_are_disconnected() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(Frame::new(1, 1, vec![0; 4]).unwrap()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let (_clipboard_tx, mut clipboard_rx) = tokio::sync::broadcast::channel(1);
            let (input_tx, _input_rx) = tokio::sync::mpsc::channel(1);
            let config = RfbConfig {
                width: 1,
                height: 1,
                name: "test".to_string(),
                input_enabled: false,
                cursor_enabled: false,
                clipboard_enabled: false,
                enable_apple_media: false,
                max_clients: 4,
                client_timeout: Duration::from_secs(1),
                handshake_timeout: Duration::from_secs(60),
                compression_level: crate::cli::DEFAULT_COMPRESSION_LEVEL,
                scale_filter: ScaleFilter::default(),
                encodings: None,
                authentication: None,
            };
            handle_client(
                stream,
                &server_store,
                &config,
                &server_shutdown,
                Some(&input_tx),
                None,
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            )
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        client.write_all(RFB_VERSION).unwrap();
        let mut security_types = [0u8; 2];
        client.read_exact(&mut security_types).unwrap();
        client.write_all(&[SECURITY_TYPE_NONE as u8]).unwrap();
        let mut security_result = [0u8; 4];
        client.read_exact(&mut security_result).unwrap();
        client.write_all(&[1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let mut name = [0u8; 4];
        client.read_exact(&mut name).unwrap();

        // One non-incremental request; its answer leaves no pending update.
        let mut request = vec![3u8, 0];
        for value in [0u16, 0, 1, 1] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        client.write_all(&request).unwrap();
        let mut header = [0u8; 16];
        client.read_exact(&mut header).unwrap();
        let mut pixel = [0u8; 4];
        client.read_exact(&mut pixel).unwrap();

        // With no messages and no pending request the server must close the
        // connection once the idle timeout expires.
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn releases_held_remote_inputs_when_client_guard_drops() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(8);
        let shutdown = AtomicBool::new(false);
        {
            let mut guard = ClientInputGuard::new(&sender, &shutdown);
            guard.key(0x61, true).unwrap();
            guard.pointer(12, 34, 1).unwrap();
        }

        assert_eq!(
            receiver.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: true
            })
        );
        assert_eq!(
            receiver.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 12,
                y: 34,
                buttons: 1
            })
        );
        assert_eq!(
            receiver.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 12,
                y: 34,
                buttons: 0
            })
        );
        assert_eq!(
            receiver.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: false
            })
        );
    }

    /// Start a server session with Apple DH authentication and return the
    /// listener address, the server thread, the frame store it serves, and
    /// the input events it forwards.
    fn spawn_apple_server(
        width: u32,
        height: u32,
        input_enabled: bool,
        enable_apple_media: bool,
    ) -> (
        std::net::SocketAddr,
        thread::JoinHandle<()>,
        Arc<FrameStore>,
        tokio::sync::mpsc::Receiver<ClientEvent>,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        tokio::sync::broadcast::Sender<Vec<u8>>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(FrameStore::new());
        store.publish(Arc::new(
            Frame::new(width, height, vec![0x40; (width * height * 4) as usize]).unwrap(),
        ));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (input_tx, input_rx) = tokio::sync::mpsc::channel(16);
        let (remote_clipboard_tx, remote_clipboard_rx) = tokio::sync::mpsc::channel(16);
        let (server_clipboard_tx, _) = tokio::sync::broadcast::channel(4);
        let client_clipboard_tx = server_clipboard_tx.clone();
        let server_store = Arc::clone(&store);
        let server_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            configure_stream(&stream).unwrap();
            let mut clipboard_rx = client_clipboard_tx.subscribe();
            let result = handle_client(
                stream,
                &server_store,
                &RfbConfig {
                    width: width as u16,
                    height: height as u16,
                    name: "test".to_string(),
                    input_enabled,
                    cursor_enabled: false,
                    clipboard_enabled: true,
                    enable_apple_media,
                    max_clients: 4,
                    encodings: None,
                    client_timeout: Duration::ZERO,
                    handshake_timeout: Duration::from_secs(60),
                    compression_level: 1,
                    scale_filter: ScaleFilter::default(),
                    authentication: Some(Arc::new(AuthenticationConfig::AppleDh {
                        username: b"rvnc".to_vec(),
                        password: b"secret".to_vec(),
                    })),
                },
                &server_shutdown,
                Some(&input_tx),
                Some(&remote_clipboard_tx),
                &mut clipboard_rx,
                None,
                &AuthLimiter::new(),
            );
            if let Err(error) = result {
                eprintln!("SERVER SIDE ERROR: {error:?}");
            }
        });
        (
            address,
            server,
            store,
            input_rx,
            remote_clipboard_rx,
            server_clipboard_tx,
        )
    }

    /// Run the Apple RFB 3.889 client side of a session up to and including
    /// the viewer's cleartext prelude: type-30 DH login, ClientInit `0xc1`
    /// with the extended ServerInit request, then SetMode, ViewerInfo and
    /// AutoPasteboard. Returns the live connection and the session key the
    /// login produced (the one Apple's encrypted input blocks are under).
    fn drive_apple_prelude(
        address: std::net::SocketAddr,
        input_enabled: bool,
        enable_apple_media: bool,
    ) -> (TcpStream, [u8; 16]) {
        use aes::Aes128;
        use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
        use crypto_bigint::{BoxedUint, Odd, Resize};
        use md5::{Digest, Md5};

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        assert_eq!(&version, b"RFB 003.889\n");
        client.write_all(b"RFB 003.889\n").unwrap();

        let mut security_types = [0u8; 2];
        client.read_exact(&mut security_types).unwrap();
        assert_eq!(security_types, [1, 30]);
        client.write_all(&[30]).unwrap();

        let mut hello = [0u8; 4];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(&hello[..2], &2u16.to_be_bytes(), "DH generator is 2");
        let key_size = u16::from_be_bytes([hello[2], hello[3]]) as usize;
        assert_eq!(key_size, 256);
        let mut prime_bytes = vec![0u8; key_size];
        client.read_exact(&mut prime_bytes).unwrap();
        let mut server_public_bytes = vec![0u8; key_size];
        client.read_exact(&mut server_public_bytes).unwrap();

        let prime = BoxedUint::from_be_slice(&prime_bytes, 2048).unwrap();
        let odd_prime = Odd::new(prime).into_option().unwrap();
        let private = BoxedUint::from(0x0123_4567_89ab_cdefu64).resize(2048);
        let generator = BoxedUint::from(2u8).resize(2048);
        let client_public = generator.pow_mod(&private, &odd_prime).to_be_bytes();
        let server_public = BoxedUint::from_be_slice(&server_public_bytes, 2048).unwrap();
        let shared = server_public.pow_mod(&private, &odd_prime).to_be_bytes();

        let mut shared_256 = [0u8; 256];
        shared_256[256 - shared.len()..].copy_from_slice(&shared);
        let key = Md5::digest(shared_256);
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut credentials = [0u8; 128];
        credentials[..4].copy_from_slice(b"rvnc");
        credentials[64..70].copy_from_slice(b"secret");
        for block in credentials.chunks_exact_mut(16) {
            let mut aes_block = aes::Block::default();
            aes_block.copy_from_slice(block);
            cipher.encrypt_block(&mut aes_block);
            block.copy_from_slice(&aes_block);
        }
        client.write_all(&credentials).unwrap();
        client.write_all(&client_public).unwrap();

        let mut result = [0u8; 4];
        client.read_exact(&mut result).unwrap();
        assert_eq!(result, [0, 0, 0, 0], "Apple DH authentication must succeed");

        // ClientInit as Screen Sharing.app sends it: shared, session-select
        // and extended-ServerInit bits.
        client.write_all(&[0xc1]).unwrap();
        let mut server_init = [0u8; 24];
        client.read_exact(&mut server_init).unwrap();
        let name_len = u32::from_be_bytes(server_init[20..24].try_into().unwrap()) as usize;
        assert_eq!(name_len, 22 + 4, "the name carries 22 bytes of structure");
        let mut payload = vec![0u8; name_len];
        client.read_exact(&mut payload).unwrap();
        assert_eq!(&payload[0..2], &[0, 0], "structure starts with a zero u16");
        let flags = u32::from_be_bytes(payload[2..6].try_into().unwrap());
        let expected_flags = 0x10u32
            | if input_enabled { 0x02 } else { 0x01 }
            | if enable_apple_media { 0x40 } else { 0x00 };
        assert_eq!(
            flags, expected_flags,
            "extended flag set, session state matches input_enabled"
        );
        let bitmap = &payload[6..22];
        if enable_apple_media {
            // Everything a macOS server lists (`bf ee e7 2f ec`), plus this
            // server's Apple pasteboard fetch (0x0b) in byte 1.
            assert_eq!(
                &bitmap[..5],
                &[0xbf, 0xfe, 0xe7, 0x2f, 0xec],
                "the media advertisement covers a macOS server's message types"
            );
        } else {
            assert_eq!(
                bitmap[1], 0xf4,
                "SetServerScaling, SetMode, AutoFrameBufferUpdate, SetDisplay, and Apple fetch accepted"
            );
            assert_eq!(
                bitmap[2], 0xa4,
                "EncryptedInputEvent, SetEncryption, and Apple clipboard accepted"
            );
            assert_eq!(bitmap[3], 0x01, "Apple pasteboard archive accepted");
            assert_ne!(bitmap[2] & 0x20, 0, "SetEncryption is accepted");
            assert_eq!(bitmap[4], 0x40, "ViewerInfo accepted");
        }
        assert_eq!(&payload[22..], b"test");

        // The viewer's cleartext prelude.
        client.write_all(&[0x0a, 0x00, 0x00, 0x01]).unwrap(); // SetMode(control)
        let mut viewer_info = vec![0x21u8, 0x00, 0x00, 0x3e];
        viewer_info.extend_from_slice(&[0u8; 62]);
        viewer_info[36] = 0x08; // client handles MiscStatus (capability bit 20)
        client.write_all(&viewer_info).unwrap();
        client
            .write_all(&[0x15, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
            .unwrap(); // AutoPasteboard(start)
        (client, key.into())
    }

    /// The experimental Apple media advertisement mirrors a macOS server's
    /// ServerInit, and an unknown Apple message is traced from the record it
    /// arrives in and skipped: clients write one message per record, so the
    /// session survives the viewer's High Performance negotiation instead of
    /// closing on the first message type this server does not implement.
    #[test]
    fn apple_media_advertisement_traces_unknown_messages() {
        use aes::Aes128;
        use aes::cipher::{BlockCipherDecrypt, KeyInit};

        let (address, server, _store, _input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, true, true);
        let (mut client, login_key) = drive_apple_prelude(address, true, true);

        // SetEncryption(1), the rekey the viewer waits for, and the input
        // toggle that starts the record layer.
        client
            .write_all(&[0x12, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1])
            .unwrap();
        let mut rekey_update = [0u8; 52];
        client.read_exact(&mut rekey_update).unwrap();
        let wrapping_cipher = Aes128::new_from_slice(&login_key).unwrap();
        let mut record_key: [u8; 16] = rekey_update[20..36].try_into().unwrap();
        let mut record_iv: [u8; 16] = rekey_update[36..52].try_into().unwrap();
        wrapping_cipher.decrypt_block((&mut record_key).into());
        wrapping_cipher.decrypt_block((&mut record_iv).into());
        let mut client_writer = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        let mut client_reader = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        client_reader.enable_read().unwrap();
        client.write_all(&[0x12, 0, 0, 2, 0, 1, 0, 0]).unwrap();

        // The metadata burst opens with the layout; the eager repaint is
        // held back in media mode so the viewer's own messages are read
        // before any pixels are pushed.
        let mut burst_layout = vec![0u8; 94];
        client_reader.read(&mut client, &mut burst_layout).unwrap();

        // The viewer's virtual display request: type, pad, u16 payload
        // length, then a payload naming the display and listing its modes.
        // It is answered with the layout for the virtual display, rendered at
        // the ratio between the requested pixels and the captured frame.
        let mut unknown = vec![0x1du8, 0x00, 0x01, 0x2c];
        let mut payload = vec![0u8; 0x012c];
        payload[10..10 + 19].copy_from_slice(b"Screen Sharing Test");
        // The selected mode: flags, id, pixels, points, refresh rate.
        payload[164..168].copy_from_slice(&128u32.to_be_bytes());
        payload[168..172].copy_from_slice(&64u32.to_be_bytes());
        payload[172..176].copy_from_slice(&64u32.to_be_bytes());
        payload[176..180].copy_from_slice(&32u32.to_be_bytes());
        unknown.extend_from_slice(&payload);
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &unknown).unwrap();
        client.write_all(&wire.into_inner()).unwrap();
        let mut reply = vec![0u8; 94];
        client_reader.read(&mut client, &mut reply).unwrap();
        assert_eq!(
            &reply[12..16],
            &0x451u32.to_be_bytes(),
            "the layout answers SetDisplayConfiguration"
        );
        assert_eq!(
            &reply[28..32],
            &2u32.to_be_bytes(),
            "the virtual display's screen id"
        );
        assert_eq!(
            &reply[24..28],
            &[0, 128, 0, 64],
            "the framebuffer is the virtual display's pixels"
        );
        // The media announcements follow the layout, one record each: the
        // RTP ports, the tile stream ids, the keyboard layout and the
        // machine's identity.
        let mut announcements = [vec![0u8; 54], vec![0u8; 38], vec![0u8; 49], vec![0u8; 63]];
        let mut encodings = [0u32; 4];
        for (message, encoding) in announcements.iter_mut().zip(encodings.iter_mut()) {
            client_reader.read(&mut client, message).unwrap();
            assert_eq!(&message[..4], &[0, 0, 0, 1], "one rectangle");
            *encoding = u32::from_be_bytes(message[12..16].try_into().unwrap());
        }
        assert_eq!(
            encodings,
            [0x3f2, 0x453, 0x455, 0x456],
            "the media announcements' pseudo-encodings"
        );
        // The RTP ports travel in the 1010 announcement.
        assert_eq!(&announcements[0][26..28], &[0x17, 0x0c], "audio port 5900");
        assert_eq!(&announcements[0][32..34], &[0x17, 0x0d], "video port 5901");
        assert_eq!(
            &announcements[2][26..49],
            b"com.apple.keylayout.ABC",
            "the keyboard layout"
        );

        // The viewer selects the virtual display we announced; it must be
        // accepted rather than closing the session.
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer
            .write(&mut wire, &[0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02])
            .unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // A genuinely unknown message type of the kind the media
        // negotiation uses, traced and skipped in its own record.
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer
            .write(&mut wire, &[0x24, 0xa5, 0xa5, 0xa5, 0xa5])
            .unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // The client accepts DesktopSize: the virtual display resizes the
        // framebuffer it addresses.
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer
            .write(
                &mut wire,
                &[
                    0x02, 0x00, 0x00, 0x02, 0xff, 0xff, 0xff, 0x21, 0x00, 0x00, 0x00, 0x00,
                ],
            )
            .unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // A known message afterwards is answered, which proves the session
        // stayed in sync with the record framing instead of closing.
        let mut scale = vec![0x08u8, 0x00];
        scale.extend_from_slice(&1.0f64.to_be_bytes());
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &scale).unwrap();
        client.write_all(&wire.into_inner()).unwrap();
        // The virtual display already sized the addressed framebuffer, so
        // the reply is the layout alone.
        let mut reply = vec![0u8; 94];
        client_reader.read(&mut client, &mut reply).unwrap();
        assert_eq!(
            &reply[12..16],
            &0x451u32.to_be_bytes(),
            "the session survived the unknown message and answered a known one"
        );

        drop(client);
        server.join().unwrap();
    }

    /// Apple viewers arm server-push updates instead of keeping a request
    /// pending; the server must push the framed changes without being asked.
    #[test]
    fn apple_dh_session_serves_pushed_updates() {
        let width = 64u32;
        let height = 32u32;
        let (address, server, store, _input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(width, height, false, false);
        let (mut client, _key) = drive_apple_prelude(address, false, false);

        let arm = |interval: u32| {
            // type, pad, u16 version, u32 interval, armed rectangle.
            let mut message = vec![0x09u8, 0x00, 0x00, 0x01];
            message.extend_from_slice(&interval.to_be_bytes());
            message.extend_from_slice(&0u16.to_be_bytes());
            message.extend_from_slice(&0u16.to_be_bytes());
            message.extend_from_slice(&(width as u16).to_be_bytes());
            message.extend_from_slice(&(height as u16).to_be_bytes());
            message
        };
        client.write_all(&arm(0)).unwrap();

        // The first pushed update carries the whole framebuffer.
        let mut header = [0u8; 4];
        client.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0, "expected a FramebufferUpdate");
        assert!(u16::from_be_bytes([header[2], header[3]]) >= 1);
        let mut rect = [0u8; 12];
        client.read_exact(&mut rect).unwrap();
        assert_eq!(
            i32::from_be_bytes(rect[8..12].try_into().unwrap()),
            0,
            "raw"
        );
        let mut data = vec![0u8; (width * height * 4) as usize];
        client.read_exact(&mut data).unwrap();
        assert_eq!(data, vec![0x40; data.len()], "frame content");

        // A frame change is pushed without any client request.
        let mut changed = vec![0x40; (width * height * 4) as usize];
        changed[0] = 0x41;
        store.publish(Arc::new(Frame::new(width, height, changed).unwrap()));
        client.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 0);
        assert!(u16::from_be_bytes([header[2], header[3]]) >= 1);

        // The all-ones interval pauses the pushes.
        client.write_all(&arm(u32::MAX)).unwrap();
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn apple_set_encryption_rekeys_then_protects_both_directions() {
        use aes::Aes128;
        use aes::cipher::{BlockCipherDecrypt, KeyInit};

        let (address, server, store, mut input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, true, false);
        let (mut client, login_key) = drive_apple_prelude(address, true, false);

        // SetEncryption(1), version 1, one offered record method: AES-CBC.
        client
            .write_all(&[0x12, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1])
            .unwrap();

        // The one-rectangle rekey answers command 1 at once: the client waits
        // for it before it sends command 2.
        let mut rekey_update = [0u8; 52];
        client.read_exact(&mut rekey_update).unwrap();
        assert_eq!(&rekey_update[..4], &[0, 0, 0, 1]);
        assert_eq!(&rekey_update[4..12], &[0; 8]);
        assert_eq!(
            &rekey_update[12..16],
            &0x44fu32.to_be_bytes(),
            "rekey uses Apple's EncodeEncryptionInfo pseudo-encoding"
        );
        assert_eq!(&rekey_update[16..20], &1u32.to_be_bytes());

        let wrapping_cipher = Aes128::new_from_slice(&login_key).unwrap();
        let mut record_key: [u8; 16] = rekey_update[20..36].try_into().unwrap();
        let mut record_iv: [u8; 16] = rekey_update[36..52].try_into().unwrap();
        wrapping_cipher.decrypt_block((&mut record_key).into());
        wrapping_cipher.decrypt_block((&mut record_iv).into());

        let mut client_writer = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        let mut client_reader = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        client_reader.enable_read().unwrap();

        // The input toggle ends the client's cleartext prelude; after it, its
        // RFB messages arrive as encrypted records.
        client.write_all(&[0x12, 0, 0, 2, 0, 1, 0, 0]).unwrap();

        // The first record-layer message is the display layout, which the
        // viewer waits for before it continues its setup.
        let mut layout = vec![0u8; 94];
        client_reader.read(&mut client, &mut layout).unwrap();
        assert_eq!(&layout[..4], &[0, 0, 0, 1], "one rectangle");
        assert_eq!(&layout[4..12], &[0; 8], "zero geometry");
        assert_eq!(
            &layout[12..16],
            &0x451u32.to_be_bytes(),
            "AppleDisplayLayout"
        );
        assert_eq!(&layout[16..18], &76u16.to_be_bytes(), "layout length");
        assert_eq!(&layout[18..20], &5u16.to_be_bytes(), "layout version");
        assert_eq!(&layout[20..24], &[0, 64, 0, 32], "desktop size in points");
        assert_eq!(
            &layout[24..28],
            &[0, 64, 0, 32],
            "framebuffer size in pixels"
        );
        assert_eq!(
            &layout[28..32],
            &1u32.to_be_bytes(),
            "the screen being sent"
        );
        assert_eq!(&layout[32..36], &4u32.to_be_bytes(), "on console");
        assert_eq!(&layout[36..38], &1u16.to_be_bytes(), "one display");

        // The layout earns the full content of the framebuffer, pushed as the
        // first update of the record layer without waiting to be armed. One
        // record carries the whole raw 64x32 update.
        let mut first_frame = vec![0u8; 4 + 12 + 64 * 32 * 4];
        client_reader.read(&mut client, &mut first_frame).unwrap();
        assert_eq!(
            &first_frame[..4],
            &[0, 0, 0, 1],
            "the first frame follows the layout"
        );

        // SetServerScaling is answered with a layout reporting the applied
        // factor, exactly as macOS confirms it.
        let mut scale = vec![0x08, 0x00];
        scale.extend_from_slice(&1.0f64.to_be_bytes());
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &scale).unwrap();
        client.write_all(&wire.into_inner()).unwrap();
        let mut reply = vec![0u8; 94];
        client_reader.read(&mut client, &mut reply).unwrap();
        assert_eq!(&reply[..4], &[0, 0, 0, 1]);
        assert_eq!(
            &reply[12..16],
            &0x451u32.to_be_bytes(),
            "the layout answers SetServerScaling"
        );
        assert_eq!(
            &reply[46..54],
            &1.0f64.to_be_bytes(),
            "the applied scale is 1"
        );

        let mut arm = vec![0x09, 0, 0, 1];
        arm.extend_from_slice(&0u32.to_be_bytes());
        arm.extend_from_slice(&0u16.to_be_bytes());
        arm.extend_from_slice(&0u16.to_be_bytes());
        arm.extend_from_slice(&64u16.to_be_bytes());
        arm.extend_from_slice(&32u16.to_be_bytes());
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &arm).unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // The armed push carries the next damage under the record key.
        store.publish(Arc::new(
            Frame::new(64, 32, vec![0x55; 64 * 32 * 4]).unwrap(),
        ));
        let mut update_header = [0u8; 4];
        client_reader.read(&mut client, &mut update_header).unwrap();
        assert_eq!(update_header, [0, 0, 0, 1]);

        // A pointer event in the opposite direction is also decrypted with the
        // rekeyed record key before reaching the portal event queue.
        let pointer = [5, 0, 0, 12, 0, 34];
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &pointer).unwrap();
        client.write_all(&wire.into_inner()).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 12,
                y: 34,
                buttons: 0,
            })
        );

        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn apple_set_server_scaling_renders_the_framebuffer_at_the_factor() {
        use aes::Aes128;
        use aes::cipher::{BlockCipherDecrypt, KeyInit};

        let (address, server, _store, mut input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, true, false);
        let (mut client, login_key) = drive_apple_prelude(address, true, false);

        client
            .write_all(&[0x12, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1])
            .unwrap();
        let mut rekey_update = [0u8; 52];
        client.read_exact(&mut rekey_update).unwrap();
        let wrapping_cipher = Aes128::new_from_slice(&login_key).unwrap();
        let mut record_key: [u8; 16] = rekey_update[20..36].try_into().unwrap();
        let mut record_iv: [u8; 16] = rekey_update[36..52].try_into().unwrap();
        wrapping_cipher.decrypt_block((&mut record_key).into());
        wrapping_cipher.decrypt_block((&mut record_iv).into());
        let mut client_writer = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        let mut client_reader = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
        client_reader.enable_read().unwrap();

        client.write_all(&[0x12, 0, 0, 2, 0, 1, 0, 0]).unwrap();
        // The metadata burst: the layout, then the full frame at 1:1, each in
        // its own record.
        let mut burst_layout = vec![0u8; 94];
        client_reader.read(&mut client, &mut burst_layout).unwrap();
        let mut burst_frame = vec![0u8; 4 + 12 + 64 * 32 * 4];
        client_reader.read(&mut client, &mut burst_frame).unwrap();

        // The client accepts DesktopSize: a scale change resizes the
        // framebuffer it addresses.
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer
            .write(
                &mut wire,
                &[
                    0x02, 0x00, 0x00, 0x02, 0xff, 0xff, 0xff, 0x21, 0x00, 0x00, 0x00, 0x00,
                ],
            )
            .unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // SetServerScaling 0.5 renders the framebuffer at 32x16.
        let mut scale = vec![0x08, 0x00];
        scale.extend_from_slice(&0.5f64.to_be_bytes());
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &scale).unwrap();
        client.write_all(&wire.into_inner()).unwrap();

        // A DesktopSize resize and the layout reporting the applied factor.
        let mut resize = [0u8; 16];
        client_reader.read(&mut client, &mut resize).unwrap();
        assert_eq!(&resize[..4], &[0, 0, 0, 1]);
        assert_eq!(&resize[8..10], &32u16.to_be_bytes(), "scaled width");
        assert_eq!(&resize[10..12], &16u16.to_be_bytes(), "scaled height");
        let mut layout = vec![0u8; 94];
        client_reader.read(&mut client, &mut layout).unwrap();
        assert_eq!(
            &layout[20..24],
            &[0, 64, 0, 32],
            "the desktop stays in points"
        );
        assert_eq!(
            &layout[24..28],
            &[0, 32, 0, 16],
            "the framebuffer is scaled"
        );
        assert_eq!(
            &layout[46..54],
            &0.5f64.to_be_bytes(),
            "the layout reports the applied factor"
        );

        // The pointer keeps addressing the framebuffer's own pixels even
        // where the picture is scaled.
        let pointer = [5, 0, 0, 10, 0, 6];
        let mut wire = std::io::Cursor::new(Vec::new());
        client_writer.write(&mut wire, &pointer).unwrap();
        client.write_all(&wire.into_inner()).unwrap();
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 10,
                y: 6,
                buttons: 0,
            })
        );

        drop(client);
        server.join().unwrap();
    }

    /// An armed rectangle outside the framebuffer is untrusted input and
    /// must end the session rather than be encoded.
    #[test]
    fn apple_update_arming_rejects_invalid_rectangles() {
        let (address, server, _store, _input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, false, false);
        let (mut client, _key) = drive_apple_prelude(address, false, false);

        // Zero width and then an out-of-bounds rectangle.
        for (w, h) in [(0u16, 32u16), (65, 32)] {
            let mut message = vec![0x09u8, 0x00, 0x00, 0x01];
            message.extend_from_slice(&0u32.to_be_bytes());
            message.extend_from_slice(&0u16.to_be_bytes());
            message.extend_from_slice(&0u16.to_be_bytes());
            message.extend_from_slice(&w.to_be_bytes());
            message.extend_from_slice(&h.to_be_bytes());
            client.write_all(&message).unwrap();
            let mut probe = [0u8; 1];
            match client.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => panic!("server kept the session open after rectangle {w}x{h}"),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(error) => panic!("unexpected read result after rectangle {w}x{h}: {error}"),
            }
        }
        drop(client);
        server.join().unwrap();
    }

    /// Methods the server does not implement must be refused without starting
    /// the record layer.
    #[test]
    fn apple_set_encryption_rejects_an_unsupported_method() {
        let (address, server, _store, _input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, false, false);
        let (mut client, _key) = drive_apple_prelude(address, false, false);

        client
            .write_all(&[0x12, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 2])
            .unwrap();
        let mut probe = [0u8; 1];
        match client.read(&mut probe) {
            Ok(0) => {}
            Ok(_) => panic!("the session continued without the record layer"),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => panic!("unexpected read result: {error}"),
        }
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn apple_pasteboard_archives_flow_in_both_directions() {
        let (address, server, _store, _input_rx, mut remote_rx, local_tx) =
            spawn_apple_server(64, 32, false, false);
        let (mut client, _key) = drive_apple_prelude(address, false, false);

        // Local desktop clipboard changes are sent using Apple's archive
        // notification, not standard RFB ServerCutText.
        local_tx.send("хост текст".as_bytes().to_vec()).unwrap();
        let mut status = [0u8; 8];
        client.read_exact(&mut status).unwrap();
        assert_eq!(status, [0x14, 0, 0, 4, 0, 1, 0, 2]);

        // A promises-only fetch receives flavor metadata first.
        client.write_all(&[0x0b, 1, 0, 0, 0, 0, 0, 7]).unwrap();
        let mut response_header = [0u8; 16];
        client.read_exact(&mut response_header).unwrap();
        assert_eq!(response_header[0], 0x1f);
        assert_eq!(response_header[2], 1);
        assert_eq!(&response_header[4..8], &[0, 0, 0, 7]);
        let response_size = u32::from_be_bytes(response_header[8..12].try_into().unwrap());
        let response_compressed =
            u32::from_be_bytes(response_header[12..16].try_into().unwrap()) as usize;
        let mut response_data = vec![0u8; response_compressed];
        client.read_exact(&mut response_data).unwrap();
        assert_eq!(
            apple_clipboard::decode(response_size, &response_data).unwrap(),
            None
        );

        // MiscStatus(3) fulfills that promised text flavor.
        client.write_all(&[0x14, 0, 0, 4, 0, 1, 0, 3]).unwrap();
        client.read_exact(&mut response_header).unwrap();
        assert_eq!(response_header[0], 0x1f);
        assert_eq!(response_header[2], 0);
        assert_eq!(&response_header[4..8], &[0, 0, 0, 7]);
        let response_size = u32::from_be_bytes(response_header[8..12].try_into().unwrap());
        let response_compressed =
            u32::from_be_bytes(response_header[12..16].try_into().unwrap()) as usize;
        response_data = vec![0u8; response_compressed];
        client.read_exact(&mut response_data).unwrap();
        assert_eq!(
            apple_clipboard::decode(response_size, &response_data).unwrap(),
            Some("хост текст".as_bytes().to_vec())
        );

        // A promise announces deferred data but carries no zlib archive.
        // It must not be inflated or disconnect the RFB session.
        client
            .write_all(&[0x1f, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut promise_request = [0u8; 8];
        client.read_exact(&mut promise_request).unwrap();
        assert_eq!(promise_request, [0x14, 0, 0, 4, 0, 1, 0, 3]);

        // Then send the Mac viewer's resolved Apple archive.
        let incoming = apple_clipboard::encode("клиент текст".as_bytes(), [0; 4]).unwrap();
        client.write_all(&incoming).unwrap();
        assert_eq!(
            remote_rx.blocking_recv(),
            Some("клиент текст".as_bytes().to_vec())
        );

        drop(client);
        server.join().unwrap();
    }

    /// Apple's viewer sends input as `EncryptedInputEvent` blocks under the
    /// session key. They must reach the input pipeline, with the 3.889
    /// positional button mask mapped back to the RFB convention, and a block
    /// whose markers say nothing must end the session rather than be
    /// misread.
    #[test]
    fn apple_encrypted_input_reaches_the_session() {
        use aes::Aes128;
        use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};

        let (address, server, _store, mut input_rx, _clipboard_rx, _clipboard_tx) =
            spawn_apple_server(64, 32, true, false);
        let (mut client, key) = drive_apple_prelude(address, true, false);
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let send_event = |client: &mut TcpStream, mut block: [u8; 16]| {
            let mut aes_block = aes::Block::default();
            aes_block.copy_from_slice(&block);
            cipher.encrypt_block(&mut aes_block);
            block.copy_from_slice(&aes_block);
            let mut message = vec![0x10u8, 0x00];
            message.extend_from_slice(&block);
            client.write_all(&message).unwrap();
        };

        // Key block: 0xff marker, down flag, keysym.
        let mut key_block = [0u8; 16];
        key_block[0] = 0xff;
        key_block[1] = 1;
        key_block[2..6].copy_from_slice(&0x61u32.to_be_bytes());
        send_event(&mut client, key_block);

        // Pointer block: 0xff marker at byte 10, the 3.889 positional button
        // mask (bit 1 is right there), and the coordinates.
        let mut pointer_block = [0u8; 16];
        pointer_block[10] = 0xff;
        pointer_block[11] = 0x02;
        pointer_block[12..14].copy_from_slice(&12u16.to_be_bytes());
        pointer_block[14..16].copy_from_slice(&34u16.to_be_bytes());
        send_event(&mut client, pointer_block);

        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Key {
                keysym: 0x61,
                pressed: true
            })
        );
        assert_eq!(
            input_rx.blocking_recv(),
            Some(ClientEvent::Pointer {
                x: 12,
                y: 34,
                buttons: 0x04
            })
        );

        // A block with neither marker is a decryption error: the session
        // must close instead of guessing.
        let mut bad_block = [0u8; 16];
        bad_block[0] = 0x55;
        bad_block[10] = 0x55;
        send_event(&mut client, bad_block);
        let mut probe = [0u8; 1];
        match client.read(&mut probe) {
            Ok(0) => {}
            Ok(_) => panic!("an undecodable input block was accepted"),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => panic!("unexpected read result: {error}"),
        }
        drop(client);
        server.join().unwrap();
    }
}
