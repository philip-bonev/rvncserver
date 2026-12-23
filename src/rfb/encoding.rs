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

//! Framebuffer update encodings and update scheduling.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use flate2::{Compress, Compression, FlushCompress, FlushDecompress};

use crate::cli::{RfbEncoding, ScaleFilter};
use crate::framebuffer::{DamageRect, Frame, FrameDamage, FrameStore};

use super::damage::{
    MAX_UPDATE_RECTS, accumulate_damage, bounded_updates, damage_within, subtract_damage,
};
use super::hextile::send_hextile_rectangle;
use super::pixel::PixelFormat;
use super::tight::{MAX_TIGHT_WIDTH, TightState, send_tight_rectangle};
use super::zrle::send_zrle_rectangle;
use super::{
    INITIAL_FRAME_TIMEOUT, WAIT_SLICE, invalid_data, read_u8, read_u16, send_empty_update,
    shutdown_error, write_all_interruptible,
};

const ENCODING_COPY_RECT: i32 = 1;

const ENCODING_ZLIB: i32 = 6;

pub(super) const ENCODING_POINTER_POS: i32 = -232;

/// Apple's `CursorPos` (0x44c), which carries the pointer position the same
/// way in the rectangle header.
const ENCODING_APPLE_CURSOR_POS: i32 = 0x44c;

const ENCODING_RICH_CURSOR: i32 = -239;

/// Pseudo-encoding announcing a framebuffer size change (DesktopSize).
const ENCODING_DESKTOP_SIZE: i32 = -223;

/// Per-client bound for the CopyRect shadow of the client's framebuffer.
/// Without a shadow CopyRect is simply not used.
const MAX_SHADOW_PIXELS: usize = 4 * 1024 * 1024;

/// Bound on the CopyRect source search across all candidate offsets.
const MAX_OFFSET_VISITS: usize = 200_000;

/// Minimum interval between full (non-incremental) refreshes per client.
///
/// A non-incremental request re-encodes its whole rectangle regardless of
/// damage, so ten bytes of request can force tens of megabytes of encoding
/// and egress in a loop. The first refresh of a session and the refresh after
/// a desktop resize are never delayed; every later one waits for this
/// interval and stays queued until then.
const FULL_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

const ENCODING_RAW: i32 = 0;

pub(super) const ENCODING_HEXTILE: i32 = 5;

pub(super) const ENCODING_TIGHT: i32 = 7;

pub(super) const ENCODING_ZRLE: i32 = 16;

/// Pseudo-encoding range announcing a JPEG quality hint: -23 is the highest
/// quality, -32 the lowest.
const ENCODING_JPEG_QUALITY: std::ops::RangeInclusive<i32> = -32..=-23;

/// Pseudo-encoding range announcing a compression-level hint: -247 is the
/// highest level, -256 the lowest.
const ENCODING_COMPRESSION_LEVEL: std::ops::RangeInclusive<i32> = -256..=-247;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Encoding {
    Raw,
    Hextile,
    Tight,
    Zlib,
    Zrle,
}

impl Encoding {
    fn rfb_value(self) -> i32 {
        match self {
            Self::Raw => ENCODING_RAW,
            Self::Hextile => ENCODING_HEXTILE,
            Self::Tight => ENCODING_TIGHT,
            Self::Zlib => ENCODING_ZLIB,
            Self::Zrle => ENCODING_ZRLE,
        }
    }
}

/// An outstanding framebuffer update request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingUpdate {
    /// Requested rectangle within the session framebuffer.
    pub(super) rect: DamageRect,
    /// Whether the client asked for the full content of the rectangle (a
    /// non-incremental request) instead of accumulated damage only.
    pub(super) full: bool,
}

/// Server-push updates armed by Apple RFB 3.889's `AutoFrameBufferUpdate`:
/// the server keeps sending the region's changes without further requests,
/// at most one update per `interval`.
#[derive(Debug, Clone, Copy)]
pub(super) struct ArmedPush {
    pub(super) interval: Duration,
    pub(super) rect: DamageRect,
    /// No pushed update goes out before this instant.
    pub(super) next_push: Instant,
}

impl ClientUpdateState {
    /// Arm push updates for `rect` and queue the first one immediately.
    pub(super) fn arm_push(&mut self, interval: Duration, rect: DamageRect) {
        self.armed = Some(ArmedPush {
            interval,
            rect,
            next_push: Instant::now(),
        });
        self.pending_update = Some(PendingUpdate { rect, full: false });
    }

    /// Disarm push updates (Apple's pause sends an all-ones interval).
    pub(super) fn disarm_push(&mut self) {
        self.armed = None;
    }

    /// Queue the next pushed update once the armed interval has elapsed
    /// since the last one finished. Client requests take priority: pushed
    /// updates are only synthesized when no request is outstanding.
    pub(super) fn arm_push_if_due(&mut self) {
        if self.media_streaming {
            return;
        }
        if self.pending_update.is_some() {
            return;
        }
        if let Some(armed) = &self.armed
            && Instant::now() >= armed.next_push
        {
            self.pending_update = Some(PendingUpdate {
                rect: armed.rect,
                full: false,
            });
        }
    }
}

pub(super) struct ClientUpdateState {
    pub(super) encoding: Encoding,
    pub(super) copy_rect_enabled: bool,
    pub(super) pixel_format: PixelFormat,
    pub(super) last_sequence: u64,
    pub(super) pending_damage: Vec<DamageRect>,
    /// Outstanding client request, if any. Full requests may wait for
    /// [`FULL_REFRESH_INTERVAL`] before being served.
    pub(super) pending_update: Option<PendingUpdate>,
    /// Earliest instant at which the next full refresh may be served; `None`
    /// allows one immediately. Cleared when the framebuffer is invalidated
    /// by a desktop resize, which only the compositor can cause.
    pub(super) full_refresh_allowed_at: Option<Instant>,
    /// Whether the client's canvas was cleared or relabelled since the last
    /// full repaint — by a pixel format change, a scale report or a layout.
    /// Whatever update is next then carries the full content instead of
    /// damage: the relabel is followed by the client's re-sent arming, which
    /// is where the repaint lands after its setup burst.
    pub(super) repaint_owed: bool,
    /// The factor `SetServerScaling` last applied: the framebuffer is
    /// rendered at it before encoding, and the client's rectangles, cursor
    /// and pointer arrive in the scaled framebuffer's pixels.
    pub(super) scale: f64,
    /// The resampling filter the scaled framebuffer is rendered with.
    pub(super) scale_filter: ScaleFilter,
    /// Apple RFB 3.889 push updates armed by `AutoFrameBufferUpdate`.
    pub(super) armed: Option<ArmedPush>,
    /// A High Performance media stream is carrying the picture on this
    /// session. A macOS server then sends no framebuffer updates at all —
    /// the picture is the RTP stream — so requests and armed pushes are
    /// consumed without an answer while this is set.
    pub(super) media_streaming: bool,
    pub(super) zrle_compressor: StreamCompressor,
    pub(super) zlib_compressor: StreamCompressor,
    pub(super) tight: TightState,
    pub(super) client_pixels: Option<Vec<[u8; 4]>>,
    pub(super) cursor_enabled: bool,
    pub(super) rich_cursor_enabled: bool,
    pub(super) pointer_pos_enabled: bool,
    /// The pseudo-encoding the pointer position rectangle carries: RFB's own
    /// or Apple's `CursorPos`, whichever the client listed.
    pub(super) pointer_pos_encoding: i32,
    pub(super) cursor_snapshot: crate::cursor::CursorSnapshot,
    pub(super) sent_cursor_shape_sequence: u64,
    pub(super) sent_cursor_position_sequence: u64,
    /// Cursor rectangle and shape sequence most recently composited into the
    /// image for clients without cursor pseudo-encodings.
    pub(super) drawn_cursor: Option<(DamageRect, u64)>,
    /// Whether the client announced the DesktopSize pseudo-encoding.
    pub(super) desktop_size_enabled: bool,
    /// Framebuffer size most recently announced to this client.
    pub(super) session_size: (u16, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EncodingPreferences {
    pub(super) preferred: Encoding,
    pub(super) copy_rect: bool,
    pub(super) rich_cursor: bool,
    /// The pointer position pseudo-encoding the client listed: RFB's own or
    /// Apple's `CursorPos`. `None` when it listed neither.
    pub(super) pointer_pos: Option<i32>,
    pub(super) desktop_size: bool,
    /// JPEG quality hint 0-9 (9 is highest) from the quality pseudo-encodings.
    pub(super) jpeg_quality: Option<u8>,
    /// Compression-level hint 0-9 (9 is highest) from the level
    /// pseudo-encodings.
    pub(super) compression_level: Option<u8>,
}

#[cfg(test)]
fn select_encodings(encodings: &[u8]) -> io::Result<EncodingPreferences> {
    select_encodings_with_allowlist(encodings, None)
}

pub(super) fn select_encodings_with_allowlist(
    encodings: &[u8],
    allowed: Option<&[RfbEncoding]>,
) -> io::Result<EncodingPreferences> {
    let mut preferred = None;
    let mut copy_rect = false;
    let mut rich_cursor = false;
    let mut pointer_pos = None;
    let mut desktop_size = false;
    let mut jpeg_quality = None;
    let mut compression_level = None;
    for encoding in encodings.chunks_exact(4) {
        let value = i32::from_be_bytes([encoding[0], encoding[1], encoding[2], encoding[3]]);
        if value == ENCODING_RICH_CURSOR {
            rich_cursor = true;
            continue;
        }
        if value == ENCODING_POINTER_POS || value == ENCODING_APPLE_CURSOR_POS {
            pointer_pos = Some(value);
            continue;
        }
        if value == ENCODING_DESKTOP_SIZE {
            desktop_size = true;
            continue;
        }
        if ENCODING_JPEG_QUALITY.contains(&value) {
            // -23 is the highest quality, -32 the lowest.
            jpeg_quality = Some((value + 32) as u8);
            continue;
        }
        if ENCODING_COMPRESSION_LEVEL.contains(&value) {
            // -247 is the highest level, -256 the lowest.
            compression_level = Some((value + 256) as u8);
            continue;
        }
        let candidate = match value {
            ENCODING_COPY_RECT => {
                copy_rect =
                    allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::CopyRect));
                None
            }
            ENCODING_HEXTILE => Some(Encoding::Hextile),
            ENCODING_TIGHT => Some(Encoding::Tight),
            ENCODING_ZLIB => Some(Encoding::Zlib),
            ENCODING_ZRLE => Some(Encoding::Zrle),
            ENCODING_RAW => Some(Encoding::Raw),
            _ => None,
        };
        let candidate_allowed = match candidate {
            Some(Encoding::Raw) => {
                allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::Raw))
            }
            Some(Encoding::Hextile) => {
                allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::Hextile))
            }
            Some(Encoding::Tight) => {
                allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::Tight))
            }
            Some(Encoding::Zlib) => {
                allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::Zlib))
            }
            Some(Encoding::Zrle) => {
                allowed.is_none_or(|encodings| encodings.contains(&RfbEncoding::Zrle))
            }
            None => false,
        };
        if preferred.is_none() && candidate_allowed {
            preferred = candidate;
        }
    }
    preferred
        .or_else(|| {
            allowed
                .is_some_and(|encodings| encodings.contains(&RfbEncoding::Raw))
                .then_some(Encoding::Raw)
        })
        .map(|preferred| EncodingPreferences {
            preferred,
            copy_rect,
            rich_cursor,
            pointer_pos,
            desktop_size,
            jpeg_quality,
            compression_level,
        })
        .ok_or_else(|| invalid_data("client did not offer a supported framebuffer encoding"))
}

pub(super) fn handle_update_request(
    stream: &mut (impl Read + Write),
    store: &FrameStore,
    state: &mut ClientUpdateState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let incremental = read_u8(stream, shutdown)? != 0;
    let x = read_u16(stream, shutdown)?;
    let y = read_u16(stream, shutdown)?;
    let rectangle_width = read_u16(stream, shutdown)?;
    let rectangle_height = read_u16(stream, shutdown)?;

    let (width, height) = state.session_size;
    let requested =
        crate::rfb::clamp_damage_rect(x, y, rectangle_width, rectangle_height, (width, height))?;
    // The request is in the scaled framebuffer the client addresses; the
    // damage it covers is in the frame's own pixels.
    let requested = crate::rfb::to_frame_rect(requested, state.scale);

    if state.media_streaming {
        // The RTP stream is the picture; a macOS server answers no
        // framebuffer requests while it streams.
        return Ok(());
    }

    if state.pending_update.take().is_some() {
        // A client should normally wait for its outstanding incremental
        // request, but finish the previous request safely if it pipelines one.
        send_empty_update(stream, shutdown)?;
    }
    state.cursor_snapshot = store.cursor_snapshot();

    if !incremental {
        if state
            .full_refresh_allowed_at
            .is_some_and(|allowed| Instant::now() < allowed)
        {
            // Too soon for another full refresh: the queued request is served
            // when FULL_REFRESH_INTERVAL allows, and the client waits for it
            // as it would for damage on an incremental request.
            state.pending_update = Some(PendingUpdate {
                rect: requested,
                full: true,
            });
            return Ok(());
        }
        return service_full_refresh(stream, store, state, requested, shutdown);
    }

    state.pending_update = Some(PendingUpdate {
        rect: requested,
        full: false,
    });
    service_pending_update(stream, store, state, shutdown)
}

/// Serve a non-incremental request: the full content of `requested`.
///
/// The full-refresh rate limit is armed before encoding so back-to-back
/// requests are paced by the encode time as well. [`sync_session_size`] clears
/// the limit again when the framebuffer changed and the client re-requests.
fn service_full_refresh(
    stream: &mut impl Write,
    store: &FrameStore,
    state: &mut ClientUpdateState,
    requested: DamageRect,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    state.full_refresh_allowed_at = Some(Instant::now() + FULL_REFRESH_INTERVAL);
    state.repaint_owed = false;

    let changes = match store.changes_since(state.last_sequence) {
        Some(changes) => changes,
        None => match store.latest() {
            Some((sequence, frame)) => crate::framebuffer::FrameChanges {
                sequence,
                frame,
                damage: FrameDamage::Regions(Vec::new()),
            },
            None => match wait_for_frame(store, 0, INITIAL_FRAME_TIMEOUT, shutdown)? {
                Some(changes) => changes,
                None => return send_empty_update(stream, shutdown),
            },
        },
    };
    if sync_session_size(stream, state, &changes.frame, shutdown)? {
        // The DesktopSize update answered this request; the client asks
        // again for the content of its new framebuffer.
        return Ok(());
    }
    accumulate_damage(
        &mut state.pending_damage,
        changes.damage,
        changes.frame.width,
        changes.frame.height,
    );
    state.last_sequence = changes.sequence;

    let updates = vec![requested];
    send_update(stream, &changes.frame, &updates, state, shutdown)?;
    subtract_damage(&mut state.pending_damage, requested);
    let (width, height) = state.session_size;
    if embed_cursor(state) {
        // The full requested region was redrawn, so any embedded cursor
        // within it is up to date.
        state.drawn_cursor = state
            .cursor_snapshot
            .shape
            .as_deref()
            .zip(state.cursor_snapshot.position)
            .and_then(|(shape, position)| cursor_rect(shape, position, width, height))
            .map(|rect| (rect, state.cursor_snapshot.shape_sequence));
    }
    Ok(())
}

pub(super) fn service_pending_update(
    stream: &mut impl Write,
    store: &FrameStore,
    state: &mut ClientUpdateState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let (width, height) = state.session_size;
    state.cursor_snapshot = store.cursor_snapshot();
    let pending = match state.pending_update {
        Some(pending) => pending,
        None => return Ok(()),
    };
    if state.media_streaming {
        state.pending_update = None;
        return Ok(());
    }
    if pending.full {
        if state
            .full_refresh_allowed_at
            .is_some_and(|allowed| Instant::now() < allowed)
        {
            // The rate limit allows this refresh shortly; the main loop calls
            // again on every poll interval.
            return Ok(());
        }
        state.pending_update = None;
        return service_full_refresh(stream, store, state, pending.rect, shutdown);
    }
    let requested = pending.rect;
    // The client's canvas was relabelled or cleared since the last full
    // repaint: whatever update is next carries the full content instead of
    // damage, and the client's re-sent arming is what lands it after its
    // setup burst. An owed repaint is not paced by the full-refresh interval.
    if state.repaint_owed {
        state.pending_update = None;
        return service_full_refresh(stream, store, state, requested, shutdown);
    }

    let changed_frame = if let Some(changes) = store.changes_since(state.last_sequence) {
        if sync_session_size(stream, state, &changes.frame, shutdown)? {
            // The DesktopSize update answered the pending request.
            state.pending_update = None;
            return Ok(());
        }
        accumulate_damage(
            &mut state.pending_damage,
            changes.damage,
            changes.frame.width,
            changes.frame.height,
        );
        state.last_sequence = changes.sequence;
        Some(changes.frame)
    } else {
        None
    };

    // With the cursor composited into the image, its movement and shape
    // changes are damage like any other content change.
    if embed_cursor(state) {
        let current = state
            .cursor_snapshot
            .shape
            .as_deref()
            .zip(state.cursor_snapshot.position)
            .and_then(|(shape, position)| cursor_rect(shape, position, width, height))
            .map(|rect| (rect, state.cursor_snapshot.shape_sequence));
        if current != state.drawn_cursor {
            let frame_width = u32::from(width);
            let frame_height = u32::from(height);
            for rect in [
                state.drawn_cursor.map(|(rect, _)| rect),
                current.map(|(rect, _)| rect),
            ]
            .into_iter()
            .flatten()
            {
                accumulate_damage(
                    &mut state.pending_damage,
                    FrameDamage::Regions(vec![rect]),
                    frame_width,
                    frame_height,
                );
            }
            state.drawn_cursor = current;
        }
    }

    let updates = damage_within(&state.pending_damage, requested);
    let cursor_update_pending = state.cursor_enabled
        && ((state.rich_cursor_enabled
            && state.cursor_snapshot.shape.is_some()
            && state.cursor_snapshot.shape_sequence != state.sent_cursor_shape_sequence)
            || (state.pointer_pos_enabled
                && state.cursor_snapshot.position.is_some()
                && state.cursor_snapshot.position_sequence != state.sent_cursor_position_sequence));
    if updates.is_empty() && !cursor_update_pending {
        return Ok(());
    }

    let updates = bounded_updates(updates, requested);
    let frame = match changed_frame {
        Some(frame) => frame,
        None => store
            .latest()
            .map(|(_, frame)| frame)
            .ok_or_else(|| invalid_data("framebuffer is unavailable"))?,
    };
    send_update(stream, &frame, &updates, state, shutdown)?;
    subtract_damage(&mut state.pending_damage, requested);
    state.pending_update = None;
    // Apple-style push updates pace themselves from the finish of the
    // previous update, not from when the damage appeared.
    if let Some(armed) = &mut state.armed {
        armed.next_push = Instant::now() + armed.interval;
    }
    Ok(())
}

fn wait_for_frame(
    store: &FrameStore,
    last_sequence: u64,
    timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<Option<crate::framebuffer::FrameChanges>> {
    let deadline = Instant::now() + timeout;

    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(shutdown_error());
        }

        if let Some(changes) = store.changes_since(last_sequence) {
            return Ok(Some(changes));
        }

        let _ = store.wait_next(last_sequence, WAIT_SLICE);

        if Instant::now() >= deadline {
            return Ok(None);
        }
    }
}

/// Send a DesktopSize pseudo-rectangle announcing a new framebuffer size.
fn send_desktop_size(
    socket: &mut impl Write,
    size: (u16, u16),
    shutdown: &AtomicBool,
) -> io::Result<()> {
    // One message, framed in one write: the header and the rectangle that
    // follows it travel in the same record.
    let mut message = [0u8; 16];
    message[2..4].copy_from_slice(&1u16.to_be_bytes());
    message[8..10].copy_from_slice(&size.0.to_be_bytes());
    message[10..12].copy_from_slice(&size.1.to_be_bytes());
    message[12..16].copy_from_slice(&ENCODING_DESKTOP_SIZE.to_be_bytes());
    write_all_interruptible(socket, &message, shutdown)
}

/// The framebuffer the client sees: the frame's size rendered at the applied
/// `SetServerScaling` factor.
pub(super) fn scaled_size(frame: &Frame, scale: f64) -> io::Result<(u16, u16)> {
    let width = (f64::from(frame.width) * scale).round();
    let height = (f64::from(frame.height) * scale).round();
    let width = u16::try_from(width as u32)
        .map_err(|_| invalid_data("scaled framebuffer width exceeds RFB limits"))?;
    let height = u16::try_from(height as u32)
        .map_err(|_| invalid_data("scaled framebuffer height exceeds RFB limits"))?;
    if width == 0 || height == 0 {
        return Err(invalid_data("scaled framebuffer is empty"));
    }
    Ok((width, height))
}

/// A rectangle in the scaled framebuffer the client addresses. The edges are
/// rounded outward so neighbouring rectangles still overlap after scaling:
/// rounding each edge inward leaves unpainted hairlines between them.
fn scale_rect(rect: DamageRect, scale: f64) -> DamageRect {
    let x = (f64::from(rect.x) * scale).floor() as u32;
    let y = (f64::from(rect.y) * scale).floor() as u32;
    let right = (f64::from(rect.x.saturating_add(rect.width)) * scale).ceil() as u32;
    let bottom = (f64::from(rect.y.saturating_add(rect.height)) * scale).ceil() as u32;
    DamageRect {
        x,
        y,
        width: right.saturating_sub(x).max(1),
        height: bottom.saturating_sub(y).max(1),
    }
}

/// The resampling kernel's half-width in source samples: taps farther than
/// this from the sample point carry no weight.
fn kernel_support(filter: ScaleFilter) -> f64 {
    match filter {
        ScaleFilter::Bilinear => 1.0,
        ScaleFilter::Bicubic | ScaleFilter::Mitchell | ScaleFilter::BSpline => 2.0,
        ScaleFilter::Lanczos3 => 3.0,
    }
}

/// The interpolation weight `filter` gives a source sample `x` samples away
/// from the sample point.
fn kernel_weight(filter: ScaleFilter, x: f64) -> f64 {
    let x = x.abs();
    match filter {
        ScaleFilter::Bilinear => {
            if x < 1.0 {
                1.0 - x
            } else {
                0.0
            }
        }
        ScaleFilter::Bicubic => bc_spline(x, 0.0, 0.5),
        ScaleFilter::Mitchell => bc_spline(x, 1.0 / 3.0, 1.0 / 3.0),
        ScaleFilter::BSpline => bc_spline(x, 1.0, 0.0),
        ScaleFilter::Lanczos3 => lanczos3(x),
    }
}

/// The Mitchell–Netravali family of cubic splines at `x` samples: `b`
/// controls blur and `c` controls ringing. Catmull-Rom ("bicubic") is
/// (0, 1/2), Mitchell is (1/3, 1/3), and the uniform B-spline is (1, 0).
fn bc_spline(x: f64, b: f64, c: f64) -> f64 {
    if x >= 2.0 {
        return 0.0;
    }
    let x2 = x * x;
    let x3 = x2 * x;
    if x < 1.0 {
        ((12.0 - 9.0 * b - 6.0 * c) * x3 + (-18.0 + 12.0 * b + 6.0 * c) * x2 + (6.0 - 2.0 * b))
            / 6.0
    } else {
        ((-b - 6.0 * c) * x3
            + (6.0 * b + 30.0 * c) * x2
            + (-12.0 * b - 48.0 * c) * x
            + (8.0 * b + 24.0 * c))
            / 6.0
    }
}

/// The Lanczos-3 kernel: the interpolation weight at `x` samples.
fn lanczos3(x: f64) -> f64 {
    let x = x.abs();
    if x == 0.0 {
        return 1.0;
    }
    if x >= 3.0 {
        return 0.0;
    }
    let pix = std::f64::consts::PI * x;
    (pix.sin() / pix) * ((pix / 3.0).sin() / (pix / 3.0))
}

/// The rectangle rendered at the applied scale, with the cursor composited
/// into the source the way [`FrameView`] composes the unscaled frame. Each
/// scaled pixel is a separable resampling of the rectangle's own pixels with
/// the session's filter, which keeps the work proportional to the damage
/// rather than the desktop. The sampling is anchored to the rectangle's place
/// in the scaled framebuffer so a damage rectangle lands exactly where the
/// whole repaint painted it.
fn scaled_frame(
    view: &FrameView<'_>,
    rect: DamageRect,
    scale: f64,
    filter: ScaleFilter,
) -> io::Result<Frame> {
    let scaled = scale_rect(rect, scale);
    let pixels = resample_bgra(
        |x, y| view.pixel(x, y),
        rect.width,
        rect.height,
        scaled,
        (rect.x, rect.y),
        scale,
        filter,
    )?;
    Frame::new(scaled.width, scaled.height, pixels).map_err(|error| invalid_data(error.to_string()))
}

/// The source sample nearest to `centre`, inside the source extent.
fn nearest_sample(centre: f64, extent: u32) -> u32 {
    ((centre + 0.5).floor().max(0.0) as u32).min(extent - 1)
}

/// Separable kernel resampling of a BGRA source rectangle into `scaled`'s
/// pixels. The output pixel `(x, y)` samples the source at
/// `((scaled.x + x + 0.5)/scale - 0.5 - origin.0, (scaled.y + y + 0.5)/scale -
/// 0.5 - origin.1)`, so the result is anchored to the rectangle's place in the
/// scaled framebuffer. Taps stay inside the source rectangle; at its edges the
/// weights are renormalized so brightness is preserved.
fn resample_bgra(
    pixel: impl Fn(u32, u32) -> io::Result<[u8; 4]>,
    source_width: u32,
    source_height: u32,
    scaled: DamageRect,
    origin: (u32, u32),
    scale: f64,
    filter: ScaleFilter,
) -> io::Result<Vec<u8>> {
    let width = scaled.width as usize;
    let height = scaled.height as usize;
    if width == 0 || height == 0 || source_width == 0 || source_height == 0 {
        return Err(invalid_data("scaled rectangle is empty"));
    }
    let support = kernel_support(filter);
    // The source samples carrying weight around `centre`. Clamped to the
    // source rectangle, so the window shrinks at its edges.
    let taps = |centre: f64, extent: u32| -> (u32, u32) {
        let first = ((centre - support).ceil().max(0.0) as u32).min(extent - 1);
        let last = ((centre + support).floor() as u32 + 1).clamp(first + 1, extent);
        (first, last)
    };

    // Horizontal pass over the source rows.
    let mut horizontal = vec![0f32; source_height as usize * width * 4];
    for y in 0..source_height {
        for x in 0..width {
            let centre = (f64::from(scaled.x + x as u32) + 0.5) / f64::from(scale)
                - 0.5
                - f64::from(origin.0);
            let (first, last) = taps(centre, source_width);
            let mut sums = [0f32; 4];
            let mut weights = 0f32;
            for sample in first..last {
                let weight = kernel_weight(filter, f64::from(sample) - centre) as f32;
                let bgra = pixel(sample + origin.0, y + origin.1)?;
                for channel in 0..4 {
                    sums[channel] += f32::from(bgra[channel]) * weight;
                }
                weights += weight;
            }
            let at = (y as usize * width + x) * 4;
            if weights.abs() < 1e-6 {
                // A degenerate weight sum (possible with negative lobes):
                // fall back to the nearest source sample.
                let bgra = pixel(
                    nearest_sample(centre, source_width) + origin.0,
                    y + origin.1,
                )?;
                for channel in 0..4 {
                    horizontal[at + channel] = f32::from(bgra[channel]);
                }
            } else {
                for channel in 0..4 {
                    horizontal[at + channel] = sums[channel] / weights;
                }
            }
        }
    }

    // Vertical pass into the scaled rectangle.
    let mut pixels = vec![0u8; width * height * 4];
    for y in 0..height {
        let centre =
            (f64::from(scaled.y + y as u32) + 0.5) / f64::from(scale) - 0.5 - f64::from(origin.1);
        let (first, last) = taps(centre, source_height);
        for x in 0..width {
            let mut sums = [0f32; 4];
            let mut weights = 0f32;
            for sample in first..last {
                let weight = kernel_weight(filter, f64::from(sample) - centre) as f32;
                let at = (sample as usize * width + x) * 4;
                for channel in 0..4 {
                    sums[channel] += horizontal[at + channel] * weight;
                }
                weights += weight;
            }
            let at = (y * width + x) * 4;
            for channel in 0..4 {
                pixels[at + channel] = if weights.abs() < 1e-6 {
                    let fallback = (nearest_sample(centre, source_height) as usize * width + x) * 4;
                    horizontal[fallback + channel].round().clamp(0.0, 255.0) as u8
                } else {
                    (sums[channel] / weights).round().clamp(0.0, 255.0) as u8
                };
            }
        }
    }
    Ok(pixels)
}

/// Announce a framebuffer resize to the client when the frame no longer
/// matches the size it was told about.
///
/// The resize invalidates the client's framebuffer, so its cached state is
/// dropped and the caller must not reuse damage accumulated for the old
/// size. Returns `true` when a resize was announced.
pub(super) fn sync_session_size(
    stream: &mut impl Write,
    state: &mut ClientUpdateState,
    frame: &Frame,
    shutdown: &AtomicBool,
) -> io::Result<bool> {
    // The client addresses the scaled framebuffer: that is the size it is
    // told about and the size its rectangles arrive in.
    let size = scaled_size(frame, state.scale)?;
    if size == state.session_size {
        return Ok(false);
    }
    if !state.desktop_size_enabled {
        return Err(invalid_data(format!(
            "desktop size changed to {}x{}, but the client does not support DesktopSize",
            size.0, size.1
        )));
    }
    send_desktop_size(stream, size, shutdown)?;
    state.session_size = size;
    state.client_pixels = None;
    state.pending_damage.clear();
    state.drawn_cursor = None;
    // The new framebuffer invalidates any queued request rectangle, and the
    // client's follow-up refresh must not be delayed: only the compositor can
    // cause a resize, so the rate limit resets with it.
    state.pending_update = None;
    state.full_refresh_allowed_at = None;
    // The resized canvas has no cursor on it: the shape and position are sent
    // again with the repaint the relabel earns.
    state.sent_cursor_shape_sequence = 0;
    state.sent_cursor_position_sequence = 0;
    Ok(true)
}

/// Split rectangles wider than [`MAX_TIGHT_WIDTH`] into vertical strips, as
/// the Tight encoding requires. Narrow rectangles are returned unchanged.
fn split_tight_rectangles(rectangles: &[DamageRect]) -> std::borrow::Cow<'_, [DamageRect]> {
    if rectangles.iter().all(|rect| rect.width <= MAX_TIGHT_WIDTH) {
        return std::borrow::Cow::Borrowed(rectangles);
    }
    let mut strips = Vec::with_capacity(rectangles.len());
    for rect in rectangles {
        let mut x = rect.x;
        let mut remaining = rect.width;
        while remaining > 0 {
            let width = remaining.min(MAX_TIGHT_WIDTH);
            strips.push(DamageRect {
                x,
                y: rect.y,
                width,
                height: rect.height,
            });
            x = x.saturating_add(width);
            remaining -= width;
        }
    }
    std::borrow::Cow::Owned(strips)
}

pub(super) fn send_update(
    socket: &mut impl Write,
    frame: &Frame,
    rectangles: &[DamageRect],
    state: &mut ClientUpdateState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    // One RFB message per Apple record: the update is assembled whole and
    // framed in one write, so a message can span records only as consecutive
    // full records, the way macOS sends its own large messages.
    let mut message = Vec::new();
    let stream = &mut message;
    let frame_width = frame.width as usize;
    let frame_height = frame.height as usize;
    if rectangles.len() > MAX_UPDATE_RECTS {
        return Err(invalid_data("too many rectangles in framebuffer update"));
    }
    // Tight rectangles cannot exceed MAX_TIGHT_WIDTH pixels in width, so wide
    // damage rectangles go out as several strips. The split changes only how
    // the same pixels are framed on the wire.
    let split_rectangles;
    let rectangles: &[DamageRect] = if state.encoding == Encoding::Tight {
        split_rectangles = split_tight_rectangles(rectangles);
        split_rectangles.as_ref()
    } else {
        rectangles
    };

    let send_cursor = state.cursor_enabled
        && state.rich_cursor_enabled
        && state.cursor_snapshot.shape.is_some()
        && state.cursor_snapshot.shape_sequence != state.sent_cursor_shape_sequence;
    let send_pointer_pos = state.cursor_enabled
        && state.pointer_pos_enabled
        && state.cursor_snapshot.position.is_some()
        && state.cursor_snapshot.position_sequence != state.sent_cursor_position_sequence;
    // Clients without cursor pseudo-encodings receive the cursor as part of
    // the image. CopyRect is disabled for them: the client's shadow would not
    // contain the overlaid pixels.
    let embed = embed_cursor(state);
    let view = FrameView::new(
        frame,
        if embed {
            state
                .cursor_snapshot
                .shape
                .as_deref()
                .zip(state.cursor_snapshot.position)
        } else {
            None
        },
    );
    let shadow_enabled = state.copy_rect_enabled && !embed;
    // SetServerScaling: the client addresses the frame rendered at the
    // applied factor. Each rectangle's own pixels are resampled as they are
    // encoded, while the CopyRect shadow and the copy-source search stay in
    // the framebuffer's own pixels.

    let rectangle_count =
        rectangles.len() + usize::from(send_cursor) + usize::from(send_pointer_pos);
    let rectangle_count = u16::try_from(rectangle_count)
        .map_err(|_| invalid_data("too many rectangles in framebuffer update"))?;

    let mut header = [0u8; 4];
    header[0] = 0; // FramebufferUpdate
    header[1] = 0; // padding
    header[2..4].copy_from_slice(&rectangle_count.to_be_bytes());
    write_all_interruptible(stream, &header, shutdown)?;

    for rect in rectangles {
        let right = rect
            .x
            .checked_add(rect.width)
            .ok_or_else(|| invalid_data("rectangle overflows"))?;
        let bottom = rect
            .y
            .checked_add(rect.height)
            .ok_or_else(|| invalid_data("rectangle overflows"))?;
        if rect.width == 0
            || rect.height == 0
            || right > frame.width
            || bottom > frame.height
            || right > frame_width as u32
            || bottom > frame_height as u32
        {
            return Err(invalid_data("rectangle is outside the framebuffer"));
        }

        let encode_rect = scale_rect(*rect, state.scale);
        // The encoder sees the rectangle's own scaled pixels and a rectangle
        // inside them; the message carries the rectangle where it belongs in
        // the scaled framebuffer.
        let encode_frame;
        let encode_view_holder;
        let encode_view: &FrameView<'_> = if state.scale == 1.0 {
            &view
        } else {
            encode_frame = scaled_frame(&view, *rect, state.scale, state.scale_filter)?;
            encode_view_holder = FrameView::new(&encode_frame, None);
            &encode_view_holder
        };
        let encode_local = if state.scale == 1.0 {
            *rect
        } else {
            DamageRect {
                x: 0,
                y: 0,
                width: encode_rect.width,
                height: encode_rect.height,
            }
        };
        let x = u16::try_from(encode_rect.x)
            .map_err(|_| invalid_data("rectangle x exceeds RFB limit"))?;
        let y = u16::try_from(encode_rect.y)
            .map_err(|_| invalid_data("rectangle y exceeds RFB limit"))?;
        let width = u16::try_from(encode_rect.width)
            .map_err(|_| invalid_data("rectangle width exceeds RFB limit"))?;
        let height = u16::try_from(encode_rect.height)
            .map_err(|_| invalid_data("rectangle height exceeds RFB limit"))?;

        let copy_source = if shadow_enabled {
            state
                .client_pixels
                .as_deref()
                .and_then(|shadow| find_copy_source(&view, shadow, *rect, state.pixel_format))
                .map(|(source_x, source_y)| {
                    let scaled_source = scale_rect(
                        DamageRect {
                            x: u32::from(source_x),
                            y: u32::from(source_y),
                            width: 1,
                            height: 1,
                        },
                        state.scale,
                    );
                    let x = u16::try_from(scaled_source.x)
                        .map_err(|_| invalid_data("copy source exceeds RFB limits"))?;
                    let y = u16::try_from(scaled_source.y)
                        .map_err(|_| invalid_data("copy source exceeds RFB limits"))?;
                    Ok::<_, io::Error>((x, y))
                })
                .transpose()?
        } else {
            None
        };
        let rectangle_encoding = if copy_source.is_some() {
            ENCODING_COPY_RECT
        } else {
            state.encoding.rfb_value()
        };
        let mut rectangle_header = [0u8; 12];
        rectangle_header[0..2].copy_from_slice(&x.to_be_bytes());
        rectangle_header[2..4].copy_from_slice(&y.to_be_bytes());
        rectangle_header[4..6].copy_from_slice(&width.to_be_bytes());
        rectangle_header[6..8].copy_from_slice(&height.to_be_bytes());
        rectangle_header[8..12].copy_from_slice(&rectangle_encoding.to_be_bytes());
        write_all_interruptible(stream, &rectangle_header, shutdown)?;

        if let Some((source_x, source_y)) = copy_source {
            write_all_interruptible(stream, &source_x.to_be_bytes(), shutdown)?;
            write_all_interruptible(stream, &source_y.to_be_bytes(), shutdown)?;
            if shadow_enabled {
                update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
            }
            continue;
        }

        if state.encoding == Encoding::Hextile {
            send_hextile_rectangle(
                stream,
                encode_view,
                encode_local,
                state.pixel_format,
                shutdown,
            )?;
            if shadow_enabled {
                update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
            }
            continue;
        }

        if state.encoding == Encoding::Zrle {
            send_zrle_rectangle(
                stream,
                encode_view,
                encode_local,
                state.pixel_format,
                &mut state.zrle_compressor,
                shutdown,
            )?;
            if shadow_enabled {
                update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
            }
            continue;
        }

        if state.encoding == Encoding::Zlib {
            send_zlib_rectangle(
                stream,
                encode_view,
                encode_local,
                state.pixel_format,
                &mut state.zlib_compressor,
                shutdown,
            )?;
            if shadow_enabled {
                update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
            }
            continue;
        }

        if state.encoding == Encoding::Tight {
            send_tight_rectangle(
                stream,
                encode_view,
                encode_local,
                state.pixel_format,
                &mut state.tight,
                shutdown,
            )?;
            if shadow_enabled {
                update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
            }
            continue;
        }

        send_raw_rectangle(
            stream,
            encode_view,
            encode_local,
            state.pixel_format,
            shutdown,
        )?;
        if shadow_enabled {
            update_client_shadow(&view, *rect, state.pixel_format, &mut state.client_pixels)?;
        }
    }

    if send_cursor {
        if let Some(shape) = state.cursor_snapshot.shape.as_deref() {
            let scaled_shape;
            let shape = if state.scale == 1.0 {
                shape
            } else {
                scaled_shape = scaled_cursor_shape(shape, state.scale, state.scale_filter)?;
                &scaled_shape
            };
            let position = state
                .cursor_snapshot
                .position
                .map(|(x, y)| {
                    let scaled = scale_rect(
                        DamageRect {
                            x: x.max(0) as u32,
                            y: y.max(0) as u32,
                            width: 1,
                            height: 1,
                        },
                        state.scale,
                    );
                    (scaled.x as i32, scaled.y as i32)
                })
                .unwrap_or((0, 0));
            crate::log_debug!(
                "rfb: Apple cursor shape {}x{} at ({}, {}), hotspot ({}, {})",
                shape.width,
                shape.height,
                position.0,
                position.1,
                shape.hotspot.0,
                shape.hotspot.1
            );
            send_rich_cursor(stream, shape, position, state.pixel_format, shutdown)?;
            state.sent_cursor_shape_sequence = state.cursor_snapshot.shape_sequence;
        }
    }
    if send_pointer_pos {
        if let Some(position) = state.cursor_snapshot.position {
            let scaled_position = scale_rect(
                DamageRect {
                    x: position.0.max(0) as u32,
                    y: position.1.max(0) as u32,
                    width: 1,
                    height: 1,
                },
                state.scale,
            );
            crate::log_debug!(
                "rfb: Apple cursor position ({}, {}) -> ({}, {})",
                position.0,
                position.1,
                scaled_position.x,
                scaled_position.y
            );
            let (encode_width, encode_height) = scaled_size(frame, state.scale)?;
            send_pointer_position(
                stream,
                (scaled_position.x as i32, scaled_position.y as i32),
                u32::from(encode_width),
                u32::from(encode_height),
                state.pointer_pos_encoding,
                shutdown,
            )?;
            state.sent_cursor_position_sequence = state.cursor_snapshot.position_sequence;
        }
    }

    write_all_interruptible(socket, &message, shutdown)
}

/// The cursor shape as the scaled framebuffer carries it, resampled with the
/// session's filter the way the framebuffer itself is.
fn scaled_cursor_shape(
    shape: &crate::cursor::CursorShape,
    scale: f64,
    filter: ScaleFilter,
) -> io::Result<crate::cursor::CursorShape> {
    let width = ((f64::from(shape.width) * scale).round() as u16).max(1);
    let height = ((f64::from(shape.height) * scale).round() as u16).max(1);
    let pixels = resample_bgra(
        |x, y| {
            let at = (y as usize * usize::from(shape.width) + x as usize) * 4;
            Ok([
                shape.pixels[at],
                shape.pixels[at + 1],
                shape.pixels[at + 2],
                shape.pixels[at + 3],
            ])
        },
        u32::from(shape.width),
        u32::from(shape.height),
        DamageRect {
            x: 0,
            y: 0,
            width: u32::from(width),
            height: u32::from(height),
        },
        (0, 0),
        scale,
        filter,
    )?;
    Ok(crate::cursor::CursorShape {
        width,
        height,
        hotspot: (
            ((f64::from(shape.hotspot.0) * scale).round() as u16).min(width - 1),
            ((f64::from(shape.hotspot.1) * scale).round() as u16).min(height - 1),
        ),
        pixels: std::sync::Arc::new(pixels),
    })
}

fn send_rich_cursor(
    stream: &mut impl Write,
    shape: &crate::cursor::CursorShape,
    position: (i32, i32),
    pixel_format: PixelFormat,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let expected_pixels = usize::from(shape.width)
        .checked_mul(usize::from(shape.height))
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| invalid_data("cursor dimensions overflow"))?;
    if shape.width == 0
        || shape.height == 0
        || shape.hotspot.0 >= shape.width
        || shape.hotspot.1 >= shape.height
        || expected_pixels > 4 * 1024 * 1024
        || shape.pixels.len() != expected_pixels
    {
        return Err(invalid_data("cursor shape is invalid or too large"));
    }
    // The pseudo-rectangle names the cursor image's top-left pixel: the
    // pointer position less the shape's hotspot. The pointer position itself
    // travels in the CursorPos rectangle.
    let mut header = [0u8; 12];
    header[0..2].copy_from_slice(
        &(position.0.saturating_sub(i32::from(shape.hotspot.0)).max(0) as u16).to_be_bytes(),
    );
    header[2..4].copy_from_slice(
        &(position.1.saturating_sub(i32::from(shape.hotspot.1)).max(0) as u16).to_be_bytes(),
    );
    header[4..6].copy_from_slice(&shape.width.to_be_bytes());
    header[6..8].copy_from_slice(&shape.height.to_be_bytes());
    header[8..12].copy_from_slice(&ENCODING_RICH_CURSOR.to_be_bytes());
    write_all_interruptible(stream, &header, shutdown)?;

    let bytes_per_pixel = pixel_format.bytes_per_pixel();
    for bgra in shape.pixels.chunks_exact(4) {
        let encoded = pixel_format.encode(bgra);
        write_all_interruptible(stream, &encoded[..bytes_per_pixel], shutdown)?;
    }

    let width = usize::from(shape.width);
    let height = usize::from(shape.height);
    let mask_stride = width.div_ceil(8);
    let mut mask = vec![0u8; mask_stride * height];
    for y in 0..height {
        for x in 0..width {
            let alpha = shape.pixels[(y * width + x) * 4 + 3];
            if alpha != 0 {
                mask[y * mask_stride + x / 8] |= 1 << (7 - x % 8);
            }
        }
    }
    write_all_interruptible(stream, &mask, shutdown)
}

fn send_pointer_position(
    stream: &mut impl Write,
    position: (i32, i32),
    framebuffer_width: u32,
    framebuffer_height: u32,
    encoding: i32,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    if framebuffer_width == 0 || framebuffer_height == 0 {
        return Err(invalid_data("framebuffer dimensions are invalid"));
    }
    let x = position.0.clamp(0, framebuffer_width as i32 - 1) as u16;
    let y = position.1.clamp(0, framebuffer_height as i32 - 1) as u16;
    let mut header = [0u8; 12];
    header[0..2].copy_from_slice(&x.to_be_bytes());
    header[2..4].copy_from_slice(&y.to_be_bytes());
    header[4..6].copy_from_slice(&0u16.to_be_bytes());
    header[6..8].copy_from_slice(&0u16.to_be_bytes());
    header[8..12].copy_from_slice(&encoding.to_be_bytes());
    write_all_interruptible(stream, &header, shutdown)
}

fn send_raw_rectangle(
    stream: &mut impl Write,
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let bytes_per_pixel = pixel_format.bytes_per_pixel();
    let row_capacity = usize::try_from(rectangle.width)
        .ok()
        .and_then(|width| width.checked_mul(bytes_per_pixel))
        .ok_or_else(|| invalid_data("raw rectangle size overflows"))?;
    for y in rectangle.y..rectangle.y + rectangle.height {
        // Layout-equivalent formats need no per-pixel encoding: the captured
        // bytes are already the client's bytes. The nominal depth does not
        // matter here, only the channel layout.
        if pixel_format.matches_bgra_layout() && !view.has_cursor() {
            let start = (y as usize)
                .checked_mul(view.frame.width as usize)
                .and_then(|row| row.checked_add(rectangle.x as usize))
                .and_then(|pixel| pixel.checked_mul(4))
                .ok_or_else(|| invalid_data("raw rectangle offset overflows"))?;
            let end = start
                .checked_add(row_capacity)
                .ok_or_else(|| invalid_data("raw rectangle offset overflows"))?;
            let row = view
                .frame
                .data
                .get(start..end)
                .ok_or_else(|| invalid_data("raw rectangle is outside the framebuffer"))?;
            write_all_interruptible(stream, row, shutdown)?;
            continue;
        }
        let mut row = Vec::with_capacity(row_capacity);
        for x in rectangle.x..rectangle.x + rectangle.width {
            let bgra = view.pixel(x, y)?;
            row.extend_from_slice(&pixel_format.encode(&bgra)[..bytes_per_pixel]);
        }
        write_all_interruptible(stream, &row, shutdown)?;
    }
    Ok(())
}

fn update_client_shadow(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    shadow: &mut Option<Vec<[u8; 4]>>,
) -> io::Result<()> {
    let frame = view.frame;
    let frame_width = frame.width as usize;
    let frame_height = frame.height as usize;
    if shadow.is_none()
        && rectangle.x == 0
        && rectangle.y == 0
        && rectangle.width == frame.width
        && rectangle.height == frame.height
    {
        let capacity = frame_width
            .checked_mul(frame_height)
            .ok_or_else(|| invalid_data("client framebuffer shadow size overflows"))?;
        if capacity > MAX_SHADOW_PIXELS {
            // Bounded per-client memory wins over CopyRect; without a shadow
            // the encoding is simply not used.
            return Ok(());
        }
        let mut initial = Vec::new();
        initial.try_reserve_exact(capacity).map_err(|error| {
            io::Error::other(format!(
                "could not allocate client framebuffer shadow: {error}"
            ))
        })?;
        for y in 0..frame.height {
            for x in 0..frame.width {
                initial.push(encoded_frame_pixel(
                    &FrameView::plain(frame),
                    x,
                    y,
                    pixel_format,
                )?);
            }
        }
        *shadow = Some(initial);
        return Ok(());
    }

    let Some(shadow) = shadow else {
        return Ok(());
    };
    for y in rectangle.y..rectangle.y + rectangle.height {
        for x in rectangle.x..rectangle.x + rectangle.width {
            let index = (y as usize)
                .checked_mul(frame_width)
                .and_then(|row| row.checked_add(x as usize))
                .ok_or_else(|| invalid_data("client framebuffer shadow offset overflows"))?;
            let slot = shadow
                .get_mut(index)
                .ok_or_else(|| invalid_data("client framebuffer shadow is incomplete"))?;
            *slot = encoded_frame_pixel(&FrameView::plain(frame), x, y, pixel_format)?;
        }
    }
    Ok(())
}

fn find_copy_source(
    view: &FrameView<'_>,
    shadow: &[[u8; 4]],
    rectangle: DamageRect,
    pixel_format: PixelFormat,
) -> Option<(u16, u16)> {
    let frame = view.frame;
    const SEARCH_RADIUS: i32 = 128;
    const MAX_CANDIDATES: usize = 65_536;
    const MAX_COMPARE_PIXELS: usize = 1_000_000;

    let frame_width = frame.width as usize;
    let frame_height = frame.height as usize;
    if shadow.len() != frame_width.checked_mul(frame_height)? {
        return None;
    }
    let area = usize::try_from(rectangle.width)
        .ok()?
        .checked_mul(rectangle.height as usize)?;
    if area == 0 || area > MAX_COMPARE_PIXELS {
        return None;
    }

    let last_x = frame.width.checked_sub(rectangle.width)?;
    let last_y = frame.height.checked_sub(rectangle.height)?;
    let destination_pixel =
        encoded_frame_pixel(view, rectangle.x, rectangle.y, pixel_format).ok()?;
    let mut tested = 0usize;
    let mut visited = 0usize;
    let mut comparison_budget = MAX_COMPARE_PIXELS;

    for radius in 1..=SEARCH_RADIUS {
        for offset_y in -radius..=radius {
            for offset_x in -radius..=radius {
                visited += 1;
                if visited > MAX_OFFSET_VISITS {
                    return None;
                }
                if offset_x.abs().max(offset_y.abs()) != radius {
                    continue;
                }
                let source_x = i64::from(rectangle.x) + i64::from(offset_x);
                let source_y = i64::from(rectangle.y) + i64::from(offset_y);
                if source_x < 0 || source_y < 0 {
                    continue;
                }
                let (source_x, source_y) = (source_x as u32, source_y as u32);
                if source_x > last_x
                    || source_y > last_y
                    || (source_x == rectangle.x && source_y == rectangle.y)
                {
                    continue;
                }
                let source_right = source_x + rectangle.width;
                let source_bottom = source_y + rectangle.height;
                let destination_right = rectangle.x + rectangle.width;
                let destination_bottom = rectangle.y + rectangle.height;
                if source_x < destination_right
                    && source_right > rectangle.x
                    && source_y < destination_bottom
                    && source_bottom > rectangle.y
                {
                    // Overlapping copies have client-dependent behavior; use
                    // the negotiated pixel encoding rather than risk a smear.
                    continue;
                }
                tested += 1;
                if tested > MAX_CANDIDATES {
                    return None;
                }
                let source_index = (source_y as usize)
                    .checked_mul(frame_width)?
                    .checked_add(source_x as usize)?;
                if shadow.get(source_index).copied()? != destination_pixel {
                    continue;
                }
                if area > comparison_budget {
                    return None;
                }
                comparison_budget -= area;

                let mut matches = true;
                'pixels: for row in 0..rectangle.height {
                    let target_y = rectangle.y + row;
                    let source_row = (source_y + row) as usize * frame_width + source_x as usize;
                    for column in 0..rectangle.width {
                        let target =
                            encoded_frame_pixel(view, rectangle.x + column, target_y, pixel_format)
                                .ok()?;
                        if shadow[source_row + column as usize] != target {
                            matches = false;
                            break 'pixels;
                        }
                    }
                }
                if matches {
                    return Some((u16::try_from(source_x).ok()?, u16::try_from(source_y).ok()?));
                }
            }
        }
    }
    None
}

/// Trailing bytes of a zlib stream at a sync-flush boundary: the empty
/// stored block ends with its inverted length fields.
const SYNC_FLUSH_MARKER: &[u8] = &[0x00, 0x00, 0xFF, 0xFF];

/// Drop trailing empty sync blocks beyond the first one. Each sync-flush
/// after the data is drained emits another empty block, and clients must see
/// exactly one flush boundary at the end of a rectangle's chunk.
fn trim_redundant_sync_markers(chunk: &mut Vec<u8>) {
    while chunk.ends_with(&[0x00, 0x00, 0x00, 0xFF, 0xFF])
        && chunk[..chunk.len() - 5].ends_with(SYNC_FLUSH_MARKER)
    {
        chunk.truncate(chunk.len() - 5);
    }
}

/// Worker count for splitting encoding work across threads: at most one
/// worker per `min_per_worker` work items so small pieces stay inline, and
/// at most one per physical core minus one — hyperthreading siblings do not
/// help the compute-bound encoder, and one core stays free for capture and
/// the client loop.
pub(super) fn encoding_workers(work_items: usize, min_per_worker: usize) -> usize {
    let by_cores = crate::physical_cpus().saturating_sub(1).max(1);
    let by_work = work_items / min_per_worker.max(1);
    by_cores.min(by_work.max(1))
}

/// Minimum pixel rows per worker when encoding a Zlib rectangle.
const MIN_PIXEL_ROWS_PER_WORKER: usize = 64;

fn encode_rectangle_pixels(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
) -> io::Result<Vec<u8>> {
    let bytes_per_pixel = pixel_format.bytes_per_pixel();
    let capacity = usize::try_from(rectangle.width)
        .ok()
        .and_then(|width| width.checked_mul(rectangle.height as usize))
        .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
        .ok_or_else(|| invalid_data("encoded rectangle size overflows"))?;
    let mut pixels = Vec::new();
    pixels.try_reserve_exact(capacity).map_err(|error| {
        io::Error::other(format!("could not allocate encoded rectangle: {error}"))
    })?;
    if pixel_format.matches_bgra_layout() && !view.has_cursor() {
        // Encoded pixels are the captured bytes unchanged, so whole rows can
        // be copied instead of encoded pixel by pixel.
        let row_bytes = usize::try_from(rectangle.width)
            .ok()
            .and_then(|width| width.checked_mul(bytes_per_pixel))
            .ok_or_else(|| invalid_data("encoded rectangle size overflows"))?;
        for y in rectangle.y..rectangle.y + rectangle.height {
            let start = (y as usize)
                .checked_mul(view.frame.width as usize)
                .and_then(|row| row.checked_add(rectangle.x as usize))
                .and_then(|pixel| pixel.checked_mul(4))
                .ok_or_else(|| invalid_data("encoded rectangle offset overflows"))?;
            let end = start
                .checked_add(row_bytes)
                .ok_or_else(|| invalid_data("encoded rectangle offset overflows"))?;
            let row = view
                .frame
                .data
                .get(start..end)
                .ok_or_else(|| invalid_data("encoded rectangle is outside the framebuffer"))?;
            pixels.extend_from_slice(row);
        }
        return Ok(pixels);
    }
    let y_begin = rectangle.y;
    let y_end = rectangle.y + rectangle.height;
    let workers = encoding_workers(rectangle.height as usize, MIN_PIXEL_ROWS_PER_WORKER);
    if workers <= 1 {
        pixels.extend_from_slice(&encode_pixel_rows(
            view,
            rectangle,
            pixel_format,
            bytes_per_pixel,
            y_begin,
            y_end,
        )?);
        return Ok(pixels);
    }
    pixels.extend_from_slice(&encode_pixel_rows_parallel(
        view,
        rectangle,
        pixel_format,
        bytes_per_pixel,
        y_begin,
        y_end,
        workers,
    )?);
    Ok(pixels)
}

/// Encode the pixel rows `[y_start, y_stop)` of `rectangle` into the wire
/// pixel format, splitting the rows across `workers` threads. The row blocks
/// are built independently and reassembled in order, so the result is
/// identical to the serial build.
fn encode_pixel_rows_parallel(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    bytes_per_pixel: usize,
    y_start: u32,
    y_stop: u32,
    workers: usize,
) -> io::Result<Vec<u8>> {
    let rows = y_stop - y_start;
    let chunk_rows = (rows as usize).div_ceil(workers);
    let mut ordered: Vec<Option<Vec<u8>>> = (0..workers).map(|_| None).collect();
    std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel();
        for (index, chunk_start) in (y_start..y_stop).step_by(chunk_rows).enumerate() {
            let chunk_stop = chunk_start.saturating_add(chunk_rows as u32).min(y_stop);
            let sender = sender.clone();
            scope.spawn(move || {
                let rows = encode_pixel_rows(
                    view,
                    rectangle,
                    pixel_format,
                    bytes_per_pixel,
                    chunk_start,
                    chunk_stop,
                );
                let _ = sender.send((index, rows));
            });
        }
        drop(sender);
        for (index, rows) in receiver {
            ordered[index] = Some(rows?);
        }
        Ok::<(), io::Error>(())
    })?;
    let mut pixels = Vec::new();
    for block in ordered.into_iter().flatten() {
        pixels.extend_from_slice(&block);
    }
    Ok(pixels)
}

/// Encode the pixel rows `[y_start, y_stop)` of `rectangle` into the wire
/// pixel format.
fn encode_pixel_rows(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    bytes_per_pixel: usize,
    y_start: u32,
    y_stop: u32,
) -> io::Result<Vec<u8>> {
    let mut rows = Vec::new();
    for y in y_start..y_stop {
        for x in rectangle.x..rectangle.x + rectangle.width {
            let bgra = view.pixel(x, y)?;
            rows.extend_from_slice(&pixel_format.encode(&bgra)[..bytes_per_pixel]);
        }
    }
    Ok(rows)
}

fn send_zlib_rectangle(
    stream: &mut impl Write,
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    compressor: &mut StreamCompressor,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let pixels = encode_rectangle_pixels(view, rectangle, pixel_format)?;
    let compressed = compressor.compress_sync(&pixels)?;
    let length = u32::try_from(compressed.len())
        .map_err(|_| invalid_data("compressed Zlib rectangle exceeds RFB limit"))?;
    write_all_interruptible(stream, &length.to_be_bytes(), shutdown)?;
    write_all_interruptible(stream, &compressed, shutdown)
}

/// A persistent zlib stream that compresses one RFB rectangle per call.
///
/// Each call's chunk must decode to exactly its own input: the RFB length
/// prefix bounds the bytes the client reads per rectangle, so compressed
/// bytes deferred to a later call leave the client's decode short of data
/// (TigerVNC then reports "EndOfStream" and drops the connection). The
/// compression backend (miniz_oxide) buffers input internally and does not
/// report when a flush has emitted everything — flate2's own writer works
/// around the same problem by guessing — so this type keeps a decompressor
/// that mirrors the client's and treats "the chunk decodes to its input" as
/// the completion signal.
pub(super) struct StreamCompressor {
    compressor: Compress,
    verifier: flate2::Decompress,
}

impl StreamCompressor {
    pub(super) fn new(compression: Compression) -> Self {
        Self {
            compressor: Compress::new(compression, true),
            verifier: flate2::Decompress::new(true),
        }
    }

    pub(super) fn compress_sync(&mut self, input: &[u8]) -> io::Result<Vec<u8>> {
        const MAX_STEPS: usize = 1_000_000;
        let mut compressed = Vec::new();
        let mut input_offset = 0;
        while input_offset < input.len() {
            // Feed without flushing: sync-flush calls interleave empty blocks
            // into the chunk, and clients decode one rectangle per chunk.
            let (consumed, produced) = compress_step(
                &mut self.compressor,
                &input[input_offset..],
                &mut compressed,
                8192,
                FlushCompress::None,
            )?;
            input_offset = input_offset
                .checked_add(consumed)
                .ok_or_else(|| invalid_data("zlib input offset overflows"))?;
            if consumed == 0 && produced == 0 {
                return Err(invalid_data("zlib compressor made no progress"));
            }
        }
        // End the chunk at exactly one sync-flush boundary: clients re-bind
        // their zlib stream at rectangle boundaries (TigerVNC's ZlibInStream
        // discards its unread state there), so a chunk that ends mid-block
        // shifts the following decode, and trailing empty blocks beyond the
        // boundary make that reader drop decoded data.
        for _ in 0..MAX_STEPS {
            let (_, produced) = compress_step(
                &mut self.compressor,
                &[],
                &mut compressed,
                8192,
                FlushCompress::Sync,
            )?;
            trim_redundant_sync_markers(&mut compressed);
            if compressed.ends_with(SYNC_FLUSH_MARKER) {
                let decoded = self.verify(&compressed)?;
                if decoded != input.len() {
                    return Err(invalid_data("zlib chunk decoded past its input"));
                }
                return Ok(compressed);
            }
            if produced == 0 {
                return Err(invalid_data("zlib compressor made no progress"));
            }
        }
        Err(invalid_data("zlib compression did not converge"))
    }

    /// Decompress `bytes` through the verifier and return how many output
    /// bytes they produced.
    ///
    /// Every fed byte must be consumed before returning: skipping an
    /// unconsumed byte would desynchronize the verifier from the stream and
    /// make it decode different data than the client will.
    fn verify(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let output_before = self.verifier.total_out();
        let mut scratch = vec![0u8; 8192];
        let mut offset = 0;
        while offset < bytes.len() {
            let input_before = self.verifier.total_in();
            let produced_before = self.verifier.total_out();
            self.verifier
                .decompress(&bytes[offset..], &mut scratch, FlushDecompress::Sync)
                .map_err(|error| io::Error::other(format!("zlib verify failed: {error}")))?;
            let consumed = usize::try_from(self.verifier.total_in() - input_before)
                .map_err(|_| invalid_data("zlib verifier input count overflowed"))?;
            let produced = self.verifier.total_out() - produced_before;
            offset = offset
                .checked_add(consumed)
                .ok_or_else(|| invalid_data("zlib verify offset overflows"))?;
            if consumed == 0 && produced == 0 {
                return Err(invalid_data("zlib verifier made no progress"));
            }
        }
        // Drain output the inflater already holds: a call may consume its
        // whole input while the last decoded bytes still wait inside the
        // inflater, and lagging counts here would make the caller believe
        // data is still pending when it is not.
        loop {
            let produced_before = self.verifier.total_out();
            self.verifier
                .decompress(&[], &mut scratch, FlushDecompress::Sync)
                .map_err(|error| io::Error::other(format!("zlib verify failed: {error}")))?;
            if self.verifier.total_out() == produced_before {
                break;
            }
        }
        Ok(usize::try_from(self.verifier.total_out() - output_before)
            .map_err(|_| invalid_data("zlib verifier output count overflowed"))?)
    }
}

/// One compression call; appends the produced bytes and returns how much
/// input was consumed and how much output was produced.
fn compress_step(
    compressor: &mut Compress,
    input: &[u8],
    compressed: &mut Vec<u8>,
    buffer_size: usize,
    flush: FlushCompress,
) -> io::Result<(usize, usize)> {
    let mut output = vec![0u8; buffer_size];
    let input_before = compressor.total_in();
    let output_before = compressor.total_out();
    compressor
        .compress(input, &mut output, flush)
        .map_err(|error| io::Error::other(format!("zlib compression failed: {error}")))?;
    let consumed = usize::try_from(compressor.total_in() - input_before)
        .map_err(|_| invalid_data("zlib compressor input count overflowed"))?;
    let produced = usize::try_from(compressor.total_out() - output_before)
        .map_err(|_| invalid_data("zlib compressor output count overflowed"))?;
    if produced > output.len() {
        return Err(invalid_data("zlib compressor exceeded its output buffer"));
    }
    compressed.try_reserve(produced).map_err(|error| {
        io::Error::other(format!("could not allocate compressed rectangle: {error}"))
    })?;
    compressed.extend_from_slice(&output[..produced]);
    Ok((consumed, produced))
}

pub(super) fn frame_pixel(frame: &Frame, x: u32, y: u32) -> io::Result<[u8; 4]> {
    let start = (y as usize)
        .checked_mul(frame.width as usize)
        .and_then(|pixel| pixel.checked_add(x as usize))
        .and_then(|pixel| pixel.checked_mul(4))
        .ok_or_else(|| invalid_data("frame pixel offset overflows"))?;
    let end = start
        .checked_add(4)
        .ok_or_else(|| invalid_data("frame pixel offset overflows"))?;
    let pixel = frame
        .data
        .get(start..end)
        .ok_or_else(|| invalid_data("frame pixel is outside the framebuffer"))?;
    Ok([pixel[0], pixel[1], pixel[2], pixel[3]])
}

/// A framebuffer view that blends an optional cursor image into the pixels at
/// encoding time, for clients without cursor pseudo-encodings.
pub(super) struct FrameView<'a> {
    frame: &'a Frame,
    /// Cursor image and the image coordinates of its top-left corner.
    cursor: Option<(&'a crate::cursor::CursorShape, i32, i32)>,
}

impl<'a> FrameView<'a> {
    /// View `frame`, drawing `cursor` at the pointer position when given.
    pub(super) fn new(
        frame: &'a Frame,
        cursor: Option<(&'a crate::cursor::CursorShape, (i32, i32))>,
    ) -> Self {
        let cursor = cursor.map(|(shape, position)| {
            (
                shape,
                position.0 - i32::from(shape.hotspot.0),
                position.1 - i32::from(shape.hotspot.1),
            )
        });
        Self { frame, cursor }
    }

    /// The frame without any cursor overlay.
    pub(super) fn plain(frame: &'a Frame) -> Self {
        Self {
            frame,
            cursor: None,
        }
    }

    pub(super) fn has_cursor(&self) -> bool {
        self.cursor.is_some()
    }

    /// One pixel, with the cursor blended over the frame when present.
    pub(super) fn pixel(&self, x: u32, y: u32) -> io::Result<[u8; 4]> {
        let mut pixel = frame_pixel(self.frame, x, y)?;
        if let Some((shape, left, top)) = self.cursor {
            let x = i32::try_from(x).unwrap_or(i32::MAX);
            let y = i32::try_from(y).unwrap_or(i32::MAX);
            if let Some(cursor_pixel) = cursor_pixel_at(shape, left, top, x, y) {
                pixel = blend_over(pixel, cursor_pixel);
            }
        }
        Ok(pixel)
    }
}

/// The cursor pixel covering an image coordinate, if any.
fn cursor_pixel_at(
    shape: &crate::cursor::CursorShape,
    left: i32,
    top: i32,
    x: i32,
    y: i32,
) -> Option<[u8; 4]> {
    let offset_x = x.checked_sub(left)?;
    let offset_y = y.checked_sub(top)?;
    if offset_x < 0
        || offset_y < 0
        || offset_x >= i32::from(shape.width)
        || offset_y >= i32::from(shape.height)
    {
        return None;
    }
    let index = (offset_y as usize * usize::from(shape.width) + offset_x as usize) * 4;
    let pixel = shape.pixels.get(index..index + 4)?;
    Some([pixel[0], pixel[1], pixel[2], pixel[3]])
}

/// Source-over alpha blend of a cursor pixel onto a frame pixel.
fn blend_over(destination: [u8; 4], source: [u8; 4]) -> [u8; 4] {
    let alpha = u32::from(source[3]);
    if alpha == 0 {
        return destination;
    }
    if alpha == 255 {
        return source;
    }
    let inverse = 255 - alpha;
    let blend = |source: u8, destination: u8| {
        ((u32::from(source) * alpha + u32::from(destination) * inverse + 127) / 255) as u8
    };
    [
        blend(source[0], destination[0]),
        blend(source[1], destination[1]),
        blend(source[2], destination[2]),
        ((alpha * 255 + u32::from(destination[3]) * inverse + 127) / 255) as u8,
    ]
}

/// The on-image rectangle covered by an embedded cursor, clipped to the frame.
fn cursor_rect(
    shape: &crate::cursor::CursorShape,
    position: (i32, i32),
    width: u16,
    height: u16,
) -> Option<DamageRect> {
    let left = position.0 - i32::from(shape.hotspot.0);
    let top = position.1 - i32::from(shape.hotspot.1);
    let right = left + i32::from(shape.width);
    let bottom = top + i32::from(shape.height);
    let left = left.clamp(0, i32::from(width));
    let top = top.clamp(0, i32::from(height));
    let right = right.clamp(left, i32::from(width));
    let bottom = bottom.clamp(top, i32::from(height));
    if left == right || top == bottom {
        return None;
    }
    Some(DamageRect {
        x: left as u32,
        y: top as u32,
        width: (right - left) as u32,
        height: (bottom - top) as u32,
    })
}

/// Clients without cursor pseudo-encodings get the cursor composited into
/// the image instead.
fn embed_cursor(state: &ClientUpdateState) -> bool {
    state.cursor_enabled && !state.rich_cursor_enabled && !state.pointer_pos_enabled
}

pub(super) fn encoded_frame_pixel(
    view: &FrameView<'_>,
    x: u32,
    y: u32,
    pixel_format: PixelFormat,
) -> io::Result<[u8; 4]> {
    Ok(pixel_format.encode(&view.pixel(x, y)?))
}

#[cfg(test)]
pub(crate) fn test_update_state(encoding: Encoding, copy_rect_enabled: bool) -> ClientUpdateState {
    ClientUpdateState {
        encoding,
        copy_rect_enabled,
        pixel_format: PixelFormat::DEFAULT,
        last_sequence: 0,
        pending_damage: Vec::new(),
        pending_update: None,
        full_refresh_allowed_at: None,
        repaint_owed: false,
        scale: 1.0,
        scale_filter: ScaleFilter::default(),
        zrle_compressor: StreamCompressor::new(Compression::default()),
        zlib_compressor: StreamCompressor::new(Compression::default()),
        tight: TightState::new(1),
        client_pixels: None,
        cursor_enabled: false,
        rich_cursor_enabled: false,
        pointer_pos_enabled: false,
        pointer_pos_encoding: ENCODING_POINTER_POS,
        cursor_snapshot: crate::cursor::CursorSnapshot::default(),
        sent_cursor_shape_sequence: 0,
        sent_cursor_position_sequence: 0,
        drawn_cursor: None,
        desktop_size_enabled: false,
        armed: None,
        media_streaming: false,
        session_size: (1, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, Status};
    use std::io::{Cursor, Read};
    use std::net::TcpListener;
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn rejects_zero_sized_rectangles() {
        assert!(crate::rfb::clamp_damage_rect(0, 0, 0, 1, (10, 10)).is_err());
        assert!(crate::rfb::clamp_damage_rect(11, 0, 1, 1, (10, 10)).is_err());
        let clamped = crate::rfb::clamp_damage_rect(0, 0, 11, 10, (10, 10)).unwrap();
        assert_eq!(
            clamped,
            crate::framebuffer::DamageRect {
                x: 0,
                y: 0,
                width: 10,
                height: 10
            }
        );
    }

    /// The filters are symmetric around the sample point, stay silent outside
    /// their support, keep the partition of unity (which is what preserves a
    /// constant color), and known weights at the sample point.
    #[test]
    fn resampling_kernels_are_symmetric_and_normalized() {
        let filters = [
            ScaleFilter::Bilinear,
            ScaleFilter::Bicubic,
            ScaleFilter::Mitchell,
            ScaleFilter::BSpline,
            ScaleFilter::Lanczos3,
        ];
        for filter in filters {
            for x in [0.25, 0.5, 1.25, 2.5] {
                assert_eq!(
                    kernel_weight(filter, x),
                    kernel_weight(filter, -x),
                    "{filter:?} symmetric at {x}"
                );
            }
            assert_eq!(
                kernel_weight(filter, kernel_support(filter)),
                0.0,
                "{filter:?} is silent outside its support"
            );
            // At the sample point the interpolating kernels (Bilinear,
            // Bicubic, Lanczos-3) take the sample as is; Mitchell and the
            // B-spline are approximating splines and average their
            // neighbours there.
            let at_zero = match filter {
                ScaleFilter::Bilinear | ScaleFilter::Bicubic | ScaleFilter::Lanczos3 => 1.0,
                ScaleFilter::Mitchell => 8.0 / 9.0,
                ScaleFilter::BSpline => 2.0 / 3.0,
            };
            assert!(
                (kernel_weight(filter, 0.0) - at_zero).abs() < 1e-9,
                "{filter:?} weight at the sample point"
            );
            // Weights at uniform source samples sum to one around any point,
            // which is what preserves constant colors.
            let tolerance = if filter == ScaleFilter::Lanczos3 {
                // Lanczos-3 is not a partition of unity; it is renormalized.
                0.05
            } else {
                1e-9
            };
            for centre in [0.0, 0.25, 0.5] {
                let sum: f64 = (-8i32..=8)
                    .map(|sample| kernel_weight(filter, f64::from(sample) - centre))
                    .sum();
                assert!(
                    (sum - 1.0).abs() < tolerance,
                    "{filter:?} sums to {sum} at centre {centre}"
                );
            }
        }
    }

    #[test]
    fn bilinear_resampling_interpolates_between_source_samples() {
        // Two source samples 0 and 255 scaled 2:1 average to 128.
        let source = [[0u8, 0, 0, 255], [255, 255, 255, 255]];
        let pixels = resample_bgra(
            |x, _y| Ok(source[x as usize]),
            2,
            1,
            DamageRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            (0, 0),
            0.5,
            ScaleFilter::Bilinear,
        )
        .unwrap();
        assert_eq!(pixels, vec![128, 128, 128, 255]);
    }

    #[test]
    fn every_filter_preserves_constant_colors_when_scaling() {
        let frame = Frame::new(8, 8, vec![77u8; 8 * 8 * 4]).unwrap();
        let view = FrameView::new(&frame, None);
        for filter in [
            ScaleFilter::Bilinear,
            ScaleFilter::Bicubic,
            ScaleFilter::Mitchell,
            ScaleFilter::BSpline,
            ScaleFilter::Lanczos3,
        ] {
            // A rectangle anchored inside the scaled framebuffer, so the
            // anchor offsets are exercised too. The rectangle's edges round
            // outward, so 6x6 at 0.5 anchored at (1, 1) covers 4x4.
            let scaled = scaled_frame(
                &view,
                DamageRect {
                    x: 1,
                    y: 1,
                    width: 6,
                    height: 6,
                },
                0.5,
                filter,
            )
            .unwrap();
            assert_eq!((scaled.width, scaled.height), (4, 4), "{filter:?}");
            assert!(
                scaled.data.iter().all(|byte| *byte == 77),
                "{filter:?} preserves a constant color"
            );
        }
    }

    #[test]
    fn scaled_cursor_shapes_keep_their_size_hotspot_and_colors() {
        let shape = crate::cursor::CursorShape {
            width: 4,
            height: 4,
            hotspot: (3, 3),
            pixels: std::sync::Arc::new(vec![200u8; 4 * 4 * 4]),
        };
        for filter in [
            ScaleFilter::Bilinear,
            ScaleFilter::Bicubic,
            ScaleFilter::Mitchell,
            ScaleFilter::BSpline,
            ScaleFilter::Lanczos3,
        ] {
            let scaled = scaled_cursor_shape(&shape, 0.5, filter).unwrap();
            assert_eq!((scaled.width, scaled.height), (2, 2), "{filter:?}");
            assert!(scaled.hotspot.0 < 2 && scaled.hotspot.1 < 2, "{filter:?}");
            assert!(
                scaled.pixels.iter().all(|byte| *byte == 200),
                "{filter:?} preserves the cursor colors"
            );
        }
    }

    #[test]
    fn frame_wait_observes_shutdown() {
        let store = FrameStore::new();
        let shutdown = AtomicBool::new(true);
        let error = wait_for_frame(&store, 0, Duration::from_secs(1), &shutdown).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    /// Every `compress_sync` call must yield a chunk that decompresses to
    /// exactly its own input and must leave nothing buffered inside the
    /// compressor. The RFB length prefix is the chunk's size and the client
    /// decodes one rectangle per chunk, so output deferred to a later call
    /// leaves the client's decode short of bytes (TigerVNC then reports
    /// "EndOfStream" and drops the connection).
    #[test]
    fn compress_sync_chunks_decompress_to_their_own_input() {
        let mut compressor = StreamCompressor::new(Compression::default());
        let mut decompressor = flate2::Decompress::new(true);
        let mut decoded = Vec::new();
        let mut seed = 0x2468_ACE1u32;
        let mut next_byte = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        };
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for size in [
            1usize, 2, 63, 4095, 8191, 8192, 8193, 16_383, 16_384, 65_536, 110_461, 180_000,
        ] {
            cases.push((
                format!("random-{size}"),
                (0..size).map(|_| next_byte()).collect(),
            ));
            cases.push((
                format!("runs-{size}"),
                (0..size).map(|i| (i / 512 % 256) as u8).collect(),
            ));
            cases.push((
                format!("mixed-{size}"),
                (0..size)
                    .map(|i| if i % 3 == 0 { next_byte() } else { 0x55 })
                    .collect(),
            ));
        }
        for round in 0..200u32 {
            let size = 1 + (round as usize * 7_919 % 200_000);
            cases.push((
                format!("mixed-{size}"),
                (0..size)
                    .map(|i| if i % 3 == 0 { next_byte() } else { 0x55 })
                    .collect(),
            ));
        }
        for (label, input) in cases {
            let compressed = compressor.compress_sync(&input).unwrap();
            let before = decoded.len();
            decoded.reserve(input.len() + 64);
            decompressor
                .decompress_vec(&compressed, &mut decoded, flate2::FlushDecompress::Sync)
                .unwrap();
            assert_eq!(
                decoded.len() - before,
                input.len(),
                "{label}: chunk did not decompress to its own input"
            );
            assert!(
                compressed.ends_with(&[0x00, 0x00, 0xFF, 0xFF]),
                "{label}: chunk does not end at a sync-flush boundary"
            );
            assert!(
                !compressed[..compressed.len() - 5].ends_with(&[0x00, 0x00, 0xFF, 0xFF]),
                "{label}: chunk has redundant trailing sync blocks"
            );
        }
    }

    /// The parallel row build must produce byte-identical output to the
    /// serial one, in the same order, or the wire stream would change.
    #[test]
    fn parallel_and_serial_pixel_rows_match() {
        let width = 640u32;
        let height = 400u32;
        let mut data = vec![0u8; (width * height * 4) as usize];
        let mut seed = 0x5EEDu32;
        for y in 0..height {
            for x in 0..width {
                let i = ((y * width + x) * 4) as usize;
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                data[i] = (seed >> 24) as u8;
                data[i + 1] = (seed >> 16) as u8;
                data[i + 2] = (seed >> 8) as u8;
                data[i + 3] = 0xFF;
            }
        }
        let frame = Frame::new(width, height, data).unwrap();
        let view = FrameView::plain(&frame);
        // A 16-bit format forces the per-pixel path that the row split
        // applies to (the BGRA layout fast path is a plain copy).
        let pf = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        let rect = DamageRect {
            x: 0,
            y: 0,
            width,
            height,
        };
        let serial = encode_pixel_rows(&view, rect, pf, 2, 0, height).unwrap();
        let parallel = encode_pixel_rows_parallel(&view, rect, pf, 2, 0, height, 4).unwrap();
        assert_eq!(serial, parallel);
    }

    /// Feeds scripted request bytes to the handlers and records their output.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Duplex {
        fn new(request: Vec<u8>) -> Self {
            Self {
                input: Cursor::new(request),
                output: Vec::new(),
            }
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A non-incremental framebuffer update request for one rectangle.
    fn full_request(x: u16, y: u16, width: u16, height: u16) -> Vec<u8> {
        let mut request = vec![0u8];
        for value in [x, y, width, height] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        request
    }

    #[test]
    fn full_refresh_requests_are_rate_limited() {
        let store = FrameStore::new();
        store.publish(Arc::new(Frame::new(1, 1, vec![0, 0, 0, 255]).unwrap()));
        let shutdown = AtomicBool::new(false);
        let mut state = test_update_state(Encoding::Raw, false);

        // The first full refresh of a session is served immediately.
        let mut stream = Duplex::new(full_request(0, 0, 1, 1));
        handle_update_request(&mut stream, &store, &mut state, &shutdown).unwrap();
        assert!(
            !stream.output.is_empty(),
            "the first full refresh must be served"
        );
        assert!(state.full_refresh_allowed_at.is_some());

        // One right away must not force another full-frame encode; it is
        // queued instead.
        let mut stream = Duplex::new(full_request(0, 0, 1, 1));
        handle_update_request(&mut stream, &store, &mut state, &shutdown).unwrap();
        assert!(
            stream.output.is_empty(),
            "the repeated full refresh must wait for the rate limit"
        );
        let pending = state.pending_update.expect("the request must stay queued");
        assert!(pending.full, "the queued request must be a full refresh");

        // The queued refresh is served once the interval allows it.
        state.full_refresh_allowed_at = Some(Instant::now());
        let mut stream = Duplex::new(Vec::new());
        service_pending_update(&mut stream, &store, &mut state, &shutdown).unwrap();
        assert!(
            !stream.output.is_empty(),
            "the queued full refresh must be served"
        );
        assert!(state.pending_update.is_none());
    }

    #[test]
    fn full_refresh_after_a_desktop_resize_is_not_delayed() {
        let store = FrameStore::new();
        store.publish(Arc::new(Frame::new(1, 1, vec![0, 0, 0, 255]).unwrap()));
        let shutdown = AtomicBool::new(false);
        let mut state = test_update_state(Encoding::Raw, false);
        state.desktop_size_enabled = true;
        state.full_refresh_allowed_at = Some(Instant::now() + Duration::from_secs(60));

        // The compositor resizes the desktop while a standing incremental
        // request is outstanding: the size announcement answers it and resets
        // the rate limit.
        store.publish(Arc::new(Frame::new(2, 2, vec![0; 16]).unwrap()));
        let mut incremental = vec![1u8];
        for value in [0u16, 0, 1, 1] {
            incremental.extend_from_slice(&value.to_be_bytes());
        }
        let mut stream = Duplex::new(incremental);
        handle_update_request(&mut stream, &store, &mut state, &shutdown).unwrap();
        assert_eq!(state.session_size, (2, 2));
        assert!(
            state.full_refresh_allowed_at.is_none(),
            "a desktop resize must reset the rate limit"
        );

        // The client's follow-up refresh for the new size is served at once.
        let mut stream = Duplex::new(full_request(0, 0, 2, 2));
        handle_update_request(&mut stream, &store, &mut state, &shutdown).unwrap();
        assert!(
            !stream.output.is_empty(),
            "the refresh after a desktop resize must not be delayed"
        );
    }

    #[test]
    fn honors_client_encoding_preference_with_raw_fallback() {
        let hextile = ENCODING_HEXTILE.to_be_bytes();
        let raw = ENCODING_RAW.to_be_bytes();
        let mut offered = Vec::new();
        offered.extend_from_slice(&hextile);
        offered.extend_from_slice(&raw);
        assert_eq!(
            select_encodings(&offered).unwrap().preferred,
            Encoding::Hextile
        );

        offered.clear();
        offered.extend_from_slice(&ENCODING_ZRLE.to_be_bytes());
        offered.extend_from_slice(&hextile);
        assert_eq!(
            select_encodings(&offered).unwrap().preferred,
            Encoding::Zrle
        );

        offered.clear();
        offered.extend_from_slice(&raw);
        offered.extend_from_slice(&hextile);
        assert_eq!(select_encodings(&offered).unwrap().preferred, Encoding::Raw);

        offered.clear();
        offered.extend_from_slice(&ENCODING_ZLIB.to_be_bytes());
        offered.extend_from_slice(&ENCODING_ZRLE.to_be_bytes());
        offered.extend_from_slice(&ENCODING_COPY_RECT.to_be_bytes());
        offered.extend_from_slice(&raw);
        assert_eq!(
            select_encodings(&offered).unwrap(),
            EncodingPreferences {
                preferred: Encoding::Zlib,
                copy_rect: true,
                rich_cursor: false,
                pointer_pos: None,
                desktop_size: false,
                jpeg_quality: None,
                compression_level: None,
            }
        );
        let raw_only = [RfbEncoding::Raw];
        assert_eq!(
            select_encodings_with_allowlist(&offered, Some(&raw_only)).unwrap(),
            EncodingPreferences {
                preferred: Encoding::Raw,
                copy_rect: false,
                rich_cursor: false,
                pointer_pos: None,
                desktop_size: false,
                jpeg_quality: None,
                compression_level: None,
            }
        );
        assert!(select_encodings(&42i32.to_be_bytes()).is_err());
    }

    #[test]
    fn negotiates_tight_and_reads_compression_hints() {
        // Tight first in preference order, with quality and level hints.
        let mut offered = ENCODING_TIGHT.to_be_bytes().to_vec();
        offered.extend_from_slice(&ENCODING_ZRLE.to_be_bytes());
        offered.extend_from_slice(&(-23i32).to_be_bytes()); // JPEG quality 9
        offered.extend_from_slice(&(-256i32).to_be_bytes()); // level 0
        let preferences = select_encodings(&offered).unwrap();
        assert_eq!(preferences.preferred, Encoding::Tight);
        assert_eq!(preferences.jpeg_quality, Some(9));
        assert_eq!(preferences.compression_level, Some(0));

        // Boundaries of the hint ranges are accepted, neighbours ignored.
        let mut offered = ENCODING_TIGHT.to_be_bytes().to_vec();
        offered.extend_from_slice(&(-32i32).to_be_bytes()); // quality 0
        offered.extend_from_slice(&(-247i32).to_be_bytes()); // level 9
        offered.extend_from_slice(&(-22i32).to_be_bytes()); // outside
        offered.extend_from_slice(&(-33i32).to_be_bytes()); // outside
        offered.extend_from_slice(&(-246i32).to_be_bytes()); // outside
        offered.extend_from_slice(&(-257i32).to_be_bytes()); // outside
        let preferences = select_encodings(&offered).unwrap();
        assert_eq!(preferences.jpeg_quality, Some(0));
        assert_eq!(preferences.compression_level, Some(9));

        // The allowlist can exclude Tight entirely.
        let offered = ENCODING_TIGHT.to_be_bytes();
        let raw_only = [RfbEncoding::Raw];
        assert_eq!(
            select_encodings_with_allowlist(&offered, Some(&raw_only))
                .unwrap()
                .preferred,
            Encoding::Raw
        );
    }

    #[test]
    fn negotiates_cursor_pseudo_encodings_separately_from_frame_encoding() {
        let mut offered = ENCODING_RAW.to_be_bytes().to_vec();
        offered.extend_from_slice(&ENCODING_RICH_CURSOR.to_be_bytes());
        offered.extend_from_slice(&ENCODING_POINTER_POS.to_be_bytes());
        let selected = select_encodings(&offered).unwrap();
        assert_eq!(selected.preferred, Encoding::Raw);
        assert!(selected.rich_cursor);
        assert!(selected.pointer_pos.is_some());
    }

    #[test]
    fn sends_rich_cursor_shape_and_pointer_position_pseudo_rectangles() {
        let frame = Frame::new(2, 1, vec![0; 8]).unwrap();
        let shape = crate::cursor::CursorShape {
            width: 2,
            height: 1,
            hotspot: (1, 0),
            pixels: Arc::new(vec![1, 2, 3, 255, 4, 5, 6, 0]),
        };
        let mut state = test_update_state(Encoding::Raw, false);
        state.cursor_enabled = true;
        state.rich_cursor_enabled = true;
        state.pointer_pos_enabled = true;
        state.cursor_snapshot = crate::cursor::CursorSnapshot {
            position: Some((1, 0)),
            position_sequence: 1,
            shape: Some(Arc::new(shape)),
            shape_sequence: 1,
        };
        let mut output = std::io::Cursor::new(Vec::new());

        send_update(
            &mut output,
            &frame,
            &[],
            &mut state,
            &AtomicBool::new(false),
        )
        .unwrap();

        let output = output.into_inner();
        assert_eq!(&output[..4], &[0, 0, 0, 2]);
        let cursor_rect = &output[4..16];
        assert_eq!(
            &cursor_rect[..8],
            &[0, 0, 0, 0, 0, 2, 0, 1],
            "the rect names the cursor image's top-left pixel"
        );
        assert_eq!(
            i32::from_be_bytes(cursor_rect[8..12].try_into().unwrap()),
            ENCODING_RICH_CURSOR
        );
        assert_eq!(&output[16..24], &[1, 2, 3, 255, 4, 5, 6, 0]);
        assert_eq!(output[24], 0x80);
        let pointer_rect = &output[25..37];
        assert_eq!(&pointer_rect[..8], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            i32::from_be_bytes(pointer_rect[8..12].try_into().unwrap()),
            ENCODING_POINTER_POS
        );
    }

    #[test]
    fn compress_sync_chunk_decodes_to_its_input() {
        let input: Vec<u8> = (0..65_536)
            .map(|index| ((index * 73 + index / 13) & 0xff) as u8)
            .collect();
        let mut compressor = StreamCompressor::new(Compression::default());
        let compressed = compressor.compress_sync(&input).unwrap();

        let mut decompressor = flate2::Decompress::new(true);
        let mut decoded = vec![0; input.len()];
        let status = decompressor
            .decompress(&compressed, &mut decoded, flate2::FlushDecompress::Sync)
            .unwrap();
        assert_eq!(status, Status::Ok);
        assert_eq!(decompressor.total_out() as usize, input.len());
        assert_eq!(decoded, input);
    }

    #[test]
    fn zlib_encodes_raw_pixels_in_one_persistent_stream() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let frame = Frame::new(2, 1, vec![1, 2, 3, 255, 4, 5, 6, 255]).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut compressor = StreamCompressor::new(Compression::default());
            let rectangle = DamageRect {
                x: 0,
                y: 0,
                width: 2,
                height: 1,
            };
            for _ in 0..2 {
                send_zlib_rectangle(
                    &mut stream,
                    &FrameView::plain(&frame),
                    rectangle,
                    PixelFormat::DEFAULT,
                    &mut compressor,
                    &AtomicBool::new(false),
                )
                .unwrap();
            }
        });

        let mut client = TcpStream::connect(address).unwrap();
        let mut decompressor = flate2::Decompress::new(true);
        for _ in 0..2 {
            let mut length = [0; 4];
            client.read_exact(&mut length).unwrap();
            let mut compressed = vec![0; u32::from_be_bytes(length) as usize];
            client.read_exact(&mut compressed).unwrap();
            let mut decoded = [0; 8];
            let before = decompressor.total_out();
            decompressor
                .decompress(&compressed, &mut decoded, flate2::FlushDecompress::Sync)
                .unwrap();
            let written = (decompressor.total_out() - before) as usize;
            assert_eq!(&decoded[..written], &[1, 2, 3, 255, 4, 5, 6, 255]);
        }
        server.join().unwrap();
    }

    #[test]
    fn bgra_layout_fast_paths_copy_captured_bytes() {
        let frame = Frame::new(
            2,
            2,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        )
        .unwrap();
        // macOS Screen Sharing negotiates this layout with depth 32; the
        // fast paths must apply to it and copy the captured bytes.
        let mut depth_32 = PixelFormat::DEFAULT;
        depth_32.depth = 32;
        let rectangle = DamageRect {
            x: 1,
            y: 0,
            width: 1,
            height: 2,
        };

        // The Zlib/ZRLE pixel path copies rows for layout-equivalent formats.
        let pixels =
            encode_rectangle_pixels(&FrameView::plain(&frame), rectangle, depth_32).unwrap();
        assert_eq!(pixels, vec![5, 6, 7, 8, 13, 14, 15, 16]);

        // The Raw socket path does the same.
        let mut sink = Cursor::new(Vec::new());
        send_raw_rectangle(
            &mut sink,
            &FrameView::plain(&frame),
            rectangle,
            depth_32,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(sink.into_inner(), vec![5, 6, 7, 8, 13, 14, 15, 16]);
    }

    #[test]
    fn sends_copyrect_only_from_known_client_pixels() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let old_frame = Frame::new(
            4,
            1,
            vec![1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255],
        )
        .unwrap();
        let new_frame = Frame::new(
            4,
            1,
            vec![1, 2, 3, 255, 1, 2, 3, 255, 7, 8, 9, 255, 10, 11, 12, 255],
        )
        .unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut state = test_update_state(Encoding::Raw, true);
            send_update(
                &mut stream,
                &old_frame,
                &[DamageRect {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 1,
                }],
                &mut state,
                &AtomicBool::new(false),
            )
            .unwrap();
            send_update(
                &mut stream,
                &new_frame,
                &[DamageRect {
                    x: 1,
                    y: 0,
                    width: 1,
                    height: 1,
                }],
                &mut state,
                &AtomicBool::new(false),
            )
            .unwrap();
        });

        let mut client = TcpStream::connect(address).unwrap();
        let mut initial = [0; 32];
        client.read_exact(&mut initial).unwrap();
        assert_eq!(
            i32::from_be_bytes(initial[12..16].try_into().unwrap()),
            ENCODING_RAW
        );
        let mut update = [0; 20];
        client.read_exact(&mut update).unwrap();
        assert_eq!(
            i32::from_be_bytes(update[12..16].try_into().unwrap()),
            ENCODING_COPY_RECT
        );
        assert_eq!(&update[16..], &[0, 0, 0, 0]);
        server.join().unwrap();
    }

    #[test]
    fn cursor_blend_uses_alpha_and_the_cursor_origin() {
        let frame = Frame::new(2, 1, vec![10, 20, 30, 255, 10, 20, 30, 255]).unwrap();
        let opaque = crate::cursor::CursorShape {
            width: 1,
            height: 1,
            hotspot: (0, 0),
            pixels: Arc::new(vec![1, 2, 3, 255]),
        };
        // The image origin is the pointer position minus the hotspot.
        let view = FrameView::new(&frame, Some((&opaque, (1, 0))));
        assert_eq!(view.pixel(0, 0).unwrap(), [10, 20, 30, 255]);
        assert_eq!(view.pixel(1, 0).unwrap(), [1, 2, 3, 255]);

        let transparent = crate::cursor::CursorShape {
            pixels: Arc::new(vec![1, 2, 3, 0]),
            ..opaque.clone()
        };
        let view = FrameView::new(&frame, Some((&transparent, (0, 0))));
        assert_eq!(view.pixel(0, 0).unwrap(), [10, 20, 30, 255]);
    }

    #[test]
    fn cursor_rect_clips_to_the_frame() {
        let shape = crate::cursor::CursorShape {
            width: 2,
            height: 2,
            hotspot: (1, 1),
            pixels: Arc::new(vec![0; 16]),
        };
        assert_eq!(
            cursor_rect(&shape, (1, 1), 4, 4),
            Some(DamageRect {
                x: 0,
                y: 0,
                width: 2,
                height: 2
            })
        );
        // A cursor sticking out past the top-left corner covers one pixel.
        assert_eq!(
            cursor_rect(&shape, (0, 0), 4, 4),
            Some(DamageRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1
            })
        );
        assert_eq!(cursor_rect(&shape, (-10, -10), 4, 4), None);
    }

    #[test]
    fn desktop_size_announcement_invalidates_client_state() {
        let mut state = test_update_state(Encoding::Raw, false);
        state.desktop_size_enabled = true;
        state.session_size = (2, 2);
        state.pending_damage = vec![DamageRect {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        }];
        state.drawn_cursor = Some((
            DamageRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            3,
        ));
        state.client_pixels = Some(vec![[0; 4]; 4]);

        let frame = Frame::new(3, 3, vec![7; 36]).unwrap();
        let mut out = Cursor::new(Vec::new());
        assert!(sync_session_size(&mut out, &mut state, &frame, &AtomicBool::new(false)).unwrap());
        assert_eq!(state.session_size, (3, 3));
        assert!(state.client_pixels.is_none());
        assert!(state.pending_damage.is_empty());
        assert!(state.drawn_cursor.is_none());
        // A DesktopSize update: header (4) and one rectangle (12), no data.
        let bytes = out.into_inner();
        assert_eq!(bytes.len(), 4 + 12);
        assert_eq!(&bytes[4..6], &[0, 0]);
        assert_eq!(&bytes[8..10], &[0, 3]);
        assert_eq!(&bytes[10..12], &[0, 3]);
        assert_eq!(i32::from_be_bytes(bytes[12..16].try_into().unwrap()), -223);

        // The same size announces nothing.
        let mut out = Cursor::new(Vec::new());
        assert!(!sync_session_size(&mut out, &mut state, &frame, &AtomicBool::new(false)).unwrap());
        assert!(out.into_inner().is_empty());

        // Clients without the pseudo-encoding are disconnected instead.
        let mut plain = test_update_state(Encoding::Raw, false);
        plain.session_size = (2, 2);
        assert!(
            sync_session_size(
                &mut Cursor::new(Vec::new()),
                &mut plain,
                &frame,
                &AtomicBool::new(false)
            )
            .is_err()
        );
    }

    #[test]
    fn desktop_size_support_is_detected_from_the_encoding_list() {
        let mut offered = ENCODING_RAW.to_be_bytes().to_vec();
        offered.extend_from_slice(&ENCODING_DESKTOP_SIZE.to_be_bytes());
        assert!(select_encodings(&offered).unwrap().desktop_size);
        assert!(
            !select_encodings(&ENCODING_RAW.to_be_bytes())
                .unwrap()
                .desktop_size
        );
    }

    #[test]
    fn embedded_cursor_is_blended_into_raw_updates() {
        let frame = Frame::new(2, 2, [9u8, 9, 9, 255].repeat(4)).unwrap();
        let shape = crate::cursor::CursorShape {
            width: 1,
            height: 1,
            hotspot: (0, 0),
            pixels: Arc::new(vec![1, 2, 3, 255]),
        };
        let mut state = test_update_state(Encoding::Raw, false);
        state.cursor_enabled = true;
        state.cursor_snapshot = crate::cursor::CursorSnapshot {
            position: Some((1, 0)),
            position_sequence: 1,
            shape: Some(Arc::new(shape)),
            shape_sequence: 1,
        };
        let mut out = Cursor::new(Vec::new());
        send_update(
            &mut out,
            &frame,
            &[DamageRect {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
            }],
            &mut state,
            &AtomicBool::new(false),
        )
        .unwrap();

        let bytes = out.into_inner();
        // FramebufferUpdate header (4), rectangle header (12), four pixels.
        assert_eq!(bytes.len(), 4 + 12 + 16);
        assert_eq!(&bytes[4 + 12..4 + 12 + 4], &[9, 9, 9, 255]);
        assert_eq!(&bytes[4 + 12 + 4..4 + 12 + 8], &[1, 2, 3, 255]);
    }
}
