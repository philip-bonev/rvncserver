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

//! Experimental Apple RFB client for protocol study.
//!
//! The mode connects to a macOS screen sharing server with Apple DH
//! authentication (security type 30), asks for the High Performance virtual
//! display with `SetDisplayConfiguration`, and prints every message the
//! server sends. The session keys are this side's own, so the messages a
//! real macOS server writes over the encrypted record layer arrive here in
//! the clear — which is the reference the server side of this project is
//! built against. Development tool: it prints protocol traffic, including
//! whatever the server chooses to send.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as AesKeyInit};
use crypto_bigint::{BoxedUint, Odd, Resize};
use md5::{Digest, Md5};

use super::apple_record::{AppleRecordKeys, AppleRecordLayer};
use super::auth::{AuthenticationConfig, load_apple_dh_authentication};

/// How long the session is observed before the tool exits.
const OBSERVE: Duration = Duration::from_secs(20);

/// How long a handshake step may take: the server computes its DH share and
/// may prompt before answering.
const HANDSHAKE: Duration = Duration::from_secs(15);

/// A live, authenticated session ready to exchange record layer messages.
struct Session {
    stream: TcpStream,
    writer: AppleRecordLayer,
    reader: AppleRecordLayer,
}

/// How the shared secret becomes the 16-byte login key. This project's own
/// server pads the share to its field and takes the MD5; a larger exchange
/// may fold the share differently.
#[derive(Clone, Copy)]
enum Kdf {
    /// MD5 of the share padded with leading zeros to the key size.
    PadToKey,
    /// MD5 of the low 256 bytes of the share.
    Low256,
    /// MD5 of the high 256 bytes of the share.
    High256,
}

/// Run one discovery session against `address`.
///
/// `password_path` points at the server's own username/password file, the
/// same pair its screen sharing service expects.
pub fn discover(address: &str, password_path: &Path, offer_path: Option<&Path>) -> io::Result<()> {
    let credentials = load_apple_dh_authentication(password_path)?;
    let (username, password) = match &credentials {
        AuthenticationConfig::AppleDh { username, password } => (username, password),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the discovery client needs Apple DH credentials",
            ));
        }
    };

    // The server's DH hello has been seen in two layouts: the fields this
    // project writes itself (generator, key size in bytes) and, against
    // macOS's own server, `[5, 512]` — a version field and a 512-byte
    // (4096-bit) key. The shared secret of a 4096-bit exchange does not fit
    // the 256-byte key derivation this project implements for 2048-bit DH,
    // so the readings of it are tried too.
    let mut session = None;
    let mut last = String::new();
    for (label, generator, key_size, kdf) in [
        ("hello fields", None, None, Kdf::PadToKey),
        (
            "generator 2, hello key, MD5 over the padded share",
            Some(2u16),
            None,
            Kdf::PadToKey,
        ),
        (
            "generator 2, hello key, MD5 over the share's low 256",
            Some(2u16),
            None,
            Kdf::Low256,
        ),
        (
            "generator 2, hello key, MD5 over the share's high 256",
            Some(2u16),
            None,
            Kdf::High256,
        ),
    ] {
        println!("--- attempt: {label}");
        match attempt(address, username, password, generator, key_size, kdf) {
            Ok(live) => {
                session = Some(live);
                break;
            }
            Err(error) => {
                last = format!("{label}: {error}");
                println!("attempt failed: {error}");
            }
        }
    }
    let Some(mut live) = session else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("no DH reading matched the server ({last})"),
        ));
    };
    println!("record layer enabled; asking for the High Performance virtual display");

    send_record(
        &mut live,
        &set_display_configuration("Screen Sharing Virtual Display", (3840, 2160), (1920, 1080)),
    )?;
    send_record(
        &mut live,
        &set_encodings(&[
            1010, 1011, 1002, 6, 16, -239, 1104, 1100, -223, 1101, 1105, 1107, 1109, 1110,
        ]),
    )?;

    // A captured viewer offer turns the probe into a media negotiation: the
    // server answers it with its own 0x1c message, which this client reads
    // in the clear — the session keys are its own.
    let mut offer_keys = None;
    if let Some(path) = offer_path {
        let body = std::fs::read(path)?;
        let parsed = crate::rfb::media_negotiation::MediaOffer::parse(&body)?;
        offer_keys = Some(parsed.keys);
        let mut offer = Vec::with_capacity(body.len() + 1);
        offer.push(0x1c);
        offer.extend_from_slice(&body);
        send_record(&mut live, &offer)?;
        println!("sent the media offer from {}", path.display());
    }

    // With an offer sent, the server streams its video to the announced
    // ports; the stream is read back with the offer's own keys and its
    // payload shape printed.
    if let Some(keys) = offer_keys {
        use std::net::UdpSocket;
        let video = UdpSocket::bind("0.0.0.0:5901")?;
        let _audio = UdpSocket::bind("0.0.0.0:5900")?;
        video.set_read_timeout(Some(Duration::from_millis(500)))?;
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut packets = Vec::new();
        let mut buffer = [0u8; 2048];
        while Instant::now() < deadline {
            if let Ok((count, _)) = video.recv_from(&mut buffer) {
                packets.push(buffer[..count].to_vec());
            }
        }
        println!("received {} video packets", packets.len());
        let payloads = crate::media_rtp::open_video_packets(&keys, &packets);
        // Rebuild the units exactly as the viewer's depacketizer does and
        // keep the stream for inspection.
        {
            let mut stream = Vec::new();
            let mut units: Vec<Vec<u8>> = Vec::new();
            for (_, _, payload) in &payloads {
                let kind = (payload[0] >> 1) & 0x3f;
                match kind {
                    48 => {
                        let mut at = 4;
                        while at + 2 <= payload.len() {
                            let size = u16::from_be_bytes([payload[at], payload[at + 1]]) as usize;
                            at += 2;
                            if at + size > payload.len() {
                                break;
                            }
                            units.push(payload[at..at + size].to_vec());
                            at += size;
                        }
                    }
                    49 => {
                        if payload.len() >= 6 {
                            let flags = payload[2];
                            let mut unit =
                                vec![(payload[0] & 0x81) | ((flags & 0x3f) << 1), payload[1]];
                            unit.extend_from_slice(&payload[5..]);
                            units.push(unit);
                        }
                    }
                    _ => {
                        let mut unit = payload[..2].to_vec();
                        unit.extend_from_slice(&payload[4..]);
                        units.push(unit);
                    }
                }
            }
            for unit in &units {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(unit);
            }
            let _ = std::fs::write("/tmp/opencode/real-stream.hevc", &stream);
            println!(
                "rebuilt {} units to /tmp/opencode/real-stream.hevc",
                units.len()
            );
        }
        for (timestamp, _seq, payload) in payloads.iter().take(6) {
            let kind = (payload[0] >> 1) & 0x3f;
            println!(
                "  ts {timestamp} payload {} B, NAL type {kind}, head {:02x?}",
                payload.len(),
                &payload[..payload.len().min(8)]
            );
            // The aggregation packet of the first picture carries the
            // parameter sets: print them in full.
            if kind == 48 {
                let mut at = 4;
                while at + 2 <= payload.len() {
                    let size = u16::from_be_bytes([payload[at], payload[at + 1]]) as usize;
                    at += 2;
                    if at + size > payload.len() {
                        break;
                    }
                    println!("    unit {} B: {:02x?}", size, &payload[at..at + size]);
                    at += size;
                }
            }
        }
    }

    // Observe: every record is one server message.
    live.stream
        .set_read_timeout(Some(Duration::from_millis(500)))?;
    let deadline = Instant::now() + OBSERVE;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut messages = 0usize;
    while Instant::now() < deadline {
        match live.reader.read(&mut live.stream, &mut buffer) {
            Ok(0) => {
                println!("the server closed the session");
                break;
            }
            Ok(count) => {
                messages += 1;
                println!(
                    "server message #{messages} ({} bytes): {}",
                    count,
                    describe(&buffer[..count])
                );
                if buffer[..count].windows(8).any(|w| w == b"bplist00") {
                    println!("FULL MESSAGE HEX: {}", hex(&buffer[..count]));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    println!("done: {messages} server messages in {OBSERVE:?}");
    Ok(())
}

/// One connection, one authentication attempt with the given reading of the
/// server's DH hello. `None` fields take the hello's own values.
fn attempt(
    address: &str,
    username: &[u8],
    password: &[u8],
    generator_field: Option<u16>,
    key_size_override: Option<usize>,
    kdf: Kdf,
) -> io::Result<Session> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(HANDSHAKE))?;
    stream.set_nodelay(true)?;
    println!("connected to {address}");

    // RFB version: the Apple dialect of it.
    let mut version = [0u8; 12];
    stream.read_exact(&mut version)?;
    println!(
        "server version: {}",
        String::from_utf8_lossy(&version).trim()
    );
    stream.write_all(b"RFB 003.889\n")?;

    // Security types: pick Apple DH (30), the one this project implements.
    let mut count = [0u8; 1];
    stream.read_exact(&mut count)?;
    let mut types = vec![0u8; usize::from(count[0])];
    stream.read_exact(&mut types)?;
    println!("security types: {types:?}");
    if !types.contains(&30) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the server does not offer Apple DH authentication (30)",
        ));
    }
    stream.write_all(&[30])?;
    println!("chose Apple DH (30); waiting for the DH hello");

    // Apple DH: the server's generator, key size, prime and public value.
    let mut hello = [0u8; 4];
    stream.read_exact(&mut hello)?;
    println!("DH hello: {hello:?}");
    let generator = generator_field.unwrap_or(u16::from_be_bytes([hello[0], hello[1]]));
    let key_size =
        key_size_override.unwrap_or(usize::from(u16::from_be_bytes([hello[2], hello[3]])));
    println!("reading the hello as generator {generator}, {key_size}-byte key");
    let mut prime_bytes = vec![0u8; key_size];
    stream.read_exact(&mut prime_bytes)?;
    let mut server_public_bytes = vec![0u8; key_size];
    stream.read_exact(&mut server_public_bytes)?;
    println!(
        "DH prime head: {}, tail: {}",
        hex(&prime_bytes[..prime_bytes.len().min(16)]),
        hex(&prime_bytes[prime_bytes.len().saturating_sub(16)..])
    );
    println!(
        "DH public head: {}, tail: {}",
        hex(&server_public_bytes[..server_public_bytes.len().min(16)]),
        hex(&server_public_bytes[server_public_bytes.len().saturating_sub(16)..])
    );

    let prime = BoxedUint::from_be_slice(&prime_bytes, (key_size * 8) as u32)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad DH prime"))?;
    let odd_prime = Odd::new(prime)
        .into_option()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DH prime is not odd"))?;
    let mut private_bytes = [0u8; 32];
    read_random(&mut private_bytes)?;
    let private = BoxedUint::from_be_slice(&private_bytes, 256)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad DH private key"))?
        .resize(key_size as u32 * 8);
    let generator = BoxedUint::from(generator).resize(key_size as u32 * 8);
    let client_public = generator.pow_mod(&private, &odd_prime).to_be_bytes();
    let server_public = BoxedUint::from_be_slice(&server_public_bytes, (key_size * 8) as u32)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad DH public value"))?;
    let shared = server_public.pow_mod(&private, &odd_prime).to_be_bytes();

    // The login key wraps the credentials and later the record keys.
    let login_key = Md5::digest(match kdf {
        Kdf::PadToKey => {
            let mut padded = vec![0u8; key_size];
            padded[key_size - shared.len()..].copy_from_slice(&shared);
            padded
        }
        Kdf::Low256 => shared[shared.len().saturating_sub(256)..].to_vec(),
        Kdf::High256 => shared[..shared.len().min(256)].to_vec(),
    });

    // The credentials block: username and password in fixed 64-byte fields,
    // every block encrypted under the login key.
    let mut credentials_block = [0u8; 128];
    credentials_block[..username.len()].copy_from_slice(username);
    credentials_block[64..64 + password.len()].copy_from_slice(password);
    let cipher = Aes128::new_from_slice(&login_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad login key"))?;
    for block in credentials_block.chunks_exact_mut(16) {
        let mut aes_block = aes::Block::default();
        aes_block.copy_from_slice(block);
        cipher.encrypt_block(&mut aes_block);
        block.copy_from_slice(&aes_block);
    }
    stream.write_all(&credentials_block)?;
    let mut client_public_bytes = vec![0u8; key_size];
    client_public_bytes[key_size - client_public.len()..].copy_from_slice(&client_public);
    stream.write_all(&client_public_bytes)?;

    let mut result = [0u8; 4];
    stream.read_exact(&mut result)?;
    println!("authentication result: {result:?}");
    if result != [0, 0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the server rejected the credentials",
        ));
    }
    println!("authenticated");

    // ClientInit with the extended ServerInit and session-select bits, the
    // way Screen Sharing.app sends it.
    stream.write_all(&[0xc1])?;
    let mut server_init = [0u8; 24];
    stream.read_exact(&mut server_init)?;
    let name_len = u32::from_be_bytes(server_init[20..24].try_into().unwrap()) as usize;
    let mut name = vec![0u8; name_len];
    stream.read_exact(&mut name)?;
    println!(
        "server: {}x{}, {}",
        u16::from_be_bytes(server_init[0..2].try_into().unwrap()),
        u16::from_be_bytes(server_init[2..4].try_into().unwrap()),
        String::from_utf8_lossy(&name)
    );

    // The viewer's cleartext prelude.
    stream.write_all(&[0x0a, 0x00, 0x00, 0x01])?; // SetMode(control)
    let mut viewer_info = vec![0x21u8, 0x00, 0x00, 0x3e];
    viewer_info.extend_from_slice(&[0u8; 62]);
    viewer_info[36] = 0x08; // MiscStatus capability
    stream.write_all(&viewer_info)?;

    // SetEncryption command 1 asks for the rekey rectangle, which carries
    // the record keys wrapped under the login key.
    stream.write_all(&[
        0x12, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ])?;
    let mut rekey = [0u8; 52];
    stream.read_exact(&mut rekey)?;
    if rekey[12..16] != [0, 0, 0x04, 0x4f] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected the rekey rectangle",
        ));
    }
    let mut record_key = [0u8; 16];
    record_key.copy_from_slice(&rekey[20..36]);
    let mut record_iv = [0u8; 16];
    record_iv.copy_from_slice(&rekey[36..52]);
    cipher.decrypt_block((&mut record_key).into());
    cipher.decrypt_block((&mut record_iv).into());

    let writer = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
    let mut reader = AppleRecordLayer::new(AppleRecordKeys::new(record_key, record_iv));
    reader.enable_read()?;

    // The input toggle ends the prelude; from here on the messages are
    // record layer messages in both directions.
    stream.write_all(&[0x12, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00])?;
    Ok(Session {
        stream,
        writer,
        reader,
    })
}

/// Write one message as one record, the framing macOS's own viewers use.
fn send_record(session: &mut Session, message: &[u8]) -> io::Result<()> {
    let mut wire = io::Cursor::new(Vec::new());
    session.writer.write(&mut wire, message)?;
    session.stream.write_all(&wire.into_inner())
}

/// Read random bytes for the DH private value.
fn read_random(buffer: &mut [u8]) -> io::Result<()> {
    let mut source = std::fs::File::open("/dev/urandom")?;
    source.read_exact(buffer)
}

/// The Apple RFB 3.889 `SetDisplayConfiguration` request: the virtual
/// display a High Performance session runs on, named the way Screen Sharing
/// names it, with one selected mode.
fn set_display_configuration(name: &str, pixels: (u32, u32), points: (u32, u32)) -> Vec<u8> {
    let mut payload = Vec::with_capacity(304);
    payload.extend_from_slice(&1u16.to_be_bytes()); // version
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&296u16.to_be_bytes());
    let mut name_field = [0u8; 128];
    let name_bytes = name.as_bytes();
    name_field[..name_bytes.len()].copy_from_slice(name_bytes);
    payload.extend_from_slice(&name_field);
    // The display descriptor: its physical size, then its native pixels.
    payload.extend_from_slice(&369.45f32.to_be_bytes());
    payload.extend_from_slice(&207.82f32.to_be_bytes());
    payload.extend_from_slice(&pixels.0.to_be_bytes());
    payload.extend_from_slice(&pixels.1.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    // The mode list; the first carries the selection flags.
    for (flags, mode_pixels, mode_points) in [
        (7u16, pixels, points),
        (0, (2880, 1800), (1440, 900)),
        (0, (3840, 2160), (1920, 1080)),
        (0, (2880, 1620), (1440, 810)),
        (0, (2624, 1696), (1312, 848)),
    ] {
        payload.extend_from_slice(&flags.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&mode_pixels.0.to_be_bytes());
        payload.extend_from_slice(&mode_pixels.1.to_be_bytes());
        payload.extend_from_slice(&mode_points.0.to_be_bytes());
        payload.extend_from_slice(&mode_points.1.to_be_bytes());
        payload.extend_from_slice(&60.0f64.to_be_bytes());
    }
    payload.extend_from_slice(&0u32.to_be_bytes());

    let mut message = Vec::with_capacity(payload.len() + 3);
    message.push(0x1d);
    message.push(0x00);
    message.extend_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
    message.extend_from_slice(&payload);
    message
}

/// A standard RFB `SetEncodings` for the encoding list of macOS's own
/// viewer.
fn set_encodings(encodings: &[i32]) -> Vec<u8> {
    let mut message = vec![0x02u8, 0x00];
    message.extend_from_slice(&u16::try_from(encodings.len()).unwrap_or(0).to_be_bytes());
    for encoding in encodings {
        message.extend_from_slice(&encoding.to_be_bytes());
    }
    message
}

/// Describe one server message: the framebuffer updates walk their
/// rectangles, and Apple's metadata rectangles carry their own lengths.
fn describe(message: &[u8]) -> String {
    if message[0] != 0 || message.len() < 4 {
        return format!(
            "type {:#04x}, head {}",
            message[0],
            hex(&message[..message.len().min(24)])
        );
    }
    let count = u16::from_be_bytes([message[2], message[3]]);
    let mut text = format!("FramebufferUpdate with {count} rectangle(s)");
    let mut at = 4usize;
    for index in 0..count {
        if at + 12 > message.len() {
            text.push_str(", truncated");
            break;
        }
        let x = u16::from_be_bytes([message[at], message[at + 1]]);
        let y = u16::from_be_bytes([message[at + 2], message[at + 3]]);
        let width = u16::from_be_bytes([message[at + 4], message[at + 5]]);
        let height = u16::from_be_bytes([message[at + 6], message[at + 7]]);
        let encoding = i32::from_be_bytes([
            message[at + 8],
            message[at + 9],
            message[at + 10],
            message[at + 11],
        ]);
        at += 12;
        let payload = match encoding {
            // Apple's metadata rectangles: a u16 length and the payload.
            0x44c..=0x460 | 0x3ea..=0x3f3 => {
                if at + 2 > message.len() {
                    break;
                }
                let length = usize::from(u16::from_be_bytes([message[at], message[at + 1]]));
                let body = &message[at + 2..message.len().min(at + 2 + length)];
                at += 2 + length;
                format!(
                    "payload {} bytes: {}",
                    body.len(),
                    hex(&body[..body.len().min(48)])
                )
            }
            0 => {
                at += usize::from(width) * usize::from(height) * 4;
                format!("{} raw pixels", usize::from(width) * usize::from(height))
            }
            _ => {
                let rest = &message[at..];
                at = message.len();
                format!("{} bytes of data", rest.len())
            }
        };
        text.push_str(&format!(
            "; #{index} at ({x},{y}) {width}x{height} encoding {encoding:#x}: {payload}"
        ));
    }
    text
}

/// A bounded lower-case hex view for the trace.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
