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

//! The RTP media streams of an Apple High Performance session.
//!
//! Once the media negotiation has been answered the picture travels as SRTP
//! on UDP 5901 (audio, when it exists, on 5900): RFC 3711 AES-256 counter
//! mode with HMAC-SHA1-80 over the master keys the viewer handed out in its
//! offer, and Apple's variant of the RFC 7798 HEVC packetization in which
//! every payload carries the picture's two-byte decoding order number. The
//! picture is split into horizontal tiles that are separate RTP sources with
//! consecutive SSRCs — the lowest SSRC is the top tile — and each tile
//! picture ends with the marker bit.
//!
//! The viewer reports over SRTCP and expects the host to retransmit lost
//! packets and to answer picture loss with a fresh IRAP. It also checks the
//! host's liveness through the sender reports, which go out every couple of
//! seconds. Everything the viewer can send is validated here: a malformed
//! report is dropped, never parsed past its own length.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};

use crate::framebuffer::FrameStore;
use crate::media::{self, Codec, VideoEncoder};

/// The length of one SRTP master key and salt: a 256-bit AES key plus the
/// 112-bit salt of `SRTP_AES256_CM_HMAC_SHA1_80`.
pub const SRTP_BLOB_LEN: usize = 46;

/// The UDP port the audio stream (and the viewer's control reports) use.
pub const AUDIO_PORT: u16 = 5900;

/// The UDP port the video stream uses.
pub const VIDEO_PORT: u16 = 5901;

/// The audio payload type the negotiation announces.
pub const AUDIO_PAYLOAD_TYPE: u8 = 101;

/// The video payload type this server streams: HEVC, the stream a macOS
/// server itself sends.
pub const VIDEO_PAYLOAD_TYPE: u8 = 123;

/// The picture rate the stream configuration announces and the stream is
/// paced at.
pub const VIDEO_FPS: u32 = 60;

/// The RTP clock of the video streams: 24 kHz, four hundred ticks per
/// picture at sixty frames per second.
const VIDEO_CLOCK: u64 = 24_000;

/// The length of the SRTP authentication tag (HMAC-SHA1-80).
const TAG_LEN: usize = 10;

/// The length of a fixed RTP header.
const RTP_HEADER: usize = 12;

/// The length of Apple's RTP header extension (header plus four data bytes).
const EXTENSION_LEN: usize = 8;

/// The largest RTP payload the packetizer produces, well under the path
/// MTU once the SRTP tag is appended.
const MAX_PAYLOAD: usize = 1300;

/// How often the host's sender reports go out; the viewer measures its round
/// trip time from them and treats a silent host as gone.
const SENDER_REPORT_INTERVAL: Duration = Duration::from_secs(2);

/// How long one poll of the frame store and the feedback sockets takes.
const POLL_INTERVAL: Duration = Duration::from_millis(4);

/// How many protected packets one tile keeps for retransmission: about two
/// seconds of the heaviest tile traffic.
const RETRANSMISSION_HISTORY: usize = 512;

/// The four SRTP master keys a media negotiation carries. The viewer
/// generates both directions: `*_viewer` protects the viewer's own streams,
/// which this server decrypts, and `*_server` protects this server's
/// streams, which it encrypts.
#[derive(Clone, Copy)]
pub struct MediaKeys {
    pub audio_viewer: [u8; SRTP_BLOB_LEN],
    pub audio_server: [u8; SRTP_BLOB_LEN],
    pub video_viewer: [u8; SRTP_BLOB_LEN],
    pub video_server: [u8; SRTP_BLOB_LEN],
}

impl MediaKeys {
    /// Four empty key slots, for tests and for parsing.
    pub fn empty() -> Self {
        Self {
            audio_viewer: [0; SRTP_BLOB_LEN],
            audio_server: [0; SRTP_BLOB_LEN],
            video_viewer: [0; SRTP_BLOB_LEN],
            video_server: [0; SRTP_BLOB_LEN],
        }
    }
}

/// The session keys one direction derives from a master key and salt: the
/// AES-256 counter-mode key, the HMAC-SHA1 key and the counter-mode salt.
struct SessionKeys {
    cipher: Aes256,
    auth: [u8; 20],
    salt: [u8; 14],
}

impl SessionKeys {
    /// Derive the session keys of one master blob. `rtcp` selects the RTCP
    /// key set (labels 3 to 5) instead of the RTP one (labels 0 to 2).
    fn derive(blob: &[u8; SRTP_BLOB_LEN], rtcp: bool) -> io::Result<Self> {
        let master = Aes256::new_from_slice(&blob[..32])
            .map_err(|_| io::Error::other("could not initialize the SRTP key derivation"))?;
        let salt = &blob[32..];
        let base = if rtcp { 3 } else { 0 };
        let mut cipher_key = [0u8; 32];
        let mut auth = [0u8; 20];
        let mut derived_salt = [0u8; 14];
        kdf(&master, salt, base, &mut cipher_key);
        kdf(&master, salt, base + 1, &mut auth);
        kdf(&master, salt, base + 2, &mut derived_salt);
        let cipher = Aes256::new_from_slice(&cipher_key)
            .map_err(|_| io::Error::other("could not initialize the SRTP cipher"))?;
        Ok(Self {
            cipher,
            auth,
            salt: derived_salt,
        })
    }

    /// The truncated HMAC-SHA1 authentication tag over `parts`.
    fn tag(&self, parts: &[&[u8]]) -> [u8; TAG_LEN] {
        use ring::hmac::{Context, HMAC_SHA1_FOR_LEGACY_USE_ONLY, Key};
        let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.auth);
        let mut context = Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        let signature = context.sign();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&signature.as_ref()[..TAG_LEN]);
        tag
    }

    /// The counter-mode IV of one RTP packet.
    fn rtp_iv(&self, ssrc: u32, index: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (at, byte) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + at] ^= byte;
        }
        for (at, byte) in index.to_be_bytes()[2..].iter().enumerate() {
            iv[8 + at] ^= byte;
        }
        iv
    }

    /// The counter-mode IV of one SRTCP packet.
    fn rtcp_iv(&self, ssrc: u32, index: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (at, byte) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + at] ^= byte;
        }
        for (at, byte) in index.to_be_bytes().iter().enumerate() {
            iv[10 + at] ^= byte;
        }
        iv
    }

    /// AES-256 counter mode: the IV is the first counter block and the
    /// counter grows as a 128-bit big-endian integer, as RFC 3711's AES-CM
    /// prescribes.
    fn apply(&self, iv: [u8; 16], data: &mut [u8]) {
        let mut counter = u128::from_be_bytes(iv);
        for chunk in data.chunks_mut(16) {
            let mut block = aes::Block::default();
            block.copy_from_slice(&counter.to_be_bytes());
            self.cipher.encrypt_block(&mut block);
            for (at, byte) in chunk.iter_mut().enumerate() {
                *byte ^= block[at];
            }
            counter = counter.wrapping_add(1);
        }
    }
}

/// The SRTP key derivation (RFC 3711, with the AES-256 cipher of RFC 6188):
/// encrypt the label and the block counter under the master key.
fn kdf(master: &Aes256, salt: &[u8], label: u8, out: &mut [u8]) {
    let mut iv = [0u8; 16];
    let copy = salt.len().min(14);
    iv[..copy].copy_from_slice(&salt[..copy]);
    iv[7] ^= label;
    for (block_index, chunk) in out.chunks_mut(16).enumerate() {
        let mut counter = iv;
        counter[14..16].copy_from_slice(&(block_index as u16).to_be_bytes());
        let mut block = aes::Block::default();
        block.copy_from_slice(&counter);
        master.encrypt_block(&mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

/// The sender side of one SRTP stream: one SSRC, its own packet index and
/// the packets kept for retransmission.
pub struct SrtpSender {
    keys: Arc<SessionKeys>,
    ssrc: u32,
    index: u64,
    history: VecDeque<(u16, Vec<u8>)>,
}

impl SrtpSender {
    fn new(keys: Arc<SessionKeys>, ssrc: u32) -> Self {
        Self {
            keys,
            ssrc,
            index: 0,
            history: VecDeque::new(),
        }
    }

    /// Seal one RTP packet from a payload: the header, Apple's header
    /// extension (`count` packets of this tile picture, `counter` the
    /// picture's counter), the encrypted payload and the tag.
    fn protect(
        &mut self,
        pt: u8,
        marker: bool,
        timestamp: u32,
        extension: Option<[u8; EXTENSION_LEN]>,
        payload: &[u8],
    ) -> Vec<u8> {
        let sequence = self.index as u16;
        let rollover = (self.index >> 16) as u32;
        let header = RTP_HEADER + extension.map_or(0, |_| EXTENSION_LEN);
        let mut packet = Vec::with_capacity(header + payload.len() + TAG_LEN);
        // V=2 with the extension bit when there is one; the payload type
        // and marker follow. Audio carries no extension.
        packet.push(if extension.is_some() { 0x90 } else { 0x80 });
        packet.push(pt & 0x7f | if marker { 0x80 } else { 0 });
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&self.ssrc.to_be_bytes());
        if let Some(extension) = extension {
            packet.extend_from_slice(&extension);
        }
        packet.extend_from_slice(payload);
        self.keys.apply(
            self.keys.rtp_iv(self.ssrc, self.index),
            &mut packet[header..],
        );
        let tag = self.keys.tag(&[&packet, &rollover.to_be_bytes()]);
        packet.extend_from_slice(&tag);
        self.index = self.index.wrapping_add(1);
        if self.history.len() == RETRANSMISSION_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((sequence, packet.clone()));
        packet
    }

    /// The protected packet of an earlier sequence number, if this stream
    /// still has it for retransmission.
    fn retransmit(&self, sequence: u16) -> Option<&[u8]> {
        self.history
            .iter()
            .find(|(seq, _)| *seq == sequence)
            .map(|(_, packet)| packet.as_slice())
    }
}

/// A decrypted RTP packet.
pub struct RtpPacket {
    pub ssrc: u32,
    pub sequence: u16,
    pub timestamp: u32,
    pub marker: bool,
    pub pt: u8,
    pub payload: Vec<u8>,
}

/// The receiver side of one SRTP stream, used for the viewer's own streams.
struct SrtpReceiver {
    keys: Arc<SessionKeys>,
    rollovers: std::collections::HashMap<u32, (u32, u16)>,
}

impl SrtpReceiver {
    fn new(keys: Arc<SessionKeys>) -> Self {
        Self {
            keys,
            rollovers: std::collections::HashMap::new(),
        }
    }

    fn unprotect(&mut self, packet: &[u8]) -> Option<RtpPacket> {
        if packet.len() < RTP_HEADER + TAG_LEN || packet[0] >> 6 != 2 {
            return None;
        }
        let body_len = packet.len() - TAG_LEN;
        let (body, tag) = packet.split_at(body_len);
        let sequence = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes(packet[8..12].try_into().ok()?);
        // The rollover counter is not transmitted; the tag proves which of
        // the neighbouring candidates is the right one.
        let previous = self.rollovers.get(&ssrc).copied();
        let guess = match previous {
            None => 0,
            Some((rollover, highest)) => {
                let difference = i32::from(sequence) - i32::from(highest);
                if difference > 0x7fff {
                    rollover.saturating_sub(1)
                } else if difference < -0x7fff {
                    rollover + 1
                } else {
                    rollover
                }
            }
        };
        let rollover = [guess, guess + 1, guess.saturating_sub(1)]
            .into_iter()
            .find(|candidate| self.keys.tag(&[body, &candidate.to_be_bytes()]) == tag)?;
        // The header may carry CSRCs and an extension; the payload starts
        // after them and only the payload is encrypted.
        let cc = usize::from(packet[0] & 0x0f);
        let mut header = RTP_HEADER + 4 * cc;
        if packet[0] & 0x10 != 0 {
            if header + 4 > body_len {
                return None;
            }
            header +=
                4 + 4 * usize::from(u16::from_be_bytes([packet[header + 2], packet[header + 3]]));
        }
        if header > body_len {
            return None;
        }
        let mut payload = body[header..].to_vec();
        let index = (u64::from(rollover) << 16) | u64::from(sequence);
        self.keys.apply(self.keys.rtp_iv(ssrc, index), &mut payload);
        let known = self.rollovers.entry(ssrc).or_insert((rollover, sequence));
        if index > (u64::from(known.0) << 16) | u64::from(known.1) {
            *known = (rollover, sequence);
        }
        Some(RtpPacket {
            ssrc,
            sequence,
            timestamp: u32::from_be_bytes(packet[4..8].try_into().ok()?),
            marker: packet[1] & 0x80 != 0,
            pt: packet[1] & 0x7f,
            payload,
        })
    }
}

/// Apple's RTP header extension: the packet count of the tile picture and
/// the picture's counter.
fn header_extension(count: u16, counter: u16) -> [u8; EXTENSION_LEN] {
    let mut extension = [0x93, 0x11, 0x00, 0x01, 0, 0, 0, 0];
    extension[4..6].copy_from_slice(&count.to_be_bytes());
    extension[6..8].copy_from_slice(&counter.to_be_bytes());
    extension
}

/// The sender side of SRTCP, for the reports and the feedback this server
/// sends. The index travels with every packet, encrypted-flagged and all.
struct SrtcpSender {
    keys: Arc<SessionKeys>,
    index: u32,
}

impl SrtcpSender {
    fn new(keys: Arc<SessionKeys>) -> Self {
        Self { keys, index: 0 }
    }

    fn protect(&mut self, report: &[u8]) -> Vec<u8> {
        let index = self.index & 0x7fff_ffff;
        self.index = self.index.wrapping_add(1);
        let ssrc = u32::from_be_bytes(report[4..8].try_into().unwrap_or([0; 4]));
        let mut packet = report.to_vec();
        self.keys
            .apply(self.keys.rtcp_iv(ssrc, index), &mut packet[8..]);
        packet.extend_from_slice(&(0x8000_0000 | index).to_be_bytes());
        let tag = self.keys.tag(&[&packet]);
        packet.extend_from_slice(&tag);
        packet
    }
}

/// The receiver side of SRTCP, for the viewer's reports and feedback.
struct SrtcpReceiver {
    keys: Arc<SessionKeys>,
}

impl SrtcpReceiver {
    fn new(keys: Arc<SessionKeys>) -> Self {
        Self { keys }
    }

    fn unprotect(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 8 + 4 + TAG_LEN {
            return None;
        }
        let (body, tag) = packet.split_at(packet.len() - TAG_LEN);
        if self.keys.tag(&[body]) != tag {
            return None;
        }
        let flagged_index = u32::from_be_bytes(body[body.len() - 4..].try_into().ok()?);
        let mut report = body[..body.len() - 4].to_vec();
        if flagged_index & 0x8000_0000 != 0 {
            let ssrc = u32::from_be_bytes(report[4..8].try_into().ok()?);
            self.keys.apply(
                self.keys.rtcp_iv(ssrc, flagged_index & 0x7fff_ffff),
                &mut report[8..],
            );
        }
        Some(report)
    }
}

/// An empty sender report: the liveness signal and the round-trip anchor
/// the viewer measures against.
fn empty_sender_report(sender: u32, rtp_timestamp: u32) -> Vec<u8> {
    const NTP_EPOCH_OFFSET: u64 = 2_208_988_800;
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = since_epoch.as_secs().wrapping_add(NTP_EPOCH_OFFSET) as u32;
    let fraction = ((since_epoch.subsec_nanos() as u64) << 32) / 1_000_000_000;
    let mut report = vec![0x80, 200, 0, 6];
    report.extend_from_slice(&sender.to_be_bytes());
    report.extend_from_slice(&seconds.to_be_bytes());
    report.extend_from_slice(&(fraction as u32).to_be_bytes());
    report.extend_from_slice(&rtp_timestamp.to_be_bytes());
    report.extend_from_slice(&0u32.to_be_bytes());
    report.extend_from_slice(&0u32.to_be_bytes());
    report
}

/// The last packet of one tile picture: what the marker bit closes.
struct PicturePacket {
    payload: Vec<u8>,
    marker: bool,
}

/// Packetize one tile picture into Apple's HEVC payloads: every payload
/// carries the picture's decoding order number after the NAL header (after
/// the FU header for fragments), single units keep it in front of their
/// body, and long units are fragmented into type-49 units.
fn packetize(nals: &[Vec<u8>], donl: u16, max_payload: usize) -> Vec<PicturePacket> {
    // The packet types of Apple's HEVC variant of RFC 7798: aggregation
    // and fragmentation, each carrying the picture's decoding order number.
    const NAL_AP: u8 = 48;
    const NAL_FU: u8 = 49;
    let header = 2usize;
    let mut packets = Vec::new();
    // The parameter sets travel aggregated in one packet, as the real
    // server's stream does.
    let bare: Vec<&[u8]> = nals
        .iter()
        .map(|nal| media::strip_start_code(nal))
        .collect();
    let is_parameter_set = |nal: &[u8]| nal.len() >= 2 && matches!((nal[0] >> 1) & 0x3f, 32..=34);
    let parameter_sets: Vec<&[u8]> = bare
        .iter()
        .copied()
        .filter(|nal| is_parameter_set(nal))
        .collect();
    if parameter_sets.len() > 1 {
        let mut payload = vec![(NAL_AP << 1) | 0, 1];
        payload.extend_from_slice(&donl.to_be_bytes());
        for nal in &parameter_sets {
            payload.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            payload.extend_from_slice(nal);
        }
        if payload.len() <= max_payload {
            packets.push(PicturePacket {
                payload,
                marker: false,
            });
        }
    }
    for nal in bare {
        if is_parameter_set(nal) && parameter_sets.len() > 1 {
            continue;
        }
        if nal.len() < 3 {
            continue;
        }
        let body = &nal[header..];
        if 2 + header + body.len() <= max_payload {
            let mut payload = Vec::with_capacity(header + 2 + body.len());
            payload.extend_from_slice(&nal[..header]);
            payload.extend_from_slice(&donl.to_be_bytes());
            payload.extend_from_slice(body);
            packets.push(PicturePacket {
                payload,
                marker: false,
            });
            continue;
        }
        // The fragment payload is the outer NAL header, a one-byte FU header
        // (start, end and the unit's own type), the decoding order number
        // and the fragment itself.
        let unit_type = (nal[0] >> 1) & 0x3f;
        let chunk_size = max_payload.saturating_sub(5).max(1);
        let chunks: Vec<&[u8]> = body.chunks(chunk_size).collect();
        for (index, chunk) in chunks.iter().enumerate() {
            let start = index == 0;
            let end = index + 1 == chunks.len();
            let flags = u8::from(start) * 0x80 | u8::from(end) * 0x40;
            let mut payload = Vec::with_capacity(5 + chunk.len());
            payload.push((NAL_FU << 1) | (nal[0] & 0x81));
            payload.push(nal[1]);
            payload.push(flags | unit_type);
            payload.extend_from_slice(&donl.to_be_bytes());
            payload.extend_from_slice(chunk);
            packets.push(PicturePacket {
                payload,
                marker: false,
            });
        }
    }
    if let Some(last) = packets.last_mut() {
        last.marker = true;
    }
    packets
}

/// One line of what the viewer's report carries: its source, the sources it
/// reports on and the loss it saw. A receiver report naming one of this
/// server's SSRCs means the packets arrive; silence means they do not.
fn describe_report(report: &[u8]) -> String {
    let mut out = String::new();
    let mut at = 0;
    while at + 8 <= report.len() {
        let length = (usize::from(u16::from_be_bytes([report[at + 2], report[at + 3]])) + 1) * 4;
        if length < 8 || at + length > report.len() {
            break;
        }
        let packet = &report[at..at + length];
        let pt = packet[1];
        let source = u32::from_be_bytes(packet[4..8].try_into().unwrap_or([0; 4]));
        out.push_str(&format!("pt {pt} from {source:#010x}"));
        if pt == 201 {
            let mut block = 8;
            while block + 24 <= length {
                let ssrc =
                    u32::from_be_bytes(packet[block..block + 4].try_into().unwrap_or([0; 4]));
                let lost = packet[block + 7];
                out.push_str(&format!(", on {ssrc:#010x} lost {lost}"));
                block += 24;
            }
        } else {
            out.push_str(&format!(" fmt {}", packet[0] & 0x1f));
        }
        out.push(' ');
        at += length;
    }
    out
}

/// What the viewer's feedback asks of the host.
#[derive(Default)]
struct Feedback {
    /// Send a fresh IRAP on every tile.
    keyframe: bool,
    /// Retransmissions the viewer is still waiting for.
    retransmit: Vec<(u32, u16)>,
}

/// Read one compound SRTCP packet and return what its feedback asks for.
/// Anything malformed is dropped: the report's own length fields bound the
/// walk and no value in it sizes an allocation.
fn parse_feedback(report: &[u8]) -> Feedback {
    let mut feedback = Feedback::default();
    let mut at = 0;
    while at + 8 <= report.len() {
        let length = (usize::from(u16::from_be_bytes([report[at + 2], report[at + 3]])) + 1) * 4;
        if length < 8 || at + length > report.len() {
            break;
        }
        let packet = &report[at..at + length];
        let fmt = packet[0] & 0x1f;
        let pt = packet[1];
        match (pt, fmt) {
            // RTP feedback: a negative acknowledgement lists the missing
            // packets of one source as a base sequence and a bit mask.
            (205, 1) if length >= 16 => {
                let media = u32::from_be_bytes(packet[8..12].try_into().unwrap_or([0; 4]));
                let mut entry = 12;
                while entry + 4 <= length {
                    let base = u16::from_be_bytes([packet[entry], packet[entry + 1]]);
                    let mask = u16::from_be_bytes([packet[entry + 2], packet[entry + 3]]);
                    feedback.retransmit.push((media, base));
                    for bit in 0..16 {
                        if mask & (1 << bit) != 0 {
                            feedback
                                .retransmit
                                .push((media, base.wrapping_add(bit + 1)));
                        }
                    }
                    entry += 4;
                }
            }
            // Payload feedback: a picture-loss indication, or a full intra
            // request (also in its RFC 2032 form).
            (206, 1) | (206, 4) | (192, _) => {
                feedback.keyframe = true;
                crate::log_info!(
                    "media: key frame requested (pt {pt} fmt {fmt}, {:02x?})",
                    &packet[..packet.len().min(16)]
                );
            }
            _ => {}
        }
        at += length;
    }
    feedback
}

/// The state of one running video stream; dropping the guard stops it.
pub struct StreamGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Start the video stream of one media session and return the guard that
/// stops it. The sockets bind the announced media ports, so a second
/// session cannot stream at the same time; that failure is the caller's to
/// report and the session then runs on the RFB picture alone.
pub fn start_video_stream(
    store: Arc<FrameStore>,
    keys: MediaKeys,
    audio_ssrc: u32,
    video_ssrc: u32,
    width: u32,
    height: u32,
    tiles: u32,
    fps: u32,
    peer: IpAddr,
    shutdown: Arc<AtomicBool>,
) -> io::Result<StreamGuard> {
    let video_socket =
        UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], VIDEO_PORT))).map_err(|error| {
            io::Error::other(format!(
                "could not bind the video port {VIDEO_PORT}: {error}"
            ))
        })?;
    let audio_socket =
        UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], AUDIO_PORT))).map_err(|error| {
            io::Error::other(format!(
                "could not bind the audio port {AUDIO_PORT}: {error}"
            ))
        })?;
    video_socket.set_nonblocking(true).map_err(|error| {
        io::Error::other(format!("could not configure the video port: {error}"))
    })?;
    audio_socket.set_nonblocking(true).map_err(|error| {
        io::Error::other(format!("could not configure the audio port: {error}"))
    })?;
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("apple-video".to_string())
        .spawn(move || {
            run_video_stream(
                VideoSockets {
                    video: video_socket,
                    audio: audio_socket,
                },
                store,
                keys,
                audio_ssrc,
                video_ssrc,
                width,
                height,
                tiles,
                fps,
                peer,
                thread_stop,
                shutdown,
            );
        })
        .map_err(|error| io::Error::other(format!("could not start the video stream: {error}")))?;
    Ok(StreamGuard { stop })
}

/// The bound media ports of one session.
struct VideoSockets {
    video: UdpSocket,
    audio: UdpSocket,
}

#[allow(clippy::too_many_arguments)]
fn run_video_stream(
    sockets: VideoSockets,
    store: Arc<FrameStore>,
    keys: MediaKeys,
    audio_ssrc: u32,
    video_ssrc: u32,
    width: u32,
    height: u32,
    tiles: u32,
    fps: u32,
    peer: IpAddr,
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) {
    let tiles = tiles.max(1);
    let video_destination = SocketAddr::new(peer, VIDEO_PORT);
    let video_keys = Arc::new(match SessionKeys::derive(&keys.video_server, false) {
        Ok(keys) => keys,
        Err(error) => {
            crate::log_error!("media: the video keys will not derive: {error}");
            return;
        }
    });
    let report_keys = Arc::new(match SessionKeys::derive(&keys.video_server, true) {
        Ok(keys) => keys,
        Err(error) => {
            crate::log_error!("media: the video report keys will not derive: {error}");
            return;
        }
    });

    // The picture is split into horizontal strips, each its own RTP source;
    // the lowest SSRC is the top tile.
    // The tiles are 16-row aligned, the height a real stream's own tiles
    // carry (1080/4 rounds up to 272); the canvas is the captured frame.
    let strip_height = ((height / tiles + 15) / 16) * 16;
    let strips: Vec<(u32, u32)> = (0..tiles)
        .map(|tile| {
            let y = tile * (height / tiles);
            let h = if tile + 1 == tiles {
                height - y
            } else {
                height / tiles
            };
            (y, h)
        })
        .collect();
    let mut senders: Vec<SrtpSender> = (0..tiles)
        .map(|tile| SrtpSender::new(Arc::clone(&video_keys), video_ssrc.wrapping_add(tile)))
        .collect();
    let mut report_sender = SrtcpSender::new(Arc::clone(&report_keys));
    let audio_keys = match SessionKeys::derive(&keys.audio_server, false) {
        Ok(keys) => Arc::new(keys),
        Err(error) => {
            crate::log_error!("media: the audio keys will not derive: {error}");
            return;
        }
    };
    let mut audio_sender = SrtpSender::new(audio_keys, audio_ssrc);
    let audio_destination = SocketAddr::new(peer, AUDIO_PORT);
    let mut next_audio = Instant::now();
    let mut audio_sent = 0u64;
    let mut receivers: Vec<SrtcpReceiver> = Vec::new();
    let mut rtp_receivers: Vec<SrtpReceiver> = Vec::new();
    for blob in [
        keys.video_viewer,
        keys.audio_viewer,
        keys.video_server,
        keys.audio_server,
    ] {
        if let Ok(keys) = SessionKeys::derive(&blob, true) {
            receivers.push(SrtcpReceiver::new(Arc::new(keys)));
        }
        if let Ok(keys) = SessionKeys::derive(&blob, false) {
            rtp_receivers.push(SrtpReceiver::new(Arc::new(keys)));
        }
    }
    // The tiles are pictures of one coded sequence: they reference each
    // other, so one encoder produces them in decode order and the streams
    // only carry them to their own SSRCs. One tile picture is one strip of
    // the canvas, fed from the matching strip of the captured frame.
    let mut encoder = match VideoEncoder::new(
        Codec::Hevc,
        width,
        height / tiles,
        width,
        strip_height,
        fps * tiles,
        (width as usize * height as usize * fps as usize / 30).clamp(2_000_000, 20_000_000),
    ) {
        Ok(encoder) => encoder,
        Err(error) => {
            crate::log_error!("media: the video encoder will not open: {error}");
            return;
        }
    };

    crate::log_info!(
        "media: streaming {width}x{height} as {tiles} HEVC tile(s) to {video_destination}"
    );
    // One decoding order number per picture across all tiles: the pictures
    // form one sequence and the viewer orders them by it.
    let mut donl: u16 = 0xea17;
    let mut picture_counter: u16 = 0;
    let mut last_sequence = 0u64;
    let mut last_picture = Instant::now();
    let mut last_sender_report = Instant::now();
    let mut need_keyframe = true;
    let mut viewer_seen = false;
    let mut first_picture_logged = false;
    let mut unmatched = 0u64;
    let mut pictures_dumped = 0u32;
    let frame_interval = Duration::from_secs_f64(1.0 / f64::from(fps).max(1.0));
    let started = Instant::now();
    let mut first_timestamp = None;

    while !stop.load(Ordering::Relaxed) && !shutdown.load(Ordering::Relaxed) {
        let (feedback, viewer_packets) =
            drain_feedback(&sockets, &receivers, &mut rtp_receivers, &mut unmatched);
        if viewer_packets > 0 && !viewer_seen {
            viewer_seen = true;
            crate::log_info!("media: the viewer's own stream is arriving on the media ports");
        }
        if feedback.keyframe {
            need_keyframe = true;
        }
        for (ssrc, sequence) in feedback.retransmit {
            let tile = ssrc.wrapping_sub(video_ssrc);
            if tile < tiles {
                if let Some(packet) = senders[tile as usize].retransmit(sequence) {
                    let _ = sockets.video.send_to(packet, video_destination);
                }
            }
        }

        let Some((sequence, frame)) = store.wait_next(last_sequence, POLL_INTERVAL) else {
            continue;
        };
        last_sequence = sequence;
        if last_picture.elapsed() < frame_interval {
            continue;
        }
        if (frame.width, frame.height) != (width, height) {
            crate::log_warn!(
                "media: the framebuffer changed to {}x{}; the media stream keeps {}x{width}",
                frame.width,
                frame.height,
                height
            );
            continue;
        }
        last_picture = Instant::now();
        let elapsed = started.elapsed().as_micros() * u128::from(VIDEO_CLOCK) / 1_000_000;
        let base = *first_timestamp.get_or_insert(elapsed as u32);
        let timestamp = (elapsed as u32).wrapping_sub(base);
        for tile in 0..tiles as usize {
            let (y, strip_height) = strips[tile];
            let stride = width as usize * 4;
            let start = y as usize * stride;
            let end = start + strip_height as usize * stride;
            // A request without a source means every tile refreshes: each
            // one becomes its own random access picture.
            let key_frame = need_keyframe;
            let nals = match encoder.encode_strided(&frame.data[start..end], stride, key_frame) {
                Ok(nals) => nals,
                Err(error) => {
                    crate::log_warn!("media: the tile {tile} picture failed: {error}");
                    continue;
                }
            };
            let packets = packetize(&nals, donl, MAX_PAYLOAD);
            donl = donl.wrapping_add(1);
            if pictures_dumped < 8 {
                pictures_dumped += 1;
                use std::io::Write as _;
                match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open("/tmp/opencode/media-stream.hevc")
                {
                    Ok(mut file) => {
                        for nal in &nals {
                            let _ = file.write_all(nal);
                        }
                        crate::log_info!(
                            "media: dumped a picture to /tmp/opencode/media-stream.hevc"
                        );
                    }
                    Err(error) => {
                        crate::log_warn!("media: cannot write the picture dump: {error}");
                    }
                }
            }
            if !first_picture_logged {
                first_picture_logged = true;
                crate::log_info!(
                    "media: the first picture is {} NAL unit(s) in {} packet(s)",
                    nals.len(),
                    packets.len()
                );
            }
            let count = u16::try_from(packets.len()).unwrap_or(u16::MAX);
            for packet in &packets {
                if pictures_dumped <= 8 {
                    use std::io::Write as _;
                    if let Ok(mut file) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open("/tmp/opencode/media-packets.rtp")
                    {
                        let _ = file.write_all(&(packet.payload.len() as u16).to_be_bytes());
                        let _ = file.write_all(&packet.payload);
                    }
                }
                let sealed = senders[tile].protect(
                    VIDEO_PAYLOAD_TYPE,
                    packet.marker,
                    timestamp,
                    Some(header_extension(count, picture_counter)),
                    &packet.payload,
                );
                let _ = sockets.video.send_to(&sealed, video_destination);
            }
        }
        picture_counter = picture_counter.wrapping_add(1);
        need_keyframe = false;

        // One 10 ms AAC-ELD silence unit a second... 100 a second: the
        // session is not considered started without the audio stream.
        while next_audio <= Instant::now() {
            let timestamp = (started.elapsed().as_micros() * 48_000 / 1_000_000) as u32;
            let sealed = audio_sender.protect(
                AUDIO_PAYLOAD_TYPE,
                audio_sent == 0,
                timestamp,
                None,
                &[0u8; 4],
            );
            let _ = sockets.audio.send_to(&sealed, audio_destination);
            audio_sent += 1;
            next_audio += Duration::from_millis(10);
        }

        if last_sender_report.elapsed() >= SENDER_REPORT_INTERVAL {
            last_sender_report = Instant::now();
            for tile in 0..tiles {
                let report = empty_sender_report(video_ssrc.wrapping_add(tile), timestamp);
                let sealed = report_sender.protect(&report);
                let _ = sockets.video.send_to(&sealed, video_destination);
            }
        }
    }
    if unmatched > 0 {
        crate::log_warn!(
            "media: {unmatched} viewer packet(s) opened with none of the four key slots"
        );
    }
    crate::log_info!("media: the video stream stopped");
}

/// Read whatever the viewer sent to the media ports and fold its feedback
/// together, counting the packets of its own streams on the way. Packets
/// that fail authentication are dropped silently: they are either not ours
/// or not intact, and neither is worth a message per packet.
fn drain_feedback(
    sockets: &VideoSockets,
    receivers: &[SrtcpReceiver],
    rtp_receivers: &mut [SrtpReceiver],
    unmatched: &mut u64,
) -> (Feedback, u64) {
    let mut feedback = Feedback::default();
    let mut viewer_packets = 0u64;
    let mut buffer = [0u8; 2048];
    for socket in [&sockets.video, &sockets.audio] {
        loop {
            let Ok((size, _)) = socket.recv_from(&mut buffer) else {
                break;
            };
            let packet = &buffer[..size];
            if packet.len() < 8 || packet[0] >> 6 != 2 {
                continue;
            }
            // RTP payload types stay under 200; the report types do not.
            let mut opened = false;
            if packet[1] < 192 {
                for receiver in rtp_receivers.iter_mut() {
                    if receiver.unprotect(packet).is_some() {
                        viewer_packets += 1;
                        opened = true;
                        break;
                    }
                }
            } else {
                for (index, receiver) in receivers.iter().enumerate() {
                    if let Some(report) = receiver.unprotect(packet) {
                        let parsed = parse_feedback(&report);
                        feedback.keyframe |= parsed.keyframe;
                        feedback.retransmit.extend(parsed.retransmit);
                        crate::log_info!(
                            "media: viewer report ({index}): {}",
                            describe_report(&report)
                        );
                        opened = true;
                        break;
                    }
                }
            }
            if !opened {
                *unmatched += 1;
            }
        }
    }
    (feedback, viewer_packets)
}

/// Diagnostic: open captured video packets with the keys of one session's
/// offer, so a real server's own stream can be read back and inspected.
pub fn open_video_packets(keys: &MediaKeys, packets: &[Vec<u8>]) -> Vec<(u32, u32, Vec<u8>)> {
    let Ok(session) = SessionKeys::derive(&keys.video_server, false) else {
        return Vec::new();
    };
    let mut receiver = SrtpReceiver::new(Arc::new(session));
    packets
        .iter()
        .filter_map(|packet| {
            receiver
                .unprotect(packet)
                .map(|p| (p.timestamp, u32::from(p.sequence), p.payload))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> MediaKeys {
        MediaKeys {
            audio_viewer: [1; SRTP_BLOB_LEN],
            audio_server: [2; SRTP_BLOB_LEN],
            video_viewer: [3; SRTP_BLOB_LEN],
            video_server: [4; SRTP_BLOB_LEN],
        }
    }

    /// A protected packet decrypts back to its payload with the same keys,
    /// across the sequence rollover.
    #[test]
    fn srtp_round_trip_across_rollover() {
        let keys = Arc::new(SessionKeys::derive(&[0x42; SRTP_BLOB_LEN], false).unwrap());
        let mut sender = SrtpSender::new(Arc::clone(&keys), 0x1234_5678);
        let mut receiver = SrtpReceiver::new(keys);
        sender.index = 0xfffe;
        for expected in 0xfffeu64..0x1_0002 {
            let packet = sender.protect(
                123,
                false,
                400,
                Some(header_extension(1, 0)),
                b"\x02\x01\x00\x08\x09",
            );
            let opened = receiver.unprotect(&packet).expect("the packet decrypts");
            assert_eq!(opened.payload, b"\x02\x01\x00\x08\x09");
            assert_eq!(opened.sequence, expected as u16);
            assert_eq!(opened.ssrc, 0x1234_5678);
        }
    }

    /// A protected packet that was touched does not authenticate.
    #[test]
    fn srtp_rejects_tampering() {
        let keys = Arc::new(SessionKeys::derive(&[7; SRTP_BLOB_LEN], false).unwrap());
        let mut sender = SrtpSender::new(Arc::clone(&keys), 1);
        let mut receiver = SrtpReceiver::new(Arc::clone(&keys));
        let mut packet = sender.protect(123, true, 0, Some(header_extension(1, 0)), b"payload");
        packet[RTP_HEADER + EXTENSION_LEN] ^= 1;
        assert!(receiver.unprotect(&packet).is_none());
    }

    /// SRTCP reports round-trip and a touched one is rejected.
    #[test]
    fn srtcp_round_trip() {
        let keys = Arc::new(SessionKeys::derive(&[7; SRTP_BLOB_LEN], true).unwrap());
        let mut sender = SrtcpSender::new(Arc::clone(&keys));
        let receiver = SrtcpReceiver::new(Arc::clone(&keys));
        let report = empty_sender_report(0x1111_2222, 400);
        let sealed = sender.protect(&report);
        assert_eq!(sealed.len(), report.len() + 4 + TAG_LEN);
        assert_eq!(receiver.unprotect(&sealed).unwrap(), report);
        let mut tampered = sealed;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(receiver.unprotect(&tampered).is_none());
    }

    /// The key derivation places the label at byte 7 and the block counter
    /// at the end of the IV, and is stable per label.
    #[test]
    fn kdf_is_stable_and_separated_by_label() {
        let master = Aes256::new_from_slice(&[0u8; 32]).unwrap();
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        kdf(&master, &[0u8; 14], 0, &mut a);
        kdf(&master, &[0u8; 14], 1, &mut b);
        assert_ne!(a, b);
        let mut again = [0u8; 16];
        kdf(&master, &[0u8; 14], 0, &mut again);
        assert_eq!(a, again);
    }

    /// A short unit is one packet: the NAL header, the decoding order number
    /// and the body, exactly as the real server's packets carry.
    #[test]
    fn single_nal_carries_the_donl() {
        let nals = vec![vec![0x02, 0x01, 0x09, 0x09]];
        let packets = packetize(&nals, 8, MAX_PAYLOAD);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload, vec![0x02, 0x01, 0x00, 0x08, 0x09, 0x09]);
        assert!(packets[0].marker, "the only packet closes the picture");
    }

    /// A long unit fragments into type-49 units whose headers carry the
    /// start and end flags, the unit's type and the picture's number.
    #[test]
    fn long_nals_fragment_with_fu_headers() {
        // One IRAP slice of six body bytes; two fragments of three bytes.
        let nals = vec![vec![0, 0, 0, 1, 19 << 1, 1, 1, 2, 3, 4, 5, 6]];
        let packets = packetize(&nals, 7, 8);
        assert_eq!(packets.len(), 2);
        assert_eq!(
            packets[0].payload,
            vec![49 << 1, 1, 0x80 | 19, 0, 7, 1, 2, 3]
        );
        assert_eq!(
            packets[1].payload,
            vec![49 << 1, 1, 0x40 | 19, 0, 7, 4, 5, 6]
        );
        assert!(!packets[0].marker);
        assert!(packets[1].marker, "the last fragment closes the picture");
    }

    /// The parameter sets of a picture travel aggregated in one packet.
    #[test]
    fn parameter_sets_travel_aggregated() {
        let nals = vec![
            vec![0, 0, 0, 1, 32 << 1, 1, 1],
            vec![0, 0, 0, 1, 33 << 1, 1, 2],
            vec![0, 0, 0, 1, 19 << 1, 1, 3, 4],
        ];
        let packets = packetize(&nals, 5, MAX_PAYLOAD);
        assert_eq!(packets.len(), 2);
        assert_eq!(
            packets[0].payload,
            vec![48 << 1, 1, 0, 5, 0, 3, 32 << 1, 1, 1, 0, 3, 33 << 1, 1, 2]
        );
        assert_eq!(packets[1].payload, vec![19 << 1, 1, 0, 5, 3, 4]);
    }

    /// The header extension counts the packets of the tile picture and
    /// numbers the picture.
    #[test]
    fn header_extension_counts_the_picture() {
        assert_eq!(
            header_extension(15, 0xefe4),
            [0x93, 0x11, 0, 1, 0, 15, 0xef, 0xe4]
        );
    }

    /// Feedback asks for a key frame on picture loss and lists the packets a
    /// negative acknowledgement is waiting for.
    #[test]
    fn feedback_reads_loss_and_requests() {
        // A NACK for packets 100 and 102 (bit 1 of the mask).
        let mut nack = vec![0x80 | 1, 205, 0, 3];
        nack.extend_from_slice(&1u32.to_be_bytes());
        nack.extend_from_slice(&2u32.to_be_bytes());
        nack.extend_from_slice(&100u16.to_be_bytes());
        nack.extend_from_slice(&2u16.to_be_bytes());
        let feedback = parse_feedback(&nack);
        assert_eq!(feedback.retransmit, vec![(2, 100), (2, 102)]);
        assert!(!feedback.keyframe);

        // A picture-loss indication and the legacy full intra request.
        for (pt, fmt) in [(206u8, 1u8), (206, 4), (192, 1)] {
            let mut pli = vec![0x80 | fmt, pt, 0, 2];
            pli.extend_from_slice(&1u32.to_be_bytes());
            pli.extend_from_slice(&2u32.to_be_bytes());
            assert!(
                parse_feedback(&pli).keyframe,
                "{pt}/{fmt} asks for a key frame"
            );
        }

        // A report whose own length runs past its end is dropped.
        let mut broken = vec![0x80 | 1, 205, 0xff, 0xff];
        broken.extend_from_slice(&[0u8; 24]);
        assert!(parse_feedback(&broken).retransmit.is_empty());
    }

    /// The negotiated key slots are four distinct blobs.
    #[test]
    fn media_keys_carry_four_slots() {
        let keys = test_keys();
        assert_eq!(keys.video_server, [4; SRTP_BLOB_LEN]);
        assert_ne!(keys.video_viewer, keys.video_server);
    }
}

#[cfg(test)]
mod client_capture {
    use super::*;

    /// Diagnostic: open the packets a client-side capture saw with this
    /// session's own keys, and say how they compare with what the server
    /// wrote out before protecting them.
    #[test]
    fn open_the_client_side_packets() {
        let Ok(offer_body) = std::fs::read("/tmp/opencode/session-offer.bin") else {
            return;
        };
        let offer = crate::rfb::media_negotiation::MediaOffer::parse(&offer_body).unwrap();
        let keys = SessionKeys::derive(&offer.keys.video_server, false).unwrap();
        let mut receiver = SrtpReceiver::new(Arc::new(keys));
        let Ok(hex) = std::fs::read_to_string("/tmp/opencode/client-side-video.hex") else {
            return;
        };
        let mut opened = 0u32;
        let mut total_payload = 0usize;
        let mut first = Vec::new();
        for line in hex.lines() {
            if line.len() < 20 {
                continue;
            }
            let bytes: Vec<u8> = (0..line.len() / 2)
                .map(|i| u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).unwrap_or(0))
                .collect();
            if let Some(packet) = receiver.unprotect(&bytes) {
                opened += 1;
                total_payload += packet.payload.len();
                if first.len() < 8 {
                    first.push((
                        packet.ssrc,
                        packet.sequence,
                        packet.timestamp,
                        packet.payload.len(),
                    ));
                }
            }
        }
        crate::log_info!(
            "CAPTURE: opened {opened} packets, {total_payload} payload bytes; first {:?}",
            first
        );

        // Rebuild the units the way the viewer's depacketizer does and say
        // whether the stream it sees is the one the encoder produced.
        let Ok(hex) = std::fs::read_to_string("/tmp/opencode/client-side-video.hex") else {
            return;
        };
        let keys = SessionKeys::derive(&offer.keys.video_server, false).unwrap();
        let mut receiver = SrtpReceiver::new(Arc::new(keys));
        let mut pictures: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        for line in hex.lines() {
            if line.len() < 20 {
                continue;
            }
            let bytes: Vec<u8> = (0..line.len() / 2)
                .map(|i| u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).unwrap_or(0))
                .collect();
            let Some(packet) = receiver.unprotect(&bytes) else {
                continue;
            };
            // One payload is one packet of one tile picture: rebuild the
            // units of that picture and close it at the marker.
            let picture = pictures.last_mut().unwrap();
            let payload = &packet.payload;
            let kind = (payload[0] >> 1) & 0x3f;
            match kind {
                48 => {
                    let mut at = 4;
                    while at + 2 <= payload.len() {
                        let size = u16::from_be_bytes([payload[at], payload[at + 1]]) as usize;
                        at += 2;
                        if size == 0 || at + size > payload.len() {
                            break;
                        }
                        picture.push(payload[at..at + size].to_vec());
                        at += size;
                    }
                }
                49 => {
                    if payload.len() >= 6 {
                        let flags = payload[2];
                        let inner = flags & 0x3f;
                        let mut unit = vec![(payload[0] & 0x81) | (inner << 1), payload[1]];
                        unit.extend_from_slice(&payload[5..]);
                        picture.push(unit);
                    }
                }
                _ => {
                    let mut unit = payload[..2].to_vec();
                    unit.extend_from_slice(&payload[4..]);
                    picture.push(unit);
                }
            }
            if packet.marker {
                pictures.push(Vec::new());
            }
        }
        let rebuilt: Vec<&Vec<u8>> = pictures.iter().flatten().collect();
        let mut kinds: Vec<u8> = rebuilt.iter().map(|unit| (unit[0] >> 1) & 0x3f).collect();
        kinds.dedup();
        crate::log_info!(
            "CAPTURE: rebuilt {} units in {} pictures; kinds {:?}",
            rebuilt.len(),
            pictures.len(),
            kinds
        );
    }
}
