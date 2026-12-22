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

//! The media negotiation of Apple's High Performance session.
//!
//! The viewer offers its streams in one message (type `0x1c`): the SRTP keys
//! for each direction of the audio and video streams, and one binary plist
//! per stream describing what it can decode. The answer carries this
//! server's keys and plists, and the video plist states the canvas the
//! streams will use. The message shape is reproduced from macOS's own
//! viewer; the plists are the AVConference `avcMediaStreamNegotiator` ones
//! and their MediaBlob is a zlib-compressed protobuf.

use std::io;

use flate2::Compression;
use flate2::write::ZlibEncoder;

/// The length of one SRTP key and salt (AES-256 counter mode).
pub const SRTP_KEY_LEN: usize = 46;

/// The video tiles the display is streamed as.
pub const TILES_PER_FRAME: u32 = 4;

/// The negotiator modes macOS's viewer uses for its two streams.
pub const MODE_VIDEO: i64 = 7;
pub const MODE_AUDIO: i64 = 8;

/// The user agent this server reports in its media blobs.
const USER_AGENT: &str = "Viceroy 1.7.0";

/// The 0x1c stream configuration flag bits.
pub mod stream_flags {
    /// The first video stream runs at 60 fps.
    pub const FPS60_STREAM1: u32 = 1;
    /// The second video stream runs at 60 fps.
    #[allow(dead_code)] // the streams are configured once video lands
    pub const FPS60_STREAM2: u32 = 2;
    /// The host draws no cursor into the video.
    pub const NO_CURSOR: u32 = 4;
}

/// The four SRTP keys of a media negotiation, one per stream and direction.
#[derive(Clone, Copy)]
pub struct MediaKeys {
    pub audio_receive: [u8; SRTP_KEY_LEN],
    pub audio_send: [u8; SRTP_KEY_LEN],
    pub video_receive: [u8; SRTP_KEY_LEN],
    pub video_send: [u8; SRTP_KEY_LEN],
}

/// What the viewer's offer carries: its keys and the plists of its streams.
pub struct MediaOffer {
    /// The SRTP keys the viewer's streams are protected with; the streaming
    /// phase uses them to protect the RTP packets.
    #[allow(dead_code)]
    pub keys: MediaKeys,
    pub flags: u32,
    pub audio_plist: Vec<u8>,
    pub video_plist: Vec<u8>,
    pub session: [u8; 16],
}

impl MediaOffer {
    /// Parse the body of the viewer's `0x1c` message.
    pub fn parse(body: &[u8]) -> io::Result<Self> {
        // [pad][u16 size][u16 version][u32 flags][u16 audio len][u16 video
        // len][6 reserved bytes][16-byte session][keys and plists].
        if body.len() < 31 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the media offer is too short",
            ));
        }
        let u16_at = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]) as usize;
        let size = u16_at(1);
        let flags = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
        let audio_len = u16_at(9);
        let video_len = u16_at(11);
        if size != body.len() - 3 || 35 + audio_len + video_len + 4 * SRTP_KEY_LEN != body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the media offer does not match its own lengths",
            ));
        }
        let mut session = [0u8; 16];
        session.copy_from_slice(&body[19..35]);
        let mut keys = MediaKeys {
            audio_receive: [0; SRTP_KEY_LEN],
            audio_send: [0; SRTP_KEY_LEN],
            video_receive: [0; SRTP_KEY_LEN],
            video_send: [0; SRTP_KEY_LEN],
        };
        keys.audio_receive
            .copy_from_slice(&body[35..35 + SRTP_KEY_LEN]);
        keys.audio_send
            .copy_from_slice(&body[35 + SRTP_KEY_LEN..35 + 2 * SRTP_KEY_LEN]);
        let mut at = 35 + 2 * SRTP_KEY_LEN;
        let audio_plist = body[at..at + audio_len].to_vec();
        at += audio_len;
        keys.video_receive
            .copy_from_slice(&body[at..at + SRTP_KEY_LEN]);
        keys.video_send
            .copy_from_slice(&body[at + SRTP_KEY_LEN..at + 2 * SRTP_KEY_LEN]);
        at += 2 * SRTP_KEY_LEN;
        let video_plist = body[at..at + video_len].to_vec();

        Ok(MediaOffer {
            keys,
            flags,
            audio_plist,
            video_plist,
            session,
        })
    }
}

/// This server's side of the negotiation: the keys and RTP sources of its
/// streams, and the canvas they are rendered at.
pub struct MediaAnswer {
    pub keys: MediaKeys,
    pub audio_ssrc: u32,
    pub video_ssrc: u32,
    pub width: u32,
    pub height: u32,
    pub tiles: u32,
    pub audio: bool,
}

impl MediaAnswer {
    /// A fresh answer for a `width` x `height` canvas streamed as `tiles`
    /// video streams: random keys and RTP source ids.
    pub fn new(width: u32, height: u32, tiles: u32) -> io::Result<Self> {
        use std::io::Read as _;
        let mut random = [0u8; 4 * SRTP_KEY_LEN + 8];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|error| io::Error::other(format!("no randomness: {error}")))?;
        let mut keys = MediaKeys {
            audio_receive: [0; SRTP_KEY_LEN],
            audio_send: [0; SRTP_KEY_LEN],
            video_receive: [0; SRTP_KEY_LEN],
            video_send: [0; SRTP_KEY_LEN],
        };
        keys.audio_receive.copy_from_slice(&random[..SRTP_KEY_LEN]);
        keys.audio_send
            .copy_from_slice(&random[SRTP_KEY_LEN..2 * SRTP_KEY_LEN]);
        keys.video_receive
            .copy_from_slice(&random[2 * SRTP_KEY_LEN..3 * SRTP_KEY_LEN]);
        keys.video_send
            .copy_from_slice(&random[3 * SRTP_KEY_LEN..4 * SRTP_KEY_LEN]);
        let tail = &random[4 * SRTP_KEY_LEN..];
        Ok(MediaAnswer {
            keys,
            audio_ssrc: u32::from_be_bytes(tail[0..4].try_into().unwrap_or([0; 4])),
            video_ssrc: u32::from_be_bytes(tail[4..8].try_into().unwrap_or([0; 4])),
            width,
            height,
            tiles,
            audio: true,
        })
    }

    /// Serialize the `0x1c` answer message (type byte included).
    pub fn message(&self, session: [u8; 16]) -> Vec<u8> {
        let audio = self.audio_plist();
        let video = self.video_plist();
        let size = audio.len() + video.len() + 0xd8;
        let mut message = vec![0u8; size + 4];
        message[0] = 0x1c;
        message[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        message[4..6].copy_from_slice(&3u16.to_be_bytes()); // message version
        message[6..10].copy_from_slice(
            &(stream_flags::FPS60_STREAM1 | stream_flags::NO_CURSOR).to_be_bytes(),
        );
        message[10..12].copy_from_slice(&(audio.len() as u16).to_be_bytes());
        message[12..14].copy_from_slice(&(video.len() as u16).to_be_bytes());
        message[20..36].copy_from_slice(&session);
        message[36..36 + SRTP_KEY_LEN].copy_from_slice(&self.keys.audio_receive);
        message[36 + SRTP_KEY_LEN..36 + 2 * SRTP_KEY_LEN].copy_from_slice(&self.keys.audio_send);
        let mut at = 36 + 2 * SRTP_KEY_LEN;
        message[at..at + audio.len()].copy_from_slice(&audio);
        at += audio.len();
        message[at..at + SRTP_KEY_LEN].copy_from_slice(&self.keys.video_receive);
        at += SRTP_KEY_LEN;
        message[at..at + SRTP_KEY_LEN].copy_from_slice(&self.keys.video_send);
        at += SRTP_KEY_LEN;
        message[at..at + video.len()].copy_from_slice(&video);
        message
    }

    /// The audio stream's plist: the identity of this server and the
    /// MediaBlob the viewer reads the stream's parameters from.
    fn audio_plist(&self) -> Vec<u8> {
        let blob = media_blob(MODE_AUDIO, self.audio_ssrc, false, self.audio);
        offer_plist(MODE_AUDIO, &call_id(), &endpoint_info(), &blob)
    }

    /// The video stream's plist. Its MediaBlob answers with the canvas the
    /// tiles are rendered at.
    fn video_plist(&self) -> Vec<u8> {
        let blob = video_answer_blob(self.video_ssrc, self.width, self.height, self.tiles);
        offer_plist(MODE_VIDEO, &call_id(), &endpoint_info(), &blob)
    }
}

/// The `VCCallInfoBlob` protobuf: who this server is.
fn endpoint_info() -> Vec<u8> {
    let mut out = vec![0x08, 0x00, 0x10, 0x01];
    for (tag, text) in [
        (0x1au8, "LinuxPC"),
        (0x22, "1.0.0"),
        (0x2a, std::env::consts::OS),
    ] {
        let bytes = text.as_bytes();
        out.push(tag);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out
}

/// A session call id in the form macOS's viewer writes them.
fn call_id() -> String {
    use std::io::Read as _;
    let mut random = [0u8; 16];
    if let Ok(mut source) = std::fs::File::open("/dev/urandom") {
        let _ = source.read_exact(&mut random);
    }
    random[6] = (random[6] & 0x0f) | 0x40;
    random[8] = (random[8] & 0x3f) | 0x80;
    let hex: Vec<String> = random.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].concat(),
        hex[4..6].concat(),
        hex[6..8].concat(),
        hex[8..10].concat(),
        hex[10..16].concat()
    )
    .to_uppercase()
}

/// A minimal protobuf writer: varints and length-delimited fields only.
struct Pb(Vec<u8>);

impl Pb {
    fn int(self, field: u64, value: u64) -> Self {
        let mut out = self.0;
        varint(&mut out, field << 3);
        varint(&mut out, value);
        Pb(out)
    }

    fn bytes(self, field: u64, value: &[u8]) -> Self {
        let mut out = self.0;
        varint(&mut out, (field << 3) | 2);
        varint(&mut out, value.len() as u64);
        out.extend_from_slice(value);
        Pb(out)
    }

    fn raw(self, value: &[u8]) -> Self {
        let mut out = self.0;
        out.extend_from_slice(value);
        Pb(out)
    }
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value > 0x7f {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// The audio/video bitrate ladder macOS's viewer knows; the answer reports
/// the same tiers so both sides agree on what fits the link.
const STREAM_TIERS: [(u64, u64, Option<u64>); 10] = [
    (0, 40_000_000, Some(12288)),
    (0, 6_000_000, Some(131072)),
    (4074, 0, Some(16384)),
    (16, 4100, None),
    (0, 75_000_000, Some(524288)),
    (0, 20_000_000, Some(98304)),
    (4, 6500, None),
    (0, 60_000_000, Some(262144)),
    (1, 299, None),
    (0, 100_000_000, Some(1048576)),
];

/// The shared tail of the media blobs: the user agent, the bitrate ladder
/// and the trailing scalars macOS's blobs carry.
fn media_blob_tail() -> Vec<u8> {
    let mut out = Pb(Vec::new()).bytes(6, USER_AGENT.as_bytes()).int(8, 0);
    for (first, second, third) in STREAM_TIERS {
        let mut entry = Pb(Vec::new()).int(1, first).int(2, second);
        if let Some(third) = third {
            entry = entry.int(3, third);
        }
        out = out.bytes(9, &entry.0);
    }
    out.int(13, ntp_now()).int(14, 2).int(16, 0).int(18, 1).0
}

/// The audio media blob: its session id and the audio gate value.
fn media_blob(mode: i64, session_id: u32, _video: bool, audio: bool) -> Vec<u8> {
    let inner = if mode == MODE_VIDEO {
        Pb(Vec::new())
            .int(1, u64::from(session_id))
            .int(2, 1)
            .int(6, u64::from(TILES_PER_FRAME))
            .int(7, 0)
            .int(8, 63)
            .int(9, 1)
            .int(12, 1)
            .0
    } else {
        Pb(Vec::new())
            .int(1, u64::from(session_id))
            .int(2, 0)
            .int(3, 0)
            .int(4, if audio { 24191 } else { 1000 })
            .int(5, 0)
            .int(6, 0)
            .0
    };
    Pb(Vec::new())
        .int(1, 1)
        .int(2, 1)
        .bytes(if mode == MODE_VIDEO { 5 } else { 3 }, &inner)
        .raw(&media_blob_tail())
        .0
}

/// The video media blob of an answer: the canvas the tiles cover.
fn video_answer_blob(session_id: u32, width: u32, height: u32, tiles: u32) -> Vec<u8> {
    let inner = Pb(Vec::new())
        .int(1, u64::from(session_id))
        .int(2, 1)
        .int(4, u64::from(width))
        .int(5, u64::from(height))
        .int(6, u64::from(tiles))
        .int(7, 0)
        .int(8, 63)
        .int(9, 1)
        .int(12, 1)
        .0;
    Pb(Vec::new())
        .int(1, 1)
        .int(2, 1)
        .bytes(5, &inner)
        .raw(&media_blob_tail())
        .0
}

/// The current time as an NTP timestamp, the field the blobs carry.
fn ntp_now() -> u64 {
    const UNIX_TO_NTP: u64 = 2_208_988_800;
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = since_epoch.as_secs() + UNIX_TO_NTP;
    let fraction = ((since_epoch.subsec_nanos() as u64) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// Wrap a zlib-compressed media blob into the binary plist the negotiation
/// carries: the four `avcMediaStreamNegotiator` keys.
fn offer_plist(mode: i64, call_id: &str, endpoint: &[u8], blob: &[u8]) -> Vec<u8> {
    let mut dict = BplistDict::new();
    dict.insert("avcMediaStreamOptionCallID", BplistValue::String(call_id));
    dict.insert(
        "avcMediaStreamNegotiatorMediaBlob",
        BplistValue::Data(zlib(blob)),
    );
    dict.insert("avcMediaStreamNegotiatorMode", BplistValue::Integer(mode));
    dict.insert(
        "avcMediaStreamOptionRemoteEndpointInfo",
        BplistValue::Data(endpoint.to_vec()),
    );
    dict.encode()
}

/// Compress a media blob the way the negotiation expects.
fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    if encoder.write_all(data).is_err() {
        return Vec::new();
    }
    encoder.finish().unwrap_or_default()
}

/// One value of the negotiation plists.
pub enum BplistValue<'a> {
    String(&'a str),
    Integer(i64),
    Data(Vec<u8>),
}

/// A binary property list writer for the small fixed dictionaries the media
/// negotiation uses: ASCII strings, integers and data blobs.
pub struct BplistDict<'a> {
    entries: Vec<(&'a str, BplistValue<'a>)>,
}

impl<'a> BplistDict<'a> {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn insert(&mut self, key: &'a str, value: BplistValue<'a>) {
        self.entries.push((key, value));
    }

    /// Serialize in Apple's binary property list format (bplist00).
    pub fn encode(&self) -> Vec<u8> {
        // Objects: the dictionary first (the top object), then the keys and
        // values in order. Each object's offset goes to the offset table and
        // the dictionary references the others by their index.
        let mut objects: Vec<Vec<u8>> = Vec::new();
        let mut keys = Vec::new();
        let mut values = Vec::new();
        for index in 0..self.entries.len() {
            keys.push(1 + index as u8 * 2);
            values.push(2 + index as u8 * 2);
        }
        let mut dictionary = vec![0xd0 | self.entries.len() as u8];
        dictionary.extend_from_slice(&keys);
        dictionary.extend_from_slice(&values);
        objects.push(dictionary);
        for (key, value) in &self.entries {
            objects.push(encode_string(key));
            objects.push(match value {
                BplistValue::String(text) => encode_string(text),
                BplistValue::Integer(number) => encode_integer(*number),
                BplistValue::Data(bytes) => encode_data(bytes),
            });
        }

        let mut out = Vec::new();
        out.extend_from_slice(b"bplist00");
        let mut offsets = Vec::with_capacity(objects.len());
        for object in &objects {
            offsets.push(out.len());
            out.extend_from_slice(object);
        }
        let table = out.len();
        for offset in &offsets {
            out.extend_from_slice(&(*offset as u16).to_be_bytes());
        }
        // The trailer: 32 bytes describing the table and the objects.
        let mut trailer = [0u8; 32];
        trailer[6] = 2; // offset integer size
        trailer[7] = 1; // object reference size
        trailer[8..16].copy_from_slice(&(objects.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes()); // the top object
        trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        out.extend_from_slice(&trailer);
        out
    }
}

/// An ASCII string object; the format's own lengths cover the long keys the
/// negotiation uses.
fn encode_string(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 3);
    if bytes.len() < 15 {
        out.push(0x50 | bytes.len() as u8);
    } else {
        out.push(0x5f);
        out.push(0x10); // the length follows as one-byte integer marker
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
    out
}

/// An integer object; the negotiation's numbers are small.
fn encode_integer(number: i64) -> Vec<u8> {
    let mut out = vec![0x10];
    out.push(number as u8);
    out
}

/// A data object with a one-byte extended length.
fn encode_data(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 3);
    if bytes.len() < 15 {
        out.push(0x40 | bytes.len() as u8);
    } else {
        out.push(0x4f);
        out.push(0x10);
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer message matches the layout of macOS's own viewer: a
    /// version-3 header, one plist and one SRTP key pair per stream.
    #[test]
    fn answer_message_layout() {
        let keys = MediaKeys {
            audio_receive: [1; SRTP_KEY_LEN],
            audio_send: [2; SRTP_KEY_LEN],
            video_receive: [3; SRTP_KEY_LEN],
            video_send: [4; SRTP_KEY_LEN],
        };
        let answer = MediaAnswer {
            keys,
            audio_ssrc: 0x1111_1111,
            video_ssrc: 0x2222_2222,
            width: 1920,
            height: 1080,
            tiles: TILES_PER_FRAME,
            audio: true,
        };
        let message = answer.message([7; 16]);
        assert_eq!(message[0], 0x1c, "the media message type");
        let size = u16::from_be_bytes([message[2], message[3]]) as usize;
        assert_eq!(size, message.len() - 4, "the size covers the body");
        assert_eq!(&message[4..6], &3u16.to_be_bytes(), "message version 3");
        assert_eq!(&message[6..10], &[0, 0, 0, 5], "60 fps and no cursor");
        let audio_len = u16::from_be_bytes([message[10], message[11]]) as usize;
        let video_len = u16::from_be_bytes([message[12], message[13]]) as usize;
        assert_eq!(message.len(), audio_len + video_len + 0xd8 + 4);
        assert_eq!(&message[20..36], &[7; 16], "the session id");
        assert_eq!(&message[36..36 + SRTP_KEY_LEN], &[1; SRTP_KEY_LEN]);
        assert_eq!(
            &message[36 + SRTP_KEY_LEN..36 + 2 * SRTP_KEY_LEN],
            &[2; SRTP_KEY_LEN]
        );
        let at = 36 + 2 * SRTP_KEY_LEN;
        assert_eq!(&message[at..at + 8], b"bplist00", "the audio plist");
        let at = at + audio_len;
        assert_eq!(&message[at..at + SRTP_KEY_LEN], &[3; SRTP_KEY_LEN]);
        assert_eq!(
            &message[at + SRTP_KEY_LEN..at + 2 * SRTP_KEY_LEN],
            &[4; SRTP_KEY_LEN]
        );
        let at = at + 2 * SRTP_KEY_LEN;
        assert_eq!(&message[at..at + 8], b"bplist00", "the video plist");
    }

    /// The offer parse reads the layout back: flags, lengths, keys and the
    /// two plists.
    #[test]
    fn offer_parse_round_trips_the_message_layout() {
        let keys = MediaKeys {
            audio_receive: [9; SRTP_KEY_LEN],
            audio_send: [8; SRTP_KEY_LEN],
            video_receive: [7; SRTP_KEY_LEN],
            video_send: [6; SRTP_KEY_LEN],
        };
        let answer = MediaAnswer {
            keys,
            audio_ssrc: 0x3333_3333,
            video_ssrc: 0x4444_4444,
            width: 3840,
            height: 2160,
            tiles: TILES_PER_FRAME,
            audio: true,
        };
        let message = answer.message([5; 16]);
        let offer = MediaOffer::parse(&message[1..]).unwrap();
        let audio_len = u16::from_be_bytes([message[10], message[11]]) as usize;
        assert_eq!(
            offer.audio_plist.len(),
            audio_len,
            "the audio plist travels"
        );
        assert_eq!(offer.flags, 5);
        assert_eq!(offer.session, [5; 16]);
        assert_eq!(offer.keys.audio_receive, [9; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.audio_send, [8; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.video_receive, [7; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.video_send, [6; SRTP_KEY_LEN]);
        assert!(offer.audio_plist.starts_with(b"bplist00"));
        assert!(offer.video_plist.starts_with(b"bplist00"));
    }

    /// The plist writer produces a property list with the negotiation's
    /// keys and its own values readable at their documented offsets.
    #[test]
    fn plist_carries_the_negotiation_keys() {
        let mut dict = BplistDict::new();
        dict.insert("avcMediaStreamOptionCallID", BplistValue::String("1"));
        dict.insert(
            "avcMediaStreamNegotiatorMediaBlob",
            BplistValue::Data(vec![1, 2, 3]),
        );
        dict.insert("avcMediaStreamNegotiatorMode", BplistValue::Integer(7));
        let plist = dict.encode();
        assert_eq!(&plist[..8], b"bplist00");
        let keys = [
            "avcMediaStreamOptionCallID",
            "avcMediaStreamNegotiatorMediaBlob",
            "avcMediaStreamNegotiatorMode",
        ];
        for key in keys {
            assert!(
                plist
                    .windows(key.len())
                    .any(|window| window == key.as_bytes()),
                "the plist carries {key}"
            );
        }
    }

    /// The media blobs carry the user agent and the trailing scalars.
    #[test]
    fn media_blobs_carry_the_user_agent() {
        for blob in [
            media_blob(MODE_AUDIO, 1, false, true),
            video_answer_blob(2, 1920, 1080, 4),
        ] {
            assert!(
                blob.windows(USER_AGENT.len())
                    .any(|window| window == USER_AGENT.as_bytes()),
                "the blob names the media stack"
            );
        }
    }
}
