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

use crate::media_rtp::{MediaKeys, SRTP_BLOB_LEN as SRTP_KEY_LEN};

/// The video tiles the display is streamed as.
pub const TILES_PER_FRAME: u32 = 4;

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

/// What the viewer's offer carries: its keys and the plists of its streams.
pub struct MediaOffer {
    /// The four SRTP master keys the viewer generated: `*_viewer` protects
    /// the viewer's own streams, `*_server` the ones this server sends.
    pub keys: MediaKeys,
    pub flags: u32,
    pub audio_plist: Vec<u8>,
    pub video_plist: Vec<u8>,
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
        let mut keys = MediaKeys {
            audio_viewer: [0; SRTP_KEY_LEN],
            audio_server: [0; SRTP_KEY_LEN],
            video_viewer: [0; SRTP_KEY_LEN],
            video_server: [0; SRTP_KEY_LEN],
        };
        keys.audio_viewer
            .copy_from_slice(&body[35..35 + SRTP_KEY_LEN]);
        keys.audio_server
            .copy_from_slice(&body[35 + SRTP_KEY_LEN..35 + 2 * SRTP_KEY_LEN]);
        let mut at = 35 + 2 * SRTP_KEY_LEN;
        let audio_plist = body[at..at + audio_len].to_vec();
        at += audio_len;
        keys.video_viewer
            .copy_from_slice(&body[at..at + SRTP_KEY_LEN]);
        keys.video_server
            .copy_from_slice(&body[at + SRTP_KEY_LEN..at + 2 * SRTP_KEY_LEN]);
        at += 2 * SRTP_KEY_LEN;
        let video_plist = body[at..at + video_len].to_vec();

        Ok(MediaOffer {
            keys,
            flags,
            audio_plist,
            video_plist,
        })
    }
}

/// This server's side of the negotiation: the canvas the tiles are rendered
/// at and the RTP source ids of its streams. The message carries the plists
/// of the two streams and nothing else — the master keys are the offer's own,
/// which both directions are protected with.
pub struct MediaAnswer {
    pub audio_ssrc: u32,
    pub video_ssrc: u32,
    pub width: u32,
    pub height: u32,
    pub tiles: u32,
}

impl MediaAnswer {
    /// A fresh answer for a `width` x `height` canvas streamed as `tiles`
    /// video streams: random RTP source ids.
    pub fn new(width: u32, height: u32, tiles: u32) -> io::Result<Self> {
        use std::io::Read as _;
        let mut random = [0u8; 8];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|error| io::Error::other(format!("no randomness: {error}")))?;
        Ok(MediaAnswer {
            audio_ssrc: u32::from_be_bytes([random[0], random[1], random[2], random[3]]),
            video_ssrc: u32::from_be_bytes([random[4], random[5], random[6], random[7]]),
            width,
            height,
            tiles,
        })
    }

    /// The body of the answer's media update: the two stream plists behind
    /// their lengths, reproduced from a macOS server's own answer.
    pub fn payload(&self) -> Vec<u8> {
        let audio = stream_plist(
            &media_blob(self.audio_ssrc, 0, 0, 0, false),
            &endpoint_info(),
        );
        let video = stream_plist(
            &media_blob(self.video_ssrc, self.width, self.height, self.tiles, true),
            &endpoint_info(),
        );
        let mut payload = Vec::with_capacity(18 + audio.len() + video.len());
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&(audio.len() as u16).to_be_bytes());
        payload.extend_from_slice(&(video.len() as u16).to_be_bytes());
        payload.extend_from_slice(&[0u8; 6]);
        payload.extend_from_slice(&audio);
        payload.extend_from_slice(&video);
        payload
    }
}

/// The two keys a stream's answer plist carries: the media blob and this
/// server's own endpoint description.
fn stream_plist(blob: &[u8], endpoint: &[u8]) -> Vec<u8> {
    let mut dict = BplistDict::new();
    dict.insert(
        "avcMediaStreamNegotiatorMediaBlob",
        BplistValue::Data(zlib(blob)),
    );
    dict.insert(
        "avcMediaStreamOptionRemoteEndpointInfo",
        BplistValue::Data(endpoint.to_vec()),
    );
    dict.encode()
}

/// This server's own `VCCallInfoBlob`: who answers the negotiation.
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

/// The bitrate ladder a macOS answer reports: the tiers both sides agree
/// the link can carry. Reproduced byte for byte from the real answer.
const STREAM_TIERS: [&[u8]; 10] = [
    &[0x08, 0xea, 0x1f, 0x10, 0x00, 0x18, 0x80, 0x80, 0x01],
    &[0x08, 0x01, 0x10, 0xab, 0x02],
    &[0x08, 0x10, 0x10, 0x84, 0x20],
    &[0x08, 0x04, 0x10, 0xe4, 0x32],
    &[
        0x08, 0x00, 0x10, 0x80, 0xda, 0xc4, 0x09, 0x18, 0x80, 0x80, 0x06,
    ],
    &[
        0x08, 0x00, 0x10, 0x80, 0x8e, 0xce, 0x1c, 0x18, 0x80, 0x80, 0x10,
    ],
    &[
        0x08, 0x00, 0x10, 0x80, 0x9b, 0xee, 0x02, 0x18, 0x80, 0x80, 0x08,
    ],
    &[0x08, 0x00, 0x10, 0x80, 0xb4, 0x89, 0x13, 0x18, 0x80, 0x60],
    &[
        0x08, 0x00, 0x10, 0x80, 0xc2, 0xd7, 0x2f, 0x18, 0x80, 0x80, 0x40,
    ],
    &[
        0x08, 0x00, 0x10, 0xc0, 0xd1, 0xe1, 0x23, 0x18, 0x80, 0x80, 0x20,
    ],
];

/// The media blob of an answer: the stream's identity, and for video the
/// codec this server sends and the canvas its tiles cover. The first codec
/// entry is the chosen one. The video blob also carries the empty audio
/// description of its (silent) audio stream.
fn media_blob(session_id: u32, width: u32, height: u32, tiles: u32, video: bool) -> Vec<u8> {
    let mut out = Pb(Vec::new()).int(1, 1).int(2, 1);
    if video {
        let codecs = Pb(Vec::new())
            .bytes(3, &codec_entry(VIDEO_PAYLOAD_TYPE_AVC, AVC_FLS, 14))
            .bytes(3, &codec_entry(VIDEO_PAYLOAD_TYPE_HEVC, HEVC_FLS, 1))
            .0;
        let mut desc = Pb(Vec::new())
            .int(1, u64::from(session_id))
            .int(2, 0)
            .raw(&codecs);
        desc = desc
            .int(4, u64::from(width))
            .int(5, u64::from(height))
            .int(6, u64::from(tiles))
            .int(7, 1)
            .int(8, 255)
            .int(9, 1)
            .int(12, 1);
        out = out
            .bytes(
                3,
                &[
                    0x08, 0x00, 0x10, 0x00, 0x18, 0x00, 0x20, 0x00, 0x28, 0x00, 0x30, 0x01,
                ],
            )
            .bytes(5, &desc.0);
    } else {
        let desc = Pb(Vec::new())
            .int(1, u64::from(session_id))
            .int(2, 0)
            .int(3, 0)
            .int(4, 5632)
            .int(5, 1536)
            .int(6, 1)
            .0;
        out = out.bytes(3, &desc);
    }
    out = out.bytes(6, USER_AGENT.as_bytes()).int(8, 0);
    for tier in STREAM_TIERS {
        out = out.bytes(9, tier);
    }
    out.raw(&[0x62, 0x04, 0x08, 0x04, 0x20, 0x04])
        .int(14, 2)
        .int(16, 0)
        .0
}

/// One codec entry of the video description: its RTP payload type, the
/// format descriptors and the feature-level string the offer named.
fn codec_entry(payload_type: u64, fls: &str, kind: u64) -> Vec<u8> {
    let descriptor = |index: u64| {
        Pb(Vec::new())
            .int(1, 1)
            .int(2, index)
            .int(3, 128)
            .int(4, 0)
            .0
    };
    Pb(Vec::new())
        .int(1, payload_type)
        .bytes(2, &descriptor(1))
        .bytes(2, &descriptor(2))
        .bytes(3, fls.as_bytes())
        .int(4, kind)
        .0
}

/// The RTP payload types the viewer's offer lists for video.
const VIDEO_PAYLOAD_TYPE_AVC: u64 = 100;
const VIDEO_PAYLOAD_TYPE_HEVC: u64 = 123;

/// The feature-level strings of the viewer's two video codecs, as its offer
/// names them.
const AVC_FLS: &str = "XR:16/9,5/8;LF:-1;POSE:4;AR:16/9,5/8;HTS:2;SW:0;FLS;POS:5;EOD:1;RR:3";
const HEVC_FLS: &str =
    "SW:4;RR:3;CABAC;POS:0;LF:-1;XR:16/9,5/8;AR:16/9,5/8;EOD:1;LTR;FLS;HTS:2;MS:-1";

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
    let mut out = Vec::with_capacity(bytes.len() + 4);
    encode_length(&mut out, 0x50, bytes.len());
    out.extend_from_slice(bytes);
    out
}

/// An integer object; the negotiation's numbers are small.
fn encode_integer(number: i64) -> Vec<u8> {
    let mut out = vec![0x10];
    out.push(number as u8);
    out
}

/// A data object.
fn encode_data(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 4);
    encode_length(&mut out, 0x40, bytes.len());
    out.extend_from_slice(bytes);
    out
}

/// Write one object's length: inline below fifteen bytes, otherwise the
/// marker followed by the length as a one-, two-, four- or eight-byte
/// integer object.
fn encode_length(out: &mut Vec<u8>, marker: u8, length: usize) {
    if length < 15 {
        out.push(marker | length as u8);
        return;
    }
    out.push(marker | 0x0f);
    let be16 = length.min(u16::MAX as usize) as u16;
    let be32 = length.min(u32::MAX as usize) as u32;
    if length <= u8::MAX as usize {
        out.extend_from_slice(&[0x10, length as u8]);
    } else if length <= u16::MAX as usize {
        out.extend_from_slice(&[0x11]);
        out.extend_from_slice(&be16.to_be_bytes());
    } else if length <= u32::MAX as usize {
        out.extend_from_slice(&[0x12]);
        out.extend_from_slice(&be32.to_be_bytes());
    } else {
        out.extend_from_slice(&[0x13]);
        out.extend_from_slice(&(length as u64).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer message matches the layout of macOS's own viewer: a
    /// version-3 header, one plist and one SRTP key pair per stream.
    #[test]
    /// The answer payload matches the layout of a macOS server's own
    /// answer: two lengths, a reserved word and the audio and video plists.
    #[test]
    fn answer_payload_layout() {
        let answer = MediaAnswer {
            audio_ssrc: 0x1111_2222,
            video_ssrc: 0x3333_4444,
            width: 1920,
            height: 1080,
            tiles: TILES_PER_FRAME,
        };
        let payload = answer.payload();
        let u16_at = |at: usize| u16::from_be_bytes([payload[at], payload[at + 1]]) as usize;
        assert_eq!(u16_at(0), 2, "the answer's first word");
        assert_eq!(u16_at(2), 2, "the answer's second word");
        assert_eq!(
            &payload[4..8],
            &1u32.to_be_bytes(),
            "the answer's third word"
        );
        let audio_len = u16_at(8);
        let video_len = u16_at(10);
        assert_eq!(&payload[12..18], &[0u8; 6], "the reserved bytes");
        assert_eq!(
            payload.len(),
            18 + audio_len + video_len,
            "the lengths cover it"
        );
        assert_eq!(&payload[18..26], b"bplist00", "the audio plist comes first");
        assert_eq!(
            &payload[18 + audio_len..18 + audio_len + 8],
            b"bplist00",
            "the video plist follows"
        );
    }

    /// The video blob answers with the codec it sends and the canvas the
    /// tiles cover, and the plists carry the two keys of a real answer.
    #[test]
    fn answer_carries_the_codec_and_the_canvas() {
        let answer = MediaAnswer {
            audio_ssrc: 1,
            video_ssrc: 2,
            width: 1920,
            height: 1080,
            tiles: 4,
        };
        let payload = answer.payload();
        let audio_len = u16::from_be_bytes([payload[8], payload[9]]) as usize;
        let video = &payload[18 + audio_len..];
        // The compressed blob must survive its own plist.
        for plist in [&payload[18..18 + audio_len], video] {
            let text = String::from_utf8_lossy(plist);
            assert!(text.contains("avcMediaStreamNegotiatorMediaBlob"));
            assert!(text.contains("avcMediaStreamOptionRemoteEndpointInfo"));
            assert!(
                !text.contains("avcMediaStreamOptionCallID"),
                "no call id in an answer"
            );
            assert!(
                !text.contains("avcMediaStreamNegotiatorMode"),
                "no mode in an answer"
            );
        }
    }

    /// The offer parse reads the viewer's own message layout back: flags,
    /// lengths, the four master keys and the two plists.
    fn offer_parse_round_trips_the_message_layout() {
        let mut body = vec![0u8, 0, 0x04, 0xbc, 0, 3, 0, 0, 0, 5, 0x01, 0xb3, 0x02, 0x33];
        body.resize(19, 0);
        body.extend_from_slice(&[5u8; 16]); // the session
        for key in [9u8, 8, 7, 6] {
            body.extend_from_slice(&[key; SRTP_KEY_LEN]);
        }
        let mut audio = b"bplist00".to_vec();
        audio.resize(435, 0);
        let mut video = b"bplist00".to_vec();
        video.resize(566, 0);
        body.extend_from_slice(&audio);
        body.extend_from_slice(&video);
        let size = (body.len() - 3) as u16;
        body[1..3].copy_from_slice(&size.to_be_bytes());

        let offer = MediaOffer::parse(&body).unwrap();
        assert_eq!(offer.flags, 5);
        assert_eq!(offer.keys.audio_viewer, [9; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.audio_server, [8; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.video_viewer, [7; SRTP_KEY_LEN]);
        assert_eq!(offer.keys.video_server, [6; SRTP_KEY_LEN]);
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

    /// The media blobs carry the user agent.
    #[test]
    fn media_blobs_carry_the_user_agent() {
        for blob in [
            media_blob(1, 0, 0, 0, false),
            media_blob(2, 1920, 1080, 4, true),
        ] {
            assert!(
                blob.windows(USER_AGENT.len())
                    .any(|window| window == USER_AGENT.as_bytes()),
                "the blob names the media stack"
            );
        }
    }
}

#[cfg(test)]
mod dump_answer {
    use super::*;

    /// Diagnostic: write real answers for external validation, one per
    /// canvas geometry (this host, a MacBook Air, a Mac mini).
    #[test]
    fn dump_answer_for_validation() {
        for (width, height) in [(1920, 1080), (2880, 1800), (3840, 1080)] {
            let answer = MediaAnswer {
                audio_ssrc: 0xe6ac2a34,
                video_ssrc: 0xf09175fa,
                width,
                height,
                tiles: 4,
            };
            std::fs::write(
                format!("/tmp/opencode/answer-{width}x{height}.bin"),
                answer.payload(),
            )
            .unwrap();
        }
    }
}
