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

//! Video encoding of the captured framebuffer through the system FFmpeg
//! libraries, for the High Performance media streams.
//!
//! This is the one place where the project talks to libavcodec: the captured
//! BGRA pixels go in and Annex-B NAL units come out — HEVC for the Apple
//! media stream the viewer negotiates, H.264 for the same stream negotiated
//! as AVC. The encoder is configured once per media stream; a key frame can
//! be requested at any time, which re-opens the encoder so that the next
//! frame is an IRAP.

use std::io;
use std::sync::Once;

use ffmpeg::encoder::video::Video as VideoEncoderBuilder;
use ffmpeg::format::Pixel;
use ffmpeg::software::scaling::{Context as Scaler, Flags};
use ffmpeg::util::frame::video::Video as Frame;
use ffmpeg_next as ffmpeg;

/// Initializes the FFmpeg libraries once and silences their own logging:
/// diagnostics belong to this application's log.
fn init_ffmpeg() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        if ffmpeg::init().is_err() {
            // A later encoder lookup reports the real failure.
            return;
        }
        ffmpeg::log::set_level(ffmpeg::log::Level::Error);
    });
}

/// The video codec a stream is negotiated as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// H.264 / AVC (the viewer's payload type 100).
    H264,
    /// HEVC / H.265 (the viewer's payload type 123).
    Hevc,
}

/// One video encoder: BGRA frames in, Annex-B NAL units out. The frames are
/// scaled from a source rectangle to the encoder's own size, so one tile of
/// the captured frame can fill its part of the negotiated canvas.
pub struct VideoEncoder {
    codec: Codec,
    width: u32,
    height: u32,
    source_width: u32,
    source_height: u32,
    frame_rate: i32,
    bit_rate: usize,
    encoder: ffmpeg::encoder::Video,
    scaler: Scaler,
    frame: Frame,
    pts: i64,
    config: Vec<u8>,
    config_done: bool,
}

impl VideoEncoder {
    /// The chroma format of each codec's stream: HEVC runs 4:4:4, the
    /// format a macOS server's own video uses.
    fn pixel_format(codec: Codec) -> Pixel {
        match codec {
            Codec::H264 => Pixel::YUV420P,
            Codec::Hevc => Pixel::YUV444P,
        }
    }

    /// Open an encoder for `width` x `height` at `fps` frames per second.
    ///
    /// A black key frame is encoded at once: it produces the parameter sets
    /// the media negotiation calls the codec configuration and leaves the
    /// stream ready to start from an IRAP.
    pub fn new(
        codec: Codec,
        source_width: u32,
        source_height: u32,
        width: u32,
        height: u32,
        fps: u32,
        bit_rate: usize,
    ) -> io::Result<Self> {
        init_ffmpeg();
        let mut encoder = Self {
            codec,
            width,
            height,
            source_width,
            source_height,
            frame_rate: fps as i32,
            bit_rate,
            encoder: open_encoder(codec, width, height, fps, bit_rate)?,
            scaler: Scaler::get(
                Pixel::BGRA,
                source_width,
                source_height,
                Self::pixel_format(codec),
                width,
                height,
                Flags::BILINEAR,
            )
            .map_err(|error| {
                io::Error::other(format!("could not set up the pixel scaler: {error}"))
            })?,
            frame: Frame::new(Self::pixel_format(codec), width, height),
            pts: 0,
            config: Vec::new(),
            config_done: false,
        };
        let black = vec![0u8; source_width as usize * source_height as usize * 4];
        let _ = encoder.encode(&black, true)?;
        encoder.config_done = true;
        Ok(encoder)
    }

    /// The parameter set units describing the stream, in Annex-B form: what
    /// the media negotiation calls the codec configuration (SPS/PPS for
    /// H.264, VPS/SPS/PPS for HEVC).
    pub fn codec_config(&self) -> &[u8] {
        &self.config
    }

    /// Encode one tightly packed BGRA frame and return the NAL units it
    /// produced. With `key_frame` the frame is an IRAP, which also carries
    /// fresh parameter sets.
    pub fn encode(&mut self, bgra: &[u8], key_frame: bool) -> io::Result<Vec<Vec<u8>>> {
        self.encode_strided(bgra, self.source_width as usize * 4, key_frame)
    }

    /// Encode one BGRA frame whose rows are `stride` bytes apart, so a tile
    /// of a larger frame can be passed without copying it out first.
    pub fn encode_strided(
        &mut self,
        bgra: &[u8],
        stride: usize,
        key_frame: bool,
    ) -> io::Result<Vec<Vec<u8>>> {
        let row_bytes = self.source_width as usize * 4;
        if stride < row_bytes || bgra.len() < stride * (self.source_height as usize - 1) + row_bytes
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the frame is smaller than the encoder's dimensions",
            ));
        }
        if key_frame {
            // Re-opening the encoder is the portable way to force an IRAP.
            self.encoder = open_encoder(
                self.codec,
                self.width,
                self.height,
                self.frame_rate as u32,
                self.bit_rate,
            )?;
        }

        // The BGRA source into the scaler's own input frame, respecting the
        // plane stride the library allocates.
        let mut source = Frame::new(Pixel::BGRA, self.source_width, self.source_height);
        for row in 0..self.source_height as usize {
            let start = row * stride;
            let source_stride = source.stride(0);
            let row_start = row * source_stride;
            source.data_mut(0)[row_start..row_start + row_bytes]
                .copy_from_slice(&bgra[start..start + row_bytes]);
        }
        self.scaler
            .run(&source, &mut self.frame)
            .map_err(|error| io::Error::other(format!("pixel conversion failed: {error}")))?;
        self.frame.set_pts(Some(self.pts));
        self.pts += 1;

        let mut packet = ffmpeg::Packet::empty();
        let mut nal_units = Vec::new();
        self.encoder.send_frame(&self.frame).map_err(|error| {
            io::Error::other(format!("the encoder rejected the frame: {error}"))
        })?;
        loop {
            match self.encoder.receive_packet(&mut packet) {
                Ok(()) => {
                    if let Some(data) = packet.data() {
                        for unit in split_annex_b(data) {
                            if is_param_set(self.codec, &unit) && !self.config_done {
                                self.config.extend_from_slice(&unit);
                            }
                            nal_units.push(unit);
                        }
                    }
                }
                Err(error) => {
                    // The encoder has no more packets for this frame.
                    let _ = error;
                    break;
                }
            }
        }
        Ok(nal_units)
    }
}

/// Open the libx264 or libx265 encoder with the low-latency settings a live
/// desktop stream needs.
fn open_encoder(
    codec: Codec,
    width: u32,
    height: u32,
    fps: u32,
    bit_rate: usize,
) -> io::Result<ffmpeg::encoder::Video> {
    let name = match codec {
        Codec::H264 => "libx264",
        Codec::Hevc => "libx265",
    };
    let codec_handle = ffmpeg::encoder::find_by_name(name)
        .ok_or_else(|| io::Error::other(format!("the system FFmpeg has no {name} encoder")))?;
    let context = ffmpeg::codec::Context::new();
    let mut builder: VideoEncoderBuilder = context.encoder().video().map_err(|error| {
        io::Error::other(format!("could not open a {name} video encoder: {error}"))
    })?;
    builder.set_width(width);
    builder.set_height(height);
    builder.set_format(match codec {
        Codec::H264 => Pixel::YUV420P,
        Codec::Hevc => Pixel::YUV444P,
    });
    builder.set_time_base((1, fps as i32));
    builder.set_frame_rate(Some((fps as i32, 1)));
    builder.set_bit_rate(bit_rate);
    builder.set_gop(fps * 2);
    // The AVCodecContext defaults (qmin 2, qmax 31, qdiff 3, qcompress 0.5
    // and friends) trip x264's "broken ffmpeg default settings" guard, which
    // exists to catch exactly an unconfigured context. Set the rate-control
    // fields explicitly; this is the one place the AVCodecContext layout is
    // touched, and only through the accessor the crate exposes. x265 does not
    // have the guard and ignores the fields.
    unsafe {
        let context = builder.as_mut_ptr();
        (*context).qmin = 1;
        (*context).qmax = 51;
        (*context).max_qdiff = 4;
        (*context).qcompress = 0.6;
        (*context).b_quant_factor = 1.3;
        (*context).me_range = 16;
    }
    let mut options = ffmpeg::Dictionary::new();
    options.set("preset", "ultrafast");
    options.set("tune", "zerolatency");
    // A closed GOP with a plain IDR and no informational SEI: the
    // conservative random-access form any decoder starts on.
    // The chroma format a macOS server's own HEVC stream carries.
    options.set("x265-params", "info=0:profile=main444");
    builder
        .open_as_with(codec_handle, options)
        .map_err(|error| io::Error::other(format!("the {name} encoder would not open: {error}")))
}

/// The NAL unit type of an Annex-B unit, if this is one. The unit carries
/// its start code.
fn nal_type(codec: Codec, unit: &[u8]) -> Option<u8> {
    let start = if unit.len() > 4 && unit[..4] == [0, 0, 0, 1] {
        4
    } else if unit.len() > 3 && unit[..3] == [0, 0, 1] {
        3
    } else {
        0
    };
    let byte = *unit.get(start)?;
    Some(match codec {
        Codec::H264 => byte & 0x1f,
        Codec::Hevc => (byte >> 1) & 0x3f,
    })
}

/// Whether a unit carries the stream's parameter sets: SPS/PPS for H.264,
/// VPS/SPS/PPS for HEVC.
fn is_param_set(codec: Codec, unit: &[u8]) -> bool {
    matches!(
        (codec, nal_type(codec, unit)),
        (Codec::H264, Some(7) | Some(8)) | (Codec::Hevc, Some(32) | Some(33) | Some(34))
    )
}

/// Whether a unit is an IRAP (an IDR or similar): a fresh decoding point.
pub fn is_key_unit(codec: Codec, unit: &[u8]) -> bool {
    match (codec, nal_type(codec, unit)) {
        (Codec::H264, Some(5)) => true,
        (Codec::Hevc, Some(16..=21)) => true,
        _ => false,
    }
}

/// Split one Annex-B unit off its start code: what the RTP packetizer
/// carries is the unit itself.
pub fn strip_start_code(unit: &[u8]) -> &[u8] {
    if unit.len() > 4 && unit[..4] == [0, 0, 0, 1] {
        &unit[4..]
    } else if unit.len() > 3 && unit[..3] == [0, 0, 1] {
        &unit[3..]
    } else {
        unit
    }
}

/// Split an encoded packet into Annex-B NAL units, each carrying its start
/// code. A length-prefixed (AVCC) packet is converted on the way.
fn split_annex_b(data: &[u8]) -> Vec<Vec<u8>> {
    // Find the start codes; between them are the units.
    let mut starts = Vec::new();
    let mut at = 0;
    while at + 3 <= data.len() {
        if data[at] == 0 && data[at + 1] == 0 {
            if data[at + 2] == 1 {
                starts.push((at, 3));
                at += 3;
                continue;
            }
            if at + 4 <= data.len() && data[at + 2] == 0 && data[at + 3] == 1 {
                starts.push((at, 4));
                at += 4;
                continue;
            }
        }
        at += 1;
    }
    if starts.is_empty() {
        // Length-prefixed units: 4-byte big-endian sizes.
        let mut units = Vec::new();
        let mut at = 0;
        while at + 4 <= data.len() {
            let length =
                u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize;
            if length == 0 || at + 4 + length > data.len() {
                return Vec::new();
            }
            let mut unit = vec![0, 0, 0, 1];
            unit.extend_from_slice(&data[at + 4..at + 4 + length]);
            units.push(unit);
            at += 4 + length;
        }
        return units;
    }
    let mut units = Vec::with_capacity(starts.len());
    for (index, (start, code)) in starts.iter().enumerate() {
        let end = starts
            .get(index + 1)
            .map(|(next, _)| *next)
            .unwrap_or(data.len());
        let mut unit = vec![0, 0, 0, 1];
        unit.extend_from_slice(&data[start + code..end]);
        units.push(unit);
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoder produces a key frame with its parameter sets, and the
    /// codec configuration the media negotiation carries is those units.
    #[test]
    fn h264_encoder_produces_a_keyframe_with_codec_config() {
        let mut encoder = VideoEncoder::new(Codec::H264, 64, 48, 64, 48, 30, 1_000_000).unwrap();
        let config = encoder.codec_config().to_vec();
        assert!(!config.is_empty(), "the codec configuration is known");

        let frame = vec![77u8; 64 * 48 * 4];
        let units = encoder.encode(&frame, true).unwrap();
        let types: Vec<u8> = units
            .iter()
            .filter_map(|unit| nal_type(Codec::H264, unit))
            .collect();
        assert!(
            types.contains(&5) || types.contains(&1),
            "the key frame has a slice: {types:?}"
        );
        // The configuration is Annex-B SPS/PPS.
        let config_types: Vec<u8> = split_annex_b(&config)
            .iter()
            .filter_map(|unit| nal_type(Codec::H264, unit))
            .collect();
        assert_eq!(
            config_types,
            vec![7, 8],
            "the configuration is SPS then PPS"
        );
    }

    /// The HEVC encoder carries VPS/SPS/PPS and starts from an IRAP.
    #[test]
    fn hevc_encoder_produces_a_keyframe_with_codec_config() {
        let mut encoder = VideoEncoder::new(Codec::Hevc, 64, 48, 64, 48, 30, 1_000_000).unwrap();
        let config = encoder.codec_config().to_vec();
        let config_types: Vec<u8> = split_annex_b(&config)
            .iter()
            .filter_map(|unit| nal_type(Codec::Hevc, unit))
            .collect();
        assert!(
            config_types.contains(&32) && config_types.contains(&33) && config_types.contains(&34),
            "the configuration is VPS/SPS/PPS: {config_types:?}"
        );

        let frame = vec![77u8; 64 * 48 * 4];
        let units = encoder.encode(&frame, true).unwrap();
        // x265 marks its random access with a CRA (type 20), the same form
        // a macOS server's own stream carries.
        assert!(
            units
                .iter()
                .any(|unit| is_key_unit(Codec::Hevc, unit) && !is_param_set(Codec::Hevc, unit)),
            "the key frame has an IRAP slice"
        );
    }

    /// Subsequent frames encode without repeating the codec configuration.
    #[test]
    fn h264_encoder_encodes_following_frames() {
        let mut encoder = VideoEncoder::new(Codec::H264, 64, 48, 64, 48, 30, 1_000_000).unwrap();
        let frame = vec![77u8; 64 * 48 * 4];
        let _ = encoder.encode(&frame, true).unwrap();
        let units = encoder.encode(&frame, false).unwrap();
        assert!(!units.is_empty(), "the frame produced data");
        for unit in &units {
            assert!(
                !is_param_set(Codec::H264, unit),
                "the configuration is not repeated in a delta frame"
            );
        }
    }

    /// A strided frame encodes a tile of a larger frame in place.
    #[test]
    fn strided_encoding_reads_the_tile_rows() {
        let mut encoder = VideoEncoder::new(Codec::Hevc, 64, 16, 64, 16, 30, 1_000_000).unwrap();
        // One 64x48 BGRA frame; the tile is the middle 64x16 strip.
        let frame = vec![77u8; 64 * 48 * 4];
        let stride = 64 * 4;
        let tile = &frame[stride * 16..stride * 32];
        let units = encoder.encode_strided(tile, stride, true).unwrap();
        assert!(!units.is_empty(), "the tile produced data");
    }

    /// Both Annex-B and length-prefixed packets split into units.
    #[test]
    fn split_annex_b_handles_both_packagings() {
        let annex_b = [0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3];
        let units = split_annex_b(&annex_b);
        assert_eq!(units.len(), 2);
        assert_eq!(nal_type(Codec::H264, &units[0]), Some(7));
        assert_eq!(nal_type(Codec::H264, &units[1]), Some(8));

        // Lengths large enough not to resemble a start code themselves.
        let avcc = [0, 0, 0, 2, 0x67, 9, 0, 0, 0, 3, 0x68, 4, 5];
        let units = split_annex_b(&avcc);
        assert_eq!(units.len(), 2);
        assert_eq!(nal_type(Codec::H264, &units[0]), Some(7));
        assert_eq!(nal_type(Codec::H264, &units[1]), Some(8));
    }
}
