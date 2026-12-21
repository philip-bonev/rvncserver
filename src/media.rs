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

//! H.264 encoding of the captured framebuffer through the system FFmpeg
//! libraries, for the High Performance media streams.
//!
//! This is the one place where the project talks to libavcodec: the captured
//! BGRA pixels go in and Annex-B H.264 NAL units come out. The encoder is
//! configured once per media stream; a key frame can be requested at any
//! time, which re-opens the encoder so that the next frame is an IDR.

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

/// One H.264 encoder: BGRA frames in, Annex-B NAL units out.
pub struct H264Encoder {
    width: u32,
    height: u32,
    frame_rate: i32,
    bit_rate: usize,
    encoder: ffmpeg::encoder::Video,
    scaler: Scaler,
    frame: Frame,
    pts: i64,
    config: Vec<u8>,
    config_done: bool,
}

impl H264Encoder {
    /// Open an encoder for `width` x `height` at `fps` frames per second.
    ///
    /// A black key frame is encoded at once: it produces the SPS/PPS the
    /// media negotiation carries and leaves the stream ready to start from an
    /// IDR.
    pub fn new(width: u32, height: u32, fps: u32, bit_rate: usize) -> io::Result<Self> {
        init_ffmpeg();
        let mut encoder = Self {
            width,
            height,
            frame_rate: fps as i32,
            bit_rate,
            encoder: open_encoder(width, height, fps, bit_rate)?,
            scaler: Scaler::get(
                Pixel::BGRA,
                width,
                height,
                Pixel::YUV420P,
                width,
                height,
                Flags::BILINEAR,
            )
            .map_err(|error| {
                io::Error::other(format!("could not set up the pixel scaler: {error}"))
            })?,
            frame: Frame::new(Pixel::YUV420P, width, height),
            pts: 0,
            config: Vec::new(),
            config_done: false,
        };
        let black = vec![0u8; width as usize * height as usize * 4];
        let _ = encoder.encode(&black, true)?;
        encoder.config_done = true;
        Ok(encoder)
    }

    /// The SPS/PPS pair describing the stream, in Annex-B form: what the
    /// media negotiation calls the codec configuration.
    pub fn codec_config(&self) -> &[u8] {
        &self.config
    }

    /// Encode one BGRA frame and return the NAL units it produced. With
    /// `key_frame` the frame is an IDR, which also carries fresh SPS/PPS.
    pub fn encode(&mut self, bgra: &[u8], key_frame: bool) -> io::Result<Vec<Vec<u8>>> {
        if bgra.len() < self.width as usize * self.height as usize * 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the frame is smaller than the encoder's dimensions",
            ));
        }
        if key_frame {
            // Re-opening the encoder is the portable way to force an IDR.
            self.encoder = open_encoder(
                self.width,
                self.height,
                self.frame_rate as u32,
                self.bit_rate,
            )?;
        }

        // The BGRA source into the scaler's own input frame, respecting the
        // plane stride the library allocates.
        let mut source = Frame::new(Pixel::BGRA, self.width, self.height);
        for row in 0..self.height as usize {
            let start = row * self.width as usize * 4;
            let end = start + self.width as usize * 4;
            let stride = source.stride(0);
            let row_start = row * stride;
            source.data_mut(0)[row_start..row_start + self.width as usize * 4]
                .copy_from_slice(&bgra[start..end]);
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
                            if matches!(nal_type(&unit), Some(7) | Some(8)) && !self.config_done {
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

/// Open the libx264 encoder with the low-latency settings a live desktop
/// stream needs.
fn open_encoder(
    width: u32,
    height: u32,
    fps: u32,
    bit_rate: usize,
) -> io::Result<ffmpeg::encoder::Video> {
    let codec = ffmpeg::encoder::find(ffmpeg::codec::Id::H264)
        .ok_or_else(|| io::Error::other("the system FFmpeg has no H.264 encoder"))?;
    let context = ffmpeg::codec::Context::new();
    let mut builder: VideoEncoderBuilder = context.encoder().video().map_err(|error| {
        io::Error::other(format!("could not open an H.264 video encoder: {error}"))
    })?;
    builder.set_width(width);
    builder.set_height(height);
    builder.set_format(Pixel::YUV420P);
    builder.set_time_base((1, fps as i32));
    builder.set_frame_rate(Some((fps as i32, 1)));
    builder.set_bit_rate(bit_rate);
    builder.set_gop(fps * 2);
    // The AVCodecContext defaults (qmin 2, qmax 31, qdiff 3, qcompress 0.5
    // and friends) trip x264's "broken ffmpeg default settings" guard, which
    // exists to catch exactly an unconfigured context. Set the rate-control
    // fields explicitly; this is the one place the AVCodecContext layout is
    // touched, and only through the accessor the crate exposes.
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
    builder
        .open_as_with(codec, options)
        .map_err(|error| io::Error::other(format!("the H.264 encoder would not open: {error}")))
}

/// The NAL unit type of an Annex-B unit, if this is one. The unit carries
/// its start code.
fn nal_type(unit: &[u8]) -> Option<u8> {
    let start = if unit.len() > 4 && unit[..4] == [0, 0, 0, 1] {
        4
    } else if unit.len() > 3 && unit[..3] == [0, 0, 1] {
        3
    } else {
        0
    };
    unit.get(start).map(|byte| byte & 0x1f)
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

    /// The encoder produces a key frame with SPS and PPS, and the codec
    /// configuration the media negotiation carries is those units.
    #[test]
    fn h264_encoder_produces_a_keyframe_with_codec_config() {
        let mut encoder = H264Encoder::new(64, 48, 30, 1_000_000).unwrap();
        let config = encoder.codec_config().to_vec();
        assert!(!config.is_empty(), "the codec configuration is known");

        let frame = vec![77u8; 64 * 48 * 4];
        let units = encoder.encode(&frame, true).unwrap();
        let types: Vec<u8> = units.iter().filter_map(|unit| nal_type(unit)).collect();
        assert!(
            types.contains(&5) || types.contains(&1),
            "the key frame has a slice: {types:?}"
        );
        // The configuration is Annex-B SPS/PPS.
        let config_types: Vec<u8> = split_annex_b(&config)
            .iter()
            .filter_map(|unit| nal_type(unit))
            .collect();
        assert_eq!(
            config_types,
            vec![7, 8],
            "the configuration is SPS then PPS"
        );
    }

    /// Subsequent frames encode without repeating the codec configuration.
    #[test]
    fn h264_encoder_encodes_following_frames() {
        let mut encoder = H264Encoder::new(64, 48, 30, 1_000_000).unwrap();
        let frame = vec![77u8; 64 * 48 * 4];
        let _ = encoder.encode(&frame, true).unwrap();
        let units = encoder.encode(&frame, false).unwrap();
        assert!(!units.is_empty(), "the frame produced data");
        for unit in &units {
            assert!(
                !matches!(nal_type(unit), Some(7) | Some(8)),
                "the configuration is not repeated in a delta frame"
            );
        }
    }

    /// Both Annex-B and length-prefixed packets split into units.
    #[test]
    fn split_annex_b_handles_both_packagings() {
        let annex_b = [0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3];
        let units = split_annex_b(&annex_b);
        assert_eq!(units.len(), 2);
        assert_eq!(nal_type(&units[0]), Some(7));
        assert_eq!(nal_type(&units[1]), Some(8));

        // Lengths large enough not to resemble a start code themselves.
        let avcc = [0, 0, 0, 2, 0x67, 9, 0, 0, 0, 3, 0x68, 4, 5];
        let units = split_annex_b(&avcc);
        assert_eq!(units.len(), 2);
        assert_eq!(nal_type(&units[0]), Some(7));
        assert_eq!(nal_type(&units[1]), Some(8));
    }
}
