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

//! Tight framebuffer-update encoding (RFB encoding type 7).
//!
//! Every rectangle is sent with the cheapest method that fits its content:
//! a solid fill, a palette filter (2 or up to 256 colours), JPEG for
//! photographic content when the client advertised a quality level, or a
//! plain copy through one of four persistent zlib streams.
//!
//! Wire-format invariants this module maintains:
//!
//! - Rectangles are at most [`MAX_TIGHT_WIDTH`] pixels wide; the caller
//!   splits wider rectangles before sending them.
//! - Filtered data shorter than 12 bytes is sent uncompressed and without a
//!   length prefix, as both sides can derive that size from the rectangle
//!   geometry and filter id.
//! - Each compressed chunk decodes to exactly its own data and ends at
//!   exactly one zlib sync-flush boundary (see
//!   [`StreamCompressor`](super::encoding::StreamCompressor)): clients
//!   re-bind their zlib stream per rectangle and some drop decoded data on
//!   chunks that end mid-block or carry trailing empty blocks.
//! - The gradient filter is never emitted, so clients never need to apply
//!   it. Palette and copy filters cover the content worth filtering.
//!
//! The client's compression-level and JPEG-quality pseudo-encodings are
//! hints only; both map onto levels 0-9 as in the protocol.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::AtomicBool;

use flate2::Compression;
use jpeg_encoder::{ColorType, Encoder};

use crate::framebuffer::DamageRect;

use super::encoding::{FrameView, StreamCompressor};
use super::pixel::PixelFormat;
use super::{invalid_data, write_all_interruptible};

/// Maximum Tight rectangle width: the encoding cannot describe more.
pub(super) const MAX_TIGHT_WIDTH: u32 = 2048;

/// Filtered data shorter than this is sent uncompressed, without a length
/// prefix: the decoder derives the size from the rectangle geometry.
const MIN_COMPRESSED: usize = 12;

/// The compact length representation covers at most 2^22-1 bytes.
const MAX_COMPACT_LEN: usize = 0x3f_ffff;

/// Rectangles whose raw data is smaller than this are sent as compressed
/// pixels: a JPEG frame header would outweigh the saving.
const MIN_JPEG_BYTES: usize = 2048;

/// zlib stream for two-colour palette data (TightVNC's stream convention).
const STREAM_PALETTE_2: usize = 0;
/// zlib stream for palette data of up to 256 colours.
const STREAM_PALETTE: usize = 1;
/// zlib stream for unfiltered pixel data.
const STREAM_COPY: usize = 2;

/// Filter id of the palette filter.
const FILTER_PALETTE: u8 = 1;

/// Per-client Tight state: the four persistent zlib streams and the
/// compression hints the client advertised.
pub(super) struct TightState {
    streams: [StreamCompressor; 4],
    /// Streams rebuilt since the last rectangle; the next control byte must
    /// tell the client to reset them (NOTE1 in the protocol).
    pending_reset: [bool; 4],
    /// JPEG quality hint 0-9 (9 is highest), `None` when the client did not
    /// advertise one and JPEG must not be used.
    jpeg_quality: Option<u8>,
    /// Deflate level 0-9 for the zlib streams.
    compression_level: u32,
}

impl TightState {
    pub(super) fn new(compression_level: u32) -> Self {
        let compression = Compression::new(compression_level);
        Self {
            streams: std::array::from_fn(|_| StreamCompressor::new(compression)),
            pending_reset: [false; 4],
            jpeg_quality: None,
            compression_level,
        }
    }

    /// Apply the JPEG quality hint (0-9). `None` disables JPEG compression.
    pub(super) fn set_jpeg_quality(&mut self, level: Option<u8>) {
        self.jpeg_quality = level.filter(|level| *level <= 9);
    }

    /// Apply the compression-level hint (0-9), falling back to the
    /// configured level. A level change rebuilds the zlib streams, and the
    /// next control byte then signals the client to reset them.
    pub(super) fn set_compression_level(&mut self, level: Option<u8>, configured: u32) {
        let level = match level {
            Some(hint) if u32::from(hint) <= 9 => u32::from(hint),
            _ => configured,
        };
        if level != self.compression_level {
            self.compression_level = level;
            let compression = Compression::new(level);
            self.streams = std::array::from_fn(|_| StreamCompressor::new(compression));
            self.pending_reset = [true; 4];
        }
    }

    /// Take the stream-reset bits for the next rectangle's control byte.
    fn take_resets(&mut self) -> u8 {
        let mut resets = 0u8;
        for (index, pending) in self.pending_reset.iter_mut().enumerate() {
            if *pending {
                resets |= 1 << index;
                *pending = false;
            }
        }
        resets
    }
}

pub(super) fn send_tight_rectangle(
    stream: &mut (impl Read + Write),
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
    state: &mut TightState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    if rectangle.width == 0 || rectangle.height == 0 {
        return Err(invalid_data("zero-sized Tight rectangle"));
    }
    if rectangle.width > MAX_TIGHT_WIDTH {
        return Err(invalid_data("Tight rectangle exceeds 2048 pixels in width"));
    }
    let pixel_count = usize::try_from(rectangle.width)
        .ok()
        .and_then(|width| width.checked_mul(rectangle.height as usize))
        .ok_or_else(|| invalid_data("Tight rectangle size overflows"))?;

    let tpixel_len = tpixel_len(pixel_format);
    let pixels = extract_tpixels(view, rectangle, pixel_format)?;

    if is_solid(&pixels, tpixel_len) {
        let control = 0x80 | state.take_resets();
        write_all_interruptible(stream, &[control], shutdown)?;
        return write_all_interruptible(stream, &pixels[..tpixel_len], shutdown);
    }

    if let Some(palette) = build_palette(&pixels, pixel_count, rectangle.width as usize, tpixel_len)
    {
        return send_palette_rectangle(stream, &palette, state, shutdown);
    }

    if jpeg_wanted(state, pixel_format, pixel_count, tpixel_len) {
        if let Some(jpeg) = encode_jpeg(view, rectangle, state.jpeg_quality.unwrap_or(0))? {
            let control = 0x90 | state.take_resets();
            let mut prefix = Vec::with_capacity(4);
            prefix.push(control);
            push_compact_length(&mut prefix, jpeg.len())?;
            write_all_interruptible(stream, &prefix, shutdown)?;
            return write_all_interruptible(stream, &jpeg, shutdown);
        }
    }

    let control = [state.take_resets() | ((STREAM_COPY as u8) << 4)];
    write_all_interruptible(stream, &control, shutdown)?;
    write_filtered(stream, &pixels, &mut state.streams[STREAM_COPY], shutdown)
}

/// Byte length of one `TPIXEL`: three RGB bytes when the negotiated format
/// allows the compact form, else the full `PIXEL`.
fn tpixel_len(pixel_format: PixelFormat) -> usize {
    if tight_rgb3(pixel_format) {
        3
    } else {
        pixel_format.bytes_per_pixel()
    }
}

/// True when `TPIXEL` collapses to three bytes R, G, B: 32 bits per pixel,
/// depth 24, exactly eight bits per colour component, and byte-aligned
/// component shifts (the compact form every Tight decoder derives the same
/// way; a format outside this recipe uses full `PIXEL`s).
fn tight_rgb3(pixel_format: PixelFormat) -> bool {
    pixel_format.bits_per_pixel == 32
        && pixel_format.depth == 24
        && pixel_format.red_max == 255
        && pixel_format.green_max == 255
        && pixel_format.blue_max == 255
        && (pixel_format.red_shift | pixel_format.green_shift | pixel_format.blue_shift) & 7 == 0
}

/// Convert the rectangle's pixels to `TPIXEL` bytes, row-major.
fn extract_tpixels(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    pixel_format: PixelFormat,
) -> io::Result<Vec<u8>> {
    let tpixel_len = tpixel_len(pixel_format);
    let capacity = usize::try_from(rectangle.width)
        .ok()
        .and_then(|width| width.checked_mul(rectangle.height as usize))
        .and_then(|pixels| pixels.checked_mul(tpixel_len))
        .ok_or_else(|| invalid_data("Tight rectangle size overflows"))?;
    let mut pixels = Vec::new();
    pixels
        .try_reserve_exact(capacity)
        .map_err(|error| io::Error::other(format!("could not allocate Tight pixels: {error}")))?;
    let rgb3 = tight_rgb3(pixel_format);
    let bytes_per_pixel = pixel_format.bytes_per_pixel();
    for y in rectangle.y..rectangle.y + rectangle.height {
        for x in rectangle.x..rectangle.x + rectangle.width {
            let bgra = view.pixel(x, y)?;
            if rgb3 {
                pixels.extend_from_slice(&[bgra[2], bgra[1], bgra[0]]);
            } else {
                let encoded = pixel_format.encode(&bgra);
                pixels.extend_from_slice(&encoded[..bytes_per_pixel]);
            }
        }
    }
    Ok(pixels)
}

fn is_solid(pixels: &[u8], tpixel_len: usize) -> bool {
    let first = &pixels[..tpixel_len];
    pixels[tpixel_len..]
        .chunks_exact(tpixel_len)
        .all(|p| p == first)
}

/// An indexed rectangle: up to 256 `TPIXEL` palette entries and one index
/// per pixel, in first-appearance order.
struct PaletteImage {
    /// Palette entries, `tpixel_len` bytes each, index 0 first.
    entries: Vec<u8>,
    /// One palette index per pixel of the rectangle.
    indices: Vec<u8>,
    tpixel_len: usize,
    width: usize,
}
impl PaletteImage {
    fn color_count(&self) -> usize {
        self.entries.len() / self.tpixel_len
    }

    /// Palette indices bit-packed per row for two-colour rectangles: the
    /// most significant bit is the leftmost pixel and rows start on bytes.
    fn packed_indices(&self) -> Vec<u8> {
        let row_bytes = self.width.div_ceil(8);
        let height = self.indices.len() / self.width;
        let mut packed = vec![0u8; row_bytes * height];
        for y in 0..height {
            for x in 0..self.width {
                if self.indices[y * self.width + x] & 1 != 0 {
                    packed[y * row_bytes + x / 8] |= 0x80 >> (x % 8);
                }
            }
        }
        packed
    }
}

/// Build a palette image when the rectangle has 2..=256 distinct colours.
fn build_palette(
    pixels: &[u8],
    pixel_count: usize,
    width: usize,
    tpixel_len: usize,
) -> Option<PaletteImage> {
    let mut entries: Vec<u8> = Vec::with_capacity(tpixel_len * 4);
    let mut indices: Vec<u8> = Vec::with_capacity(pixel_count);
    let mut lookup: HashMap<[u8; 4], u8> = HashMap::new();
    for pixel in pixels.chunks_exact(tpixel_len) {
        let mut key = [0u8; 4];
        key[..tpixel_len].copy_from_slice(pixel);
        let index = match lookup.get(&key) {
            Some(index) => *index,
            None => {
                if entries.len() / tpixel_len >= 256 {
                    return None;
                }
                let index = (entries.len() / tpixel_len) as u8;
                entries.extend_from_slice(pixel);
                lookup.insert(key, index);
                index
            }
        };
        indices.push(index);
    }
    if entries.len() / tpixel_len < 2 {
        // A solid rectangle is a fill, not a palette.
        return None;
    }
    Some(PaletteImage {
        entries,
        indices,
        tpixel_len,
        width,
    })
}

fn send_palette_rectangle(
    stream: &mut (impl Read + Write),
    palette: &PaletteImage,
    state: &mut TightState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let colors = palette.color_count();
    let stream_index = if colors == 2 {
        STREAM_PALETTE_2
    } else {
        STREAM_PALETTE
    };
    let control = state.take_resets() | ((stream_index as u8) << 4) | 0x40;
    write_all_interruptible(stream, &[control, FILTER_PALETTE], shutdown)?;

    let mut preamble = Vec::with_capacity(1 + palette.entries.len());
    preamble.push((colors - 1) as u8);
    preamble.extend_from_slice(&palette.entries);
    write_all_interruptible(stream, &preamble, shutdown)?;

    if colors == 2 {
        let packed = palette.packed_indices();
        write_filtered(stream, &packed, &mut state.streams[stream_index], shutdown)
    } else {
        write_filtered(
            stream,
            &palette.indices,
            &mut state.streams[stream_index],
            shutdown,
        )
    }
}

/// Send filtered data: uncompressed when tiny, else compact length and a
/// self-contained compressed chunk of the stream.
fn write_filtered(
    stream: &mut (impl Read + Write),
    data: &[u8],
    compressor: &mut StreamCompressor,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    if data.len() < MIN_COMPRESSED {
        return write_all_interruptible(stream, data, shutdown);
    }
    let compressed = compressor.compress_sync(data)?;
    let mut prefix = Vec::with_capacity(4);
    push_compact_length(&mut prefix, compressed.len())?;
    write_all_interruptible(stream, &prefix, shutdown)?;
    write_all_interruptible(stream, &compressed, shutdown)
}

/// Append the Tight compact length representation (1-3 bytes).
fn push_compact_length(out: &mut Vec<u8>, length: usize) -> io::Result<()> {
    if length <= 0x7f {
        out.push(length as u8);
    } else if length <= 0x3fff {
        out.push(0x80 | (length as u8 & 0x7f));
        out.push((length >> 7) as u8);
    } else if length <= MAX_COMPACT_LEN {
        out.push(0x80 | (length as u8 & 0x7f));
        out.push(0x80 | ((length >> 7) as u8 & 0x7f));
        out.push((length >> 14) as u8);
    } else {
        return Err(invalid_data("Tight chunk exceeds the compact length limit"));
    }
    Ok(())
}

/// Whether JPEG may pay off for this rectangle: the client asked for a
/// quality level, the pixel format allows it, and the data is worth a
/// frame header.
fn jpeg_wanted(
    state: &TightState,
    pixel_format: PixelFormat,
    pixel_count: usize,
    tpixel_len: usize,
) -> bool {
    state.jpeg_quality.is_some()
        && matches!(pixel_format.bits_per_pixel, 16 | 32)
        && pixel_count.saturating_mul(tpixel_len) >= MIN_JPEG_BYTES
}

/// Map the client's quality hint (0-9) to a JPEG quality (1-100). The
/// hint is a tradeoff suggestion, not a defined size or fidelity.
fn jpeg_quality(level: u8) -> u8 {
    30 + 7 * level.min(9)
}

/// JPEG-encode the rectangle as RGB888. Returns `None` when the encoded
/// frame does not fit the compact length representation, in which case the
/// caller falls back to compressed pixels.
fn encode_jpeg(
    view: &FrameView<'_>,
    rectangle: DamageRect,
    quality_level: u8,
) -> io::Result<Option<Vec<u8>>> {
    let pixel_count = usize::try_from(rectangle.width)
        .ok()
        .and_then(|width| width.checked_mul(rectangle.height as usize))
        .ok_or_else(|| invalid_data("Tight rectangle size overflows"))?;
    let capacity = pixel_count
        .checked_mul(3)
        .ok_or_else(|| invalid_data("Tight rectangle size overflows"))?;
    let mut rgb = Vec::new();
    rgb.try_reserve_exact(capacity).map_err(|error| {
        io::Error::other(format!("could not allocate Tight JPEG pixels: {error}"))
    })?;
    for y in rectangle.y..rectangle.y + rectangle.height {
        for x in rectangle.x..rectangle.x + rectangle.width {
            let bgra = view.pixel(x, y)?;
            rgb.extend_from_slice(&[bgra[2], bgra[1], bgra[0]]);
        }
    }

    let width = u16::try_from(rectangle.width)
        .map_err(|_| invalid_data("Tight rectangle width exceeds JPEG limits"))?;
    let height = u16::try_from(rectangle.height)
        .map_err(|_| invalid_data("Tight rectangle height exceeds JPEG limits"))?;
    let mut jpeg = Vec::new();
    Encoder::new(Sink(&mut jpeg), jpeg_quality(quality_level))
        .encode(&rgb, width, height, ColorType::Rgb)
        .map_err(|error| io::Error::other(format!("Tight JPEG encoding failed: {error}")))?;
    if jpeg.len() > MAX_COMPACT_LEN {
        return Ok(None);
    }
    Ok(Some(jpeg))
}

/// Writer target for the JPEG encoder, which consumes its writer.
struct Sink<'a>(&'a mut Vec<u8>);

impl Write for Sink<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framebuffer::Frame;
    use std::io::Cursor;
    use std::sync::atomic::AtomicBool;

    fn frame_with(width: u32, height: u32, mut fill: impl FnMut(u32, u32) -> [u8; 4]) -> Frame {
        let mut pixels = vec![0u8; (width * height * 4) as usize];
        for y in 0..height {
            for x in 0..width {
                let bgra = fill(x, y);
                let i = ((y * width + x) * 4) as usize;
                pixels[i..i + 4].copy_from_slice(&bgra);
            }
        }
        Frame::new(width, height, pixels).unwrap()
    }

    fn send(frame: &Frame, state: &mut TightState) -> Vec<u8> {
        let view = FrameView::plain(frame);
        let rectangle = DamageRect {
            x: 0,
            y: 0,
            width: frame.width,
            height: frame.height,
        };
        let shutdown = AtomicBool::new(false);
        let mut sink = Cursor::new(Vec::new());
        send_tight_rectangle(
            &mut sink,
            &view,
            rectangle,
            PixelFormat::DEFAULT,
            state,
            &shutdown,
        )
        .unwrap();
        sink.into_inner()
    }

    #[test]
    fn compact_length_round_trips_through_its_encoding() {
        for length in [0usize, 1, 127, 128, 16_383, 16_384, 0x3f_ffff] {
            let mut out = Vec::new();
            push_compact_length(&mut out, length).unwrap();
            let decoded = if out[0] & 0x80 == 0 {
                out[0] as usize
            } else if out[1] & 0x80 == 0 {
                ((out[0] & 0x7f) as usize) | ((out[1] as usize) << 7)
            } else {
                ((out[0] & 0x7f) as usize)
                    | (((out[1] & 0x7f) as usize) << 7)
                    | ((out[2] as usize) << 14)
            };
            assert_eq!(decoded, length, "length {length} round trip");
        }
        let mut out = Vec::new();
        assert!(push_compact_length(&mut out, MAX_COMPACT_LEN + 1).is_err());
    }

    #[test]
    fn solid_rectangles_are_fills() {
        let frame = frame_with(2, 2, |_, _| [0x10, 0x20, 0x30, 0xFF]);
        let mut state = TightState::new(1);
        let wire = send(&frame, &mut state);
        // Fill: control byte 0x80 and one TPIXEL (R, G, B).
        assert_eq!(wire, vec![0x80, 0x30, 0x20, 0x10]);
    }

    #[test]
    fn two_color_rectangles_use_a_bit_packed_palette() {
        let frame = frame_with(10, 2, |x, _| {
            if x % 2 == 0 {
                [0x00, 0x00, 0x00, 0xFF]
            } else {
                [0xFF, 0xFF, 0xFF, 0xFF]
            }
        });
        let mut state = TightState::new(1);
        let wire = send(&frame, &mut state);
        // Palette filter on stream 0: control, filter id, palette size 2,
        // two TPIXELs, then 10 pixels as two packed rows (2 bytes), which is
        // below the compression threshold and goes out uncompressed.
        assert_eq!(wire[0], 0x40, "stream 0 with filter id");
        assert_eq!(wire[1], FILTER_PALETTE);
        assert_eq!(wire[2], 1, "palette size minus one");
        assert_eq!(&wire[3..6], &[0, 0, 0]);
        assert_eq!(&wire[6..9], &[0xFF, 0xFF, 0xFF]);
        // Leftmost pixel is index 0 (black), so bits alternate 0, 1, ... and
        // each row is padded to a byte boundary.
        assert_eq!(
            &wire[9..],
            &[0b0101_0101, 0b0100_0000, 0b0101_0101, 0b0100_0000]
        );
    }

    #[test]
    fn many_color_rectangles_fall_back_to_compressed_pixels() {
        // The colours are unique per (x, y): too many for any palette.
        let frame = frame_with(64, 64, |x, y| {
            [(x + y) as u8, (x + 2 * y) as u8, (2 * x + y) as u8, 0xFF]
        });
        let mut state = TightState::new(1);
        let wire = send(&frame, &mut state);
        // Copy filter on stream 2 without a filter-id byte.
        assert_eq!(wire[0], 0x20);
        let (length, prefix) = decode_compact_length(&wire[1..]);
        assert_eq!(
            length,
            wire.len() - 1 - prefix,
            "compact length matches data"
        );
        assert!(wire.ends_with(&[0x00, 0x00, 0xFF, 0xFF]), "one sync flush");
        let mut decompressor = flate2::Decompress::new(true);
        let mut scratch = vec![0u8; 64 * 64 * 3 * 2];
        decompressor
            .decompress(
                &wire[1 + prefix..],
                &mut scratch,
                flate2::FlushDecompress::Sync,
            )
            .unwrap();
        assert_eq!(decompressor.total_out() as usize, 64 * 64 * 3);
    }

    fn decode_compact_length(data: &[u8]) -> (usize, usize) {
        if data[0] & 0x80 == 0 {
            (data[0] as usize, 1)
        } else if data[1] & 0x80 == 0 {
            (((data[0] & 0x7f) as usize) | ((data[1] as usize) << 7), 2)
        } else {
            (
                ((data[0] & 0x7f) as usize)
                    | (((data[1] & 0x7f) as usize) << 7)
                    | ((data[2] as usize) << 14),
                3,
            )
        }
    }

    #[test]
    fn small_filtered_data_is_sent_uncompressed() {
        // 3x1 rectangle with three colours: 3 index bytes are below the
        // 12-byte threshold, so the indices go out without a length prefix.
        let frame = frame_with(3, 1, |x, _| match x {
            0 => [0x00, 0x00, 0x00, 0xFF],
            1 => [0xFF, 0xFF, 0xFF, 0xFF],
            _ => [0x00, 0x00, 0xFF, 0xFF],
        });
        let mut state = TightState::new(1);
        let wire = send(&frame, &mut state);
        // Palette on stream 1: control, filter id, palette size 3, entries.
        assert_eq!(wire[0], 0x50);
        assert_eq!(wire[1], FILTER_PALETTE);
        assert_eq!(wire[2], 2, "palette size minus one");
        // TPIXELs in first-appearance order: black, white, red.
        assert_eq!(&wire[3..6], &[0, 0, 0]);
        assert_eq!(&wire[6..9], &[0xFF, 0xFF, 0xFF]);
        assert_eq!(&wire[9..12], &[0xFF, 0, 0]);
        // Uncompressed indices, no length prefix.
        assert_eq!(&wire[12..], &[0, 1, 2]);
    }

    #[test]
    fn jpeg_rectangles_carry_a_jfif_frame() {
        let frame = frame_with(64, 64, |x, y| {
            // Colours unique per (x, y): too many for a palette.
            [(x + y) as u8, (x + 2 * y) as u8, (2 * x + y) as u8, 0xFF]
        });
        let mut state = TightState::new(1);
        state.set_jpeg_quality(Some(6));
        let wire = send(&frame, &mut state);
        assert_eq!(wire[0], 0x90, "JPEG method");
        let (length, prefix) = decode_compact_length(&wire[1..]);
        let data = &wire[1 + prefix..];
        assert_eq!(data.len(), length);
        assert_eq!(&data[..2], &[0xFF, 0xD8], "JPEG SOI");
        assert_eq!(&data[data.len() - 2..], &[0xFF, 0xD9], "JPEG EOI");
    }

    #[test]
    fn no_jpeg_without_a_client_quality_hint() {
        let frame = frame_with(64, 64, |x, y| {
            [(x + y) as u8, (x + 2 * y) as u8, (2 * x + y) as u8, 0xFF]
        });
        let mut state = TightState::new(1);
        let wire = send(&frame, &mut state);
        assert_ne!(wire[0], 0x90);
    }

    #[test]
    fn compression_level_changes_reset_the_streams() {
        let mut state = TightState::new(1);
        assert_eq!(state.take_resets(), 0);
        state.set_compression_level(Some(2), 1);
        assert_eq!(state.take_resets(), 0b1111);
        assert_eq!(state.take_resets(), 0);
        // The same level again does not reset anything.
        state.set_compression_level(Some(2), 1);
        assert_eq!(state.take_resets(), 0);
    }

    #[test]
    fn wide_rectangles_are_rejected_not_split() {
        let frame = frame_with(2100, 1, |_, _| [0, 0, 0, 0xFF]);
        let view = FrameView::plain(&frame);
        let shutdown = AtomicBool::new(false);
        let mut sink = Cursor::new(Vec::new());
        let mut state = TightState::new(1);
        let result = send_tight_rectangle(
            &mut sink,
            &view,
            DamageRect {
                x: 0,
                y: 0,
                width: 2100,
                height: 1,
            },
            PixelFormat::DEFAULT,
            &mut state,
            &shutdown,
        );
        assert!(result.is_err());
    }
}
