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

//! Transport-neutral framebuffer representation.
//!
//! Captured frames are normalized to tightly packed, top-down BGRA pixels.
//! The RFB implementation only sees this type, so it does not depend on
//! PipeWire formats, strides, crops, or buffer orientation.

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use lamco_pipewire::{FrameBuffer, PixelFormat, VideoFrame};

use crate::cursor::{CursorSnapshot, CursorStore, CursorUpdate};

/// A normalized frame ready for transmission.
///
/// `data` is always tightly packed, top-down BGRA with exactly
/// `width * height * 4` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Tightly packed BGRA pixel data.
    pub data: Arc<Vec<u8>>,
    /// Damage in normalized framebuffer coordinates. `Full` means damage
    /// metadata was unavailable and consumers must refresh the whole frame.
    pub damage: FrameDamage,
    /// Optional PipeWire sequence number used to detect dropped frames.
    pub source_sequence: Option<u64>,
}

/// A rectangle in normalized framebuffer coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    /// Left edge in pixels.
    pub x: u32,
    /// Top edge in pixels.
    pub y: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// Capture damage information associated with a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameDamage {
    /// No reliable damage metadata; refresh the full framebuffer.
    Full,
    /// Regions known to have changed. An empty vector means no visible pixels
    /// changed in this frame.
    Regions(Vec<DamageRect>),
}

/// Latest frame and accumulated damage since a caller's prior sequence.
#[derive(Debug, Clone)]
pub struct FrameChanges {
    /// Latest publication sequence represented by this snapshot.
    pub sequence: u64,
    /// Latest complete framebuffer image.
    pub frame: Arc<Frame>,
    /// Damage accumulated since the requested sequence.
    pub damage: FrameDamage,
}

impl Frame {
    /// Create a normalized frame from already tightly packed BGRA data.
    pub fn new(width: u32, height: u32, data: Vec<u8>) -> Result<Self, FrameError> {
        if width == 0 || height == 0 {
            return Err(FrameError::InvalidDimensions);
        }

        let expected = expected_len(width, height)?;
        if data.len() != expected {
            return Err(FrameError::InvalidBufferSize {
                expected,
                actual: data.len(),
            });
        }

        Ok(Self {
            width,
            height,
            data: Arc::new(data),
            damage: FrameDamage::Full,
            source_sequence: None,
        })
    }

    /// Normalize a PipeWire frame.
    ///
    /// The initial implementation supports CPU-mapped 32-bit formats only.
    /// It handles padded strides, crops, and bottom-up buffers. Non-identity
    /// transforms are rejected rather than transmitted incorrectly.
    pub fn from_video_frame(frame: &VideoFrame) -> Result<Self, FrameError> {
        let data = match &frame.buffer {
            FrameBuffer::Memory(data) => data,
            FrameBuffer::DmaBuf(_) => return Err(FrameError::UnsupportedBuffer),
        };

        if frame.width == 0 || frame.height == 0 {
            return Err(FrameError::InvalidDimensions);
        }

        if frame.transform() != 0 {
            return Err(FrameError::UnsupportedTransform(frame.transform()));
        }

        if data.is_empty() {
            return Err(FrameError::EmptyBuffer);
        }

        if frame.flags.is_corrupted() || frame.flags.is_incomplete() {
            return Err(FrameError::IncompleteFrame);
        }

        let source_bpp = frame.format.bytes_per_pixel();
        if source_bpp != 4 {
            return Err(FrameError::UnsupportedFormat(frame.format));
        }

        let (crop_x, crop_y, output_width, output_height) = match &frame.meta.crop {
            Some(crop) => {
                if crop.x < 0 || crop.y < 0 || crop.width == 0 || crop.height == 0 {
                    return Err(FrameError::InvalidCrop);
                }

                let x = crop.x as u32;
                let y = crop.y as u32;
                let right = x.checked_add(crop.width).ok_or(FrameError::InvalidCrop)?;
                let bottom = y.checked_add(crop.height).ok_or(FrameError::InvalidCrop)?;

                if right > frame.width || bottom > frame.height {
                    return Err(FrameError::InvalidCrop);
                }

                (x, y, crop.width, crop.height)
            }
            None => (0, 0, frame.width, frame.height),
        };

        let source_width = frame.width as usize;
        let stride = frame.stride as usize;
        let source_height = frame.height as usize;

        let required_row_bytes = source_width
            .checked_mul(source_bpp)
            .ok_or(FrameError::InvalidDimensions)?;
        if stride < required_row_bytes {
            return Err(FrameError::InvalidStride {
                stride,
                minimum: required_row_bytes,
            });
        }

        let required_source = stride
            .checked_mul(source_height)
            .ok_or(FrameError::InvalidDimensions)?;
        if data.len() < required_source {
            return Err(FrameError::InvalidBufferSize {
                expected: required_source,
                actual: data.len(),
            });
        }

        let output_width_usize = output_width as usize;
        let output_height_usize = output_height as usize;
        let output_stride = output_width_usize
            .checked_mul(4)
            .ok_or(FrameError::InvalidDimensions)?;
        let output_len = expected_len(output_width, output_height)?;

        let is_fast_path = frame.meta.crop.is_none()
            && !frame.is_bottom_up()
            && frame.stride as usize == output_stride
            && frame.format == PixelFormat::BGRA;

        let bottom_up = frame.is_bottom_up();
        let mut damage = normalize_damage(frame, crop_x, crop_y, output_width, output_height);
        if frame
            .meta
            .header
            .as_ref()
            .is_none_or(|header| header.is_discont())
        {
            damage = FrameDamage::Full;
        }
        let source_sequence = frame.meta.header.as_ref().map(|header| header.seq);

        if is_fast_path {
            // The producer's buffer may carry padding beyond the frame (SPA
            // blocks can be larger than stride * height); trim so the packed
            // `width * height * 4` invariant always holds.
            let data = if data.len() == output_len {
                Arc::clone(data)
            } else {
                Arc::new(data[..output_len].to_vec())
            };
            return Ok(Self {
                width: output_width,
                height: output_height,
                data,
                damage,
                source_sequence,
            });
        }

        let mut output = vec![0u8; output_len];
        let crop_x_bytes = (crop_x as usize)
            .checked_mul(4)
            .ok_or(FrameError::InvalidCrop)?;
        let row_bytes = output_stride;

        for row in 0..output_height_usize {
            let source_row = crop_y as usize + row;
            let source_row = if bottom_up {
                source_height
                    .checked_sub(1 + source_row)
                    .ok_or(FrameError::InvalidCrop)?
            } else {
                source_row
            };

            let source_start = source_row
                .checked_mul(stride)
                .and_then(|offset| offset.checked_add(crop_x_bytes))
                .ok_or(FrameError::InvalidDimensions)?;
            let source_end = source_start
                .checked_add(row_bytes)
                .ok_or(FrameError::InvalidDimensions)?;
            let destination_start = row
                .checked_mul(row_bytes)
                .ok_or(FrameError::InvalidDimensions)?;
            let destination_end = destination_start
                .checked_add(row_bytes)
                .ok_or(FrameError::InvalidDimensions)?;

            let source_row = data
                .get(source_start..source_end)
                .ok_or(FrameError::BufferTooSmall)?;
            let destination_row = output
                .get_mut(destination_start..destination_end)
                .ok_or(FrameError::BufferTooSmall)?;

            match frame.format {
                PixelFormat::BGRA => {
                    destination_row.copy_from_slice(source_row);
                }
                PixelFormat::BGRx => {
                    for (source, destination) in source_row
                        .chunks_exact(4)
                        .zip(destination_row.chunks_exact_mut(4))
                    {
                        destination[..3].copy_from_slice(&source[..3]);
                        // The X byte is padding, not alpha; normalize it so
                        // clients that interpret the unused RFB byte as alpha
                        // always see opaque pixels.
                        destination[3] = 255;
                    }
                }
                PixelFormat::RGBA | PixelFormat::RGBx => {
                    for (source, destination) in source_row
                        .chunks_exact(4)
                        .zip(destination_row.chunks_exact_mut(4))
                    {
                        destination[0] = source[2];
                        destination[1] = source[1];
                        destination[2] = source[0];
                        destination[3] = 255;
                    }
                }
                other => return Err(FrameError::UnsupportedFormat(other)),
            }
        }

        Ok(Self {
            width: output_width,
            height: output_height,
            data: Arc::new(output),
            damage,
            source_sequence,
        })
    }

    /// Write this frame as a binary PPM (P6) file.
    pub fn write_ppm(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let expected = expected_len(self.width, self.height)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if self.data.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame data does not match its dimensions",
            ));
        }

        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        write!(writer, "P6\n{} {}\n255\n", self.width, self.height)?;

        let row_bytes = self.width as usize * 3;
        let mut rgb = vec![0u8; row_bytes];

        for row in self.data.chunks_exact(self.width as usize * 4) {
            for (source, destination) in row.chunks_exact(4).zip(rgb.chunks_exact_mut(3)) {
                destination[0] = source[2];
                destination[1] = source[1];
                destination[2] = source[0];
            }
            writer.write_all(&rgb)?;
        }

        writer.flush()
    }
}

/// Errors produced while normalizing a captured frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The frame uses DMA-BUF memory, which this build cannot map.
    UnsupportedBuffer,
    /// The frame has no CPU pixel data.
    EmptyBuffer,
    /// The producer marked the frame as corrupted or incomplete.
    IncompleteFrame,
    /// Width or height is zero or cannot be represented.
    InvalidDimensions,
    /// The source stride is too small for its width.
    InvalidStride { stride: usize, minimum: usize },
    /// The source or destination buffer is smaller than expected.
    InvalidBufferSize { expected: usize, actual: usize },
    /// The source buffer is shorter than its advertised stride and height.
    BufferTooSmall,
    /// The compositor supplied a transform that is not implemented.
    UnsupportedTransform(u32),
    /// The pixel format is not supported by the initial implementation.
    UnsupportedFormat(PixelFormat),
    /// The crop rectangle is invalid or outside the frame.
    InvalidCrop,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBuffer => {
                write!(f, "DMA-BUF frames are not supported by this build")
            }
            Self::EmptyBuffer => write!(f, "captured frame contains no pixel data"),
            Self::IncompleteFrame => {
                write!(f, "captured frame is marked corrupted or incomplete")
            }
            Self::InvalidDimensions => write!(f, "captured frame has invalid dimensions"),
            Self::InvalidStride { stride, minimum } => {
                write!(
                    f,
                    "captured frame stride {stride} is smaller than {minimum}"
                )
            }
            Self::InvalidBufferSize { expected, actual } => {
                write!(
                    f,
                    "captured frame buffer has {actual} bytes; expected {expected}"
                )
            }
            Self::BufferTooSmall => write!(f, "captured frame buffer is truncated"),
            Self::UnsupportedTransform(transform) => {
                write!(f, "captured frame transform {transform} is not supported")
            }
            Self::UnsupportedFormat(format) => {
                write!(f, "captured pixel format {format:?} is not supported")
            }
            Self::InvalidCrop => write!(f, "captured frame has an invalid crop rectangle"),
        }
    }
}

impl Error for FrameError {}

fn expected_len(width: u32, height: u32) -> Result<usize, FrameError> {
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(FrameError::InvalidDimensions)
}

/// Most damage rectangles accepted for one frame. More than this is treated as
/// the whole frame being unreliable or changed.
const MAX_CAPTURE_DAMAGE_REGIONS: usize = 512;

fn normalize_damage(
    frame: &VideoFrame,
    crop_x: u32,
    crop_y: u32,
    output_width: u32,
    output_height: u32,
) -> FrameDamage {
    // SPA video-damage rectangles are expressed in logical frame coordinates;
    // bottom-up chunk layout affects pixel storage, not these coordinates.
    if frame.meta.damage.is_empty() {
        return FrameDamage::Full;
    }
    if frame.meta.damage.len() > MAX_CAPTURE_DAMAGE_REGIONS {
        return FrameDamage::Full;
    }

    let crop_left = i64::from(crop_x);
    let crop_top = i64::from(crop_y);
    let crop_right = crop_left + i64::from(output_width);
    let crop_bottom = crop_top + i64::from(output_height);
    let mut regions = Vec::with_capacity(frame.meta.damage.len());

    for damage in &frame.meta.damage {
        if damage.width == 0 || damage.height == 0 {
            continue;
        }

        let left = i64::from(damage.x).max(crop_left);
        let top = i64::from(damage.y).max(crop_top);
        let right = (i64::from(damage.x) + i64::from(damage.width)).min(crop_right);
        let bottom = (i64::from(damage.y) + i64::from(damage.height)).min(crop_bottom);
        if left >= right || top >= bottom {
            continue;
        }

        let x = (left - crop_left) as u32;
        let y = (top - crop_top) as u32;
        let width = (right - left) as u32;
        let height = (bottom - top) as u32;

        regions.push(DamageRect {
            x,
            y,
            width,
            height,
        });
    }

    FrameDamage::Regions(regions)
}

/// Damage between two frames of the same size, computed from their pixels.
///
/// Damage metadata is optional and some producers omit it, which surfaces as
/// `FrameDamage::Full` and would turn every incremental update into a
/// full-frame refresh. The difference between two consecutive published frames
/// is exactly the damage clients tracking published sequences need, so
/// comparing pixels recovers it. The comparison is conservative: it reports
/// `Full` when the frames cannot be compared or when most of the frame changed.
fn diff_damage(previous: &Frame, current: &Frame) -> FrameDamage {
    /// Changed rows this far apart still merge into one rectangle, so
    /// scattered changes do not produce one rectangle per row run.
    const BAND_MERGE_GAP: u32 = 16;

    if previous.width != current.width || previous.height != current.height {
        return FrameDamage::Full;
    }
    let width = current.width as usize;
    let height = current.height as usize;
    let Some(row_bytes) = width.checked_mul(4) else {
        return FrameDamage::Full;
    };
    let Some(frame_bytes) = row_bytes.checked_mul(height) else {
        return FrameDamage::Full;
    };
    if previous.data.len() < frame_bytes || current.data.len() < frame_bytes {
        return FrameDamage::Full;
    }

    let mut regions: Vec<DamageRect> = Vec::new();
    let mut changed_rows = 0usize;
    // Top, bottom (exclusive), and column extent of the band being collected.
    let mut band: Option<(u32, u32, u32, u32)> = None;
    for y in 0..height {
        let start = y * row_bytes;
        let old_row = previous
            .data
            .get(start..start + row_bytes)
            .unwrap_or_default();
        let new_row = current
            .data
            .get(start..start + row_bytes)
            .unwrap_or_default();
        if old_row == new_row {
            continue;
        }
        changed_rows += 1;
        if changed_rows * 2 > height {
            return FrameDamage::Full;
        }
        let (left, right) = row_extent(old_row, new_row);
        let y = y as u32;
        band = Some(match band {
            Some((top, bottom, band_left, band_right)) if y <= bottom + BAND_MERGE_GAP => {
                (top, y + 1, band_left.min(left), band_right.max(right))
            }
            Some((top, bottom, band_left, band_right)) => {
                regions.push(DamageRect {
                    x: band_left,
                    y: top,
                    width: band_right - band_left,
                    height: bottom - top,
                });
                (y, y + 1, left, right)
            }
            None => (y, y + 1, left, right),
        });
    }
    if let Some((top, bottom, band_left, band_right)) = band {
        regions.push(DamageRect {
            x: band_left,
            y: top,
            width: band_right - band_left,
            height: bottom - top,
        });
    }
    if regions.len() > MAX_CAPTURE_DAMAGE_REGIONS {
        return FrameDamage::Full;
    }
    FrameDamage::Regions(regions)
}

/// Left (inclusive) and right (exclusive) pixel columns that differ between
/// two rows known to differ.
fn row_extent(old_row: &[u8], new_row: &[u8]) -> (u32, u32) {
    let first = old_row
        .chunks_exact(4)
        .zip(new_row.chunks_exact(4))
        .position(|(old, new)| old != new)
        .unwrap_or(0);
    let last = old_row
        .chunks_exact(4)
        .zip(new_row.chunks_exact(4))
        .rposition(|(old, new)| old != new)
        .unwrap_or(first);
    (first as u32, last as u32 + 1)
}

/// Shared latest-frame store used to decouple capture from network clients.
///
/// The capture loop publishes frames only while at least one client is
/// connected. Clients wait on a condition variable instead of polling.
#[derive(Debug, Default)]
pub struct FrameStore {
    inner: Mutex<FrameStoreInner>,
    ready: Condvar,
    cursor: CursorStore,
}

#[derive(Debug, Default)]
struct FrameStoreInner {
    latest: Option<(u64, Arc<Frame>)>,
    /// When the newest frame was published; used to detect stale content.
    published_at: Option<Instant>,
    damage_history: VecDeque<(u64, FrameDamage)>,
    last_source_sequence: Option<u64>,
    /// Whether damage has been computed by frame comparison yet, so the
    /// diagnostic for it is written once.
    damage_compared: bool,
    clients: usize,
}

const DAMAGE_HISTORY_LIMIT: usize = 128;

impl FrameStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish cursor metadata alongside framebuffer updates.
    pub fn publish_cursor(&self, update: CursorUpdate) {
        self.cursor.publish(update);
        self.ready.notify_all();
    }

    /// Return the current cursor state for protocol serialization.
    pub fn cursor_snapshot(&self) -> CursorSnapshot {
        self.cursor.snapshot()
    }

    /// Publish a frame and return its sequence number.
    pub fn publish(&self, frame: Arc<Frame>) -> u64 {
        let mut inner = self.lock();
        let sequence = inner
            .latest
            .as_ref()
            .map_or(1, |(sequence, _)| sequence + 1);
        let mut damage = frame.damage.clone();
        // A frame without usable damage metadata arrives as `Full`. Its real
        // damage is the difference against the previously published frame,
        // which is exactly what clients tracking published sequences need:
        // without this every incremental update becomes a full-frame refresh.
        // Producer damage that exists is left alone, so a size change or a
        // capture gap below still invalidates it.
        let damage_unknown = damage == FrameDamage::Full;
        // A size change invalidates the client's framebuffer entirely.
        if inner.latest.as_ref().is_some_and(|(_, previous)| {
            (previous.width, previous.height) != (frame.width, frame.height)
        }) {
            damage = FrameDamage::Full;
        }
        if let Some(source_sequence) = frame.source_sequence {
            if inner
                .last_source_sequence
                .is_some_and(|previous| source_sequence != previous.wrapping_add(1))
            {
                damage = FrameDamage::Full;
            }
            inner.last_source_sequence = Some(source_sequence);
        } else {
            inner.last_source_sequence = None;
        }
        if damage_unknown && damage == FrameDamage::Full && inner.latest.is_some() {
            if let Some((_, previous)) = &inner.latest {
                damage = diff_damage(previous, &frame);
            }
            if !inner.damage_compared {
                inner.damage_compared = true;
                crate::timestamped_log!(
                    "capture: producer supplied no usable damage metadata; computing damage by comparing frames"
                );
            }
        }
        inner.damage_history.push_back((sequence, damage));
        while inner.damage_history.len() > DAMAGE_HISTORY_LIMIT {
            inner.damage_history.pop_front();
        }
        inner.latest = Some((sequence, frame));
        inner.published_at = Some(Instant::now());
        self.ready.notify_all();
        sequence
    }

    /// Age of the newest published frame, if any.
    ///
    /// A large age means capture has not produced anything recently: a
    /// connecting client would start from stale content.
    pub fn latest_age(&self) -> Option<Duration> {
        self.lock()
            .published_at
            .map(|published| published.elapsed())
    }

    /// Return the latest frame and its sequence number.
    pub fn latest(&self) -> Option<(u64, Arc<Frame>)> {
        self.lock()
            .latest
            .as_ref()
            .map(|(sequence, frame)| (*sequence, Arc::clone(frame)))
    }

    /// Get the latest frame and damage accumulated after `last_sequence`.
    ///
    /// Returns `None` if no newer publication exists. A fresh client or a
    /// sequence older than retained history receives `FrameDamage::Full`.
    pub fn changes_since(&self, last_sequence: u64) -> Option<FrameChanges> {
        let inner = self.lock();
        let (sequence, frame) = inner.latest.as_ref()?;
        if *sequence <= last_sequence {
            return None;
        }

        let first_retained = inner.damage_history.front().map(|(seq, _)| *seq);
        let history_missing =
            first_retained.is_none_or(|first| last_sequence.saturating_add(1) < first);
        let mut damage = if last_sequence == 0 || history_missing {
            FrameDamage::Full
        } else {
            FrameDamage::Regions(Vec::new())
        };

        if damage != FrameDamage::Full {
            for (entry_sequence, entry_damage) in &inner.damage_history {
                if *entry_sequence <= last_sequence {
                    continue;
                }
                match entry_damage {
                    FrameDamage::Full => {
                        damage = FrameDamage::Full;
                        break;
                    }
                    FrameDamage::Regions(regions) => {
                        if let FrameDamage::Regions(accumulated) = &mut damage {
                            accumulated.extend(regions.iter().copied());
                        }
                    }
                }
            }
        }

        Some(FrameChanges {
            sequence: *sequence,
            frame: Arc::clone(frame),
            damage,
        })
    }

    /// Wait for a frame newer than `last_sequence`.
    ///
    /// Returns `None` if no newer frame arrives within `timeout`.
    pub fn wait_next(&self, last_sequence: u64, timeout: Duration) -> Option<(u64, Arc<Frame>)> {
        let deadline = Instant::now() + timeout;
        let mut inner = self.lock();

        loop {
            if let Some((sequence, frame)) = &inner.latest {
                if *sequence != last_sequence {
                    return Some((*sequence, Arc::clone(frame)));
                }
            }

            let now = Instant::now();
            if now >= deadline {
                return None;
            }

            let remaining = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .ready
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner = guard;
        }
    }

    /// Record that a client connected.
    pub fn client_connected(&self) {
        self.lock().clients += 1;
    }

    /// Record that a client disconnected.
    pub fn client_disconnected(&self) {
        let mut inner = self.lock();
        inner.clients = inner.clients.saturating_sub(1);
    }

    /// Return true while at least one client is connected.
    pub fn has_clients(&self) -> bool {
        self.lock().clients > 0
    }

    fn lock(&self) -> MutexGuard<'_, FrameStoreInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn video_frame(
        width: u32,
        height: u32,
        stride: u32,
        format: PixelFormat,
        data: Vec<u8>,
    ) -> VideoFrame {
        VideoFrame::with_data(1, width, height, stride, format, 0, data)
    }

    #[test]
    fn converts_tight_bgra_without_copying() {
        let data = vec![1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255];
        let source = video_frame(2, 2, 8, PixelFormat::BGRA, data.clone());
        let frame = Frame::from_video_frame(&source).unwrap();

        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 2);
        assert_eq!(frame.data.as_slice(), data.as_slice());
    }

    #[test]
    fn trims_trailing_padding_on_the_fast_path() {
        let mut data = vec![1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255];
        data.extend_from_slice(&[99, 99, 99, 99]); // producer block padding
        let source = video_frame(2, 2, 8, PixelFormat::BGRA, data);
        let frame = Frame::from_video_frame(&source).unwrap();

        assert_eq!(frame.data.len(), 2 * 2 * 4);
        assert_eq!(
            frame.data.as_slice(),
            &[1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255]
        );
    }

    #[test]
    fn converts_rgba_to_bgra() {
        let data = vec![
            10, 20, 30, 255, 40, 50, 60, 128, 70, 80, 90, 255, 100, 110, 120, 0,
        ];
        let source = video_frame(2, 2, 8, PixelFormat::RGBA, data);
        let frame = Frame::from_video_frame(&source).unwrap();

        assert_eq!(
            frame.data.as_slice(),
            &[
                30, 20, 10, 255, 60, 50, 40, 255, 90, 80, 70, 255, 120, 110, 100, 255,
            ]
        );
    }

    #[test]
    fn normalizes_bgrx_padding_to_opaque_alpha() {
        let source = video_frame(2, 1, 8, PixelFormat::BGRx, vec![1, 2, 3, 0, 4, 5, 6, 127]);
        let frame = Frame::from_video_frame(&source).unwrap();

        assert_eq!(frame.data.as_slice(), &[1, 2, 3, 255, 4, 5, 6, 255]);
    }

    #[test]
    fn removes_row_padding() {
        let data = vec![
            1, 2, 3, 4, 5, 6, 7, 8, 99, 99, 99, 99, // first row plus padding
            9, 10, 11, 12, 13, 14, 15, 16, 99, 99, 99, 99, // second row plus padding
        ];
        let source = video_frame(2, 2, 12, PixelFormat::BGRA, data);
        let frame = Frame::from_video_frame(&source).unwrap();

        assert_eq!(
            frame.data.as_slice(),
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }

    #[test]
    fn flips_bottom_up_frames() {
        let mut source = video_frame(
            1,
            2,
            4,
            PixelFormat::BGRA,
            vec![10, 11, 12, 13, 20, 21, 22, 23],
        );
        source.meta.chunk_stride = -4;

        let frame = Frame::from_video_frame(&source).unwrap();
        assert_eq!(frame.data.as_slice(), &[20, 21, 22, 23, 10, 11, 12, 13]);
    }

    #[test]
    fn applies_crop() {
        let data = vec![
            1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, // row 0
            4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, // row 1
        ];
        let mut source = video_frame(3, 2, 12, PixelFormat::BGRA, data);
        source.meta.crop = Some(lamco_pipewire::CropRegion {
            x: 1,
            y: 0,
            width: 2,
            height: 2,
        });

        let frame = Frame::from_video_frame(&source).unwrap();
        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 2);
        assert_eq!(
            frame.data.as_slice(),
            &[2, 2, 2, 2, 3, 3, 3, 3, 5, 5, 5, 5, 6, 6, 6, 6]
        );
    }

    #[test]
    fn normalizes_damage_through_crop_and_bottom_up_storage() {
        let data = vec![0u8; 3 * 2 * 4];
        let mut source = video_frame(3, 2, 12, PixelFormat::BGRA, data);
        source.meta.crop = Some(lamco_pipewire::CropRegion {
            x: 1,
            y: 0,
            width: 2,
            height: 2,
        });
        source.meta.chunk_stride = -12;
        source.meta.damage = vec![
            lamco_pipewire::DamageRect {
                x: 0,
                y: 0,
                width: 2,
                height: 1,
            },
            lamco_pipewire::DamageRect {
                x: 2,
                y: 1,
                width: 1,
                height: 1,
            },
        ];
        source.meta.header = Some(lamco_pipewire::HeaderMeta {
            pts: 0,
            dts_offset: 0,
            seq: 1,
            flags: 0,
        });

        let frame = Frame::from_video_frame(&source).unwrap();
        assert_eq!(
            frame.damage,
            FrameDamage::Regions(vec![
                DamageRect {
                    x: 0,
                    y: 0,
                    width: 1,
                    height: 1,
                },
                DamageRect {
                    x: 1,
                    y: 1,
                    width: 1,
                    height: 1,
                },
            ])
        );

        let mut without_sequence = source.clone();
        without_sequence.meta.header = None;
        assert_eq!(
            Frame::from_video_frame(&without_sequence).unwrap().damage,
            FrameDamage::Full
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        let source = video_frame(0, 1, 0, PixelFormat::BGRA, vec![]);
        assert_eq!(
            Frame::from_video_frame(&source),
            Err(FrameError::InvalidDimensions)
        );

        let source = video_frame(2, 2, 4, PixelFormat::BGRA, vec![0; 16]);
        assert_eq!(
            Frame::from_video_frame(&source),
            Err(FrameError::InvalidStride {
                stride: 4,
                minimum: 8
            })
        );

        let source = video_frame(2, 2, 8, PixelFormat::RGB, vec![0; 12]);
        assert_eq!(
            Frame::from_video_frame(&source),
            Err(FrameError::UnsupportedFormat(PixelFormat::RGB))
        );

        let mut source = video_frame(2, 2, 8, PixelFormat::BGRA, vec![0; 16]);
        source.flags.set_corrupted();
        assert_eq!(
            Frame::from_video_frame(&source),
            Err(FrameError::IncompleteFrame)
        );
    }

    #[test]
    fn writes_ppm() {
        let frame = Frame::new(2, 1, vec![1, 2, 3, 255, 4, 5, 6, 255]).unwrap();
        let path = std::env::temp_dir().join(format!(
            "rvncserver-frame-{}-{}.ppm",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        frame.write_ppm(&path).unwrap();
        let contents = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(contents, b"P6\n2 1\n255\n\x03\x02\x01\x06\x05\x04");
    }

    #[test]
    fn frame_store_tracks_latest_and_clients() {
        let store = FrameStore::new();
        assert!(!store.has_clients());
        assert_eq!(store.latest(), None);
        assert_eq!(store.latest_age(), None);

        store.client_connected();
        assert!(store.has_clients());

        let frame = Arc::new(Frame::new(1, 1, vec![1, 2, 3, 255]).unwrap());
        assert_eq!(store.publish(Arc::clone(&frame)), 1);
        assert_eq!(store.publish(frame), 2);
        assert_eq!(store.latest().unwrap().0, 2);
        assert!(
            store
                .latest_age()
                .is_some_and(|age| age < Duration::from_secs(1))
        );

        store.client_disconnected();
        assert!(!store.has_clients());
        store.client_disconnected();
        assert!(!store.has_clients());
    }

    #[test]
    fn frame_store_accumulates_damage_since_sequence() {
        let store = FrameStore::new();
        let mut first = Frame::new(4, 4, vec![0; 4 * 4 * 4]).unwrap();
        first.damage = FrameDamage::Regions(vec![DamageRect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        }]);
        assert_eq!(store.publish(Arc::new(first)), 1);

        let mut second = Frame::new(4, 4, vec![0; 4 * 4 * 4]).unwrap();
        second.damage = FrameDamage::Regions(vec![DamageRect {
            x: 2,
            y: 2,
            width: 1,
            height: 1,
        }]);
        assert_eq!(store.publish(Arc::new(second)), 2);

        let changes = store.changes_since(1).unwrap();
        assert_eq!(changes.sequence, 2);
        assert_eq!(
            changes.damage,
            FrameDamage::Regions(vec![DamageRect {
                x: 2,
                y: 2,
                width: 1,
                height: 1,
            }])
        );
        assert_eq!(store.changes_since(0).unwrap().damage, FrameDamage::Full);
    }

    #[test]
    fn frame_store_forces_full_damage_on_size_change() {
        let store = FrameStore::new();
        let mut first = Frame::new(2, 2, vec![1; 16]).unwrap();
        first.damage = FrameDamage::Regions(Vec::new());
        store.publish(Arc::new(first));

        let mut resized = Frame::new(3, 3, vec![2; 36]).unwrap();
        resized.damage = FrameDamage::Regions(Vec::new());
        store.publish(Arc::new(resized));
        assert_eq!(store.changes_since(1).unwrap().damage, FrameDamage::Full);
    }

    #[test]
    fn frame_store_invalidates_damage_after_capture_sequence_gap() {
        let store = FrameStore::new();
        let mut first = Frame::new(1, 1, vec![0; 4]).unwrap();
        first.damage = FrameDamage::Regions(Vec::new());
        first.source_sequence = Some(40);
        store.publish(Arc::new(first));

        let mut second = Frame::new(1, 1, vec![0; 4]).unwrap();
        second.damage = FrameDamage::Regions(vec![DamageRect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        }]);
        second.source_sequence = Some(42);
        store.publish(Arc::new(second));

        assert_eq!(store.changes_since(1).unwrap().damage, FrameDamage::Full);
    }

    #[test]
    fn frame_store_falls_back_to_full_after_history_overflow() {
        let store = FrameStore::new();
        for _ in 0..=DAMAGE_HISTORY_LIMIT + 1 {
            let mut frame = Frame::new(1, 1, vec![0; 4]).unwrap();
            frame.damage = FrameDamage::Regions(Vec::new());
            store.publish(Arc::new(frame));
        }

        assert_eq!(store.changes_since(0).unwrap().damage, FrameDamage::Full);
        assert_eq!(store.changes_since(1).unwrap().damage, FrameDamage::Full);
    }

    #[test]
    fn compared_damage_covers_only_the_changed_area() {
        // Frames without damage metadata arrive as `Full`; the store must
        // still hand clients the actual difference instead of a full refresh.
        let store = FrameStore::new();
        let mut pixels = vec![0u8; 64 * 64 * 4];
        store.publish(Arc::new(Frame::new(64, 64, pixels.clone()).unwrap()));

        for y in 56..64 {
            for x in 56..64 {
                pixels[(y * 64 + x) * 4] = 1;
            }
        }
        store.publish(Arc::new(Frame::new(64, 64, pixels).unwrap()));

        assert_eq!(
            store.changes_since(1).unwrap().damage,
            FrameDamage::Regions(vec![DamageRect {
                x: 56,
                y: 56,
                width: 8,
                height: 8
            }])
        );
    }

    #[test]
    fn compared_damage_reports_no_change_for_identical_frames() {
        let store = FrameStore::new();
        let pixels = vec![0u8; 8 * 8 * 4];
        store.publish(Arc::new(Frame::new(8, 8, pixels.clone()).unwrap()));
        store.publish(Arc::new(Frame::new(8, 8, pixels).unwrap()));

        assert_eq!(
            store.changes_since(1).unwrap().damage,
            FrameDamage::Regions(Vec::new())
        );
    }

    #[test]
    fn compared_damage_falls_back_to_full_when_most_of_the_frame_changed() {
        let store = FrameStore::new();
        store.publish(Arc::new(Frame::new(8, 8, vec![0; 8 * 8 * 4]).unwrap()));
        store.publish(Arc::new(Frame::new(8, 8, vec![1; 8 * 8 * 4]).unwrap()));

        assert_eq!(store.changes_since(1).unwrap().damage, FrameDamage::Full);
    }
}
