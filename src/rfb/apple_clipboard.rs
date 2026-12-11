//! Bounded text subset of Apple's RFB 3.889 pasteboard archive format.

use std::io;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

pub(super) const MAX_ARCHIVE_BYTES: usize = 8 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const TEXT_FLAVOR: &[u8] = b"public.utf8-plain-text";

/// Build Apple's compressed pasteboard message containing UTF-8 text.
pub(super) fn encode(text: &[u8], session_id: [u8; 4]) -> io::Result<Vec<u8>> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(invalid("Apple clipboard text exceeds the size limit"));
    }

    let mut archive = Vec::new();
    if text.is_empty() {
        archive.extend_from_slice(&0u32.to_be_bytes());
    } else {
        archive.extend_from_slice(&1u32.to_be_bytes()); // one flavor in this item
        counted(&mut archive, TEXT_FLAVOR)?;
        archive.extend_from_slice(&0u32.to_be_bytes()); // reserved
        archive.extend_from_slice(&0u32.to_be_bytes()); // tag count
        counted(&mut archive, text)?;
    }

    let compressed = deflate_sync(&archive)?;
    if compressed.len() > MAX_ARCHIVE_BYTES || archive.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid("Apple clipboard archive exceeds the size limit"));
    }

    encode_message(&archive, &compressed, session_id, false)
}

/// Advertise the clipboard's available text flavor without sending its data.
pub(super) fn encode_promises(session_id: [u8; 4]) -> io::Result<Vec<u8>> {
    let mut archive = Vec::new();
    archive.extend_from_slice(&1u32.to_be_bytes()); // one flavor in this item
    counted(&mut archive, TEXT_FLAVOR)?;
    archive.extend_from_slice(&0u32.to_be_bytes()); // reserved
    archive.extend_from_slice(&0u32.to_be_bytes()); // tag count
    archive.extend_from_slice(&0u32.to_be_bytes()); // no data: promise
    let compressed = deflate_sync(&archive)?;
    encode_message(&archive, &compressed, session_id, true)
}

fn encode_message(
    archive: &[u8],
    compressed: &[u8],
    session_id: [u8; 4],
    promises: bool,
) -> io::Result<Vec<u8>> {
    if compressed.len() > MAX_ARCHIVE_BYTES || archive.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid("Apple clipboard archive exceeds the size limit"));
    }
    let uncompressed_len = u32::try_from(archive.len())
        .map_err(|_| invalid("Apple clipboard archive length is not representable"))?;
    let compressed_len = u32::try_from(compressed.len())
        .map_err(|_| invalid("Apple clipboard compressed length is not representable"))?;
    let mut message = Vec::with_capacity(16 + compressed.len());
    message.extend_from_slice(&[0x1f, 0, u8::from(promises), 0]);
    message.extend_from_slice(&session_id);
    message.extend_from_slice(&uncompressed_len.to_be_bytes());
    message.extend_from_slice(&compressed_len.to_be_bytes());
    message.extend_from_slice(compressed);
    Ok(message)
}

/// Parse Apple's compressed archive, returning the first UTF-8 text flavor.
pub(super) fn decode(uncompressed: u32, compressed: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let declared = usize::try_from(uncompressed)
        .map_err(|_| invalid("Apple clipboard archive size is not representable"))?;
    if declared > MAX_ARCHIVE_BYTES || compressed.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid("Apple clipboard archive exceeds the size limit"));
    }

    let output_capacity = declared
        .checked_add(1)
        .ok_or_else(|| invalid("Apple clipboard archive length overflow"))?;
    let mut archive = vec![0u8; output_capacity];
    let mut decoder = Decompress::new(true);
    decoder.decompress(compressed, &mut archive, FlushDecompress::Sync)?;
    let written = usize::try_from(decoder.total_out())
        .map_err(|_| invalid("Apple clipboard output size is not representable"))?;
    let consumed = usize::try_from(decoder.total_in())
        .map_err(|_| invalid("Apple clipboard input size is not representable"))?;
    if written != declared || consumed != compressed.len() || written > MAX_ARCHIVE_BYTES {
        return Err(invalid(
            "Apple clipboard archive length does not match its header",
        ));
    }
    archive.truncate(written);

    let mut parser = ArchiveReader {
        bytes: &archive,
        at: 0,
    };
    let mut found = None;
    let mut items = 0usize;
    while parser.at < archive.len() {
        items = items
            .checked_add(1)
            .ok_or_else(|| invalid("Apple clipboard item count overflow"))?;
        if items > 4096 {
            return Err(invalid("Apple clipboard archive has too many items"));
        }
        let flavors = parser.u32()?;
        if flavors > 256 {
            return Err(invalid("Apple clipboard item has too many flavors"));
        }
        for _ in 0..flavors {
            let name = parser.counted(1024)?;
            parser.skip(4)?; // reserved
            let tags = parser.u32()?;
            if tags > 64 {
                return Err(invalid("Apple clipboard flavor has too many tags"));
            }
            for _ in 0..tags {
                parser.skip_counted(4096)?;
                parser.skip_counted(4096)?;
            }
            let data = parser.counted(MAX_ARCHIVE_BYTES)?;
            if name == TEXT_FLAVOR && !data.is_empty() && found.is_none() {
                if data.len() > MAX_TEXT_BYTES {
                    return Err(invalid("Apple clipboard text exceeds the size limit"));
                }
                // Apple declares UTF-8 for this flavor; reject invalid data
                // rather than forwarding arbitrary bytes as desktop text.
                std::str::from_utf8(data)
                    .map_err(|_| invalid("Apple clipboard text is not UTF-8"))?;
                found = Some(data.to_vec());
            }
        }
    }
    if found.is_none() && archive == [0, 0, 0, 0] {
        return Ok(Some(Vec::new()));
    }
    Ok(found)
}

/// Apple's zlib payload is sync-flushed rather than stream-finished.
fn deflate_sync(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = Compress::new(Compression::best(), true);
    let mut output = Vec::with_capacity(input.len().saturating_add(256));
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let before_in = encoder.total_in();
        let before_out = encoder.total_out();
        let consumed = usize::try_from(before_in)
            .map_err(|_| invalid("Apple clipboard input size overflow"))?;
        let status = encoder.compress(&input[consumed..], &mut buffer, FlushCompress::Sync)?;
        let read = usize::try_from(encoder.total_in() - before_in)
            .map_err(|_| invalid("Apple clipboard input size overflow"))?;
        let written = usize::try_from(encoder.total_out() - before_out)
            .map_err(|_| invalid("Apple clipboard output size overflow"))?;
        output.extend_from_slice(&buffer[..written]);
        if encoder.total_in() == input.len() as u64 && written < buffer.len() {
            break;
        }
        if read == 0 && written == 0 && status == Status::BufError {
            return Err(invalid("Apple clipboard compressor made no progress"));
        }
    }
    Ok(output)
}

fn counted(out: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| invalid("clipboard field is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

struct ArchiveReader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> ArchiveReader<'a> {
    fn u32(&mut self) -> io::Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn counted(&mut self, max: usize) -> io::Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?)
            .map_err(|_| invalid("clipboard field length is not representable"))?;
        if len > max {
            return Err(invalid("Apple clipboard field exceeds the size limit"));
        }
        self.take(len)
    }

    fn skip_counted(&mut self, max: usize) -> io::Result<()> {
        self.counted(max).map(|_| ())
    }

    fn skip(&mut self, len: usize) -> io::Result<()> {
        self.take(len).map(|_| ())
    }

    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .ok_or_else(|| invalid("Apple clipboard archive length overflow"))?;
        let value = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| invalid("Apple clipboard archive is truncated"))?;
        self.at = end;
        Ok(value)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_archive_round_trips_and_uses_apple_header() {
        let message = encode("hello ☕".as_bytes(), [0; 4]).unwrap();
        assert_eq!(&message[..4], &[0x1f, 0, 0, 0]);
        let uncompressed = u32::from_be_bytes(message[8..12].try_into().unwrap());
        let compressed = u32::from_be_bytes(message[12..16].try_into().unwrap()) as usize;
        assert_eq!(message.len(), 16 + compressed);
        assert_eq!(
            decode(uncompressed, &message[16..]).unwrap(),
            Some("hello ☕".as_bytes().to_vec())
        );
    }

    #[test]
    fn empty_archive_clears_text_and_non_text_is_ignored() {
        let empty = encode(b"", [0; 4]).unwrap();
        let len = u32::from_be_bytes(empty[8..12].try_into().unwrap());
        assert_eq!(decode(len, &empty[16..]).unwrap(), Some(Vec::new()));

        let mut archive = Vec::new();
        archive.extend_from_slice(&1u32.to_be_bytes());
        counted(&mut archive, b"public.png").unwrap();
        archive.extend_from_slice(&0u32.to_be_bytes());
        archive.extend_from_slice(&0u32.to_be_bytes());
        counted(&mut archive, &[1, 2, 3]).unwrap();
        let compressed = deflate_sync(&archive).unwrap();
        assert_eq!(decode(archive.len() as u32, &compressed).unwrap(), None);
    }

    #[test]
    fn sync_flushed_archive_round_trips_and_parses_promises() {
        let message = encode(b"from Mac", [0; 4]).unwrap();
        let declared = u32::from_be_bytes(message[8..12].try_into().unwrap());
        assert_eq!(
            decode(declared, &message[16..]).unwrap(),
            Some(b"from Mac".to_vec())
        );

        // A text flavor with no payload is valid promise metadata, not text.
        let mut promise = Vec::new();
        promise.extend_from_slice(&1u32.to_be_bytes());
        counted(&mut promise, TEXT_FLAVOR).unwrap();
        promise.extend_from_slice(&0u32.to_be_bytes());
        promise.extend_from_slice(&0u32.to_be_bytes());
        counted(&mut promise, b"").unwrap();
        let compressed = deflate_sync(&promise).unwrap();
        assert_eq!(decode(promise.len() as u32, &compressed).unwrap(), None);

        let promised_message = encode_promises([1, 2, 3, 4]).unwrap();
        assert_eq!(&promised_message[..8], &[0x1f, 0, 1, 0, 1, 2, 3, 4]);
        let promise_size = u32::from_be_bytes(promised_message[8..12].try_into().unwrap());
        let promise_compressed =
            u32::from_be_bytes(promised_message[12..16].try_into().unwrap()) as usize;
        assert_eq!(
            decode(promise_size, &promised_message[16..16 + promise_compressed]).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_declared_size_mismatch_and_malformed_archive() {
        let message = encode(b"valid", [0; 4]).unwrap();
        let declared = u32::from_be_bytes(message[8..12].try_into().unwrap());
        assert!(decode(declared + 1, &message[16..]).is_err());
        assert!(decode(4, &[0, 0, 0, 0]).is_err());
        assert!(decode((MAX_ARCHIVE_BYTES + 1) as u32, &[]).is_err());
        assert!(encode(&vec![0; MAX_TEXT_BYTES + 1], [0; 4]).is_err());

        // A syntactically valid zlib stream must still obey archive structure
        // bounds before any flavor count can drive work or indexing.
        let compressed = deflate_sync(&u32::MAX.to_be_bytes()).unwrap();
        assert!(decode(4, &compressed).is_err());
    }
}
