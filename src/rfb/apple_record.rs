//! Apple RFB 3.889 encrypted record transport.
//!
//! The framing is proprietary and uses legacy primitives for interoperability:
//! AES-128-CBC plus SHA-1 over a sequence number and plaintext. This is not TLS
//! or a modern authenticated-encryption construction.

use std::io::{self, Read, Write};

use aes::Aes128;
use aes::cipher::{
    BlockCipherDecrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
    block_padding::NoPadding,
};
use crypto_bigint::zeroize::Zeroize;
use sha1::{Digest, Sha1};

const BLOCK: usize = 16;
const BODY_LENGTH_BYTES: usize = 2;
const TRAILER_BYTES: usize = 20;
const MAX_CIPHERTEXT_BYTES: usize = (u16::MAX as usize / BLOCK) * BLOCK;
const MAX_BODY_BYTES: usize = MAX_CIPHERTEXT_BYTES - BODY_LENGTH_BYTES - TRAILER_BYTES;
/// The body chunk macOS's own writer uses: its records carry a 0x8000-byte
/// body (32,800 ciphertext bytes with the framing), and its viewers are built
/// around that size — a larger record loses whole messages on the client.
const RECORD_BODY_CHUNK: usize = 32 * 1024;
const MIN_CIPHERTEXT_BYTES: usize = BODY_LENGTH_BYTES + TRAILER_BYTES + filler_len(0);

/// Fresh record-layer key and initial chaining value from an Apple rekey.
pub(super) struct AppleRecordKeys {
    key: [u8; BLOCK],
    iv: [u8; BLOCK],
}

impl AppleRecordKeys {
    pub(super) fn new(key: [u8; BLOCK], iv: [u8; BLOCK]) -> Self {
        Self { key, iv }
    }

    fn take(mut self) -> ([u8; BLOCK], [u8; BLOCK]) {
        let key = std::mem::take(&mut self.key);
        let iv = std::mem::take(&mut self.iv);
        (key, iv)
    }
}

impl Drop for AppleRecordKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

/// Stateful, independently chained Apple records in both directions.
pub(super) struct AppleRecordLayer {
    key: [u8; BLOCK],
    read_iv: [u8; BLOCK],
    write_iv: [u8; BLOCK],
    read_sequence: u32,
    write_sequence: u32,
    read_enabled: bool,
    read_prefix: [u8; 2],
    read_prefix_filled: usize,
    read_ciphertext: Vec<u8>,
    read_ciphertext_filled: usize,
    read_plaintext: Vec<u8>,
    read_plaintext_at: usize,
    read_failed: bool,
}

impl AppleRecordLayer {
    pub(super) fn new(keys: AppleRecordKeys) -> Self {
        let (key, iv) = keys.take();
        Self {
            key,
            read_iv: iv,
            write_iv: iv,
            read_sequence: 0,
            write_sequence: 0,
            read_enabled: false,
            read_prefix: [0; 2],
            read_prefix_filled: 0,
            read_ciphertext: Vec::new(),
            read_ciphertext_filled: 0,
            read_plaintext: Vec::new(),
            read_plaintext_at: 0,
            read_failed: false,
        }
    }

    pub(super) fn enable_read(&mut self) -> io::Result<()> {
        if self.read_enabled {
            return Err(invalid("Apple record decryption was already enabled"));
        }
        self.read_enabled = true;
        Ok(())
    }

    pub(super) fn read_enabled(&self) -> bool {
        self.read_enabled
    }

    /// The unread remainder of the current record's body. Clients write one
    /// RFB message per record, so after a message-type byte this is the rest
    /// of that message — which is how an unrecognized message can be traced
    /// and skipped without losing framing.
    pub(super) fn take_record_remainder(&mut self) -> Vec<u8> {
        let remainder = self.read_plaintext[self.read_plaintext_at..].to_vec();
        self.read_plaintext.clear();
        self.read_plaintext_at = 0;
        remainder
    }

    pub(super) fn decrypt_input_block(&self, block: &mut [u8; BLOCK]) -> io::Result<()> {
        let cipher = Aes128::new_from_slice(&self.key)
            .map_err(|_| invalid("could not initialize Apple input cipher"))?;
        let mut aes_block = aes::Block::default();
        aes_block.copy_from_slice(block);
        cipher.decrypt_block(&mut aes_block);
        block.copy_from_slice(&aes_block);
        Ok(())
    }

    /// Return plaintext bytes, buffering a complete bounded record before
    /// exposing any of it to the RFB parser.
    pub(super) fn read(
        &mut self,
        inner: &mut (impl Read + Write),
        output: &mut [u8],
    ) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.read_failed {
            return Err(invalid("Apple record reader is in a failed state"));
        }

        loop {
            if self.read_plaintext_at < self.read_plaintext.len() {
                let available = self.read_plaintext.len() - self.read_plaintext_at;
                let count = output.len().min(available);
                let end = self.read_plaintext_at + count;
                output[..count].copy_from_slice(&self.read_plaintext[self.read_plaintext_at..end]);
                self.read_plaintext_at = end;
                if self.read_plaintext_at == self.read_plaintext.len() {
                    self.read_plaintext.clear();
                    self.read_plaintext_at = 0;
                }
                return Ok(count);
            }

            if self.read_prefix_filled < self.read_prefix.len() {
                match inner.read(&mut self.read_prefix[self.read_prefix_filled..]) {
                    Ok(0) if self.read_prefix_filled == 0 => return Ok(0),
                    Ok(0) => {
                        self.read_failed = true;
                        return Err(truncated());
                    }
                    Ok(count) => {
                        self.read_prefix_filled += count;
                        if self.read_prefix_filled < self.read_prefix.len() {
                            continue;
                        }
                        let length = usize::from(u16::from_be_bytes(self.read_prefix));
                        if !(MIN_CIPHERTEXT_BYTES..=MAX_CIPHERTEXT_BYTES).contains(&length)
                            || length % BLOCK != 0
                        {
                            self.read_failed = true;
                            return Err(invalid("invalid Apple record ciphertext length"));
                        }
                        self.read_ciphertext.resize(length, 0);
                        self.read_ciphertext_filled = 0;
                    }
                    Err(error) => return Err(error),
                }
            }

            if self.read_ciphertext_filled < self.read_ciphertext.len() {
                match inner.read(&mut self.read_ciphertext[self.read_ciphertext_filled..]) {
                    Ok(0) => {
                        self.read_failed = true;
                        return Err(truncated());
                    }
                    Ok(count) => {
                        self.read_ciphertext_filled += count;
                        if self.read_ciphertext_filled < self.read_ciphertext.len() {
                            continue;
                        }
                    }
                    Err(error) => return Err(error),
                }
            }

            if let Err(error) = self.accept_record() {
                self.read_failed = true;
                return Err(error);
            }
        }
    }

    fn accept_record(&mut self) -> io::Result<()> {
        let ciphertext_len = self.read_ciphertext.len();
        let ciphertext_last_block = self.read_ciphertext[ciphertext_len - BLOCK..].to_vec();
        let decryptor = cbc::Decryptor::<Aes128>::new((&self.key).into(), (&self.read_iv).into());
        decryptor
            .decrypt_padded::<NoPadding>(&mut self.read_ciphertext)
            .map_err(|_| invalid("could not decrypt Apple record"))?;

        let covered_len = ciphertext_len
            .checked_sub(TRAILER_BYTES)
            .ok_or_else(|| invalid("Apple record is shorter than its integrity trailer"))?;
        let trailer_start = covered_len;
        let body_len = usize::from(u16::from_be_bytes([
            self.read_ciphertext[0],
            self.read_ciphertext[1],
        ]));
        let expected_len = BODY_LENGTH_BYTES
            .checked_add(body_len)
            .and_then(|length| length.checked_add(filler_len(body_len)))
            .and_then(|length| length.checked_add(TRAILER_BYTES))
            .ok_or_else(|| invalid("Apple record body length overflow"))?;
        if body_len > MAX_BODY_BYTES {
            return Err(invalid("Apple record body length is out of range"));
        }
        if expected_len != ciphertext_len {
            return Err(invalid("Apple record body length does not match its frame"));
        }

        let expected = record_trailer(self.read_sequence, &self.read_ciphertext[..trailer_start]);
        let actual = &self.read_ciphertext[trailer_start..];
        if !constant_time_equal(&expected, actual) {
            return Err(invalid("Apple record integrity check failed"));
        }
        self.read_sequence = self
            .read_sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Apple record read sequence exhausted"))?;
        self.read_iv = ciphertext_last_block
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid Apple record chaining block"))?;
        self.read_plaintext =
            self.read_ciphertext[BODY_LENGTH_BYTES..BODY_LENGTH_BYTES + body_len].to_vec();
        self.read_plaintext_at = 0;
        self.read_ciphertext.clear();
        self.read_ciphertext_filled = 0;
        self.read_prefix_filled = 0;
        self.read_prefix.fill(0);
        Ok(())
    }

    /// Write one plaintext chunk as one or more bounded records. The record
    /// boundaries are transparent to the RFB byte stream; the chunk size is
    /// the one macOS itself writes, so its viewers accept every record.
    pub(super) fn write(
        &mut self,
        inner: &mut (impl Read + Write),
        input: &[u8],
    ) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let mut remaining = input;
        while !remaining.is_empty() {
            let count = remaining.len().min(RECORD_BODY_CHUNK);
            self.write_record(inner, &remaining[..count])?;
            remaining = &remaining[count..];
        }
        Ok(input.len())
    }

    fn write_record(&mut self, inner: &mut (impl Read + Write), body: &[u8]) -> io::Result<()> {
        let next_sequence = self
            .write_sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Apple record write sequence exhausted"))?;
        let mut plaintext = Vec::with_capacity(
            BODY_LENGTH_BYTES + body.len() + filler_len(body.len()) + TRAILER_BYTES,
        );
        let body_len = u16::try_from(body.len())
            .map_err(|_| invalid("Apple record body exceeds the protocol limit"))?;
        plaintext.extend_from_slice(&body_len.to_be_bytes());
        plaintext.extend_from_slice(body);
        plaintext.resize(plaintext.len() + filler_len(body.len()), 0);
        let trailer = record_trailer(self.write_sequence, &plaintext);
        plaintext.extend_from_slice(&trailer);

        let encryptor = cbc::Encryptor::<Aes128>::new((&self.key).into(), (&self.write_iv).into());
        let plaintext_len = plaintext.len();
        encryptor
            .encrypt_padded::<NoPadding>(&mut plaintext, plaintext_len)
            .map_err(|_| invalid("could not encrypt Apple record"))?;
        let ciphertext_len = u16::try_from(plaintext.len())
            .map_err(|_| invalid("Apple record ciphertext length overflow"))?;
        let next_iv: [u8; BLOCK] = plaintext[plaintext.len() - BLOCK..]
            .try_into()
            .map_err(|_| invalid("invalid Apple record chaining block"))?;

        crate::log_debug!(
            "rfb: Apple record out: {body_len} body bytes, {} ciphertext bytes, head {:02x?}",
            plaintext.len(),
            &body[..body.len().min(16)]
        );
        inner.write_all(&ciphertext_len.to_be_bytes())?;
        inner.write_all(&plaintext)?;
        self.write_sequence = next_sequence;
        self.write_iv = next_iv;
        Ok(())
    }
}

impl Drop for AppleRecordLayer {
    fn drop(&mut self) {
        self.key.zeroize();
        self.read_iv.zeroize();
        self.write_iv.zeroize();
        self.read_ciphertext.zeroize();
        self.read_plaintext.zeroize();
    }
}

const fn filler_len(body_len: usize) -> usize {
    (BLOCK - (BODY_LENGTH_BYTES + body_len + TRAILER_BYTES) % BLOCK) % BLOCK
}

fn record_trailer(sequence: u32, covered: &[u8]) -> [u8; TRAILER_BYTES] {
    let mut digest = Sha1::new();
    digest.update(sequence.to_be_bytes());
    digest.update(covered);
    digest.finalize().into()
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "connection ended inside an Apple record",
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn layer_pair() -> (AppleRecordLayer, AppleRecordLayer) {
        let keys = AppleRecordKeys::new(*b"0123456789abcdef", *b"fedcba9876543210");
        let sender = AppleRecordLayer::new(keys);
        let receiver = AppleRecordLayer::new(AppleRecordKeys::new(
            *b"0123456789abcdef",
            *b"fedcba9876543210",
        ));
        (sender, receiver)
    }

    #[test]
    fn records_round_trip_across_partial_reads_and_multiple_chunks() {
        let (mut sender, mut receiver) = layer_pair();
        receiver.enable_read().unwrap();
        let message = vec![0x5a; MAX_BODY_BYTES + 37];
        let mut sink = Cursor::new(Vec::new());
        sender.write(&mut sink, &message).unwrap();
        let wire = sink.into_inner();
        let mut source = Cursor::new(wire);
        let mut received = vec![0u8; message.len()];
        let mut offset = 0;
        while offset < received.len() {
            let end = offset + 7.min(received.len() - offset);
            let count = receiver
                .read(&mut source, &mut received[offset..end])
                .unwrap();
            assert_ne!(count, 0);
            offset += count;
        }
        assert_eq!(received, message);
    }

    struct OneByte(Cursor<Vec<u8>>);

    impl Read for OneByte {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output.len().min(1);
            self.0.read(&mut output[..count])
        }
    }

    impl Write for OneByte {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.0.write(input)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    #[test]
    fn records_survive_one_byte_reads_and_truncated_prefixes_fail() {
        let (mut sender, mut receiver) = layer_pair();
        receiver.enable_read().unwrap();
        let mut sink = Cursor::new(Vec::new());
        sender.write(&mut sink, b"partial transport reads").unwrap();
        let mut source = OneByte(Cursor::new(sink.into_inner()));
        let mut output = [0u8; 23];
        let count = receiver.read(&mut source, &mut output).unwrap();
        assert_eq!(count, output.len());
        assert_eq!(&output, b"partial transport reads");

        let mut receiver = layer_pair().1;
        receiver.enable_read().unwrap();
        let mut truncated = OneByte(Cursor::new(vec![0]));
        let error = receiver.read(&mut truncated, &mut [0u8; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn repeated_small_records_advance_the_cbc_chain_and_sequence() {
        let (mut sender, mut receiver) = layer_pair();
        receiver.enable_read().unwrap();
        let mut sink = Cursor::new(Vec::new());
        for byte in 0..128u8 {
            sender.write(&mut sink, &[byte]).unwrap();
        }

        let mut source = Cursor::new(sink.into_inner());
        let mut received = [0u8; 128];
        let mut offset = 0;
        while offset < received.len() {
            let count = receiver.read(&mut source, &mut received[offset..]).unwrap();
            assert_ne!(count, 0);
            offset += count;
        }
        assert_eq!(received, std::array::from_fn(|index| index as u8));
    }

    #[test]
    fn malformed_record_lengths_and_integrity_fail_closed() {
        for prefix in [[0, 0], [0, 16], [0xff, 0xff], [0, 33]] {
            let mut receiver = layer_pair().1;
            receiver.enable_read().unwrap();
            let mut source = Cursor::new(prefix.to_vec());
            let error = receiver.read(&mut source, &mut [0u8; 1]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }

        let (mut sender, mut receiver) = layer_pair();
        receiver.enable_read().unwrap();
        let mut sink = Cursor::new(Vec::new());
        sender.write(&mut sink, b"tamper").unwrap();
        let mut wire = sink.into_inner();
        let last = wire.len() - 1;
        wire[last] ^= 0x80;
        let error = receiver
            .read(&mut Cursor::new(wire), &mut [0u8; 6])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(receiver.read_enabled());
    }

    #[test]
    fn records_never_exceed_the_size_macos_writes() {
        let (mut sender, mut receiver) = layer_pair();
        receiver.enable_read().unwrap();
        let message = vec![0x5a; RECORD_BODY_CHUNK * 2 + 37];
        let mut sink = Cursor::new(Vec::new());
        sender.write(&mut sink, &message).unwrap();
        let wire = sink.into_inner();
        let mut offset = 0;
        let mut records = 0;
        while offset < wire.len() {
            let len = usize::from(u16::from_be_bytes([wire[offset], wire[offset + 1]]));
            assert_eq!(len % BLOCK, 0, "record ciphertext is whole blocks");
            assert!(
                len <= 32_800,
                "record of {len} ciphertext bytes exceeds macOS's own size"
            );
            offset += 2 + len;
            records += 1;
        }
        assert_eq!(offset, wire.len(), "the wire holds whole records");
        assert_eq!(records, 3, "a message spans whole records");
    }

    #[test]
    fn record_trailer_uses_big_endian_sequence_prefix() {
        let got = record_trailer(1, b"record plaintext");
        let mut digest = Sha1::new();
        digest.update(1u32.to_be_bytes());
        digest.update(b"record plaintext");
        assert_eq!(got, <[u8; TRAILER_BYTES]>::from(digest.finalize()));
    }
}
