//! The GHOSTSNP snapshot that opens a Rex terminal data stream.
//!
//! The snapshot is the captured bytes of the lab server: it is read from a file
//! and replayed, never built. This module only walks its records so the spike
//! can report sizes and offsets, and so the bridge can cut the snapshot at its
//! FINISH record the way Ghostty's `decodeExact` requires.
//!
//! Layout: `GHOSTSNP`, a little-endian `u16` version, then records of
//! `u16 tag, u32 payload_len, u32 crc32c, payload` (all little-endian). Tag 6 is
//! FINISH. The in-band `rex1` APC messages of Rex follow the FINISH record in
//! the same WebSocket frame.

use anyhow::{bail, Context, Result};

/// Size of the header: the 8 magic bytes and the `u16` version.
pub const HEADER_BYTES: usize = 10;
/// Size of a record header: tag, payload length and CRC.
pub const RECORD_HEADER_BYTES: usize = 10;
/// The FINISH record's tag.
pub const FINISH_TAG: u16 = 6;
/// The magic that opens a snapshot.
pub const MAGIC: &[u8; 8] = b"GHOSTSNP";
/// The APC that opens an in-band Rex message.
pub const REX1_APC: &[u8] = b"\x1b_rex1;";

/// One record of the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub tag: u16,
    /// Offset of the record header.
    pub start: usize,
    /// Length of the payload.
    pub length: u32,
}

impl Record {
    /// Offset just past the record.
    pub fn end(&self) -> usize {
        self.start + RECORD_HEADER_BYTES + self.length as usize
    }
}

/// A parsed snapshot.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub version: u16,
    pub records: Vec<Record>,
    /// Offset just past the FINISH record, when the snapshot has one.
    pub finish_end: Option<usize>,
}

impl Snapshot {
    /// Walk every record of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_BYTES {
            bail!(
                "snapshot is {} bytes, shorter than its {HEADER_BYTES}-byte header",
                bytes.len()
            );
        }
        if &bytes[..8] != MAGIC {
            bail!("snapshot does not start with GHOSTSNP");
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        let mut records = Vec::new();
        let mut finish_end = None;
        let mut offset = HEADER_BYTES;
        while offset + RECORD_HEADER_BYTES <= bytes.len() {
            let tag = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
            let length = u32::from_le_bytes([
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
            ]);
            let record = Record {
                tag,
                start: offset,
                length,
            };
            if record.end() > bytes.len() {
                bail!(
                    "record at {offset} claims {} bytes, past the {} captured",
                    length,
                    bytes.len()
                );
            }
            records.push(record);
            if tag == FINISH_TAG {
                finish_end = Some(record.end());
                break;
            }
            offset = record.end();
        }
        Ok(Self {
            version,
            records,
            finish_end,
        })
    }

    /// Offset of the first `ESC _ rex1;` APC, which is expected after FINISH.
    pub fn first_rex1_apc(bytes: &[u8]) -> Option<usize> {
        bytes
            .windows(REX1_APC.len())
            .position(|window| window == REX1_APC)
    }

    /// The bytes up to and including the FINISH record.
    pub fn through_finish<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8]> {
        let end = self.finish_end.context("snapshot has no FINISH record")?;
        Ok(&bytes[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write one record with the framing the bridge must read.
    fn record(bytes: &mut Vec<u8>, tag: u16, payload: &[u8]) {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(payload);
    }

    #[test]
    fn a_snapshot_round_trips_through_its_records() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        record(&mut bytes, 1, b"abc");
        record(&mut bytes, 6, b"");
        bytes.extend_from_slice(REX1_APC);

        let snapshot = Snapshot::parse(&bytes).expect("snapshot parses");

        assert_eq!(snapshot.version, 1);
        assert_eq!(
            snapshot.records,
            [
                Record {
                    tag: 1,
                    start: HEADER_BYTES,
                    length: 3
                },
                Record {
                    tag: FINISH_TAG,
                    start: HEADER_BYTES + RECORD_HEADER_BYTES + 3,
                    length: 0
                },
            ]
        );
        let finish = snapshot.records[1];
        assert_eq!(snapshot.finish_end, Some(finish.end()));
        assert_eq!(
            snapshot.through_finish(&bytes).expect("finished").len(),
            finish.end()
        );
        assert_eq!(Snapshot::first_rex1_apc(&bytes), Some(finish.end()));
    }
}
