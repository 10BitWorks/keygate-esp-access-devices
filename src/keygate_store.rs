//! Chip-agnostic persistent keygate partition & record store engine.
//!
//! # Architecture & Layout (D1 + D5)
//! Total partition size: 256 KiB (`KEYGATE_SIZE = 0x40000`), starting at offset `KEYGATE_OFF = 0x3A2000`.
//!
//! Layout breakdown:
//! - 4 KiB: Header Sector (offset 0..0x1000).
//!   Header stores `magic u32 | format_v u16 | active_roster_buffer u8 | masters[2] {key[16], version u32} | authoritative u8 | crc32 u32`.
//!   Rewritten ONLY on snapshot flip, master change, or authoritative mode change.
//! - 96 KiB: Roster Region (offset 0x1000..0x19000).
//!   Double-buffered snapshots: Buffer 0 at 0x1000 (48 KiB), Buffer 1 at 0xD000 (48 KiB).
//!   Snapshot layout: `roster_gen u64 | entry_count u16 | entries[20B] | crc32 u32`.
//! - 148 KiB: Outbox Write-Ahead Log (offset 0x19000..0x3E000).
//!   Record padded to 48 B (esp-storage contract: write address AND length must
//!   be 4-byte aligned):
//!   `magic u16 (0x4B47) | len u16 | type u8 | payload (<=27B) | pad | crc32 u32 @40..44 | commit byte @44 | pad 0xFF @45..48`.
//!   Commit is written LAST as the aligned word `[0x00, 0xFF, 0xFF, 0xFF]` at
//!   record offset +44: only the commit byte flips 1->0 (flash-legal).
//!   Capacity: 148 KiB / 48 B = 3,157 records (~3,000 taps).
//!   FULL => circular overwrite of oldest + seq-gap flag surfaced.
//! - 8 KiB: Sequence-mark Region (offset 0x3E000..0x40000, 2 sectors).
//!   Append-only log of `magic u32 (0x4B475153) | seq u64 | crc32 u32` (16 B)
//!   holding the tap-sequence high-water mark. `next_tap_seq` used to be
//!   derived from the highest record present at boot, so a compaction that
//!   emptied the outbox restarted the numbering at 1 and reused tap_ids the
//!   verifier had already answered (2026-12-15: the front door replayed a
//!   `granted` from 2026-10-31 and opened). Marks are appended into one
//!   sector and rotated to the other when it fills, so a torn write costs one
//!   mark and the number only ever moves forward.
//!
//! # Safety & Pacing Invariant (R5, R9)
//! On target, all flash access is paced through `flash_dev`.
//! Compaction / multi-sector erases are suppressed while `ota::ota_rx_active()` is true.
//!
//! The storage engine is generic over `RawFlash` trait to allow full host-TDD with
//! in-memory RAM mock storage.
// allow: SIZE_OK — Indivisible flash partition engine, layout serialization, boot-recovery state machine, and comprehensive host tests

#![allow(dead_code)]

/// Partition base offset in flash.
pub const KEYGATE_OFF: u32 = 0x3A2000;
/// Partition size in bytes (256 KiB).
pub const KEYGATE_SIZE: u32 = 0x40000;

/// Flash sector size (4 KiB).
pub const SECTOR_SIZE: u32 = 0x1000;

// Internal partition relative offsets:
pub const HEADER_OFFSET: u32 = 0;
pub const HEADER_SIZE: u32 = 0x1000; // 4 KiB (1 sector)

pub const ROSTER_REGION_OFFSET: u32 = 0x1000;
pub const ROSTER_BUFFER_SIZE: u32 = 48 * 1024; // 48 KiB (12 sectors)
pub const ROSTER_BUF0_OFFSET: u32 = ROSTER_REGION_OFFSET; // 0x1000
pub const ROSTER_BUF1_OFFSET: u32 = ROSTER_REGION_OFFSET + ROSTER_BUFFER_SIZE; // 0xD000 (0x1000 + 48K)
pub const ROSTER_REGION_SIZE: u32 = 96 * 1024; // 96 KiB (24 sectors)

pub const OUTBOX_OFFSET: u32 = ROSTER_REGION_OFFSET + ROSTER_REGION_SIZE; // 0x19000
pub const OUTBOX_SIZE: u32 = 148 * 1024; // 148 KiB (37 sectors)

pub const SCRATCH_OFFSET: u32 = OUTBOX_OFFSET + OUTBOX_SIZE; // 0x3E000
pub const SCRATCH_SIZE: u32 = 8 * 1024; // 8 KiB (2 sectors)

/// Tap-sequence high-water-mark log (occupies the scratch region).
pub const SEQ_MARK_OFFSET: u32 = SCRATCH_OFFSET; // 0x3E000
pub const SEQ_MARK_MAGIC: u32 = 0x4B47_5153; // "KGSQ" in ASCII
/// `magic u32 | seq u64 | crc32 u32` — 16 B keeps every slot 4-byte aligned.
pub const SEQ_MARK_SIZE: u32 = 16;
pub const SEQ_MARK_SECTORS: u32 = SCRATCH_SIZE / SECTOR_SIZE; // 2
pub const SEQ_MARK_SLOTS_PER_SECTOR: u32 = SECTOR_SIZE / SEQ_MARK_SIZE; // 256

/// Magic constant for the partition header.
pub const HEADER_MAGIC: u32 = 0x4B47_5354; // "KGST" in ASCII
/// Header format version.
pub const HEADER_FORMAT_V: u16 = 1;

/// Magic constant for an outbox log record.
pub const RECORD_MAGIC: u16 = 0x4B47; // "KG"
/// Fixed record size in bytes on flash.
pub const RECORD_SIZE: usize = 48;
/// Total number of record slots in outbox.
pub const OUTBOX_RECORD_SLOTS: usize = (OUTBOX_SIZE as usize) / RECORD_SIZE;

/// Standard CRC-32 (IEEE 802.3 / zlib compatible).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Persistent tap-sequence high-water mark (16 B on flash).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqMark {
    pub seq: u64,
}

impl SeqMark {
    pub fn encode(&self, buf: &mut [u8; SEQ_MARK_SIZE as usize]) {
        buf[0..4].copy_from_slice(&SEQ_MARK_MAGIC.to_le_bytes());
        buf[4..12].copy_from_slice(&self.seq.to_le_bytes());
        let crc = crc32(&buf[0..12]);
        buf[12..16].copy_from_slice(&crc.to_le_bytes());
    }

    /// Decode a mark; `None` for erased or torn slots (CRC mismatch).
    pub fn decode(buf: &[u8; SEQ_MARK_SIZE as usize]) -> Option<Self> {
        if u32::from_le_bytes(buf[0..4].try_into().unwrap()) != SEQ_MARK_MAGIC {
            return None;
        }
        let seq = u64::from_le_bytes(buf[4..12].try_into().unwrap());
        let stored_crc = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        if stored_crc != crc32(&buf[0..12]) {
            return None;
        }
        Some(Self { seq })
    }
}

/// Abstract flash storage trait matching embedded-storage for paced access.
pub trait RawFlash {
    type Error: core::fmt::Debug;

    /// Read bytes from partition-relative address.
    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error>;

    /// Write bytes to partition-relative address.
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Erase a 4 KiB sector at partition-relative address. Address must be 4 KiB aligned.
    fn erase_sector(&mut self, offset: u32) -> Result<(), Self::Error>;

    /// Total capacity of this storage in bytes.
    fn capacity(&self) -> u32;
}

/// Master key entry in header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterKey {
    pub key: [u8; 16],
    pub version: u32,
}

impl Default for MasterKey {
    fn default() -> Self {
        Self {
            key: [0u8; 16],
            version: 0,
        }
    }
}

/// Keygate partition header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionHeader {
    pub magic: u32,
    pub format_v: u16,
    pub active_roster_buffer: u8,
    pub masters: [MasterKey; 2],
    pub authoritative: u8,
    pub crc32: u32,
}

impl Default for PartitionHeader {
    fn default() -> Self {
        Self {
            magic: HEADER_MAGIC,
            format_v: HEADER_FORMAT_V,
            active_roster_buffer: 0,
            masters: [MasterKey::default(), MasterKey::default()],
            authoritative: 0, // default shadow mode
            crc32: 0,
        }
    }
}

pub const HEADER_PAYLOAD_SIZE: usize = 4 + 2 + 1 + (16 + 4) * 2 + 1; // 48 bytes without CRC
pub const HEADER_ENCODED_SIZE: usize = HEADER_PAYLOAD_SIZE + 4; // 52 bytes

impl PartitionHeader {
    pub fn encode(&self, buf: &mut [u8]) {
        assert!(buf.len() >= HEADER_ENCODED_SIZE);
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.format_v.to_le_bytes());
        buf[6] = self.active_roster_buffer;

        let mut off = 7;
        for m in &self.masters {
            buf[off..off + 16].copy_from_slice(&m.key);
            off += 16;
            buf[off..off + 4].copy_from_slice(&m.version.to_le_bytes());
            off += 4;
        }
        buf[off] = self.authoritative;
        off += 1;

        let calculated_crc = crc32(&buf[0..off]);
        buf[off..off + 4].copy_from_slice(&calculated_crc.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_ENCODED_SIZE {
            return None;
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != HEADER_MAGIC {
            return None;
        }
        let format_v = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if format_v != HEADER_FORMAT_V {
            return None;
        }
        let active_roster_buffer = buf[6];
        if active_roster_buffer > 1 {
            return None;
        }

        let mut masters = [MasterKey::default(); 2];
        let mut off = 7;
        for m in &mut masters {
            m.key.copy_from_slice(&buf[off..off + 16]);
            off += 16;
            m.version = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            off += 4;
        }
        let authoritative = buf[off];
        off += 1;

        let stored_crc = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let calculated_crc = crc32(&buf[0..off]);
        if stored_crc != calculated_crc {
            return None;
        }

        Some(Self {
            magic,
            format_v,
            active_roster_buffer,
            masters,
            authoritative,
            crc32: stored_crc,
        })
    }
}

/// Roster entry on flash (20 bytes):
/// `uid[7] | counter u24 | expiry_epoch u32 | key_version u8 | entry_gen u32 | flags u8`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterEntry {
    pub uid: [u8; 7],
    pub counter: u32, // 24-bit
    pub expiry_epoch: u32,
    pub key_version: u8,
    pub entry_gen: u32,
    pub flags: u8,
}

pub const ROSTER_ENTRY_SIZE: usize = 20;

impl RosterEntry {
    pub fn encode(&self, buf: &mut [u8; ROSTER_ENTRY_SIZE]) {
        buf[0..7].copy_from_slice(&self.uid);
        let ctr_bytes = self.counter.to_le_bytes();
        buf[7..10].copy_from_slice(&ctr_bytes[0..3]);
        buf[10..14].copy_from_slice(&self.expiry_epoch.to_le_bytes());
        buf[14] = self.key_version;
        buf[15..19].copy_from_slice(&self.entry_gen.to_le_bytes());
        buf[19] = self.flags;
    }

    pub fn decode(buf: &[u8; ROSTER_ENTRY_SIZE]) -> Self {
        let mut uid = [0u8; 7];
        uid.copy_from_slice(&buf[0..7]);
        let counter = buf[7] as u32 | ((buf[8] as u32) << 8) | ((buf[9] as u32) << 16);
        let expiry_epoch = u32::from_le_bytes(buf[10..14].try_into().unwrap());
        let key_version = buf[14];
        let entry_gen = u32::from_le_bytes(buf[15..19].try_into().unwrap());
        let flags = buf[19];
        Self {
            uid,
            counter,
            expiry_epoch,
            key_version,
            entry_gen,
            flags,
        }
    }
}

/// Header for a roster snapshot buffer:
/// `roster_gen u64 | entry_count u16 | pad u16 (0xFF)` (12 bytes, keeps all
/// subsequent writes 4-byte aligned) + entries + `crc32 u32` (4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterSnapshotHeader {
    pub roster_gen: u64,
    pub entry_count: u16,
}

/// 12 bytes: roster_gen u64 + entry_count u16 + pad u16 (0xFF). The pad keeps
/// entry writes (20 B steps) and the trailing CRC on 4-byte-aligned addresses
/// per the esp-storage word-write contract.
pub const ROSTER_SNAPSHOT_HEADER_SIZE: usize = 12;

/// Outbox WAL record payload:
/// Padded to 48 bytes total:
/// `magic u16 (2) | len u16 (2) | rec_type u8 (1) | payload (<=27) | pad | crc32 u32 @40..44 | commit byte @44 | pad 0xFF (3)`
/// = 48 bytes. The 44-byte data region is written in ONE 4-aligned write; the
/// commit word `[0x00, 0xFF, 0xFF, 0xFF]` at offset+44 is a second aligned write
/// that flips only the commit byte (esp-storage word-write contract).
///
/// In payload:
/// `tap_seq: u64` (8 bytes) + `data: [u8; PAYLOAD_MAX]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    pub rec_type: u8,
    pub tap_seq: u64,
    pub payload: [u8; 30],
    pub payload_len: usize, // actual valid length of data in payload (<= PAYLOAD_MAX)
}

impl OutboxRecord {
    /// Maximum payload bytes encodable in the 48-B record with the CRC at
    /// buf[40..44] and the commit byte at buf[44]: 44 - 13 fixed bytes - 4 CRC.
    pub const PAYLOAD_MAX: usize = 27;

    pub fn new(rec_type: u8, tap_seq: u64, data: &[u8]) -> Self {
        let mut payload = [0u8; 30];
        let len = data.len().min(Self::PAYLOAD_MAX);
        payload[..len].copy_from_slice(&data[..len]);
        Self {
            rec_type,
            tap_seq,
            payload,
            payload_len: len,
        }
    }

    /// Encode into 48-byte buffer without final commit byte (filled as 0xFF).
    pub fn encode_uncommitted(&self, buf: &mut [u8; RECORD_SIZE]) {
        buf.fill(0xFF);
        buf[0..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        let len = (8 + self.payload_len) as u16;
        buf[2..4].copy_from_slice(&len.to_le_bytes());
        buf[4] = self.rec_type;
        buf[5..13].copy_from_slice(&self.tap_seq.to_le_bytes());
        buf[13..13 + self.payload_len].copy_from_slice(&self.payload[..self.payload_len]);

        // CRC covers from magic up to end of payload (5 + 8 + payload_len = 13 + payload_len)
        let crc = crc32(&buf[0..13 + self.payload_len]);
        buf[40..44].copy_from_slice(&crc.to_le_bytes());
        buf[44] = 0xFF; // Not yet committed (commit byte = index RECORD_SIZE-4)
        // buf[45..48] stay 0xFF: erased-value padding of the commit word.
    }

    /// Decode from 48-byte buffer. Returns `Some(record)` if committed and CRC matches.
    pub fn decode(buf: &[u8; RECORD_SIZE]) -> Option<Self> {
        let commit = buf[RECORD_SIZE - 4];
        if commit != 0x00 {
            return None; // Not committed
        }
        let magic = u16::from_le_bytes(buf[0..2].try_into().unwrap());
        if magic != RECORD_MAGIC {
            return None;
        }
        let total_len = u16::from_le_bytes(buf[2..4].try_into().unwrap()) as usize;
        if total_len < 8 || total_len > 8 + Self::PAYLOAD_MAX {
            return None;
        }
        let rec_type = buf[4];
        let tap_seq = u64::from_le_bytes(buf[5..13].try_into().unwrap());
        let payload_len = total_len - 8;

        let expected_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        let actual_crc = crc32(&buf[0..13 + payload_len]);
        if expected_crc != actual_crc {
            return None;
        }

        let mut payload = [0u8; 30];
        payload[..payload_len].copy_from_slice(&buf[13..13 + payload_len]);

        Some(Self {
            rec_type,
            tap_seq,
            payload,
            payload_len,
        })
    }
}

/// Status of the store boot recovery inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootRecoveryStatus {
    /// Fresh partition detected (all 0xFF), initialized cleanly.
    FreshInitialized,
    /// Header was valid, outbox scan succeeded.
    Normal,
    /// Header was corrupted or invalid: re-initialized, uncommissioned.
    HeaderCorruptReinitialized,
    /// Record scan fault encountered at offset: truncated log tail at fault offset.
    RecordScanFaultTruncated(u32),
    /// Flash geometry mismatch with KEYGATE_OFF / KEYGATE_SIZE.
    GeometryMismatch,
}

/// Keygate persistence engine.
pub struct KeygateStore<F: RawFlash> {
    flash: F,
    header: PartitionHeader,
    next_tap_seq: u64,
    outbox_head_slot: usize,
    outbox_count: usize,
    outbox_acked_up_to: u64,
    seq_gap_flag: bool,
    seq_mark_sector: u32,
    seq_mark_slot: u32,
    uncommissioned: bool,
    boot_status: BootRecoveryStatus,
}

impl<F: RawFlash> KeygateStore<F> {
    /// Boot-up initialization and recovery tree.
    ///
    /// Recovery branches:
    /// (a) header magic/crc bad -> full re-init + uncommissioned + ring audit
    /// (b) record scan fault -> truncate at fault offset + audit-loss line
    /// (c) all-0xFF -> fresh init
    /// (d) partially-erased sector -> treated as erased
    pub fn init(mut flash: F) -> Result<Self, F::Error> {
        if flash.capacity() < KEYGATE_SIZE {
            return Ok(Self {
                flash,
                header: PartitionHeader::default(),
                next_tap_seq: 1,
                outbox_head_slot: 0,
                outbox_count: 0,
                outbox_acked_up_to: 0,
                seq_gap_flag: false,
                seq_mark_sector: 0,
                seq_mark_slot: 0,
                uncommissioned: true,
                boot_status: BootRecoveryStatus::GeometryMismatch,
            });
        }

        // Read header sector
        let mut header_buf = [0u8; 64];
        flash.read(HEADER_OFFSET, &mut header_buf)?;

        let is_all_ff = header_buf.iter().all(|&b| b == 0xFF);
        if is_all_ff {
            // Case (c): fresh init
            let header = PartitionHeader::default();
            let mut store = Self {
                flash,
                header,
                next_tap_seq: 1,
                outbox_head_slot: 0,
                outbox_count: 0,
                outbox_acked_up_to: 0,
                seq_gap_flag: false,
                seq_mark_sector: 0,
                seq_mark_slot: 0,
                uncommissioned: true,
                boot_status: BootRecoveryStatus::FreshInitialized,
            };
            store.write_header()?;
            return Ok(store);
        }

        let decoded_header = PartitionHeader::decode(&header_buf);
        let (header, uncommissioned, boot_status) = match decoded_header {
            Some(h) => {
                let uncomm = h.masters[0].version == 0 && h.masters[1].version == 0;
                (h, uncomm, BootRecoveryStatus::Normal)
            }
            None => {
                // Case (a): Header corrupt -> full re-init, uncommissioned
                let mut h = PartitionHeader::default();
                h.active_roster_buffer = 0;
                h.authoritative = 0;
                let mut store = Self {
                    flash,
                    header: h,
                    next_tap_seq: 1,
                    outbox_head_slot: 0,
                    outbox_count: 0,
                    outbox_acked_up_to: 0,
                    seq_gap_flag: false,
                    seq_mark_sector: 0,
                    seq_mark_slot: 0,
                    uncommissioned: true,
                    boot_status: BootRecoveryStatus::HeaderCorruptReinitialized,
                };
                store.erase_all_sectors()?;
                store.write_header()?;
                return Ok(store);
            }
        };

        let mut store = Self {
            flash,
            header,
            next_tap_seq: 1,
            outbox_head_slot: 0,
            outbox_count: 0,
            outbox_acked_up_to: 0,
            seq_gap_flag: false,
            seq_mark_sector: 0,
            seq_mark_slot: 0,
            uncommissioned,
            boot_status,
        };

        // Scan outbox log
        store.scan_outbox()?;

        // A compacted (empty) outbox used to restart numbering at 1, reusing
        // tap_ids the verifier had already answered — and it replies to a
        // repeated tap_id with the stored verdict (2026-12-15: the front door
        // replayed a `granted` from 2026-10-31 and opened the latch). The
        // high-water mark keeps the sequence monotonic across compaction and
        // reboot.
        let mark = store.scan_seq_mark()?;
        if mark >= store.next_tap_seq {
            store.next_tap_seq = mark + 1;
        }

        Ok(store)
    }

    /// Read active partition header.
    pub fn header(&self) -> &PartitionHeader {
        &self.header
    }

    /// Check if reader is uncommissioned (no valid master key).
    pub fn is_uncommissioned(&self) -> bool {
        self.uncommissioned
    }

    /// Return boot recovery status.
    pub fn boot_status(&self) -> BootRecoveryStatus {
        self.boot_status
    }

    /// Return next tap sequence number.
    pub fn next_tap_seq(&self) -> u64 {
        self.next_tap_seq
    }

    /// Return outbox queue count (total valid records).
    pub fn outbox_count(&self) -> usize {
        self.outbox_count
    }

    /// Return current acknowledged tap_seq watermark.
    pub fn outbox_acked_up_to(&self) -> u64 {
        self.outbox_acked_up_to
    }

    /// Count how many records currently present in the outbox have tap_seq <= outbox_acked_up_to.
    pub fn acked_record_count(&mut self) -> Result<usize, F::Error> {
        let mut count = 0;
        for i in 0..self.outbox_count {
            if let Some(rec) = self.get_record(i)? {
                if rec.tap_seq <= self.outbox_acked_up_to {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Find the first unacknowledged record in the outbox (tap_seq > outbox_acked_up_to),
    /// searching up to `limit` records starting from logical index 0.
    pub fn first_unacked_record(&mut self, limit: usize) -> Result<Option<OutboxRecord>, F::Error> {
        let scan_limit = limit.min(self.outbox_count);
        for i in 0..scan_limit {
            if let Some(rec) = self.get_record(i)? {
                if rec.tap_seq > self.outbox_acked_up_to {
                    return Ok(Some(rec));
                }
            }
        }
        Ok(None)
    }

    /// Return whether outbox circular overwrite caused a seq gap flag.
    pub fn take_seq_gap_flag(&mut self) -> bool {
        let flag = self.seq_gap_flag;
        self.seq_gap_flag = false;
        flag
    }

    /// Erase all sectors in partition (used on fresh/corrupt re-init).
    fn erase_all_sectors(&mut self) -> Result<(), F::Error> {
        let sector_count = KEYGATE_SIZE / SECTOR_SIZE;
        for i in 0..sector_count {
            self.flash.erase_sector(i * SECTOR_SIZE)?;
        }
        Ok(())
    }

    /// Rewrite header sector.
    pub fn write_header(&mut self) -> Result<(), F::Error> {
        self.flash.erase_sector(HEADER_OFFSET)?;
        let mut buf = [0xFFu8; 64];
        self.header.encode(&mut buf);
        self.flash.write(HEADER_OFFSET, &buf)?;
        Ok(())
    }

    /// Update master keys in header.
    pub fn set_masters(&mut self, masters: [MasterKey; 2]) -> Result<(), F::Error> {
        self.header.masters = masters;
        self.uncommissioned = masters[0].version == 0 && masters[1].version == 0;
        self.write_header()
    }

    /// Update authoritative mode flag in header.
    pub fn set_authoritative(&mut self, authoritative: bool) -> Result<(), F::Error> {
        self.header.authoritative = if authoritative { 1 } else { 0 };
        self.write_header()
    }

    /// Scan outbox records at boot.
    ///
    /// Identifies:
    /// - Max `tap_seq` to derive next sequence
    /// - Append head slot
    /// - Corrupted/torn records -> truncate tail at fault offset (Case b)
    fn scan_outbox(&mut self) -> Result<(), F::Error> {
        let mut max_seq: u64 = 0;
        let mut slot_buf = [0u8; RECORD_SIZE];
        let mut first_erased_slot: Option<usize> = None;
        let mut valid_count: usize = 0;

        for slot in 0..OUTBOX_RECORD_SLOTS {
            let offset = OUTBOX_OFFSET + (slot * RECORD_SIZE) as u32;
            self.flash.read(offset, &mut slot_buf)?;

            // Case (c)/(d): check if erased
            let is_erased = slot_buf.iter().all(|&b| b == 0xFF);
            if is_erased {
                if first_erased_slot.is_none() {
                    first_erased_slot = Some(slot);
                }
                continue;
            }

            if let Some(record) = OutboxRecord::decode(&slot_buf) {
                if record.tap_seq > max_seq {
                    max_seq = record.tap_seq;
                }
                valid_count += 1;
            } else {
                // Record fault / partial write encountered!
                // Case (b): record scan fault -> truncate tail at fault offset
                self.boot_status = BootRecoveryStatus::RecordScanFaultTruncated(offset);
                // Erase from this sector forward or mark slot as append head
                first_erased_slot = Some(slot);
                break;
            }
        }

        self.next_tap_seq = if max_seq > 0 { max_seq + 1 } else { 1 };
        self.outbox_count = valid_count;
        self.outbox_head_slot = first_erased_slot.unwrap_or(0);

        Ok(())
    }

    /// Find the newest valid sequence mark and the slot the next one goes into.
    ///
    /// Returns the highest `seq` found (0 when the log is empty). Torn slots
    /// fail their CRC and are skipped; that is why marks are appended inside a
    /// sector instead of erased and rewritten in place.
    fn scan_seq_mark(&mut self) -> Result<u64, F::Error> {
        let mut best_seq = 0u64;
        let mut best: Option<(u32, u32)> = None;
        let mut buf = [0u8; SEQ_MARK_SIZE as usize];

        for sector in 0..SEQ_MARK_SECTORS {
            for slot in 0..SEQ_MARK_SLOTS_PER_SECTOR {
                let off = SEQ_MARK_OFFSET + sector * SECTOR_SIZE + slot * SEQ_MARK_SIZE;
                self.flash.read(off, &mut buf)?;
                if let Some(mark) = SeqMark::decode(&buf) {
                    if mark.seq >= best_seq {
                        best_seq = mark.seq;
                        best = Some((sector, slot));
                    }
                }
            }
        }

        match best {
            Some((sector, slot)) => {
                // Skip past anything that is not erased: a torn write leaves a
                // dirty slot whose CRC fails, and NOR flash cannot be written
                // over it (1->0 only), so the next mark goes to the first
                // erased slot instead.
                let mut next = slot + 1;
                let mut buf = [0u8; SEQ_MARK_SIZE as usize];
                while next < SEQ_MARK_SLOTS_PER_SECTOR {
                    let off = SEQ_MARK_OFFSET + sector * SECTOR_SIZE + next * SEQ_MARK_SIZE;
                    self.flash.read(off, &mut buf)?;
                    if buf.iter().all(|&b| b == 0xFF) {
                        break;
                    }
                    next += 1;
                }

                if next >= SEQ_MARK_SLOTS_PER_SECTOR {
                    // Sector exhausted: continue in the other one.
                    let other = (sector + 1) % SEQ_MARK_SECTORS;
                    self.flash
                        .erase_sector(SEQ_MARK_OFFSET + other * SECTOR_SIZE)?;
                    self.seq_mark_sector = other;
                    self.seq_mark_slot = 0;
                } else {
                    self.seq_mark_sector = sector;
                    self.seq_mark_slot = next;
                }
            }
            None => {
                // No usable mark: start a clean log, so a partially written or
                // foreign sector cannot block the next append (NOR bits only
                // clear, so writing into dirty slots would silently corrupt).
                for sector in 0..SEQ_MARK_SECTORS {
                    self.flash
                        .erase_sector(SEQ_MARK_OFFSET + sector * SECTOR_SIZE)?;
                }
                self.seq_mark_sector = 0;
                self.seq_mark_slot = 0;
            }
        }

        Ok(best_seq)
    }

    /// Persist `seq` as the next tap-sequence high-water mark.
    ///
    /// Appends a 16-byte record to the current sector; when that sector is full
    /// the other sector is erased and the log continues there. Power loss mid
    /// write leaves a record that fails its CRC, so the previous mark still
    /// answers and the number can only move forward.
    fn write_seq_mark(&mut self, seq: u64) -> Result<(), F::Error> {
        if self.seq_mark_slot >= SEQ_MARK_SLOTS_PER_SECTOR {
            let next_sector = (self.seq_mark_sector + 1) % SEQ_MARK_SECTORS;
            self.flash
                .erase_sector(SEQ_MARK_OFFSET + next_sector * SECTOR_SIZE)?;
            self.seq_mark_sector = next_sector;
            self.seq_mark_slot = 0;
        }

        let off =
            SEQ_MARK_OFFSET + self.seq_mark_sector * SECTOR_SIZE + self.seq_mark_slot * SEQ_MARK_SIZE;
        let mut buf = [0u8; SEQ_MARK_SIZE as usize];
        SeqMark { seq }.encode(&mut buf);
        self.flash.write(off, &buf)?;
        self.seq_mark_slot += 1;

        Ok(())
    }

    /// Append a tap outbox record to the write-ahead log.
    ///
    /// Steps:
    /// 1. Write the 44-byte record data region (commit position left at 0xFF)
    ///    in ONE 4-aligned write (esp-storage contract: addr % 4 == 0 && len % 4 == 0).
    /// 2. Write the commit word `[0x00, 0xFF, 0xFF, 0xFF]` at offset+44 LAST —
    ///    flips only the commit byte 1->0 (flash-legal), pad bytes stay 0xFF.
    /// 3. Advances `next_tap_seq`.
    /// 4. If outbox is full, circular overwrite oldest record and set `seq_gap_flag = true`.
    pub fn append_record(&mut self, rec_type: u8, data: &[u8]) -> Result<u64, F::Error> {
        let tap_seq = self.next_tap_seq;
        let record = OutboxRecord::new(rec_type, tap_seq, data);

        let mut buf = [0xFFu8; RECORD_SIZE];
        record.encode_uncommitted(&mut buf);

        let slot = self.outbox_head_slot;
        let offset = OUTBOX_OFFSET + (slot * RECORD_SIZE) as u32;

        // If slot is at a sector boundary, erase the sector before writing into it
        if offset % SECTOR_SIZE == 0 {
            self.flash.erase_sector(offset)?;
        }

        // 1. Write the 44-byte data region in one 4-aligned write
        //    (esp-storage word-write contract: addr AND len multiples of 4).
        self.flash.write(offset, &buf[0..RECORD_SIZE - 4])?;

        // 2. Commit word written LAST: flips only the commit byte at index
        //    RECORD_SIZE-4 (1->0, flash-legal); the three 0xFF pad bytes stay
        //    erased-value. Address offset+44 is 4-aligned, length 4.
        let commit_word = [0x00u8, 0xFF, 0xFF, 0xFF];
        self.flash.write(offset + (RECORD_SIZE as u32 - 4), &commit_word)?;

        // Advance sequence and slots
        self.next_tap_seq += 1;
        self.outbox_head_slot = (self.outbox_head_slot + 1) % OUTBOX_RECORD_SLOTS;

        if self.outbox_count < OUTBOX_RECORD_SLOTS {
            self.outbox_count += 1;
        } else {
            // Full: circular overwrite oldest
            self.seq_gap_flag = true;
        }

        // 3. Persist the high-water mark (the id just used). Best-effort: the
        //    record above is already committed, and a failed mark write must
        //    not fail the tap (the boot scan still finds the record). Without
        //    it, a later compaction that empties the outbox would restart
        //    numbering and reuse ids.
        let _ = self.write_seq_mark(tap_seq);

        Ok(tap_seq)
    }

    /// Read outbox record at a specific logical index (0..outbox_count).
    pub fn get_record(&mut self, idx: usize) -> Result<Option<OutboxRecord>, F::Error> {
        if idx >= self.outbox_count {
            return Ok(None);
        }

        // Compute slot index
        let start_slot = if self.outbox_count == OUTBOX_RECORD_SLOTS {
            self.outbox_head_slot
        } else {
            0
        };
        let slot = (start_slot + idx) % OUTBOX_RECORD_SLOTS;
        let offset = OUTBOX_OFFSET + (slot * RECORD_SIZE) as u32;

        let mut buf = [0u8; RECORD_SIZE];
        self.flash.read(offset, &mut buf)?;
        Ok(OutboxRecord::decode(&buf))
    }

    /// Mark records up to `tap_seq` as acknowledged by the verifier.
    pub fn ack_up_to(&mut self, tap_seq: u64) {
        if tap_seq > self.outbox_acked_up_to {
            self.outbox_acked_up_to = tap_seq.min(self.next_tap_seq);
        }
    }

    /// Raise the sequence high-water mark to at least `floor`.
    ///
    /// The verifier reports the highest tap sequence it has ever recorded for
    /// this device. A reader whose numbering restarted (partition re-init,
    /// compaction before the mark log existed) is behind that history, so every
    /// tap collides with an old id. Jumping past the floor ends the collisions
    /// for good, and the jump is persisted like any other mark.
    pub fn set_seq_floor(&mut self, floor: u64) -> Result<bool, F::Error> {
        if floor < self.next_tap_seq {
            return Ok(false);
        }
        self.next_tap_seq = floor + 1;
        self.write_seq_mark(floor)?;
        Ok(true)
    }

    /// Write a new roster snapshot to the INACTIVE buffer and atomically flip header.
    ///
    /// Roster snapshot layout (all writes 4-byte aligned):
    /// `roster_gen u64 | entry_count u16 | pad u16 | entries[20B from base+12] | crc32 u32`
    pub fn write_roster_snapshot(
        &mut self,
        roster_gen: u64,
        entries: &[RosterEntry],
    ) -> Result<(), F::Error> {
        let inactive_buf = 1 - self.header.active_roster_buffer;
        let target_base = if inactive_buf == 0 {
            ROSTER_BUF0_OFFSET
        } else {
            ROSTER_BUF1_OFFSET
        };

        // Erase inactive buffer sectors (12 sectors = 48 KiB)
        let sector_count = ROSTER_BUFFER_SIZE / SECTOR_SIZE;
        for s in 0..sector_count {
            self.flash.erase_sector(target_base + s * SECTOR_SIZE)?;
        }

        // Header: roster_gen u64 + entry_count u16 + pad u16 (0xFF).
        // 12 bytes => len % 4 == 0, and every subsequent entry/CRC address
        // (base+12+i*20, base+12+n*20) stays 4-byte aligned (esp-storage contract).
        let mut hdr_bytes = [0xFFu8; ROSTER_SNAPSHOT_HEADER_SIZE];
        hdr_bytes[0..8].copy_from_slice(&roster_gen.to_le_bytes());
        hdr_bytes[8..10].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        self.flash.write(target_base, &hdr_bytes)?;

        // Compute running CRC: starts with header bytes (incl. 0xFF pad)
        let mut running_crc = crc32(&hdr_bytes);

        // Write entries
        let mut entry_buf = [0u8; ROSTER_ENTRY_SIZE];
        let mut off = target_base + ROSTER_SNAPSHOT_HEADER_SIZE as u32;
        for e in entries {
            e.encode(&mut entry_buf);
            self.flash.write(off, &entry_buf)?;
            running_crc = crc32_combine(running_crc, &entry_buf);
            off += ROSTER_ENTRY_SIZE as u32;
        }

        // Write CRC32
        self.flash.write(off, &running_crc.to_le_bytes())?;

        // Atomic flip: update header with new active buffer
        self.header.active_roster_buffer = inactive_buf;
        self.write_header()?;

        Ok(())
    }

    /// Read active roster snapshot header and verify CRC.
    pub fn read_roster_snapshot_header(&mut self) -> Result<Option<RosterSnapshotHeader>, F::Error> {
        let active_buf = self.header.active_roster_buffer;
        let base = if active_buf == 0 {
            ROSTER_BUF0_OFFSET
        } else {
            ROSTER_BUF1_OFFSET
        };

        let mut hdr = [0u8; ROSTER_SNAPSHOT_HEADER_SIZE];
        self.flash.read(base, &mut hdr)?;

        let roster_gen = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let entry_count = u16::from_le_bytes(hdr[8..10].try_into().unwrap());

        if roster_gen == u64::MAX && entry_count == u16::MAX {
            return Ok(None);
        }

        // Verify CRC across entire snapshot (header incl. 0xFF pad bytes)
        let mut running_crc = crc32(&hdr);
        let mut entry_buf = [0u8; ROSTER_ENTRY_SIZE];
        let mut off = base + ROSTER_SNAPSHOT_HEADER_SIZE as u32;
        for _ in 0..entry_count {
            self.flash.read(off, &mut entry_buf)?;
            running_crc = crc32_combine(running_crc, &entry_buf);
            off += ROSTER_ENTRY_SIZE as u32;
        }

        let mut stored_crc_buf = [0u8; 4];
        self.flash.read(off, &mut stored_crc_buf)?;
        let stored_crc = u32::from_le_bytes(stored_crc_buf);

        if stored_crc != running_crc {
            return Ok(None);
        }

        Ok(Some(RosterSnapshotHeader {
            roster_gen,
            entry_count,
        }))
    }

    /// Find a roster entry by 7-byte UID in the active snapshot.
    pub fn find_roster_entry(&mut self, uid: &[u8; 7]) -> Result<Option<RosterEntry>, F::Error> {
        let active_buf = self.header.active_roster_buffer;
        let base = if active_buf == 0 {
            ROSTER_BUF0_OFFSET
        } else {
            ROSTER_BUF1_OFFSET
        };

        let mut hdr = [0u8; 10];
        self.flash.read(base, &mut hdr)?;
        let entry_count = u16::from_le_bytes(hdr[8..10].try_into().unwrap()) as usize;
        if entry_count == 0 || entry_count > 2000 {
            return Ok(None);
        }

        let mut entry_buf = [0u8; ROSTER_ENTRY_SIZE];
        let mut off = base + ROSTER_SNAPSHOT_HEADER_SIZE as u32;
        for _ in 0..entry_count {
            self.flash.read(off, &mut entry_buf)?;
            if &entry_buf[0..7] == uid {
                return Ok(Some(RosterEntry::decode(&entry_buf)));
            }
            off += ROSTER_ENTRY_SIZE as u32;
        }

        Ok(None)
    }

    /// Read single entry from active roster snapshot.
    pub fn read_roster_entry(&mut self, idx: usize) -> Result<Option<RosterEntry>, F::Error> {
        let active_buf = self.header.active_roster_buffer;
        let base = if active_buf == 0 {
            ROSTER_BUF0_OFFSET
        } else {
            ROSTER_BUF1_OFFSET
        };

        let mut hdr = [0u8; 10];
        self.flash.read(base, &mut hdr)?;
        let entry_count = u16::from_le_bytes(hdr[8..10].try_into().unwrap()) as usize;
        if idx >= entry_count {
            return Ok(None);
        }

        let off = base + ROSTER_SNAPSHOT_HEADER_SIZE as u32 + (idx * ROSTER_ENTRY_SIZE) as u32;
        let mut entry_buf = [0u8; ROSTER_ENTRY_SIZE];
        self.flash.read(off, &mut entry_buf)?;
        Ok(Some(RosterEntry::decode(&entry_buf)))
    }

    /// Perform store compaction.
    ///
    /// Relocates unacked outbox records into compacted contiguous slots starting at OUTBOX_OFFSET.
    ///
    /// # Interlock (D1 / R5)
    /// Caller MUST pass `ota_active: bool`. If `ota_active` is true, compaction is SUPPRESSED
    /// and returns `Ok(false)` without touching flash.
    pub fn compact(&mut self, ota_active: bool) -> Result<bool, F::Error> {
        if ota_active {
            // Interlocked! Suppress multi-sector compaction during OTA reception
            return Ok(false);
        }

        // Collect unacked records into scratch/temp space
        // Max unacked capacity we can preserve or compact in single pass:
        // Read unacked records and rewrite them from slot 0
        let mut unacked_records: heapless::Vec<OutboxRecord, 64> = heapless::Vec::new();
        for i in 0..self.outbox_count {
            if let Some(rec) = self.get_record(i)? {
                if rec.tap_seq > self.outbox_acked_up_to {
                    let _ = unacked_records.push(rec);
                    if unacked_records.is_full() {
                        break;
                    }
                }
            }
        }

        // Erase outbox region
        let outbox_sectors = OUTBOX_SIZE / SECTOR_SIZE;
        for s in 0..outbox_sectors {
            self.flash.erase_sector(OUTBOX_OFFSET + s * SECTOR_SIZE)?;
        }

        // Rewrite unacked records
        self.outbox_head_slot = 0;
        self.outbox_count = 0;

        for rec in &unacked_records {
            let slot = self.outbox_head_slot;
            let offset = OUTBOX_OFFSET + (slot * RECORD_SIZE) as u32;

            let mut buf = [0xFFu8; RECORD_SIZE];
            rec.encode_uncommitted(&mut buf);
            self.flash.write(offset, &buf[0..RECORD_SIZE - 4])?;
            let commit_word = [0x00u8, 0xFF, 0xFF, 0xFF];
            self.flash.write(offset + (RECORD_SIZE as u32 - 4), &commit_word)?;

            self.outbox_head_slot = (self.outbox_head_slot + 1) % OUTBOX_RECORD_SLOTS;
            self.outbox_count += 1;
        }

        Ok(true)
    }
}

/// Helper to update a running CRC32 over chunks.
fn crc32_combine(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

#[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
pub struct PacedFlashAdapter;

#[cfg(any(target_arch = "riscv32", target_arch = "xtensa"))]
impl RawFlash for PacedFlashAdapter {
    type Error = crate::flash_dev::FlashStorageError;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let abs_addr = KEYGATE_OFF.checked_add(offset).ok_or(crate::flash_dev::FlashStorageError::OutOfBounds)?;
        // On target, reads run under Embassy block_on or direct async lock
        embassy_futures::block_on(crate::flash_dev::read(abs_addr, bytes))
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        let abs_addr = KEYGATE_OFF.checked_add(offset).ok_or(crate::flash_dev::FlashStorageError::OutOfBounds)?;
        embassy_futures::block_on(crate::flash_dev::write_paced(abs_addr, bytes))
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), Self::Error> {
        let abs_addr = KEYGATE_OFF.checked_add(offset).ok_or(crate::flash_dev::FlashStorageError::OutOfBounds)?;
        embassy_futures::block_on(crate::flash_dev::erase_sector_paced(abs_addr))
    }

    fn capacity(&self) -> u32 {
        KEYGATE_SIZE
    }
}

/// Boot check to assert keygate partition geometry.
pub fn boot_assert_geometry(capacity: u32) -> bool {
    let required_end = KEYGATE_OFF + KEYGATE_SIZE;
    capacity >= required_end
}

// ---------------------------------------------------------------------------
// Host Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// RAM-backed mock flash implementing `RawFlash`.
    #[derive(Clone)]
    pub struct MockFlash {
        data: std::vec::Vec<u8>,
    }

    impl MockFlash {
        pub fn new(size: usize) -> Self {
            Self {
                data: std::vec![0xFFu8; size],
            }
        }
    }

    impl RawFlash for MockFlash {
        type Error = ();

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let start = offset as usize;
            let end = start + bytes.len();
            if end > self.data.len() {
                return Err(());
            }
            bytes.copy_from_slice(&self.data[start..end]);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            let start = offset as usize;
            let end = start + bytes.len();
            if end > self.data.len() {
                return Err(());
            }
            // esp-storage / esp-hal FlashStorage contract mirror: writes must
            // be 4-byte aligned in BOTH address and length (ESP32 ROM spiflash
            // word writes). Regression guard for the 2026-10-29 hardware
            // `[wal] append error` incident — host tests must catch this class.
            if start % 4 != 0 || bytes.len() % 4 != 0 {
                return Err(());
            }
            // NOR flash physics: can only transition 1 -> 0 without erase
            for (i, &b) in bytes.iter().enumerate() {
                self.data[start + i] &= b;
            }
            Ok(())
        }

        fn erase_sector(&mut self, offset: u32) -> Result<(), Self::Error> {
            let start = offset as usize;
            let end = start + SECTOR_SIZE as usize;
            if end > self.data.len() || start % SECTOR_SIZE as usize != 0 {
                return Err(());
            }
            self.data[start..end].fill(0xFF);
            Ok(())
        }

        fn capacity(&self) -> u32 {
            self.data.len() as u32
        }
    }

    #[test]
    fn test_crc32_vectors() {
        assert_eq!(crc32(b""), 0x00000000);
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
    }

    #[test]
    fn test_record_math_capacity() {
        assert_eq!(RECORD_SIZE, 48);
        assert_eq!(OUTBOX_SIZE, 148 * 1024);
        assert_eq!(OUTBOX_RECORD_SLOTS, 3157);
        // ~3,000 tap capacity requirement
        assert!(OUTBOX_RECORD_SLOTS >= 3000);
    }

    #[test]
    fn test_header_encode_decode_roundtrip() {
        let mut header = PartitionHeader::default();
        header.active_roster_buffer = 1;
        header.masters[0] = MasterKey {
            key: [0x11; 16],
            version: 1,
        };
        header.masters[1] = MasterKey {
            key: [0x22; 16],
            version: 2,
        };
        header.authoritative = 1;

        let mut buf = [0u8; 64];
        header.encode(&mut buf);

        let decoded = PartitionHeader::decode(&buf).expect("decode valid header");
        assert_eq!(decoded.magic, HEADER_MAGIC);
        assert_eq!(decoded.format_v, HEADER_FORMAT_V);
        assert_eq!(decoded.active_roster_buffer, 1);
        assert_eq!(decoded.masters[0].key, [0x11; 16]);
        assert_eq!(decoded.masters[0].version, 1);
        assert_eq!(decoded.masters[1].key, [0x22; 16]);
        assert_eq!(decoded.masters[1].version, 2);
        assert_eq!(decoded.authoritative, 1);
    }

    #[test]
    fn test_boot_recovery_branch_c_fresh_init() {
        // All-0xFF -> fresh init
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let store = KeygateStore::init(flash).expect("init store");
        assert_eq!(store.boot_status(), BootRecoveryStatus::FreshInitialized);
        assert!(store.is_uncommissioned());
        assert_eq!(store.next_tap_seq(), 1);
        assert_eq!(store.outbox_count(), 0);
    }

    /// Incident ef9a05d door power-on state: the keygate partition at
    /// 0x3A2000 is ERASED (all 0xFF — the door's old flash never had a
    /// written keygate partition). Fresh init must take the benign path AND
    /// actually persist the default header to flash: the door's first boot
    /// on the fixed image runs exactly this path.
    #[test]
    fn test_fresh_init_persists_header_to_blank_flash() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let store = KeygateStore::init(flash).expect("init store");
        assert_eq!(store.boot_status(), BootRecoveryStatus::FreshInitialized);

        // The header write really landed in flash, not just RAM state:
        // magic + format_v at sector 0, and the persisted bytes decode.
        let magic = u32::from_le_bytes(store.flash.data[0..4].try_into().unwrap());
        assert_eq!(magic, HEADER_MAGIC);
        let format_v = u16::from_le_bytes(store.flash.data[4..6].try_into().unwrap());
        assert_eq!(format_v, HEADER_FORMAT_V);
        let decoded = PartitionHeader::decode(&store.flash.data[0..64]);
        assert!(decoded.is_some(), "persisted header must decode");
        assert!(decoded.unwrap().masters.iter().all(|m| m.version == 0));
    }

    #[test]
    fn test_boot_recovery_branch_a_header_corruption() {
        let mut flash = MockFlash::new(KEYGATE_SIZE as usize);
        // Write garbage to header
        flash.data[0..10].copy_from_slice(b"GARBAGE123");

        let store = KeygateStore::init(flash).expect("init store");
        assert_eq!(
            store.boot_status(),
            BootRecoveryStatus::HeaderCorruptReinitialized
        );
        assert!(store.is_uncommissioned());
        assert_eq!(store.header().magic, HEADER_MAGIC);
    }

    #[test]
    fn test_boot_recovery_branch_b_record_scan_fault_truncate() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        // Append 3 valid records
        store.append_record(1, b"tap 1").unwrap();
        store.append_record(1, b"tap 2").unwrap();
        store.append_record(1, b"tap 3").unwrap();
        assert_eq!(store.outbox_count(), 3);

        // Corrupt record 2's payload on flash directly
        let rec2_offset = (OUTBOX_OFFSET + 2 * RECORD_SIZE as u32) as usize;
        store.flash.data[rec2_offset + 10] ^= 0xFF; // corrupt byte

        // Re-init from same flash
        let reloaded = KeygateStore::init(store.flash).expect("re-init");
        match reloaded.boot_status() {
            BootRecoveryStatus::RecordScanFaultTruncated(fault_off) => {
                assert_eq!(fault_off, rec2_offset as u32);
            }
            other => panic!("expected RecordScanFaultTruncated, got {:?}", other),
        }
        // Valid records before corruption are retained
        assert_eq!(reloaded.outbox_count(), 2);
        // The sequence mark outranks the truncated tail: numbering continues
        // past the last id ever issued, so a replay can never collide.
        assert_eq!(reloaded.next_tap_seq(), 4);
    }

    #[test]
    fn test_boot_recovery_branch_d_partially_erased_sector() {
        let mut flash = MockFlash::new(KEYGATE_SIZE as usize);
        // Put valid header
        let mut hdr = PartitionHeader::default();
        hdr.masters[0] = MasterKey {
            key: [1; 16],
            version: 1,
        };
        let mut hbuf = [0xFFu8; 64];
        hdr.encode(&mut hbuf);
        flash.data[0..64].copy_from_slice(&hbuf);

        // Outbox has all 0xFF (partially-erased / erased sector)
        let store = KeygateStore::init(flash).expect("init");
        assert_eq!(store.boot_status(), BootRecoveryStatus::Normal);
        assert_eq!(store.outbox_count(), 0);
        assert_eq!(store.next_tap_seq(), 1);
    }

    #[test]
    fn test_outbox_append_and_retrieve() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        let s1 = store.append_record(1, b"hello tap 1").unwrap();
        let s2 = store.append_record(2, b"hello tap 2").unwrap();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert_eq!(store.outbox_count(), 2);

        let r1 = store.get_record(0).unwrap().expect("record 0");
        assert_eq!(r1.rec_type, 1);
        assert_eq!(r1.tap_seq, 1);
        assert_eq!(&r1.payload[..r1.payload_len], b"hello tap 1");

        let r2 = store.get_record(1).unwrap().expect("record 1");
        assert_eq!(r2.rec_type, 2);
        assert_eq!(r2.tap_seq, 2);
        assert_eq!(&r2.payload[..r2.payload_len], b"hello tap 2");
    }

    #[test]
    fn test_outbox_wrap_around_and_seq_gap_flag() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        // Fill entire outbox
        for _ in 0..OUTBOX_RECORD_SLOTS {
            store.append_record(1, b"fill").unwrap();
        }
        assert_eq!(store.outbox_count(), OUTBOX_RECORD_SLOTS);
        assert!(!store.seq_gap_flag);

        // Overwrite oldest record
        store.append_record(1, b"overflow").unwrap();
        assert!(store.take_seq_gap_flag());
        assert_eq!(store.outbox_count(), OUTBOX_RECORD_SLOTS);
        assert!(!store.take_seq_gap_flag()); // Flag consumed
    }

    #[test]
    fn test_roster_snapshot_atomic_flip() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");
        assert_eq!(store.header().active_roster_buffer, 0);

        let entries = [
            RosterEntry {
                uid: [1, 2, 3, 4, 5, 6, 7],
                counter: 42,
                expiry_epoch: 1700000000,
                key_version: 1,
                entry_gen: 10,
                flags: 0,
            },
            RosterEntry {
                uid: [7, 6, 5, 4, 3, 2, 1],
                counter: 100,
                expiry_epoch: 1800000000,
                key_version: 1,
                entry_gen: 11,
                flags: 1,
            },
        ];

        store.write_roster_snapshot(1001, &entries).unwrap();
        assert_eq!(store.header().active_roster_buffer, 1);

        let snap_hdr = store
            .read_roster_snapshot_header()
            .unwrap()
            .expect("snapshot header");
        assert_eq!(snap_hdr.roster_gen, 1001);
        assert_eq!(snap_hdr.entry_count, 2);

        let e0 = store.read_roster_entry(0).unwrap().expect("e0");
        assert_eq!(e0.uid, [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(e0.counter, 42);

        let e1 = store.read_roster_entry(1).unwrap().expect("e1");
        assert_eq!(e1.uid, [7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(e1.counter, 100);

        // If killed/aborted before header flip: simulate by corrupting inactive buffer while active remains
        // Active buffer 1 reads clean
        let snap_hdr2 = store
            .read_roster_snapshot_header()
            .unwrap()
            .expect("snapshot header");
        assert_eq!(snap_hdr2.roster_gen, 1001);
    }

    #[test]
    fn test_compaction_and_ota_interlock() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        store.append_record(1, b"rec 1").unwrap();
        store.append_record(1, b"rec 2").unwrap();
        store.append_record(1, b"rec 3").unwrap();

        // Ack up to record 2
        store.ack_up_to(2);

        // Attempt compaction while OTA active -> suppressed!
        let compacted = store.compact(true).unwrap();
        assert!(!compacted);
        assert_eq!(store.outbox_count(), 3); // Still 3 records

        // Compaction with OTA inactive -> runs!
        let compacted = store.compact(false).unwrap();
        assert!(compacted);
        assert_eq!(store.outbox_count(), 1); // Only rec 3 remains

        let r = store.get_record(0).unwrap().expect("remaining record");
        assert_eq!(r.tap_seq, 3);
        assert_eq!(&r.payload[..r.payload_len], b"rec 3");
    }

    #[test]
    fn test_first_unacked_record_selection() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        store.append_record(1, b"tap 1").unwrap();
        store.append_record(1, b"tap 2").unwrap();
        store.append_record(1, b"tap 3").unwrap();
        store.append_record(1, b"tap 4").unwrap();

        // No acks yet: record 1 is returned
        let rec = store.first_unacked_record(8).unwrap().expect("first record");
        assert_eq!(rec.tap_seq, 1);

        // Ack up to 1: record 2 is returned
        store.ack_up_to(1);
        let rec = store.first_unacked_record(8).unwrap().expect("second record");
        assert_eq!(rec.tap_seq, 2);

        // Ack up to 3: record 4 is returned
        store.ack_up_to(3);
        let rec = store.first_unacked_record(8).unwrap().expect("fourth record");
        assert_eq!(rec.tap_seq, 4);

        // Ack up to 4: all acked, returns None
        store.ack_up_to(4);
        assert!(store.first_unacked_record(8).unwrap().is_none());

        // Clamp test: ack_up_to(u64::MAX) leaves watermark == next_tap_seq
        let next_seq = store.next_tap_seq();
        store.ack_up_to(u64::MAX);
        assert_eq!(store.outbox_acked_up_to(), next_seq);

        // Bounded scan limit test on fresh store:
        let flash2 = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store2 = KeygateStore::init(flash2).expect("init2");
        store2.append_record(1, b"tap 1").unwrap();
        store2.append_record(1, b"tap 2").unwrap();
        store2.append_record(1, b"tap 3").unwrap();
        store2.append_record(1, b"tap 4").unwrap();

        // Ack up to 2: records 1 and 2 are acked.
        store2.ack_up_to(2);
        // If scan limit is 2, it checks indices 0 and 1 (records 1 and 2, both acked), so returns None
        assert!(store2.first_unacked_record(2).unwrap().is_none());
        // If scan limit is 4, it inspects up to index 3 and finds record 3 (tap_seq 3 > 2)
        assert_eq!(store2.first_unacked_record(4).unwrap().unwrap().tap_seq, 3);

        // Poison skip semantics: advancing watermark past poison head returns the next record
        // Suppose record 3 is a poison head; advancing watermark via ack_up_to(3) skips it
        store2.ack_up_to(3.max(1));
        assert_eq!(store2.first_unacked_record(4).unwrap().unwrap().tap_seq, 4);
    }

    #[test]
    fn test_acked_record_count_and_compaction_threshold() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        // Add 35 records
        for i in 1..=35 {
            let mut payload = [0u8; 10];
            payload[0] = i as u8;
            store.append_record(1, &payload).unwrap();
        }
        assert_eq!(store.outbox_count(), 35);
        assert_eq!(store.acked_record_count().unwrap(), 0);

        // Ack 30 records: count is 30 (< 32 threshold)
        store.ack_up_to(30);
        assert_eq!(store.acked_record_count().unwrap(), 30);

        // Ack 33 records: count is 33 (>= 32 threshold)
        store.ack_up_to(33);
        let acked = store.acked_record_count().unwrap();
        assert_eq!(acked, 33);
        assert!(acked >= 32);

        // Run compact: evicts the 33 acked records, leaving 2 unacked (seq 34 and 35)
        let compacted = store.compact(false).unwrap();
        assert!(compacted);
        assert_eq!(store.outbox_count(), 2);
        assert_eq!(store.acked_record_count().unwrap(), 0);

        let r0 = store.get_record(0).unwrap().expect("record 0");
        assert_eq!(r0.tap_seq, 34);
        let r1 = store.get_record(1).unwrap().expect("record 1");
        assert_eq!(r1.tap_seq, 35);
    }

    #[test]
    fn test_geometry_assert() {
        let total_flash = 4 * 1024 * 1024; // 4 MB
        assert!(boot_assert_geometry(total_flash));
        assert!(!boot_assert_geometry(KEYGATE_OFF + 0x1000)); // Too small
    }

    /// esp-storage contract mirror: the mock must reject any write whose
    /// address or length is not 4-byte aligned — regression guard for the
    /// 2026-10-29 hardware `[wal] append error` incident (len-47 append write
    /// + single commit byte at offset+47 both violate the word-write contract).
    #[test]
    fn test_mock_flash_rejects_misaligned_writes() {
        let mut flash = MockFlash::new(KEYGATE_SIZE as usize);
        assert!(flash.write(2, &[0xABu8; 4]).is_err()); // addr % 4 != 0
        assert!(flash.write(0, &[0xABu8; 47]).is_err()); // len % 4 != 0 (old append write)
        assert!(flash.write(47, &[0x00u8]).is_err()); // old commit-byte site
        assert!(flash.write(4, &[0xABu8; 8]).is_ok()); // aligned write passes
    }

    /// Commit byte lives at index RECORD_SIZE-4 (44), base of the final
    /// 4-aligned commit word. Decode must treat that index — not the old
    /// index 47 — as the commit marker.
    #[test]
    fn test_record_commit_byte_position() {
        let mut buf = [0xFFu8; RECORD_SIZE];
        let rec = OutboxRecord::new(1, 7, b"payload");
        rec.encode_uncommitted(&mut buf);

        // Uncommitted: commit position erased, tail pad all 0xFF.
        assert_eq!(buf[RECORD_SIZE - 4], 0xFF);
        assert!(OutboxRecord::decode(&buf).is_none());

        // Commit: aligned word [00 FF FF FF] at +44 flips only index 44.
        let commit_word = [0x00u8, 0xFF, 0xFF, 0xFF];
        for (i, &b) in commit_word.iter().enumerate() {
            buf[RECORD_SIZE - 4 + i] &= b;
        }
        assert_eq!(buf[RECORD_SIZE - 4], 0x00);
        let decoded = OutboxRecord::decode(&buf).expect("committed record decodes");
        assert_eq!(decoded.tap_seq, 7);
        assert_eq!(&decoded.payload[..decoded.payload_len], b"payload");
    }

    /// 2026-12-15, front door: after an OTA reboot the reader appended
    /// `keygate-frontdoor:23`, an id a tap from 2026-10-31 already owned. The
    /// verifier answered with that old tap's `granted` and opened the latch.
    /// Root cause: `next_tap_seq` was derived from the highest record present
    /// at boot, so an outbox emptied by compaction restarted at 1.
    #[test]
    fn test_tap_seq_survives_compaction_and_reboot() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        store.append_record(1, b"tap 1").unwrap();
        store.append_record(1, b"tap 2").unwrap();
        store.append_record(1, b"tap 3").unwrap();
        store.ack_up_to(3);
        assert!(store.compact(false).unwrap());
        assert_eq!(store.outbox_count(), 0);

        // Reboot over the same flash image: the outbox is empty, but numbering
        // must continue.
        let flash_image = store.flash.clone();
        let mut store2 = KeygateStore::init(flash_image).expect("re-init");
        assert_eq!(store2.outbox_count(), 0);
        assert_eq!(store2.next_tap_seq(), 4);
        assert_eq!(store2.append_record(1, b"tap 4").unwrap(), 4);
    }

    /// Marks are appended into one sector and rotated to the other when it
    /// fills; the newest one must survive the rotation and a reboot.
    #[test]
    fn test_seq_mark_rotates_sectors_and_stays_monotonic() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");

        let taps = SEQ_MARK_SLOTS_PER_SECTOR + 10;
        for _ in 0..taps {
            store.append_record(1, b"t").unwrap();
        }
        assert_eq!(store.seq_mark_sector, 1, "rotated into the second sector");
        let expected_next = store.next_tap_seq();

        store.ack_up_to(u64::MAX);
        store.compact(false).unwrap();
        assert_eq!(store.outbox_count(), 0);

        let flash_image = store.flash.clone();
        let mut store2 = KeygateStore::init(flash_image).expect("re-init");
        assert_eq!(store2.next_tap_seq(), expected_next);
        assert_eq!(store2.seq_mark_sector, 1);
        assert_eq!(store2.seq_mark_slot, 10);
    }

    /// A torn mark (CRC mismatch) is skipped, and the previous mark still
    /// answers; the erased slot is reused by the next append.
    #[test]
    fn test_torn_seq_mark_is_skipped() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");
        store.append_record(1, b"a").unwrap();
        store.append_record(1, b"b").unwrap();

        // Corrupt the newest mark slot (slot 1) in place.
        let off = SEQ_MARK_OFFSET + SEQ_MARK_SIZE;
        store.flash.data[off as usize + 5] ^= 0x01;

        let flash_image = store.flash.clone();
        let mut store2 = KeygateStore::init(flash_image).expect("re-init");
        // Mark 1 is still valid ("next seq 2"); the record scan sees tap 2, so
        // numbering resumes at 3 and no id is reused.
        assert_eq!(store2.next_tap_seq(), 3);
        assert_eq!(store2.seq_mark_slot, 2);
    }

    /// A reader that restarted its numbering is behind the ids the verifier
    /// already holds, so every tap collides with old history (2026-12-15: the
    /// door was at 28 while the verifier had 1110). The ack's `seq_floor` must
    /// lift the counter past that range, persist the lift, and never move it
    /// backwards.
    #[test]
    fn test_seq_floor_lifts_and_persists_only_forward() {
        let flash = MockFlash::new(KEYGATE_SIZE as usize);
        let mut store = KeygateStore::init(flash).expect("init");
        store.append_record(1, b"tap").unwrap();
        assert_eq!(store.next_tap_seq(), 2);

        // A floor below the current position is ignored.
        assert!(!store.set_seq_floor(1).unwrap());
        assert_eq!(store.next_tap_seq(), 2);

        // A floor above it lifts numbering past the verifier's history.
        assert!(store.set_seq_floor(1110).unwrap());
        assert_eq!(store.next_tap_seq(), 1111);

        let flash_image = store.flash.clone();
        let mut store2 = KeygateStore::init(flash_image).expect("re-init");
        assert_eq!(store2.next_tap_seq(), 1111, "the lift survives a reboot");
        assert_eq!(store2.append_record(1, b"next").unwrap(), 1111);
    }
}
