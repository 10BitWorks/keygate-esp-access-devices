//! Shared paced-access driver for onboard NOR flash.
//!
//! # Safety & Pacing Invariant
//! ALL runtime flash access (OTA firmware updates, and the future keygate-partition
//! offline credential store) serializes on the single [`FLASH`] mutex owned by this module.
//!
//! Unpaced multi-sector flash operations under WiFi / MQTT load are strictly forbidden:
//! erasing multiple sectors in a single blocking critical section starves the network stack,
//! stalls the embassy executor, and triggers watchdog resets (the 2026-10 WDT-freeze bug class).
//!
//! To prevent regressions:
//! - Erases must proceed via [`erase_sector_paced`], erasing EXACTLY one 4 KiB sector per call.
//! - Multi-chunk writes must proceed via [`write_paced`], chunking data into <=1 KiB segments
//!   under the mutex and yielding for at least 10 ms ([`Timer::after`]) between consecutive chunks.
//! - Reads are safe and unpaced via [`read`].

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Timer};
use embedded_storage::nor_flash::NorFlash;
use embedded_storage::ReadStorage;
pub use esp_storage::FlashStorage;
pub use esp_storage::FlashStorageError;

/// Flash sector size in bytes (4 KiB for ESP NOR flash).
pub const SECTOR_SIZE: u32 = 0x1000;

/// Maximum write chunk size in bytes per critical section.
pub const WRITE_CHUNK_SIZE: usize = 1024;

/// Inter-chunk pacing delay during paced writes.
pub const WRITE_CHUNK_PACING: Duration = Duration::from_millis(10);

/// Shared static flash peripheral handle.
pub static FLASH: Mutex<CriticalSectionRawMutex, Option<FlashStorage<'static>>> =
    Mutex::new(None);

/// Hand the constructed flash peripheral to the shared flash driver (called once, e.g. from `main` or `ota::init_flash`).
pub async fn init(flash: FlashStorage<'static>) {
    *FLASH.lock().await = Some(flash);
}

/// Erases EXACTLY one 4 KiB sector at `addr` under the shared mutex.
///
/// # Pacing Invariant (ERASE_BATCH = 1)
/// Only one 4 KiB sector is erased per call. Callers performing multi-sector erases
/// must manage their own progress cursor and call this helper once per tick/yield
/// to prevent executor starvation.
///
/// `addr` must be sector-aligned (`addr % SECTOR_SIZE == 0`).
pub async fn erase_sector_paced(addr: u32) -> Result<(), FlashStorageError> {
    if addr % SECTOR_SIZE != 0 {
        return Err(FlashStorageError::OutOfBounds);
    }
    let mut guard = FLASH.lock().await;
    let flash = guard.as_mut().ok_or(FlashStorageError::OutOfBounds)?;
    flash.erase(addr, addr + SECTOR_SIZE)
}

/// Writes `data` to `addr` in <=1 KiB chunks under the mutex, yielding for 10 ms
/// between consecutive chunks.
///
/// Pacing prevents starving network tasks during multi-kilobyte operations (such as
/// otadata sector rewrites or keygate store updates).
pub async fn write_paced(addr: u32, data: &[u8]) -> Result<(), FlashStorageError> {
    if data.is_empty() {
        return Ok(());
    }

    let chunks = data.chunks(WRITE_CHUNK_SIZE);
    let chunk_count = chunks.len();

    for (i, chunk) in chunks.enumerate() {
        let chunk_addr = addr
            .checked_add((i * WRITE_CHUNK_SIZE) as u32)
            .ok_or(FlashStorageError::OutOfBounds)?;

        {
            let mut guard = FLASH.lock().await;
            let flash = guard.as_mut().ok_or(FlashStorageError::OutOfBounds)?;
            flash.write(chunk_addr, chunk)?;
        }

        if i + 1 < chunk_count {
            Timer::after(WRITE_CHUNK_PACING).await;
        }
    }

    Ok(())
}

/// Reads `buf.len()` bytes starting at `addr` from flash under the shared mutex.
///
/// Reads are unpaced because NOR flash reads are quick memory-mapped or fast-SPI
/// transfers that do not stall the bus like erase/write programming cycles.
pub async fn read(addr: u32, buf: &mut [u8]) -> Result<(), FlashStorageError> {
    let mut guard = FLASH.lock().await;
    let flash = guard.as_mut().ok_or(FlashStorageError::OutOfBounds)?;
    flash.read(addr, buf)
}
