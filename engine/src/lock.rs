//! Sidecar lock file next to the ledger so only one connection writes or checkpoints at a time.
//!
//! Avoids a rare concurrent write/checkpoint corruption bug in SQLite prior to 3.51.2
//! regardless of the system SQLite version. The OS releases the lock if the process crashes.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Polling interval while waiting for the lock (writes take only a few milliseconds).
const RETRY: Duration = Duration::from_millis(1);

pub struct WriterLock {
    file: File,
}

pub struct Turn<'a> {
    file: &'a File,
}

impl WriterLock {
    /// Opens or creates the lock file beside an existing ledger (canonicalized to resolve symlinks).
    pub fn beside(ledger: &str) -> io::Result<WriterLock> {
        let mut path = Path::new(ledger).canonicalize()?.into_os_string();
        path.push("-engine.lock");
        // File contents are unused; avoid truncating a file held open by another process.
        let file = OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
        Ok(WriterLock { file })
    }

    /// Waits up to `limit` to acquire the lock; returns `None` on timeout.
    pub fn wait(&self, limit: Duration) -> io::Result<Option<Turn<'_>>> {
        let deadline = Instant::now() + limit;
        loop {
            match self.file.try_lock() {
                Ok(()) => return Ok(Some(Turn { file: &self.file })),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => sleep(RETRY),
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(error)) => return Err(error),
            }
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.file.unlock() {
            eprintln!("failed to release writer lock: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_holder_at_a_time() {
        let ledger = std::env::temp_dir().join(format!("engine-lock-{}", std::process::id()));
        std::fs::write(&ledger, "").unwrap();
        let open = || WriterLock::beside(ledger.to_str().unwrap()).unwrap();
        let (one, two) = (open(), open());
        let short = Duration::from_millis(20);
        let turn = one.wait(short).unwrap();
        assert!(turn.is_some() && two.wait(short).unwrap().is_none());
        drop(turn);
        assert!(two.wait(short).unwrap().is_some() && one.wait(short).unwrap().is_some());

        drop((one, two));
        let mut lock = ledger.clone().into_os_string();
        lock.push("-engine.lock");
        std::fs::remove_file(lock).unwrap();
        std::fs::remove_file(ledger).unwrap();
    }
}
