//! A buffer for the master password that neither swaps out nor lingers.
//!
//! This is the one place the plugin handles a secret it was given rather than
//! one it passes straight through, so it gets the treatment: a fixed
//! allocation that never reallocates (a growing `String` would leave copies of
//! the password scattered across the heap), `mlock` so it cannot reach swap,
//! and a wipe on drop.

use zeroize::Zeroize;

/// Enough for any passphrase a human types, and small enough that locking it
/// never bumps into RLIMIT_MEMLOCK.
const CAPACITY: usize = 4096;

pub struct SecretBuffer {
    bytes: Box<[u8]>,
    length: usize,
    locked: bool,
}

impl SecretBuffer {
    pub fn new() -> Self {
        let bytes = vec![0u8; CAPACITY].into_boxed_slice();
        // Best effort: a machine with a tight RLIMIT_MEMLOCK still gets a
        // wiped buffer, just one that could in principle be swapped.
        let locked = unsafe { libc::mlock(bytes.as_ptr() as *const libc::c_void, CAPACITY) } == 0;
        Self { bytes, length: 0, locked }
    }

    /// Whether the buffer is held out of swap.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Fill from a reader, dropping one trailing newline. Anything past the
    /// buffer is refused rather than silently truncated into a wrong password.
    pub fn read_from(&mut self, reader: &mut impl std::io::Read) -> std::io::Result<()> {
        let mut written = 0usize;
        loop {
            if written == CAPACITY {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "passphrase is longer than the bridge accepts",
                ));
            }
            match reader.read(&mut self.bytes[written..]) {
                Ok(0) => break,
                Ok(read) => written += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if written > 0 && self.bytes[written - 1] == b'\n' {
            self.bytes[written - 1] = 0;
            written -= 1;
        }
        self.length = written;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl Default for SecretBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unsafe { libc::munlock(self.bytes.as_ptr() as *const libc::c_void, CAPACITY) };
        }
    }
}
