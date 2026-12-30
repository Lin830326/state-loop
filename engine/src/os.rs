//! OS cryptographic randomness and parent process identification.

use std::io;

#[cfg(windows)]
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    extern "system" {
        fn ProcessPrng(data: *mut u8, len: usize) -> i32;
    }
    let mut bytes = [0; N];
    // SAFETY: pointer and length come from the same stack array.
    match unsafe { ProcessPrng(bytes.as_mut_ptr(), N) } {
        0 => Err(io::Error::other("ProcessPrng failed")),
        _ => Ok(bytes),
    }
}

#[cfg(not(windows))]
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    use std::io::Read;
    let mut bytes = [0; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Returns the parent PID. Once the parent exits, the OS re-parents this process.
#[cfg(unix)]
pub fn parent() -> u32 {
    std::os::unix::process::parent_id()
}

/// Omitted on Windows (requires additional Win32 calls); hooks terminate with their parent host.
#[cfg(not(unix))]
pub fn parent() -> u32 {
    0
}
