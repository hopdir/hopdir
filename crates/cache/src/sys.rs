//! Reading a whole chunk file in as few disk requests as possible.
//!
//! A chunk is a separate file of about 1 MiB. Read cold with the kernel's
//! default readahead (128 KiB on many Linux systems), that is eight requests
//! one after another. Linux and Android are told up front that the whole
//! file is wanted, so the requests go out together. Windows and macOS read
//! ahead from the request size by themselves.

use std::{fs, io, io::Read, path::Path};

/// Appends the whole file at `path` to `out`.
pub(crate) fn read_whole(path: &Path, out: &mut Vec<u8>) -> io::Result<()> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    will_need(&file, len);
    out.reserve(usize::try_from(len).unwrap_or(0).saturating_add(1));
    file.read_to_end(out)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn will_need(file: &fs::File, len: u64) {
    use std::os::fd::AsRawFd;
    let len = libc::off_t::try_from(len).unwrap_or(0);
    // SAFETY: posix_fadvise only reads its integer arguments; the file
    // descriptor is valid for the duration of the call because `file`
    // borrows it. A failure is only a lost hint.
    let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, len, libc::POSIX_FADV_WILLNEED) };
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn will_need(_file: &fs::File, _len: u64) {}
