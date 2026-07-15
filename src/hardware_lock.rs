//! One cooperative coordination lock shared by USB and mailbox transports.
//!
//! Windows uses a machine-global named mutex. Linux uses an abstract Unix
//! socket, which coordinates the normal host network namespace but cannot
//! exclude a separately network-namespaced privileged container.

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};

static LOCAL_LOCK_HELD: AtomicBool = AtomicBool::new(false);

pub(crate) struct HardwareProcessLock {
    #[cfg(target_os = "linux")]
    _socket: std::os::fd::OwnedFd,
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

pub(crate) fn acquire_hardware_process_lock() -> Result<HardwareProcessLock> {
    if LOCAL_LOCK_HELD
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        bail!("this rzctl process already has an active EC transport");
    }

    match acquire_platform_lock() {
        Ok(lock) => Ok(lock),
        Err(error) => {
            LOCAL_LOCK_HELD.store(false, Ordering::Release);
            Err(error)
        }
    }
}

#[cfg(target_os = "linux")]
fn acquire_platform_lock() -> Result<HardwareProcessLock> {
    use std::{mem::offset_of, os::fd::FromRawFd};

    const NAME: &[u8] = b"rzctl-so6120-hardware-03be9bb4";
    // SAFETY: socket has no pointer arguments and returns a new owned descriptor.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to create host-namespace EC coordination socket");
    }

    // SAFETY: sockaddr_un is plain data and all-zero is a valid starting state.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    address.sun_path[0] = 0;
    for (destination, source) in address.sun_path[1..].iter_mut().zip(NAME.iter()) {
        *destination = *source as libc::c_char;
    }
    let address_len = (offset_of!(libc::sockaddr_un, sun_path) + 1 + NAME.len()) as libc::socklen_t;
    // SAFETY: address points to an initialized sockaddr_un and address_len covers
    // exactly its family plus the abstract-namespace name (including leading NUL).
    let status = unsafe {
        libc::bind(
            fd,
            (&raw const address).cast::<libc::sockaddr>(),
            address_len,
        )
    };
    if status != 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: fd is still owned locally because bind failed.
        unsafe { libc::close(fd) };
        if error.raw_os_error() == Some(libc::EADDRINUSE) {
            bail!(
                "another rzctl process in this host namespace holds the EC hardware lock; close it before continuing"
            );
        }
        return Err(error).context("failed to acquire host-namespace EC hardware lock");
    }

    // SAFETY: bind succeeded and ownership of the valid descriptor moves here.
    let socket = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    Ok(HardwareProcessLock { _socket: socket })
}

#[cfg(windows)]
fn acquire_platform_lock() -> Result<HardwareProcessLock> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    };

    let name: Vec<u16> = "Global\\rzctl-so6120-hardware-03be9bb4\0"
        .encode_utf16()
        .collect();
    // SAFETY: The name is a valid NUL-terminated UTF-16 string and the returned
    // handle is checked before use.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error())
            .context("failed to create/open the machine-wide rzctl EC mutex");
    }

    // SAFETY: handle is a valid mutex handle; a zero timeout never blocks.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    match wait {
        WAIT_OBJECT_0 => Ok(HardwareProcessLock { handle }),
        WAIT_TIMEOUT => {
            // SAFETY: The mutex was not acquired, but this handle is owned here.
            unsafe { CloseHandle(handle) };
            bail!("another rzctl process holds the machine-wide EC hardware mutex")
        }
        WAIT_ABANDONED => {
            // SAFETY: WAIT_ABANDONED grants ownership; release before refusing.
            unsafe {
                ReleaseMutex(handle);
                CloseHandle(handle);
            }
            bail!(
                "machine-wide EC mutex was abandoned; refusing I/O because the prior hardware state may be ambiguous"
            )
        }
        status => {
            // SAFETY: The mutex was not acquired, and this handle is owned here.
            unsafe { CloseHandle(handle) };
            bail!("failed to acquire machine-wide EC mutex: wait status 0x{status:08x}")
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn acquire_platform_lock() -> Result<HardwareProcessLock> {
    bail!("EC hardware access is currently supported only on Windows and Linux")
}

impl Drop for HardwareProcessLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::ReleaseMutex};
            // SAFETY: This object owns the acquired mutex handle until drop.
            unsafe {
                ReleaseMutex(self.handle);
                CloseHandle(self.handle);
            }
        }
        LOCAL_LOCK_HELD.store(false, Ordering::Release);
    }
}
