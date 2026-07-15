use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use serde::Serialize;

use crate::{
    hardware_lock::{HardwareProcessLock, acquire_hardware_process_lock},
    host::require_supported_host,
    model::{EXPECTED_SSID, LATEST_ANALYZED_EC},
};

const RAZER_INDEX_PORT: u16 = 0x300;
const RAZER_DATA_PORT: u16 = 0x301;
const BRAM_INDEX_PORT: u16 = 0x302;
const BRAM_DATA_PORT: u16 = 0x303;

trait PortIo {
    fn write_u8(&self, port: u16, value: u8) -> Result<()>;
    fn read_u8(&self, port: u16) -> Result<u8>;
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MailboxIdentity {
    pub version_bytes: [u8; 4],
    pub version_ascii: String,
    pub ssid: u16,
    pub supported_ssid: bool,
    pub analyzed_firmware: bool,
}

/// Explicit acknowledgement required before opening a privileged raw-port
/// backend for otherwise read-only mailbox operations.
///
/// Constructing this token acknowledges that mailbox reads necessarily perform
/// raw port writes and can collide with firmware or vendor software despite the
/// cooperative cross-transport rzctl coordination and idle checks in this module.
#[derive(Debug, Clone, Copy)]
#[must_use]
pub struct PrivilegedMailboxReadAccess(());

impl PrivilegedMailboxReadAccess {
    pub const fn acknowledge_raw_port_io() -> Self {
        Self(())
    }
}

/// Read-only access to the SO6120 host mailbox protocols.
///
/// Some read transactions necessarily write mailbox indices and command
/// registers. The underlying port-I/O object and all raw writes remain private
/// so callers cannot turn this API into an arbitrary mailbox-write primitive.
pub struct Mailbox {
    io: Box<dyn PortIo>,
    _process_lock: Option<HardwareProcessLock>,
}

impl Mailbox {
    #[cfg(windows)]
    pub fn open_inpout(path: &Path, _access: PrivilegedMailboxReadAccess) -> Result<Self> {
        if !path.is_absolute() {
            bail!("InpOut DLL path must be absolute; DLL search fallback is disabled");
        }
        if !path.is_file() {
            bail!("InpOut DLL does not exist: {}", path.display());
        }

        require_supported_host()?;
        let process_lock = acquire_hardware_process_lock()?;
        let io = inpout::InpOutPort::open(path)?;
        Ok(Self::with_io(io, Some(process_lock)))
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
    pub fn open_dev_port(path: &Path, _access: PrivilegedMailboxReadAccess) -> Result<Self> {
        if path != Path::new("/dev/port") {
            bail!("Linux mailbox path is deliberately restricted to /dev/port");
        }

        require_supported_host()?;
        let process_lock = acquire_hardware_process_lock()?;
        let io = dev_port::DevPort::open(path)?;
        Ok(Self::with_io(io, Some(process_lock)))
    }

    fn with_io<P: PortIo + 'static>(io: P, process_lock: Option<HardwareProcessLock>) -> Self {
        Self {
            io: Box::new(io),
            _process_lock: process_lock,
        }
    }

    #[cfg(test)]
    fn for_test<P: PortIo + 'static>(io: P) -> Self {
        Self::with_io(io, None)
    }

    pub fn direct_read(&self, index: u8) -> Result<u8> {
        if !is_identity_offset(index) {
            self.require_supported_identity()?;
        }
        self.direct_read_raw(index)
    }

    fn direct_read_raw(&self, index: u8) -> Result<u8> {
        self.io.write_u8(RAZER_INDEX_PORT, index)?;
        self.io.read_u8(RAZER_DATA_PORT)
    }

    pub fn identity(&self) -> Result<MailboxIdentity> {
        let mut version_bytes = [0; 4];
        for (position, offset) in (0x06..=0x09).enumerate() {
            version_bytes[position] = self.direct_read_raw(offset)?;
        }
        let ssid = u16::from_le_bytes([self.direct_read_raw(0x0b)?, self.direct_read_raw(0x0c)?]);
        let version_ascii = String::from_utf8_lossy(&version_bytes).into_owned();
        let analyzed_firmware = version_ascii == LATEST_ANALYZED_EC.replace('.', "");

        Ok(MailboxIdentity {
            version_bytes,
            version_ascii,
            ssid,
            supported_ssid: ssid == EXPECTED_SSID,
            analyzed_firmware,
        })
    }

    pub fn require_supported_identity(&self) -> Result<MailboxIdentity> {
        let identity = self.identity()?;
        if !identity.supported_ssid {
            bail!(
                "EC SSID mismatch: expected 0x{EXPECTED_SSID:04x}, got 0x{:04x}",
                identity.ssid
            );
        }
        if !identity.analyzed_firmware {
            bail!(
                "EC firmware mismatch: expected {}, got raw version {:?}",
                LATEST_ANALYZED_EC,
                identity.version_ascii
            );
        }
        Ok(identity)
    }

    pub fn acpi_read(&self, offset: u8, timeout: Duration) -> Result<u8> {
        self.require_supported_identity()?;
        self.require_bram_idle()?;
        self.bram_write(0x13, offset)?;
        self.bram_write(0x12, 0x80)?;
        self.wait_bram_command(timeout)?;
        self.bram_read(0x1c)
    }

    pub fn sram_read(&self, bank: u8, offset: u8, timeout: Duration) -> Result<u8> {
        self.require_supported_identity()?;
        self.require_bram_idle()?;
        self.bram_write(0x13, bank)?;
        self.bram_write(0x14, offset)?;
        self.bram_write(0x12, 0x90)?;
        self.wait_bram_command(timeout)?;
        self.bram_read(0x1c)
    }

    pub fn export_read(
        &self,
        bank: u8,
        offset: u8,
        length: u8,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        if bank >= 8 {
            bail!("export bank must be in 0..=7");
        }
        if !(1..=32).contains(&length) {
            bail!("export read length must be in 1..=32");
        }
        if u16::from(offset) + u16::from(length) > 256 {
            bail!("export offset plus length must not wrap past 0xff");
        }

        self.require_supported_identity()?;
        self.require_razer_idle()?;
        self.razer_write(0x90, bank)?;
        self.razer_write(0x91, offset)?;
        self.razer_write(0x92, length)?;
        self.razer_write(0x93, 0xa0)?;
        self.wait_razer_command(timeout)?;

        let status = self.direct_read_raw(0x94)?;
        if status != 0x80 {
            bail!("export read failed with EC status 0x{status:02x}");
        }

        (0..length)
            .map(|index| self.direct_read_raw(0xa0 + index))
            .collect()
    }

    fn razer_write(&self, index: u8, value: u8) -> Result<()> {
        self.io.write_u8(RAZER_INDEX_PORT, index)?;
        self.io.write_u8(RAZER_DATA_PORT, value)
    }

    fn bram_write(&self, offset: u8, value: u8) -> Result<()> {
        self.io.write_u8(BRAM_INDEX_PORT, offset)?;
        self.io.write_u8(BRAM_DATA_PORT, value)
    }

    fn bram_read(&self, offset: u8) -> Result<u8> {
        self.io.write_u8(BRAM_INDEX_PORT, offset)?;
        self.io.read_u8(BRAM_DATA_PORT)
    }

    fn require_bram_idle(&self) -> Result<()> {
        let command = self.bram_read(0x12)?;
        if command != 0 {
            bail!(
                "BRAM mailbox is busy with command 0x{command:02x}; refusing to wait it out and risk consuming another actor's result"
            );
        }
        Ok(())
    }

    fn require_razer_idle(&self) -> Result<()> {
        let command = self.direct_read_raw(0x93)?;
        if command != 0 {
            bail!(
                "Razer mailbox is busy with command 0x{command:02x}; refusing to wait it out and risk consuming another actor's result"
            );
        }
        Ok(())
    }

    fn wait_bram_command(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        loop {
            if self.bram_read(0x12)? == 0 {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                bail!("timed out waiting for BRAM mailbox command");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn wait_razer_command(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        loop {
            if self.direct_read_raw(0x93)? == 0 {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                bail!("timed out waiting for Razer mailbox command");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn is_identity_offset(index: u8) -> bool {
    matches!(index, 0x06..=0x09 | 0x0b..=0x0c)
}

fn require_mailbox_port(port: u16) -> Result<()> {
    if (RAZER_INDEX_PORT..=BRAM_DATA_PORT).contains(&port) {
        Ok(())
    } else {
        bail!("port backend is restricted to 0x300..=0x303, got 0x{port:04x}")
    }
}

#[cfg(windows)]
mod inpout {
    use std::path::Path;

    use anyhow::{Context, Result, bail};
    use libloading::Library;

    use super::{PortIo, require_mailbox_port};

    type IsDriverOpen = unsafe extern "system" fn() -> u32;
    type Out32 = unsafe extern "system" fn(i32, i32);
    type Inp32 = unsafe extern "system" fn(i32) -> i32;

    pub(super) struct InpOutPort {
        _library: Library,
        out32: Out32,
        inp32: Inp32,
    }

    impl InpOutPort {
        pub(super) fn open(path: &Path) -> Result<Self> {
            // SAFETY: Symbol types match the vendor DLL API. The Library is retained in
            // the struct for at least as long as the copied function pointers.
            let library = unsafe { Library::new(path) }
                .with_context(|| format!("failed to load {}", path.display()))?;
            // SAFETY: The requested names and signatures are the documented InpOut API.
            let is_driver_open: IsDriverOpen = unsafe {
                *library
                    .get(b"IsInpOutDriverOpen\0")
                    .context("InpOut DLL is missing IsInpOutDriverOpen")?
            };
            // SAFETY: See the API/lifetime explanation above.
            let out32: Out32 = unsafe {
                *library
                    .get(b"Out32\0")
                    .context("InpOut DLL is missing Out32")?
            };
            // SAFETY: See the API/lifetime explanation above.
            let inp32: Inp32 = unsafe {
                *library
                    .get(b"Inp32\0")
                    .context("InpOut DLL is missing Inp32")?
            };

            // SAFETY: This function takes no arguments and only reports driver state.
            if unsafe { is_driver_open() } == 0 {
                bail!(
                    "InpOut driver did not open; do not disable Windows security features to force it"
                );
            }

            Ok(Self {
                _library: library,
                out32,
                inp32,
            })
        }
    }

    impl PortIo for InpOutPort {
        fn write_u8(&self, port: u16, value: u8) -> Result<()> {
            require_mailbox_port(port)?;
            // SAFETY: Port range and value are validated; the driver owns the I/O operation.
            unsafe { (self.out32)(i32::from(port), i32::from(value)) };
            Ok(())
        }

        fn read_u8(&self, port: u16) -> Result<u8> {
            require_mailbox_port(port)?;
            // SAFETY: Port range is validated; the driver owns the I/O operation.
            Ok(unsafe { (self.inp32)(i32::from(port)) } as u8)
        }
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
mod dev_port {
    use std::{
        fs::{File, OpenOptions},
        os::unix::fs::FileExt,
        path::Path,
    };

    use anyhow::{Context, Result, bail};

    use super::{PortIo, require_mailbox_port};

    pub(super) struct DevPort {
        file: File,
    }

    impl DevPort {
        pub(super) fn open(path: &Path) -> Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| {
                    format!(
                        "failed to open {}; Linux mailbox access requires root/CAP_SYS_RAWIO and may be blocked by kernel lockdown",
                        path.display()
                    )
                })?;
            Ok(Self { file })
        }
    }

    impl PortIo for DevPort {
        fn write_u8(&self, port: u16, value: u8) -> Result<()> {
            require_mailbox_port(port)?;
            let written = self
                .file
                .write_at(&[value], u64::from(port))
                .with_context(|| format!("failed to write port 0x{port:04x}"))?;
            if written != 1 {
                bail!("short write to port 0x{port:04x}: {written} bytes");
            }
            Ok(())
        }

        fn read_u8(&self, port: u16) -> Result<u8> {
            require_mailbox_port(port)?;
            let mut value = [0];
            let read = self
                .file
                .read_at(&mut value, u64::from(port))
                .with_context(|| format!("failed to read port 0x{port:04x}"))?;
            if read != 1 {
                bail!("short read from port 0x{port:04x}: {read} bytes");
            }
            Ok(value[0])
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::VecDeque, rc::Rc};

    use anyhow::anyhow;

    use super::*;

    #[derive(Default)]
    struct MockState {
        writes: RefCell<Vec<(u16, u8)>>,
        reads: RefCell<VecDeque<u8>>,
    }

    #[derive(Clone)]
    struct MockPort {
        state: Rc<MockState>,
    }

    impl MockPort {
        fn with_reads(reads: &[u8]) -> (Self, Rc<MockState>) {
            let state = Rc::new(MockState {
                writes: RefCell::default(),
                reads: RefCell::new(reads.iter().copied().collect()),
            });
            (
                Self {
                    state: Rc::clone(&state),
                },
                state,
            )
        }
    }

    impl PortIo for MockPort {
        fn write_u8(&self, port: u16, value: u8) -> Result<()> {
            self.state.writes.borrow_mut().push((port, value));
            Ok(())
        }

        fn read_u8(&self, _port: u16) -> Result<u8> {
            self.state
                .reads
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| anyhow!("unexpected mock read"))
        }
    }

    fn supported_reads(suffix: &[u8]) -> Vec<u8> {
        b"0104\x10\x30".iter().chain(suffix).copied().collect()
    }

    fn test_mailbox(reads: &[u8]) -> (Mailbox, Rc<MockState>) {
        let (port, state) = MockPort::with_reads(reads);
        (Mailbox::for_test(port), state)
    }

    #[test]
    fn acpi_read_checks_identity_and_idle_before_command_80() {
        let reads = supported_reads(&[0x00, 0x80, 0x00, 0x42]);
        let (mailbox, state) = test_mailbox(&reads);

        let value = mailbox.acpi_read(0x10, Duration::from_millis(100)).unwrap();

        assert_eq!(value, 0x42);
        assert_eq!(
            state.writes.borrow().as_slice(),
            vec![
                (0x300, 0x06),
                (0x300, 0x07),
                (0x300, 0x08),
                (0x300, 0x09),
                (0x300, 0x0b),
                (0x300, 0x0c),
                (0x302, 0x12),
                (0x302, 0x13),
                (0x303, 0x10),
                (0x302, 0x12),
                (0x303, 0x80),
                (0x302, 0x12),
                (0x302, 0x12),
                (0x302, 0x1c),
            ]
        );
    }

    #[test]
    fn export_read_checks_identity_and_idle_then_returns_window() {
        let reads = supported_reads(&[0x00, 0xa0, 0x00, 0x80, 0xaa, 0xbb]);
        let (mailbox, state) = test_mailbox(&reads);

        let data = mailbox
            .export_read(2, 0x20, 2, Duration::from_millis(100))
            .unwrap();

        assert_eq!(data, vec![0xaa, 0xbb]);
        let writes = state.writes.borrow();
        let precommand_poll = writes
            .iter()
            .position(|write| *write == (0x300, 0x93))
            .unwrap();
        let command_data_write = writes
            .iter()
            .position(|write| *write == (0x301, 0xa0))
            .unwrap();
        assert!(precommand_poll < command_data_write);
        drop(writes);

        assert!(mailbox.export_read(8, 0, 1, Duration::ZERO).is_err());
        assert!(mailbox.export_read(0, 0, 33, Duration::ZERO).is_err());
        assert!(mailbox.export_read(0, 0xf0, 32, Duration::ZERO).is_err());
    }

    #[test]
    fn identity_decodes_version_and_little_endian_ssid() {
        let (mailbox, _) = test_mailbox(b"0104\x10\x30");
        let identity = mailbox.identity().unwrap();

        assert_eq!(identity.version_ascii, "0104");
        assert_eq!(identity.ssid, EXPECTED_SSID);
        assert!(identity.supported_ssid);
        assert!(identity.analyzed_firmware);
    }

    #[test]
    fn identity_offsets_can_be_read_before_identity_is_known() {
        let (mailbox, state) = test_mailbox(b"0");

        assert_eq!(mailbox.direct_read(0x06).unwrap(), b'0');
        assert_eq!(state.writes.borrow().as_slice(), &[(0x300, 0x06)]);
    }

    #[test]
    fn direct_read_outside_identity_offsets_requires_supported_target() {
        let (mailbox, state) = test_mailbox(b"0104\x11\x30");

        let error = mailbox.direct_read(0x50).unwrap_err();

        assert!(error.to_string().contains("SSID mismatch"));
        assert!(!state.writes.borrow().contains(&(0x300, 0x50)));
    }

    #[test]
    fn mailbox_operations_enforce_identity_internally() {
        let (mailbox, state) = test_mailbox(b"0103\x10\x30");

        let error = mailbox
            .sram_read(1, 2, Duration::from_millis(10))
            .unwrap_err();

        assert!(error.to_string().contains("firmware mismatch"));
        assert!(
            !state
                .writes
                .borrow()
                .iter()
                .any(|(port, _)| *port == BRAM_INDEX_PORT || *port == BRAM_DATA_PORT)
        );
    }

    #[test]
    fn busy_bram_precommand_check_refuses_without_triggering() {
        let reads = supported_reads(&[0x80]);
        let (mailbox, state) = test_mailbox(&reads);
        let error = mailbox.acpi_read(0x10, Duration::ZERO).unwrap_err();

        assert!(error.to_string().contains("BRAM mailbox is busy"));
        assert!(!state.writes.borrow().contains(&(BRAM_DATA_PORT, 0x80)));
    }

    #[test]
    fn busy_razer_precommand_check_refuses_without_triggering() {
        let reads = supported_reads(&[0xa0]);
        let (mailbox, state) = test_mailbox(&reads);
        let error = mailbox.export_read(0, 0, 1, Duration::ZERO).unwrap_err();

        assert!(error.to_string().contains("Razer mailbox is busy"));
        assert!(
            !state
                .writes
                .borrow()
                .iter()
                .any(|(port, _)| *port == RAZER_DATA_PORT)
        );
    }

    #[test]
    fn started_command_poll_has_a_finite_timeout() {
        let reads = supported_reads(&[0x00, 0x80]);
        let (mailbox, state) = test_mailbox(&reads);
        let error = mailbox.acpi_read(0x10, Duration::ZERO).unwrap_err();

        assert!(error.to_string().contains("timed out"));
        assert!(state.writes.borrow().contains(&(BRAM_DATA_PORT, 0x80)));
    }
}
