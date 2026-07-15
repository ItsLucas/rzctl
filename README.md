# rzctl

`rzctl` is an experimental, open-source command-line controller and diagnostic
tool for one narrowly defined Razer Blade platform:

- Razer Blade 16 model family `RZ09-0581x`
- board/platform identifier `SO6120`
- embedded-controller firmware `1.04`

It is not a generic Razer or OpenRazer replacement. Do not use it on a device
that does not match all three identifiers.

The project is intentionally conservative. Read-only USB and mailbox tooling is
the primary supported surface. The only write commands present are the two USB
commands confirmed in the EC firmware for fan targets (`0x0d01`) and profile
selection (`0x0d02`). Those writes have not yet been validated on a physical
Blade. Every invocation requires both `--enable-experimental-writes` and the
literal `--confirm-target RZ09-0581x/SO6120/01.04` attestation, and the host
DMI/SMBIOS identity must identify Razer model `RZ09-0581x` before USB is opened.
The attestation is explicit operator confirmation; USB does not provide a live
EC-version query.

## Safety status

| Area | Status |
| --- | --- |
| USB discovery and confirmed reads | Implemented through `nusb`; all command I/O requires matching Razer/RZ09-0581 DMI |
| Windows mailbox reads | Implemented with a user-supplied `inpoutx64.dll`; Administrator access may be required |
| Linux mailbox reads | Implemented through `/dev/port`; root or equivalent raw-I/O privilege is required |
| Fan/profile writes | Firmware-confirmed but **not hardware-validated**; experimental opt-in required |
| Flash, reset, power, RGB, and mailbox writes | Not implemented and out of scope |

The development machine for the initial implementation is not a Razer Blade.
Passing unit tests or compiling on that machine does not validate EC behavior.
Follow [the hardware validation runbook](docs/HARDWARE-VALIDATION.md) before
treating any live-device result as confirmed.

Razer currently lists EC 1.04 as the latest RZ09-0581x release, dated July 3,
2026, with the note “Improved fan speed control for better cooling
performance.” See the [official EC updater page](https://mysupport.razer.com/app/answers/detail/a_id/20850/).

## Commands

The CLI exposes these command families:

| Command | Purpose |
| --- | --- |
| `rzctl firmware` | Show the supported platform/firmware contract |
| `rzctl list` | Enumerate matching `1532:f003` USB devices without sending EC commands |
| `rzctl status` | Read USB identity, raw capabilities/profile/fan fields, limits, and undecoded telemetry |
| `rzctl probe` | Run a conservative diagnostic read suite and preserve raw results |
| `rzctl fan get` | Read a fan-zone value |
| `rzctl fan set` | Send experimental USB command `0x0d01` after strict validation |
| `rzctl profile get` | Read the raw EC performance-profile value |
| `rzctl profile set` | Send experimental USB command `0x0d02` for an allowlisted value |
| `rzctl usb-get` | Send one allowlisted, firmware-confirmed USB read command |
| `rzctl mailbox` | Perform direct, ACPI, SRAM, or export mailbox reads |

Use `rzctl <command> --help` for the exact arguments supported by a particular
build. `--format json` structures successful results; CLI/transport failures
remain plain text on stderr with a nonzero exit status. Typical read-only use
looks like:

```text
rzctl firmware
rzctl list
rzctl status
rzctl probe --transport usb
rzctl fan get 1
rzctl fan get 2
rzctl profile get
rzctl usb-get 0x0d83
```

Experimental writes are deliberately noisy and opt-in:

```text
rzctl --enable-experimental-writes --confirm-target RZ09-0581x/SO6120/01.04 fan set 1 1500
rzctl --enable-experimental-writes --confirm-target RZ09-0581x/SO6120/01.04 profile set 2
```

The CLI accepts only zones `1` and `2`. It constrains zone 1 to
`1500..=5000`, zone 2 to `1600..=6000`, and profile values to the
firmware-observed raw values `2`, `3`, and `6`. These bounds reduce obvious
mistakes; they do not make the writes proven safe. The value returned by fan
`get` and the RAM target used by fan `set` are different firmware locations, so
fan writes do not currently have reliable read-back verification.

`probe` creates `probe-results-<timestamp>-<pid>.jsonl` by default. Every
experimental write creates `rzctl-write-audit-<timestamp>-<pid>.jsonl`; the
exact write intent is synchronized before USB OUT, and a write will not begin
if that record fails. Global `--log <path>` selects a new path for one session
or logs a read command; an existing path is refused rather than followed or
appended. Logs are mode `0600` on Unix and inherit the containing directory's
Windows ACL. They can contain sensitive inventory and must be reviewed before
sharing.

## Build

Install a stable Rust toolchain, then run from this directory:

```text
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo build --locked --release
```

For a Windows MSVC build from a Windows developer shell:

```text
cargo build --locked --release --target x86_64-pc-windows-msvc
```

Cross-compiling that target from Linux requires a separately configured MSVC
linker. Merely installing the Rust target is not sufficient.

The minimum supported Rust version is 1.89.

## Windows

The EC exposes USB interface 2 as a vendor-specific WinUSB-compatible interface.
Its Microsoft OS descriptors should bind that interface to WinUSB. Do not use
Zadig to replace the driver for the entire composite device or its keyboard
interfaces.

USB commands do not require the mailbox DLL. For mailbox reads, provide your own
copy of `inpoutx64.dll` and pass its path as shown by `rzctl mailbox --help`.
`rzctl` does not distribute or download it. Loading a user-supplied compatible
DLL may install or start its embedded kernel driver, as the
[InpOut documentation](https://vps.highrez.co.uk/downloads/InpOut32/default.htm)
describes, and normally requires elevation. Review its supplier, license, and
driver behavior first. The path must be absolute; implicit DLL search paths are
deliberately disabled. Mailbox reads also require
`--enable-privileged-mailbox`, and fail before loading the DLL unless SMBIOS
identifies the supported Razer model.

```text
rzctl --enable-privileged-mailbox mailbox --io-dll C:\absolute\path\inpoutx64.dll identity
```
If Windows Memory Integrity or the vulnerable-driver blocklist rejects it, keep
those protections enabled and use USB-only functionality.

## Linux

USB access uses `nusb` and normally needs permission to the corresponding
usbfs node. The supplied rule grants the active desktop user access to this one
VID/PID only:

```text
sudo install -Dm644 packaging/linux/70-rzctl.rules \
  /etc/udev/rules.d/70-rzctl.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb
```

Replug the laptop's EC USB device, log out and back in, or reboot if the ACL is
not applied. The rule does not grant access to `/dev/port`.
`TAG+="uaccess"` is intended for an active local desktop session; a headless
system needs a distribution-appropriate group policy chosen by its administrator.

Mailbox access through `/dev/port` is a separate, privileged operation. Do not
make `/dev/port` world-readable/writable, do not install `rzctl` setuid, and do
not grant the binary persistent `CAP_SYS_RAWIO`. Run only the individual
mailbox-read command with the minimum privilege required on the validation
machine. The backend path is fixed to `/dev/port`; other `--dev-port` values are
refused. The command requires `--enable-privileged-mailbox`, verifies Razer
`RZ09-0581x` DMI identity before opening the device, and uses a system lock.

```text
sudo ./rzctl --enable-privileged-mailbox mailbox identity
```

The recovered EC descriptor has no USB serial string. If more than one matching
device is attached, use the `bus` and `address` printed by `rzctl list` with
`--bus-id` and `--device-address`; `rzctl` never chooses the first match
silently.

`rzctl` holds one cooperative lock shared by USB and mailbox sessions (a global
named mutex on Windows and a host-network-namespace abstract socket on Linux).
Synapse, firmware updaters, containers in another Linux network namespace, and
unrelated EC tools do not honor that lock and must still be closed or excluded
from hardware access before validation.

## Firmware and vendor-file policy

The reverse engineering was performed against the SO6120 EC 1.04 image, whose
known reference SHA-256 is:

```text
8537e9fd55b7b35504d8d87b0191acc4391b67365b3fe72f6e1029a424c9e707
```

That hash is provenance metadata, not a promise that firmware binaries are
redistributable. Vendor firmware images, update executables, DLLs, drivers,
PDBs, and other Razer-provided files are treated as non-redistributable: they
are excluded from this project and must not be added to release archives.
Obtain any required vendor component through its lawful original distribution
channel and review its license yourself.
Publish the `rzctl` directory as its own repository and release root; the parent
reverse-engineering workspace intentionally contains local vendor artifacts.

## Explicit non-goals

`rzctl` has no support for:

- EC or BIOS flashing
- reset, reboot, shutdown, sleep, or other power commands
- RGB or keyboard-lighting control
- mailbox writes, SRAM writes, export writes, or SRAM write-enable sequences
- arbitrary USB set commands
- other Razer models, other SO6120 EC versions, or automatic compatibility guesses

See [the protocol notes](docs/PROTOCOL.md) for the implemented wire format and
[SECURITY.md](SECURITY.md) for the privilege and driver threat model.
