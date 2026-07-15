# Security policy

`rzctl` communicates with an embedded controller and optionally uses privileged
raw I/O. A defect can affect cooling, input devices, power behavior, or system
stability. Treat the program as hardware-control software, not as an ordinary
user-space status utility.

## Supported security scope

Only the current source tree targeting Razer Blade 16 `RZ09-0581x`, SO6120, and
EC 1.04 is in scope. Other models and firmware versions are unsupported even if
they share a USB VID/PID or appear to answer a command.

Security-relevant reports include:

- bypass of `--enable-experimental-writes`, exact `--confirm-target`, or the
  host DMI/SMBIOS gate;
- a read command that can emit an unallowlisted or mutating transaction;
- missing model, firmware, zone, range, profile, or response validation;
- unsafe handling of a malicious/truncated USB response;
- arbitrary I/O-port access beyond the documented mailbox ports;
- DLL search-order or library-path injection;
- privilege retention or escalation through `/dev/port` or a Windows driver;
- accidental inclusion or redistribution of vendor binaries.

For a vulnerability, use the repository host's private security-advisory
mechanism when available. Otherwise provide maintainers with a minimal report
that does not publish a weaponized EC command or proprietary vendor file. Do not
attach device serial numbers, firmware binaries, DLLs, or full logs without
reviewing them first.

## Trust boundaries

The program must treat all of these as untrusted:

- USB descriptors and all EC response bytes;
- command-line values and output paths;
- user-supplied DLL paths;
- `/dev/port` availability and I/O results;
- firmware/version strings returned by a device;
- previously generated probe files.

Every USB response must be checked for exact length, checksum, transaction ID,
command echo, and success status before typed decoding. Treat `data_size` as
untrusted metadata: bound it to the 80-byte argument area, record it, and use
the command's fixed firmware-confirmed layout for typed decoding because several
handlers report inconsistent sizes. Preserve raw failure evidence without
indexing beyond the received buffer.

USB enumeration is non-mutating and may run on any host. Opening the EC command
interface for either a read or write requires matching Razer/RZ09-0581
DMI/SMBIOS identity before enumeration, claim, or SET_REPORT.

## Experimental writes

Fan and profile writes are disabled by default. The CLI must require the literal
`--enable-experimental-writes` option and exact
`--confirm-target RZ09-0581x/SO6120/01.04` value for each process invocation;
an environment variable, configuration file, remembered preference, or prior
successful invocation must not enable writes implicitly. The confirmation is
an operator attestation because USB has no live EC-version command. Before USB
open, DMI/SMBIOS must also identify manufacturer Razer and model prefix
`RZ09-0581`; before either mutation, live `0x0d83` limits must be exactly
`5000/6000`.

The concrete USB mutation trait is crate-private. Library callers must obtain a
one-shot `ExperimentalWriteAccess` from `prepare_experimental_writes`; that
token is bound to the same USB connection, consumed by one attempt, and cannot
be constructed through the public API. Durable intent/response logging remains
a CLI guarantee, so library integrations must provide equivalent audit policy.

The write surface is restricted to:

- USB `0x0d01`, zone exactly 1 or 2, with zone-specific bounds
  `1500..=5000` and `1600..=6000`;
- USB `0x0d02`, with raw profile exactly 2, 3, or 6.

Validation must happen before the USB device is opened for a write. No generic
USB-set escape hatch, mailbox write, flash, reset, power, or RGB command is
allowed. These writes remain labeled unvalidated until the hardware runbook has
been completed and reviewed.

## Windows driver and DLL policy

`rzctl` does not ship, download, or silently locate `inpoutx64.dll`. Mailbox
users must supply an explicit path to a lawful copy and accept the driver's
separate license and security properties. Loading a compatible DLL may install
or start its embedded kernel driver; that is an effect of the user-supplied
component even though it is not bundled by `rzctl`.

Load only the exact path requested by the user. Do not search the current
directory, `%PATH%`, network shares, or temporary directories as fallback. USB
features must work without the DLL and normally without Administrator access.

InpOut-compatible drivers may be rejected by Windows Memory Integrity or the
vulnerable-driver blocklist. Do not instruct users to disable those protections.
If the driver cannot load, report the error and keep mailbox functionality
unavailable.

## Linux privilege policy

USB and mailbox permissions are separate:

- USB uses `nusb`; the packaged udev rule grants the active local session access
  only to USB device `1532:f003`.
- Mailbox reads use `/dev/port`, which exposes system-wide hardware I/O and
  normally requires root or `CAP_SYS_RAWIO`.

Never recommend `chmod 666 /dev/port`, a setuid `rzctl`, or persistent file
capabilities on the binary. Do not add `/dev/port` access to the USB udev rule.
Elevate only the individual mailbox-read process when absolutely necessary and
drop all resources when it exits.

The mailbox backend must restrict port access to the documented pairs
`0x300/0x301` and `0x302/0x303`. User-provided arbitrary port addresses are out
of scope. Mailbox constructors require an explicit privileged-read token and
verify host DMI before opening `/dev/port` or loading the DLL.
Only identity bootstrap offsets can be read before EC identity is known. Every
other direct, ACPI, SRAM, or export method internally rechecks SSID `0x3010` and
version `0104`.

## Vendor binaries and licensing

Razer firmware images, update executables, DLLs, kernel drivers, PDBs, and other
vendor-provided artifacts are treated as non-redistributable and are excluded
from this repository and from binary or source releases. Local reverse
engineering access does not grant redistribution rights.

Keep protocol constants, independently written source, hashes, and factual
compatibility notes separate from vendor binaries. Treat `rzctl` as a separate
repository/release root. CI runs `scripts/check-release-tree.sh` over Cargo's
package list and rejects known firmware/updater/driver/binary extensions;
maintainers must still inspect the list for unfamiliar vendor artifacts.

## Operational guidance

- Run USB read commands without elevation whenever possible.
- Close Synapse and vendor updaters before claiming interface 2.
- `rzctl` holds one cooperative lock shared by USB and mailbox transports. On
  Linux it is network-namespace scoped; Synapse, containers in other namespaces,
  vendor updaters, and other EC tools do not honor it and must be closed or kept
  away from the hardware.
- Do not perform initial write testing under thermal or GPU/CPU stress.
- Keep finite timeouts on every USB and mailbox transaction.
- Do not automatically retry a write after a timeout or ambiguous response.
- Avoid logging device serial numbers by default; redact them before sharing.
- Treat probe JSON and paths as potentially sensitive system inventory. Logs
  are new files (never append/follow existing paths), mode `0600` on Unix, and
  inherit directory ACLs on Windows.
- Do not add network telemetry, automatic uploads, or update execution to the
  hardware-control process.

## Out-of-scope recovery

`rzctl` intentionally has no flash, reset, reboot, shutdown, sleep, or other
power-control recovery mechanism. A failed experiment must not trigger one.
Stop issuing EC commands, preserve the evidence, and use normal operating-system
or physical controls according to the hardware validation runbook.
