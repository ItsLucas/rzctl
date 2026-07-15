# Hardware validation runbook

This runbook is for the first tests on an actual Razer Blade. The implementation
was initially built on a non-Razer NUC, so hardware-dependent behavior is not
considered validated until the evidence below is captured.

## Scope and stop conditions

Proceed only if the machine matches all of these:

- Razer Blade 16 model family `RZ09-0581x`
- SO6120 board/platform
- EC firmware exactly `1.04`
- USB device `1532:f003` with vendor-specific interface 2

Stop before sending any EC command if a model, board, EC version, VID/PID, or
interface does not match. Do not try nearby values, another Razer protocol, or a
different interface to see what happens.

Stop a live test immediately if any of these occurs:

- a fan stops, surges unexpectedly, or no longer responds to load;
- temperatures rise unexpectedly or sensor values become implausible;
- keyboard, touchpad, sleep, charging, or power behavior changes;
- the EC or USB interface stops responding;
- the response transaction ID, command, checksum, or status is invalid;
- Windows or Linux reports a driver, raw-I/O, or permission failure.

Do not respond to a failure by issuing reset, power, flash, mailbox-write, or
unreviewed USB commands. Save the output, stop the tool, and use normal operating
system controls to shut down or reboot if needed. Do not assume a reboot will
necessarily restore an experimental value.

## 1. Prepare the machine

1. Back up important data.
2. Connect the original AC adapter and begin with the machine cool and idle.
3. Close Razer Synapse, firmware updaters, monitoring tools that access the EC,
   and any earlier `rzctl` process.
4. Do not run an EC or BIOS update during validation.
5. Do not disable Secure Boot, Windows Memory Integrity, the Windows
   vulnerable-driver blocklist, or Linux kernel security controls.
6. Record the full `rzctl --version` output, operating system version, BIOS
   version, exact product identifier, and displayed EC version.
7. Start an independent, trusted temperature/fan monitor for comparison, but
   ensure it does not itself take exclusive ownership of the same USB interface.

On Linux, install the narrow USB udev rule from the README if needed. Treat
`/dev/port` mailbox testing as a later, separately privileged phase. On Windows,
do not install or replace composite-device drivers with Zadig.

## 2. Build and offline checks

Run these without a Blade connected:

```text
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo build --locked --release
```

Archive the build log and hash the exact executable that will be copied to the
Blade. Confirm that the distribution contains no firmware image, updater,
`inpoutx64.dll`, or other vendor binary.

## 3. Identification only

Start without elevated privileges:

```text
rzctl firmware
rzctl list
```

Expected evidence:

- the compiled support contract says `RZ09-0581x`, `SO6120`, EC `1.04`;
- one `1532:f003` device is found;
- its product, serial, and interface details are recorded; record WinUSB binding
  in Device Manager or Linux usbfs/udev state separately because `rzctl list`
  does not report the active driver;
- no device is opened by `list`, and no command report is sent.

If multiple matching devices appear, select the intended one explicitly using
both `--bus-id` and `--device-address` from `rzctl list`. The recovered EC
descriptor has no USB serial string, so first-device enumeration and `--serial`
cannot safely disambiguate two otherwise identical SO6120 EC devices.

## 4. USB read-only validation

Keep the session unprivileged and run:

```text
rzctl status
rzctl probe --transport usb
rzctl profile get
rzctl fan get 1
rzctl fan get 2
rzctl usb-get 0x0d83
```

The probe should retain, for each transaction:

- the full 90-byte request for every attempted SET_REPORT and the full response
  whenever GET_REPORT returned bytes (transport failures may have no response);
- transaction ID and command;
- response status and `data_size`;
- checksum result;
- raw argument bytes;
- monotonic or wall-clock timestamp;
- device identity and tool version.

Malformed-response and poll-timeout errors include the request plus the last
raw response; SET/GET transport errors include the request and explicitly state
when write outcome may be ambiguous.

Verify that every accepted response is exactly 90 bytes, has the expected
transaction ID and command, has a valid XOR checksum, and reports success status
`0x02`. A syntactically valid response with another status is a command failure,
not a successful read. `probe` stops at the first malformed or non-success
response; do not retry blindly. Each invocation creates a unique
`probe-results-<timestamp>-<pid>.jsonl` file.

Run the read-only probe at least three times while idle. Then apply a light,
ordinary workload and repeat only the read commands. Correlate:

- USB `0x0d81` zones 1 and 2 with independently observed fan behavior;
- USB `0x009f` with changing telemetry;
- profile `0x0d82` with the mode displayed by Synapse before Synapse was closed;
- fixed limits `0x0d83` with `5000` and `6000`.

Do not infer that the `0x0d81` value is RPM merely because its magnitude looks
plausible. Its units remain unvalidated.

## 5. Mailbox read-only validation

Do this only after USB reads are stable. The two transports must fail
independently: a mailbox permission or driver failure must not change USB
protocol constants.

Windows mailbox access uses a user-supplied `inpoutx64.dll` and normally needs
an Administrator terminal. Loading a compatible DLL can install or start its
embedded driver. Review the supplier and license first. If Windows blocks the
driver, preserve the complete error and skip the mailbox phase. Do not weaken
Windows security settings.

Linux mailbox access uses the fixed path `/dev/port` and normally needs root;
other `--dev-port` values are refused. Do not change `/dev/port` to mode `0666`,
install `rzctl` setuid, or grant persistent `CAP_SYS_RAWIO`.

All mailbox commands require `--enable-privileged-mailbox`. Before opening a
DLL or `/dev/port`, both the CLI and library check that DMI/SMBIOS identifies a
Razer `RZ09-0581x` host. This protects other x86 machines, but it does not make
raw I/O intrinsically safe.

Representative reads are:

```text
# Windows (Administrator terminal; substitute an audited absolute DLL path)
rzctl --enable-privileged-mailbox mailbox --io-dll C:\absolute\path\inpoutx64.dll identity

# Linux
rzctl --enable-privileged-mailbox mailbox direct 0x06
rzctl --enable-privileged-mailbox mailbox direct 0x0b
rzctl --enable-privileged-mailbox mailbox acpi 0x08
rzctl --enable-privileged-mailbox mailbox acpi 0x09
rzctl --enable-privileged-mailbox mailbox acpi 0x10
rzctl --enable-privileged-mailbox mailbox acpi 0x11
rzctl --enable-privileged-mailbox mailbox export 0x00 0x00 0x10
```

Use `rzctl mailbox --help` for platform-specific DLL or device-path arguments.
Capture direct EC-version bytes `0x06..0x09`, SSID bytes `0x0b..0x0c`, ACPI fan
bytes `0x08..0x09`, temperatures `0x10..0x17`, control state `0x18..0x1a`, power
bytes `0x80..0x81`, and adapter bytes `0xe6..0xe7`.

Mailbox reads necessarily write index and read-command bytes to I/O ports to
request data. That is part of the read transaction; `rzctl` must never expose
mailbox data-write commands `0x91`/`0xa1`, SRAM write-enable, flash, reset, or
power sequences.

## 6. Experimental write gate

Do not begin this phase until the read-only evidence has been reviewed. Fan and
profile writes are firmware-confirmed but remain **unvalidated on hardware**.
They must never be run automatically as part of `status`, `probe`, startup,
installation, or service operation.

Every write invocation must include `--enable-experimental-writes` and the
literal `--confirm-target RZ09-0581x/SO6120/01.04`. The latter is an operator
attestation, not a live USB EC-version check. The CLI also requires Razer
`RZ09-0581x` DMI/SMBIOS identity and live `0x0d83` limits `5000/6000` before
either write. Confirm that omitting either option, changing the attestation, or
running on another host fails before opening the USB device.

### Fan write checks

The CLI must reject:

- any zone other than exactly `1` or `2`;
- zone 1 values outside `1500..=5000`;
- zone 2 values outside `1600..=6000`;
- missing or malformed values;
- any command other than USB `0x0d01` for this operation.

The lower bounds are firmware initialization defaults, and `5000`/`6000` come
from firmware command `0x0d83`. Their physical units and operational semantics
are not yet proven. In particular, `0x0d01` writes RAM locations different from
those read by `0x0d81`, so there is no trustworthy same-field read-back or
restore operation yet.

For the first approved test, leave the machine idle, change only one zone, use a
value selected in advance during review, and observe temperatures and both fans
continuously. Do not combine the first write with a stress test. Save the raw
request, response, and post-write reads even if the response reports success.

### Profile write checks

The CLI must allow only raw profile values `2`, `3`, and `6` and must reject all
other bytes. The human-readable meanings of those values are not yet confirmed.
Command `0x0d02` stores one RAM byte but does not itself invoke the full firmware
profile-reinitialization path; firmware may overwrite it or defer its effects.

For the first approved test, write only the already observed current value if it
is in the allowlist. Then repeat `profile get`, the safe USB probe, and independent
sensor observations. A successful USB status alone does not prove that a profile
was applied safely or persistently.

## 7. Acceptance record

A hardware-validation report is complete only when it includes:

| Item | Required evidence |
| --- | --- |
| Platform gate | Exact product, board, BIOS, EC 1.04, VID/PID, interface |
| Reproducibility | Executable hash, Rust/tool version, OS version |
| USB discovery | Interface 2 claim result and Windows driver/Linux permission state |
| USB reads | Raw request/response and validation result for every allowlisted command |
| Mailbox reads | Raw version, SSID, fan, temperature, power, and adapter bytes or an exact privilege/driver blocker |
| Correlation | Time-aligned comparison with trusted fan/temperature/profile observations |
| Write gating | Negative tests for missing opt-in/attestation, wrong host, invalid zones, ranges, profiles, and live limits |
| Experimental write | Separately approved raw trace and observed system behavior, if attempted |

Until that report is reviewed, release notes and help text must continue to call
all fan/profile writes unvalidated and experimental.
