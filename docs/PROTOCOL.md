# SO6120 EC 1.04 protocol

This document records the narrow protocol implemented by `rzctl`. It is not a
general Razer protocol specification.

## Compatibility contract

`rzctl` targets only:

- Razer Blade 16 `RZ09-0581x`
- SO6120 platform
- EC firmware `1.04`
- USB VID/PID `1532:f003`

The reference EC 1.04 image used for reverse engineering has SHA-256:

```text
8537e9fd55b7b35504d8d87b0191acc4391b67365b3fe72f6e1029a424c9e707
```

The firmware binary itself is not part of `rzctl` and must not be redistributed
with the project.

EC 1.04 differs from 1.03 in version bytes, two policy-loader/status constants
(`0x0a` to `0x0c`), and four fan-policy bytes repeated in 32 records
(`23 30 30 30` to `26 36 36 36`). The USB descriptors, report parser, class
`0x00`/`0x0d` dispatchers, fan zone table, and both mailbox paths are unchanged.

## USB device and interface

The EC exposes a composite USB device:

| Interface | Class | Endpoints | Use |
| ---: | --- | --- | --- |
| 0 | HID boot-keyboard-like | IN `0x81` | Keyboard path; never claimed by `rzctl` |
| 1 | HID | IN `0x82` | Secondary HID path; never claimed by `rzctl` |
| 2 | vendor-specific `ff/ff/00` | IN `0x83`, OUT `0x03` | WinUSB-compatible EC command interface |

Interface 2 advertises Microsoft OS descriptor compatibility with `WINUSB` and
device-interface GUID `{8FE6D4D7-49DD-41E7-9486-49AFC6BFE471}`. `rzctl` uses
`nusb` on both Windows and Linux and claims interface 2 only. `list` only
enumerates; opening interface 2 for any command also requires host DMI/SMBIOS
manufacturer Razer and model token `RZ09-0581`.

The recovered device descriptor has `iSerial = 0`. An implementation must fail
when more than one matching device is present unless the user selects the
enumerated bus and device address explicitly. It must not assume enumeration
order or promise serial-number selection for this firmware.

The confirmed command path uses HID Feature Report-shaped packets over control
endpoint zero, despite interface 2 being vendor-specific.

Request transfer:

```text
bmRequestType = 0x21        # host to device, class, interface
bRequest      = 0x09        # SET_REPORT
wValue        = 0x0300      # feature report, report ID 0
wIndex        = 0x0002      # interface 2
wLength       = 0x005a      # 90 bytes
```

Response transfer:

```text
bmRequestType = 0xa1        # device to host, class, interface
bRequest      = 0x01        # GET_REPORT
wValue        = 0x0300
wIndex        = 0x0002
wLength       = 0x005a
```

There is no extra report-ID prefix before the 90-byte payload.

## 90-byte report

| Offset | Size | Field | Notes |
| ---: | ---: | --- | --- |
| `0x00` | 1 | status | Request `0x00`; response `0x02` means success |
| `0x01` | 1 | transaction ID | Must be echoed by the response |
| `0x02` | 2 | remaining packets | Required zero; multi-packet responses are unsupported |
| `0x04` | 1 | protocol type | Required zero |
| `0x05` | 1 | data size | Command-specific argument length |
| `0x06` | 1 | command class | High byte of command |
| `0x07` | 1 | command ID | Low byte of command |
| `0x08..0x57` | 80 | arguments | Command-specific data |
| `0x58` | 1 | checksum | XOR checksum |
| `0x59` | 1 | reserved | Required zero |

The request checksum is:

```text
checksum = XOR(report[0x02..0x57])
```

A complete response is valid only if XOR of bytes `0x02..0x58` inclusive is
zero. `rzctl` also requires exact length, matching transaction ID and command,
zero remaining-packets/protocol/reserved fields, and `data_size <= 80`. A
non-success terminal status is retained in raw diagnostic output but is not
treated as a successful operation.

The firmware's `data_size` field is inconsistent for some handlers. It is
retained and bounded as untrusted metadata; typed commands decode their
firmware-confirmed fixed response layouts rather than trusting it as the sole
payload length.

One timeout deadline covers SET_REPORT, response delay, and every GET_REPORT
poll. Transaction or command mismatches stop immediately. A cooperative
cross-transport lock serializes normal `rzctl` host sessions; on Linux it is
network-namespace scoped. Vendor tools and separately namespaced privileged
containers do not honor it and must be closed or denied hardware access.

Multi-byte command values are stored class byte first. Fan values for `0x0d01`
are encoded big-endian.

## USB read commands

`usb-get` is restricted to the firmware-confirmed read allowlist:

| Command | Arguments | Response summary |
| ---: | --- | --- |
| `0x0081` | none | Fixed/status bytes `02 00` |
| `0x0082` | none | 22-byte configuration blob |
| `0x0083` | none | Fixed/status bytes `01 00` |
| `0x0084` | none | One status byte |
| `0x0086` | none | Three status/configuration bytes |
| `0x0087` | none | Fixed/status bytes `02 00 a0 00` |
| `0x009f` | none | Nine-byte telemetry pack |
| `0x0d80` | none | Capability tuple; firmware reports data size 2 |
| `0x0d81` | zone `1` or `2` | 16-bit zone value in arguments 1 and 2 |
| `0x0d82` | none | Raw profile byte |
| `0x0d83` | none | Big-endian zone values `5000`, `6000` |
| `0x0d84` | zone `1` or `2` | Zone state byte in argument 1 |
| `0x0d85` | none | No-op success/reserved read |

Commands commonly used by other Razer models, including `0x070f`, `0x0792`,
`0x0d07`, `0x0d87`, and `0x0d88`, are not implemented by this EC dispatcher
and are not accepted.

## Experimental USB writes

Only two write commands are exposed. Both require
`--enable-experimental-writes` plus exact
`--confirm-target RZ09-0581x/SO6120/01.04` on every invocation, pass a
Razer/RZ09-0581 DMI gate before USB open, and require live `0x0d83` limits
`5000/6000`. The confirmation is operator attestation, not live EC detection.
Both remain unvalidated until tested on the target Blade.
The Rust library's raw mutating transport is crate-private; its public write
methods require a connection-bound, one-shot token returned only after the same
attestation and live-limit preflight. The CLI additionally makes durable audit
logging mandatory.

### Fan target: `0x0d01`

Arguments:

```text
[zone, value_hi, value_lo]
```

The firmware writes the big-endian 16-bit value through a zone-record pointer.
The CLI accepts only:

| Zone | Allowed values | Evidence |
| ---: | ---: | --- |
| 1 | `1500..=5000` | Firmware initialization value 1500 and `0x0d83` value 5000 |
| 2 | `1600..=6000` | Firmware initialization value 1600 and `0x0d83` value 6000 |

Zero and out-of-range values are prohibited. The units are unknown. The
`0x0d01` write pointers target EC RAM `0x802c4`/`0x802c6`, while `0x0d81` reads
different locations, `0x802c8`/`0x802ca`. Therefore a `fan get` response is not
a reliable read-back of the value sent by `fan set`.

### Profile byte: `0x0d02`

Arguments:

```text
[profile]
```

Only raw values `2`, `3`, and `6` are allowlisted because those are produced by
the recovered firmware selection logic. Their user-facing meanings are not yet
proven. The command stores one byte at EC RAM `0x80035f`; it does not directly
invoke the complete profile reinitialization path and the firmware may later
overwrite it.

Other apparent set/no-op commands, including `0x0d03` and `0x0d05`, are not
exposed merely because they return success in disassembly.

## Host mailboxes

Mailbox access is read-only at the `rzctl` API boundary. A mailbox read still
has to write index, argument, and read-command bytes to I/O ports to request a
value.

On Windows, port I/O is performed through a user-supplied `inpoutx64.dll`. On
Linux, it is performed through `/dev/port`. Both mechanisms are privileged and
separate from USB access. The CLI requires `--enable-privileged-mailbox`; the
library requires a typed raw-I/O acknowledgement. Both verify Razer/RZ09-0581
DMI before the backend opens, and the mailbox API exposes no raw-write handle.
The identity operation and direct identity offsets `0x06..0x09`/`0x0b..0x0c`
are the bootstrap exception; every other direct, ACPI, SRAM, or export read
re-reads and requires SSID `0x3010` plus EC version digits `0104`.

### Direct Razer mailbox

```text
index port = 0x300
data port  = 0x301
```

A byte read writes the desired index to `0x300`, then reads `0x301`.

Known direct offsets:

| Offset | Meaning |
| ---: | --- |
| `0x06..0x09` | ASCII EC version digits |
| `0x0b..0x0c` | EC SSID bytes; vendor flasher interprets them little-endian |

Export reads use these direct mailbox indexes:

| Index | Purpose |
| ---: | --- |
| `0x90` | bank, restricted to `0..7` |
| `0x91` | logical offset |
| `0x92` | length, restricted to `1..32` |
| `0x93` | command `0xa0` for read; poll until zero |
| `0x94` | status; `0x80` means success |
| `0xa0..` | returned data window |

Firmware export statuses also include `0x82` for invalid size, `0x83` for
invalid command, and `0x84` for invalid bank. The corresponding export write
command `0xa1` is never exposed.

### Updater BRAM mailbox

```text
index port = 0x302
data port  = 0x303
```

Common offsets:

| Offset | Purpose |
| ---: | --- |
| `0x12` | command; poll until zero |
| `0x13..0x16` | arguments |
| `0x1c` | returned byte |

Implemented reads:

- ACPI byte read: command `0x80`, ACPI offset in `0x13`, result at `0x1c`.
- SRAM byte read: command `0x90`, bank and offset in `0x13`/`0x14`, result at
  `0x1c`.

Useful ACPI offsets include:

| Offset | Meaning |
| ---: | --- |
| `0x00` | EC version/status byte |
| `0x08`, `0x09` | fan 1 and fan 2 speed bytes |
| `0x10..0x17` | CPU, dGPU, PCH, IC, and battery temperature bytes |
| `0x18`, `0x19`, `0x1a` | temperature control, state, and fan mode |
| `0x80`, `0x81` | CPU power maximum/current bytes |
| `0xe6`, `0xe7` | adapter ID and adapter in/out state |

Before submitting a command, `rzctl` reads the command register once and
refuses immediately if another actor is busy; it does not wait and consume that
actor's result window. Commands started by `rzctl` are polled with a finite
timeout. The original vendor updater's unbounded polling is not reproduced.

## Prohibited protocol surface

`rzctl` deliberately has no code path for:

- USB command `0x000b`; a zero argument reaches an infinite firmware loop;
- arbitrary USB set reports;
- mailbox commands `0x91` or `0xa1`;
- SRAM write-enable or disable sequences;
- EC/BIOS flash entry, erase, program, or verification;
- internal host power/reset commands such as the recovered `0xfc`/`0xfe` path;
- RGB or keyboard-lighting protocols.

Do not collapse USB, direct mailbox, BRAM mailbox, and internal EC command
numbers into one namespace. Similar numeric values on these transports are not
interchangeable.
