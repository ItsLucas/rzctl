# Changelog

## 0.1.0 - 2026-07-15

- Added a typed SO6120 EC report and controller library.
- Added cross-platform WinUSB/usbfs reads through `nusb`.
- Added read-only Windows InpOut and Linux `/dev/port` mailbox backends.
- Added status, probe, fan, profile, raw read, and mailbox CLI commands.
- Added explicitly gated, hardware-unvalidated fan/profile writes with exact
  target attestation, host identity checks, live-limit preflight, and
  conservative firmware-derived ranges.
- Added private mailbox backends, a machine-wide cross-transport lock,
  fail-fast response validation, and bounded command deadlines.
- Added offline tests, durable create-new audit logs, platform documentation,
  and a first-Blade validation runbook.
