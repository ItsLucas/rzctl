# Contributing

`rzctl` controls an embedded controller, so protocol changes need stronger
evidence than ordinary CLI changes.

Before submitting a change:

1. Keep the supported target limited to RZ09-0581x, SO6120, and EC 1.04 unless
   a separate model backend and its firmware evidence are added.
2. Add a unit test for every packet layout, validation rule, and parser change.
3. Run `cargo fmt --all -- --check`, `cargo test --locked --all-targets`, and
   `cargo clippy --locked --all-targets -- -D warnings`.
   Run `sh scripts/check-release-tree.sh` before preparing a release.
4. Do not add firmware images, vendor executables, DLLs, drivers, PDBs, device
   serials, or unreviewed live-device logs.
5. Do not add arbitrary USB writes, mailbox writes, flashing, reset, power, or
   RGB commands to a convenience/raw interface.

Hardware findings should include the exact model, BIOS and EC versions, OS,
executable hash, raw request and response, and observed device behavior. Follow
the hardware-validation runbook and redact serial numbers before sharing logs.
