use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rzctl::{
    controller::{
        Capabilities, CommandResult, EcController, FanLimits, Profile, RawRead, Telemetry,
    },
    host::require_supported_host,
    mailbox::{Mailbox, PrivilegedMailboxReadAccess},
    model::{
        CMD_SET_FAN_VALUE, CMD_SET_PROFILE, FanZone, FirmwareSupport, MODEL_NUMBER, PLATFORM_ID,
        WRITE_TARGET_CONFIRMATION, validate_fan_value, validate_profile,
    },
    usb::{UsbConnection, UsbDeviceSummary, UsbExchange, UsbSelector},
};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Experimental controller for the RZ09-0581x / SO6120 EC",
    long_about = "Read and cautiously control the Razer Blade 16 (2026) SO6120 embedded controller. USB writes are disabled unless both --enable-experimental-writes and the exact --confirm-target attestation are supplied."
)]
struct Cli {
    /// Select a USB device by serial when the descriptor provides one.
    #[arg(long, global = true)]
    serial: Option<String>,

    /// Select a USB device by nusb bus identifier.
    #[arg(long, global = true)]
    bus_id: Option<String>,

    /// Select a USB device by address on its bus (decimal or 0x-prefixed).
    #[arg(long, global = true, value_parser = parse_u8)]
    device_address: Option<u8>,

    /// Timeout for one USB or mailbox command.
    #[arg(long, global = true, default_value_t = 500, value_parser = parse_timeout_ms)]
    timeout_ms: u64,

    /// Initial/poll delay between USB SET_REPORT and GET_REPORT.
    #[arg(long, global = true, default_value_t = 10, value_parser = parse_delay_ms)]
    usb_delay_ms: u64,

    /// Output format for the command result.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,

    /// Create a new JSONL audit log; an existing path is refused.
    #[arg(long, global = true)]
    log: Option<PathBuf>,

    /// Required for every firmware-confirmed but hardware-unvalidated USB write.
    #[arg(long, global = true)]
    enable_experimental_writes: bool,

    /// Exact model/platform/EC operator attestation required for every USB write.
    #[arg(long, global = true, value_name = "RZ09-0581x/SO6120/01.04")]
    confirm_target: Option<String>,

    /// Explicitly acknowledge privileged raw port I/O for mailbox reads.
    #[arg(long, global = true)]
    enable_privileged_mailbox: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the exact compiled model and firmware support contract.
    Firmware,
    /// Enumerate matching USB devices without opening them.
    List,
    /// Read a typed USB status snapshot.
    Status,
    /// Run a conservative read-only diagnostic suite.
    Probe {
        #[arg(long, value_enum, default_value_t = ProbeTransport::Usb)]
        transport: ProbeTransport,
        #[command(flatten)]
        mailbox: MailboxOptions,
    },
    /// Read or experimentally set a fan-zone value.
    Fan {
        #[command(subcommand)]
        operation: FanCommand,
    },
    /// Read or experimentally set the raw profile byte.
    Profile {
        #[command(subcommand)]
        operation: ProfileCommand,
    },
    /// Send one firmware-confirmed USB read command.
    UsbGet {
        #[arg(value_parser = parse_u16)]
        command: u16,
        #[arg(value_parser = parse_u8)]
        args: Vec<u8>,
    },
    /// Perform a privileged, read-only host-mailbox operation.
    Mailbox {
        #[command(flatten)]
        options: MailboxOptions,
        #[command(subcommand)]
        operation: MailboxCommand,
    },
}

#[derive(Debug, Subcommand)]
enum FanCommand {
    /// Read the current raw value and state for zone 1 or 2.
    Get {
        #[arg(value_parser = parse_zone)]
        zone: FanZone,
    },
    /// Send unvalidated USB command 0x0d01.
    Set {
        #[arg(value_parser = parse_zone)]
        zone: FanZone,
        #[arg(value_parser = parse_u16)]
        value: u16,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// Read the raw profile byte.
    Get,
    /// Send unvalidated USB command 0x0d02; only 2, 3, and 6 are accepted.
    Set {
        #[arg(value_parser = parse_u8)]
        value: u8,
    },
}

#[derive(Debug, Clone, Args)]
struct MailboxOptions {
    /// Absolute path to a user-supplied inpoutx64.dll (Windows only).
    #[arg(long, value_name = "ABSOLUTE_PATH")]
    io_dll: Option<PathBuf>,

    /// Raw port device (Linux x86 only; deliberately restricted to /dev/port).
    #[arg(long, default_value = "/dev/port")]
    dev_port: PathBuf,
}

#[derive(Debug, Subcommand)]
enum MailboxCommand {
    /// Read EC version and SSID bytes without assuming compatibility.
    Identity,
    /// Read one direct byte through ports 0x300/0x301.
    Direct {
        #[arg(value_parser = parse_u8)]
        offset: u8,
    },
    /// Read one ACPI byte using BRAM command 0x80.
    Acpi {
        #[arg(value_parser = parse_u8)]
        offset: u8,
    },
    /// Read one SRAM byte using BRAM command 0x90.
    Sram {
        #[arg(value_parser = parse_u8)]
        bank: u8,
        #[arg(value_parser = parse_u8)]
        offset: u8,
    },
    /// Read 1..32 bytes from a logical EC export bank.
    Export {
        #[arg(value_parser = parse_u8)]
        bank: u8,
        #[arg(value_parser = parse_u8)]
        offset: u8,
        #[arg(value_parser = parse_u8)]
        length: u8,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProbeTransport {
    Usb,
    Mailbox,
    All,
}

#[derive(Debug, Serialize)]
struct StatusSnapshot {
    device: UsbDeviceSummary,
    capabilities: Capabilities,
    profile: Profile,
    limits: FanLimits,
    fans: Vec<FanSnapshot>,
    telemetry: Telemetry,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
struct FanSnapshot {
    zone: FanZone,
    value: u16,
    state: u8,
}

#[derive(Debug, Serialize)]
struct FanWriteOutput {
    zone: FanZone,
    requested_value: u16,
    before: FanSnapshot,
    after: FanSnapshot,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
struct ProfileWriteOutput {
    requested: u8,
    before: u8,
    after: u8,
    warning: &'static str,
}

#[derive(Debug, Serialize)]
struct ProbeItem {
    transport: &'static str,
    operation: String,
    success: bool,
    value: Option<Value>,
    error: Option<String>,
}

struct AuditLog {
    path: PathBuf,
    writer: BufWriter<File>,
    session_id: String,
    sequence: u64,
}

impl AuditLog {
    fn open(path: &Path, command: &Command) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create_new(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).with_context(|| {
            format!(
                "failed to create new audit log {}; existing paths are never followed or appended",
                path.display()
            )
        })?;
        sync_new_file_parent(path)?;
        file.try_lock().with_context(|| {
            format!(
                "another rzctl process is writing audit log {}",
                path.display()
            )
        })?;
        let mut log = Self {
            path: path.to_owned(),
            writer: BufWriter::new(file),
            session_id: format!("{}-{}", timestamp_unix_ms(), process::id()),
            sequence: 0,
        };
        log.write(json!({
            "kind": "session_start",
            "tool_version": env!("CARGO_PKG_VERSION"),
            "command": format!("{command:?}"),
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
        }))?;
        Ok(log)
    }

    fn write(&mut self, value: Value) -> Result<()> {
        let mut object = match value {
            Value::Object(object) => object,
            other => serde_json::Map::from_iter([("value".to_owned(), other)]),
        };
        object.insert("session_id".to_owned(), json!(self.session_id));
        object.insert("sequence".to_owned(), json!(self.sequence));
        object.insert("timestamp_unix_ms".to_owned(), json!(timestamp_unix_ms()));
        self.sequence += 1;
        serde_json::to_writer(&mut self.writer, &object)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        Ok(())
    }

    fn exchange(&mut self, access: &str, operation: &str, exchange: &UsbExchange) -> Result<()> {
        self.write(json!({
            "kind": "usb_exchange",
            "access": access,
            "operation": operation,
            "command": format!("0x{:04x}", exchange.response.command()),
            "status": format!("0x{:02x}", exchange.response.status().code()),
            "status_name": format!("{:?}", exchange.response.status()),
            "transaction_id": exchange.response.transaction_id(),
            "data_size": exchange.response.data_size(),
            "args_hex": hex(exchange.response.args()),
            "request_hex": hex(exchange.request.as_bytes()),
            "response_hex": hex(exchange.response.as_bytes()),
            "checksum_valid": true,
        }))
    }

    /// Durably records the exact mutating operation before any USB OUT transfer.
    fn write_intent(&mut self, operation: &str, command: u16, args: &[u8]) -> Result<()> {
        self.write(json!({
            "kind": "usb_write_intent",
            "access": "experimental_write",
            "operation": operation,
            "command": format!("0x{command:04x}"),
            "args_hex": hex(args),
            "target": {
                "model": MODEL_NUMBER,
                "platform": PLATFORM_ID,
                "operator_attestation": WRITE_TARGET_CONFIRMATION,
            },
            "warning": "intent was synced before USB OUT; if no parsed response follows, the hardware outcome is unknown",
        }))
    }

    fn usb_open(
        &mut self,
        summary: &UsbDeviceSummary,
        host_identity: Option<&rzctl::host::HostIdentity>,
    ) -> Result<()> {
        self.write(json!({
            "kind": "transport_open",
            "transport": "usb",
            "vendor_id": summary.vendor_id,
            "product_id": summary.product_id,
            "bus_id": summary.bus_id,
            "device_address": summary.device_address,
            "product": summary.product,
            "manufacturer": summary.manufacturer,
            "control_interface": summary.control_interface,
            "compatible": summary.compatible,
            "host_identity": host_identity,
            "serial_number_omitted": true,
        }))
    }

    fn error(&mut self, scope: &str, operation: &str, error: &anyhow::Error) -> Result<()> {
        self.write(json!({
            "kind": "error",
            "scope": scope,
            "operation": operation,
            "error": format!("{error:#}"),
        }))
    }
}

#[cfg(unix)]
fn sync_new_file_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .with_context(|| format!("failed to open audit-log directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("failed to sync audit-log directory {}", parent.display()))
}

#[cfg(not(unix))]
fn sync_new_file_parent(_path: &Path) -> Result<()> {
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    preflight(&cli)?;

    let log_path = cli.log.clone().or_else(|| default_log_path(&cli.command));
    let mut audit = log_path
        .as_deref()
        .map(|path| AuditLog::open(path, &cli.command))
        .transpose()?;

    let result = dispatch(&cli, audit.as_mut());
    if let Err(error) = result {
        if let Some(log) = audit.as_mut() {
            let _ = log.error("command", "dispatch", &error);
            if cli.format == OutputFormat::Human {
                eprintln!("Audit log: {}", log.path.display());
            }
        }
        return Err(error);
    }

    if cli.format == OutputFormat::Human
        && let Some(log) = audit
    {
        println!("Audit log: {}", log.path.display());
    }
    Ok(())
}

fn preflight(cli: &Cli) -> Result<()> {
    if cli.usb_delay_ms >= cli.timeout_ms {
        bail!("--usb-delay-ms must be smaller than --timeout-ms");
    }
    match &cli.command {
        Command::Fan {
            operation: FanCommand::Set { zone, value },
        } => {
            validate_write_authorization(cli)?;
            validate_fan_value(*zone, *value)?;
            require_supported_host()
                .context("refusing fan write before USB open on an unsupported host")?;
        }
        Command::Profile {
            operation: ProfileCommand::Set { value },
        } => {
            validate_write_authorization(cli)?;
            validate_profile(*value)?;
            require_supported_host()
                .context("refusing profile write before USB open on an unsupported host")?;
        }
        Command::UsbGet { command, args } => {
            rzctl::usb::validate_get_request(*command, args)?;
        }
        Command::Mailbox {
            operation:
                MailboxCommand::Export {
                    bank,
                    offset,
                    length,
                },
            ..
        } => {
            require_mailbox_authorization(cli)?;
            if *bank >= 8 {
                bail!("export bank must be in 0..=7");
            }
            if !(1..=32).contains(length) {
                bail!("export read length must be in 1..=32");
            }
            if u16::from(*offset) + u16::from(*length) > 256 {
                bail!("export offset plus length must not wrap past 0xff");
            }
        }
        Command::Mailbox { .. } => require_mailbox_authorization(cli)?,
        Command::Probe {
            transport: ProbeTransport::Mailbox | ProbeTransport::All,
            ..
        } => require_mailbox_authorization(cli)?,
        _ => {}
    }
    Ok(())
}

fn validate_write_authorization(cli: &Cli) -> Result<()> {
    if !cli.enable_experimental_writes {
        bail!("USB writes require --enable-experimental-writes");
    }
    match cli.confirm_target.as_deref() {
        Some(value) if value == WRITE_TARGET_CONFIRMATION => Ok(()),
        Some(value) => {
            bail!("--confirm-target must exactly equal {WRITE_TARGET_CONFIRMATION}; got {value:?}")
        }
        None => bail!(
            "USB writes require --confirm-target {WRITE_TARGET_CONFIRMATION}; this is an operator attestation, not live EC-version detection"
        ),
    }
}

fn require_mailbox_authorization(cli: &Cli) -> Result<()> {
    if !cli.enable_privileged_mailbox {
        bail!(
            "mailbox reads require --enable-privileged-mailbox because even reads perform raw I/O-port writes"
        );
    }
    require_supported_host()
        .context("refusing raw mailbox I/O on an unsupported host before opening the backend")?;
    Ok(())
}

fn default_log_path(command: &Command) -> Option<PathBuf> {
    let unique_suffix = format!("{}-{}", timestamp_unix_ms(), process::id());
    match command {
        Command::Probe { .. } => Some(format!("probe-results-{unique_suffix}.jsonl").into()),
        Command::Fan {
            operation: FanCommand::Set { .. },
        }
        | Command::Profile {
            operation: ProfileCommand::Set { .. },
        } => Some(format!("rzctl-write-audit-{unique_suffix}.jsonl").into()),
        _ => None,
    }
}

fn dispatch(cli: &Cli, audit: Option<&mut AuditLog>) -> Result<()> {
    match &cli.command {
        Command::Firmware => show_firmware(cli.format),
        Command::List => list_devices(cli.format),
        Command::Status => show_status(cli, audit),
        Command::Probe { transport, mailbox } => run_probe(cli, *transport, mailbox, audit),
        Command::Fan { operation } => run_fan(cli, operation, audit),
        Command::Profile { operation } => run_profile(cli, operation, audit),
        Command::UsbGet { command, args } => run_usb_get(cli, *command, args, audit),
        Command::Mailbox { options, operation } => run_mailbox(cli, options, operation, audit),
    }
}

fn show_firmware(format: OutputFormat) -> Result<()> {
    let support = FirmwareSupport::default();
    match format {
        OutputFormat::Json => emit_json(&support),
        OutputFormat::Human => {
            println!(
                "Model:             {} ({})",
                support.model_family, support.model_number
            );
            println!("Platform:          {}", support.platform_id);
            println!("Expected SSID:     {}", support.expected_ssid);
            println!("Analyzed EC:       {}", support.latest_analyzed_ec);
            println!("Write attestation:  {}", support.write_target_confirmation);
            println!("EC identity:       {}", support.embedded_ec_identity);
            println!("EC image SHA-256:  {}", support.ec_image_sha256);
            println!("Updater SHA-256:   {}", support.updater_sha256);
            println!(
                "USB:               {} interface {}",
                support.usb_id, support.usb_interface
            );
            println!("WinUSB GUID:       {}", support.device_interface_guid);
            println!(
                "01.04 policy bytes: {} (units unknown; not exposed as controls)",
                hex(&support.ec_0104_fan_policy_levels)
            );
            println!("Write status:      firmware-confirmed, not hardware-validated");
            Ok(())
        }
    }
}

fn list_devices(format: OutputFormat) -> Result<()> {
    let devices = rzctl::usb::list_devices()?;
    match format {
        OutputFormat::Json => emit_json(&devices),
        OutputFormat::Human => {
            if devices.is_empty() {
                println!("No 1532:f003 USB device found.");
            }
            for device in devices {
                println!(
                    "bus={} address={} compatible={} product={:?} serial={:?} interface={:?}",
                    device.bus_id,
                    device.device_address,
                    device.compatible,
                    device.product,
                    device.serial_number,
                    device.control_interface
                );
            }
            Ok(())
        }
    }
}

fn show_status(cli: &Cli, mut audit: Option<&mut AuditLog>) -> Result<()> {
    let connection = open_usb(cli)?;
    record_usb_open(&mut audit, &connection, false)?;
    let device = connection.summary().clone();
    let mut controller = EcController::new(connection);

    let capabilities = controller.capabilities()?;
    record_result(&mut audit, "capabilities", &capabilities)?;
    let profile = controller.profile()?;
    record_result(&mut audit, "profile", &profile)?;
    let limits = controller.limits()?;
    record_result(&mut audit, "limits", &limits)?;
    let telemetry = controller.telemetry()?;
    record_result(&mut audit, "telemetry", &telemetry)?;

    let mut fans = Vec::new();
    for zone in FanZone::ALL {
        fans.push(read_fan_snapshot(&mut controller, zone, &mut audit)?);
    }

    let snapshot = StatusSnapshot {
        device,
        capabilities: capabilities.value,
        profile: profile.value,
        limits: limits.value,
        fans,
        telemetry: telemetry.value,
        warning: "fan/profile names and physical units remain unvalidated on target hardware",
    };
    match cli.format {
        OutputFormat::Json => emit_json(&snapshot),
        OutputFormat::Human => print_status(&snapshot),
    }
}

fn print_status(snapshot: &StatusSnapshot) -> Result<()> {
    println!(
        "Device: 1532:f003 bus={} address={} product={:?}",
        snapshot.device.bus_id, snapshot.device.device_address, snapshot.device.product
    );
    println!(
        "Profile: {} (raw; name unvalidated)",
        snapshot.profile.value
    );
    println!(
        "Limits: zone1={} zone2={} (raw firmware constants)",
        snapshot.limits.zone_1, snapshot.limits.zone_2
    );
    for fan in &snapshot.fans {
        println!(
            "Fan zone {}: value={} state=0x{:02x} (raw; units unvalidated)",
            fan.zone.id(),
            fan.value,
            fan.state
        );
    }
    println!("Capabilities: {}", hex(&snapshot.capabilities.raw));
    println!("Telemetry:    {}", hex(&snapshot.telemetry.raw));
    println!("Warning: {}", snapshot.warning);
    Ok(())
}

fn run_fan(cli: &Cli, operation: &FanCommand, mut audit: Option<&mut AuditLog>) -> Result<()> {
    let connection = open_usb(cli)?;
    record_usb_open(
        &mut audit,
        &connection,
        matches!(operation, FanCommand::Set { .. }),
    )?;
    let mut controller = EcController::new(connection);
    match operation {
        FanCommand::Get { zone } => {
            let snapshot = read_fan_snapshot(&mut controller, *zone, &mut audit)?;
            match cli.format {
                OutputFormat::Json => emit_json(&snapshot),
                OutputFormat::Human => {
                    println!(
                        "Fan zone {}: value={} state=0x{:02x} (raw; units unvalidated)",
                        zone.id(),
                        snapshot.value,
                        snapshot.state
                    );
                    Ok(())
                }
            }
        }
        FanCommand::Set { zone, value } => {
            let target_confirmation = cli
                .confirm_target
                .as_deref()
                .context("internal safety error: write target attestation is unavailable")?;
            let access = controller
                .prepare_experimental_writes(target_confirmation, |limits| {
                    record_result(&mut audit, "preflight_limits", limits)
                })
                .context("reusable library write gate rejected the fan operation")?;
            let before = read_fan_snapshot(&mut controller, *zone, &mut audit)?;
            let value_bytes = value.to_be_bytes();
            let write_args = [zone.id(), value_bytes[0], value_bytes[1]];
            audit
                .as_deref_mut()
                .context("internal safety error: experimental write audit log is unavailable")?
                .write_intent("set_fan_value", CMD_SET_FAN_VALUE, &write_args)
                .context("refusing fan write because its durable intent record failed")?;
            let write = controller.submit_fan_value(*zone, *value, access).context(
                "fan write did not complete; its outcome may be ambiguous, so do not blindly retry",
            )?;
            record_write_result(&mut audit, "set_fan_value", &write).context(
                "a terminal fan-write response arrived but audit logging failed; do not retry the write",
            )?;
            write
                .exchange
                .response
                .require_success()
                .context("EC rejected the fan write; the raw rejection response was audited")?;
            let after = read_fan_snapshot(&mut controller, *zone, &mut audit).context(
                "the EC accepted the fan write but the post-write read failed; do not retry the write",
            )?;
            let output = FanWriteOutput {
                zone: *zone,
                requested_value: *value,
                before,
                after,
                warning: "0x0d81 reads a different RAM field than 0x0d01 writes; after.value is not target read-back",
            };
            match cli.format {
                OutputFormat::Json => emit_json(&output),
                OutputFormat::Human => {
                    println!(
                        "Experimental fan write accepted by EC: zone={} requested={}",
                        zone.id(),
                        value
                    );
                    println!(
                        "Observed raw value/state: before={}/0x{:02x}, after={}/0x{:02x}",
                        output.before.value,
                        output.before.state,
                        output.after.value,
                        output.after.state
                    );
                    println!("Warning: {}", output.warning);
                    Ok(())
                }
            }
        }
    }
}

fn run_profile(
    cli: &Cli,
    operation: &ProfileCommand,
    mut audit: Option<&mut AuditLog>,
) -> Result<()> {
    let connection = open_usb(cli)?;
    record_usb_open(
        &mut audit,
        &connection,
        matches!(operation, ProfileCommand::Set { .. }),
    )?;
    let mut controller = EcController::new(connection);
    match operation {
        ProfileCommand::Get => {
            let profile = controller.profile()?;
            record_result(&mut audit, "profile", &profile)?;
            match cli.format {
                OutputFormat::Json => emit_json(&profile.value),
                OutputFormat::Human => {
                    println!("Profile: {} (raw; name unvalidated)", profile.value.value);
                    Ok(())
                }
            }
        }
        ProfileCommand::Set { value } => {
            let target_confirmation = cli
                .confirm_target
                .as_deref()
                .context("internal safety error: write target attestation is unavailable")?;
            let access = controller
                .prepare_experimental_writes(target_confirmation, |limits| {
                    record_result(&mut audit, "preflight_limits", limits)
                })
                .context("reusable library write gate rejected the profile operation")?;
            let before = controller.profile()?;
            record_result(&mut audit, "profile_before", &before)?;
            audit
                .as_deref_mut()
                .context("internal safety error: experimental write audit log is unavailable")?
                .write_intent("set_profile", CMD_SET_PROFILE, &[*value])
                .context("refusing profile write because its durable intent record failed")?;
            let write = controller
                .submit_profile(*value, access)
                .context("profile write did not complete; its outcome may be ambiguous, so do not blindly retry")?;
            record_write_result(&mut audit, "set_profile", &write).context(
                "a terminal profile-write response arrived but audit logging failed; do not retry the write",
            )?;
            write
                .exchange
                .response
                .require_success()
                .context("EC rejected the profile write; the raw rejection response was audited")?;
            let after = controller.profile().context(
                "the EC accepted the profile write but read-back failed; do not retry the write",
            )?;
            record_result(&mut audit, "profile_after", &after)?;
            if after.value.value != *value {
                bail!(
                    "profile write returned success but read-back is {}, expected {}",
                    after.value.value,
                    value
                );
            }
            let output = ProfileWriteOutput {
                requested: *value,
                before: before.value.value,
                after: after.value.value,
                warning: "matching read-back proves only that the RAM byte changed, not that a complete profile was applied",
            };
            match cli.format {
                OutputFormat::Json => emit_json(&output),
                OutputFormat::Human => {
                    println!(
                        "Experimental profile write accepted: before={} requested={} after={}",
                        output.before, output.requested, output.after
                    );
                    println!("Warning: {}", output.warning);
                    Ok(())
                }
            }
        }
    }
}

fn run_usb_get(
    cli: &Cli,
    command: u16,
    args: &[u8],
    mut audit: Option<&mut AuditLog>,
) -> Result<()> {
    let connection = open_usb(cli)?;
    record_usb_open(&mut audit, &connection, false)?;
    let mut controller = EcController::new(connection);
    let result = controller.raw_get(command, args)?;
    record_result(&mut audit, "usb_get", &result)?;
    result.response_success()?;
    match cli.format {
        OutputFormat::Json => emit_json(&result.value),
        OutputFormat::Human => {
            println!(
                "USB command=0x{command:04x} status=0x{:02x} data_size={} args={}",
                result.value.status,
                result.value.firmware_data_size,
                hex(&result.value.args)
            );
            Ok(())
        }
    }
}

trait RequireRawSuccess {
    fn response_success(&self) -> Result<()>;
}

impl RequireRawSuccess for CommandResult<RawRead> {
    fn response_success(&self) -> Result<()> {
        self.exchange.response.require_success()?;
        Ok(())
    }
}

fn read_fan_snapshot<T: rzctl::usb::EcTransport>(
    controller: &mut EcController<T>,
    zone: FanZone,
    audit: &mut Option<&mut AuditLog>,
) -> Result<FanSnapshot> {
    let value = controller.fan_value(zone)?;
    record_result(audit, &format!("fan_{}_value", zone.id()), &value)?;
    let state = controller.fan_state(zone)?;
    record_result(audit, &format!("fan_{}_state", zone.id()), &state)?;
    Ok(FanSnapshot {
        zone,
        value: value.value.value,
        state: state.value.state,
    })
}

fn record_result<T>(
    audit: &mut Option<&mut AuditLog>,
    operation: &str,
    result: &CommandResult<T>,
) -> Result<()> {
    if let Some(log) = audit.as_deref_mut() {
        log.exchange("read", operation, &result.exchange)?;
    }
    Ok(())
}

fn record_write_result<T>(
    audit: &mut Option<&mut AuditLog>,
    operation: &str,
    result: &CommandResult<T>,
) -> Result<()> {
    if let Some(log) = audit.as_deref_mut() {
        log.exchange("experimental_write", operation, &result.exchange)?;
    }
    Ok(())
}

fn record_usb_open(
    audit: &mut Option<&mut AuditLog>,
    connection: &UsbConnection,
    require_write_context: bool,
) -> Result<()> {
    if require_write_context {
        let host_identity = require_supported_host()
            .context("supported host identity changed between preflight and USB open")?;
        audit
            .as_deref_mut()
            .context("internal safety error: experimental write audit log is unavailable")?
            .usb_open(connection.summary(), Some(&host_identity))?;
    } else if let Some(log) = audit.as_deref_mut() {
        log.usb_open(connection.summary(), None)?;
    }
    Ok(())
}

fn open_usb(cli: &Cli) -> Result<UsbConnection> {
    UsbConnection::open_selected(
        UsbSelector {
            serial_number: cli.serial.as_deref(),
            bus_id: cli.bus_id.as_deref(),
            device_address: cli.device_address,
        },
        Duration::from_millis(cli.timeout_ms),
        Duration::from_millis(cli.usb_delay_ms),
    )
}

fn run_probe(
    cli: &Cli,
    transport: ProbeTransport,
    mailbox_options: &MailboxOptions,
    mut audit: Option<&mut AuditLog>,
) -> Result<()> {
    let mut items = Vec::new();
    if matches!(transport, ProbeTransport::Usb | ProbeTransport::All) {
        let mut usb_items = probe_usb(cli, &mut audit)
            .context("USB probe aborted at the first invalid or unsuccessful response")?;
        items.append(&mut usb_items);
    }
    if matches!(transport, ProbeTransport::Mailbox | ProbeTransport::All) {
        let mut mailbox_items = with_mailbox(mailbox_options, |mailbox| {
            probe_mailbox(mailbox, Duration::from_millis(cli.timeout_ms), &mut audit)
        })
        .context("mailbox probe aborted at the first failed read")?;
        items.append(&mut mailbox_items);
    }

    let successes = items.iter().filter(|item| item.success).count();
    match cli.format {
        OutputFormat::Json => emit_json(&items)?,
        OutputFormat::Human => {
            for item in &items {
                if item.success {
                    println!("OK   {:<8} {}", item.transport, item.operation);
                } else {
                    println!(
                        "FAIL {:<8} {}: {}",
                        item.transport,
                        item.operation,
                        item.error.as_deref().unwrap_or("unknown error")
                    );
                }
            }
            println!("Completed {successes}/{} probe reads.", items.len());
        }
    }
    if successes == 0 {
        bail!("no probe reads completed successfully");
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct UsbProbe {
    name: &'static str,
    command: u16,
    args: &'static [u8],
    capture_len: usize,
}

const USB_PROBES: &[UsbProbe] = &[
    UsbProbe {
        name: "capabilities",
        command: 0x0d80,
        args: &[],
        capture_len: 3,
    },
    UsbProbe {
        name: "fan_1_value",
        command: 0x0d81,
        args: &[1],
        capture_len: 3,
    },
    UsbProbe {
        name: "fan_2_value",
        command: 0x0d81,
        args: &[2],
        capture_len: 3,
    },
    UsbProbe {
        name: "profile",
        command: 0x0d82,
        args: &[],
        capture_len: 1,
    },
    UsbProbe {
        name: "limits",
        command: 0x0d83,
        args: &[],
        capture_len: 4,
    },
    UsbProbe {
        name: "fan_1_state",
        command: 0x0d84,
        args: &[1],
        capture_len: 2,
    },
    UsbProbe {
        name: "fan_2_state",
        command: 0x0d84,
        args: &[2],
        capture_len: 2,
    },
    UsbProbe {
        name: "reserved_0d85",
        command: 0x0d85,
        args: &[],
        capture_len: 0,
    },
    UsbProbe {
        name: "telemetry",
        command: 0x009f,
        args: &[],
        capture_len: 9,
    },
    UsbProbe {
        name: "status_0081",
        command: 0x0081,
        args: &[],
        capture_len: 2,
    },
    UsbProbe {
        name: "config_blob",
        command: 0x0082,
        args: &[],
        capture_len: 22,
    },
    UsbProbe {
        name: "status_0083",
        command: 0x0083,
        args: &[],
        capture_len: 2,
    },
    UsbProbe {
        name: "status_0084",
        command: 0x0084,
        args: &[],
        capture_len: 1,
    },
    UsbProbe {
        name: "status_0086",
        command: 0x0086,
        args: &[],
        capture_len: 3,
    },
    UsbProbe {
        name: "status_0087",
        command: 0x0087,
        args: &[],
        capture_len: 4,
    },
];

fn probe_usb(cli: &Cli, audit: &mut Option<&mut AuditLog>) -> Result<Vec<ProbeItem>> {
    let connection = open_usb(cli)?;
    if let Some(log) = audit.as_deref_mut() {
        log.write(json!({
            "kind": "transport_open",
            "transport": "usb",
            "vendor_id": connection.summary().vendor_id,
            "product_id": connection.summary().product_id,
            "bus_id": connection.summary().bus_id,
            "device_address": connection.summary().device_address,
            "product": connection.summary().product,
            "manufacturer": connection.summary().manufacturer,
            "control_interface": connection.summary().control_interface,
            "compatible": connection.summary().compatible,
        }))?;
    }
    let mut controller = EcController::new(connection);
    let mut items = Vec::new();
    for probe in USB_PROBES {
        let result = controller
            .raw_get(probe.command, probe.args)
            .with_context(|| {
                format!("probe {} transport/response validation failed", probe.name)
            })?;
        record_result(audit, probe.name, &result)?;
        result
            .exchange
            .response
            .require_success()
            .with_context(|| format!("probe {} returned a non-success EC status", probe.name))?;
        items.push(ProbeItem {
            transport: "usb",
            operation: probe.name.to_owned(),
            success: true,
            value: Some(json!({
                "command": format!("0x{:04x}", probe.command),
                "status": result.value.status,
                "data_size": result.value.firmware_data_size,
                "args_hex": hex(&result.value.args[..probe.capture_len]),
            })),
            error: None,
        });
    }
    Ok(items)
}

const SAFE_ACPI_READS: &[(&str, u8)] = &[
    ("ec_ver", 0x00),
    ("fan1_speed", 0x08),
    ("fan2_speed", 0x09),
    ("temp_cpu", 0x10),
    ("temp_dgpu", 0x11),
    ("temp_pch", 0x12),
    ("temp_ic1_local", 0x13),
    ("temp_ic1_remote", 0x14),
    ("temp_ic2_local", 0x15),
    ("temp_ic2_remote", 0x16),
    ("temp_battery", 0x17),
    ("temp_control", 0x18),
    ("temp_control_state", 0x19),
    ("fan_mode", 0x1a),
    ("cpu_p_max", 0x80),
    ("cpu_p", 0x81),
    ("adapter_id", 0xe6),
    ("adapter_in_out", 0xe7),
];

fn probe_mailbox(
    mailbox: &Mailbox,
    timeout: Duration,
    audit: &mut Option<&mut AuditLog>,
) -> Result<Vec<ProbeItem>> {
    let identity = mailbox.require_supported_identity()?;
    if let Some(log) = audit.as_deref_mut() {
        log.write(json!({
            "kind": "mailbox_identity",
            "identity": identity,
        }))?;
    }
    let mut items = vec![ProbeItem {
        transport: "mailbox",
        operation: "identity".to_owned(),
        success: true,
        value: Some(serde_json::to_value(&identity)?),
        error: None,
    }];
    for &(name, offset) in SAFE_ACPI_READS {
        let value = mailbox
            .acpi_read(offset, timeout)
            .with_context(|| format!("mailbox probe read {name} failed"))?;
        if let Some(log) = audit.as_deref_mut() {
            log.write(json!({
                "kind": "mailbox_read",
                "method": "acpi",
                "operation": name,
                "offset": offset,
                "value": value,
            }))?;
        }
        items.push(ProbeItem {
            transport: "mailbox",
            operation: name.to_owned(),
            success: true,
            value: Some(json!({"offset": offset, "value": value})),
            error: None,
        });
    }
    Ok(items)
}

fn run_mailbox(
    cli: &Cli,
    options: &MailboxOptions,
    operation: &MailboxCommand,
    mut audit: Option<&mut AuditLog>,
) -> Result<()> {
    let value = with_mailbox(options, |mailbox| {
        execute_mailbox(
            mailbox,
            operation,
            Duration::from_millis(cli.timeout_ms),
            &mut audit,
        )
    })?;
    match cli.format {
        OutputFormat::Json => emit_json(&value),
        OutputFormat::Human => {
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
    }
}

fn execute_mailbox(
    mailbox: &Mailbox,
    operation: &MailboxCommand,
    timeout: Duration,
    audit: &mut Option<&mut AuditLog>,
) -> Result<Value> {
    let value = match operation {
        MailboxCommand::Identity => json!({"identity": mailbox.identity()?}),
        MailboxCommand::Direct { offset } => {
            json!({"method": "direct", "offset": offset, "value": mailbox.direct_read(*offset)?})
        }
        MailboxCommand::Acpi { offset } => {
            json!({"method": "acpi", "offset": offset, "value": mailbox.acpi_read(*offset, timeout)?})
        }
        MailboxCommand::Sram { bank, offset } => {
            json!({
                "method": "sram", "bank": bank, "offset": offset,
                "value": mailbox.sram_read(*bank, *offset, timeout)?
            })
        }
        MailboxCommand::Export {
            bank,
            offset,
            length,
        } => {
            let data = mailbox.export_read(*bank, *offset, *length, timeout)?;
            json!({
                "method": "export", "bank": bank, "offset": offset,
                "length": length, "data_hex": hex(&data)
            })
        }
    };
    if let Some(log) = audit.as_deref_mut() {
        log.write(json!({"kind": "mailbox_operation", "result": value.clone()}))?;
    }
    Ok(value)
}

#[cfg(windows)]
fn with_mailbox<R>(
    options: &MailboxOptions,
    operation: impl FnOnce(&Mailbox) -> Result<R>,
) -> Result<R> {
    let dll = options
        .io_dll
        .as_deref()
        .context("Windows mailbox access requires --io-dll with an absolute path")?;
    if !dll.is_absolute() {
        bail!("--io-dll must be an absolute path; DLL search fallback is intentionally disabled");
    }
    if !dll.is_file() {
        bail!("InpOut DLL does not exist: {}", dll.display());
    }
    let mailbox =
        Mailbox::open_inpout(dll, PrivilegedMailboxReadAccess::acknowledge_raw_port_io())?;
    operation(&mailbox)
}

#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
fn with_mailbox<R>(
    options: &MailboxOptions,
    operation: impl FnOnce(&Mailbox) -> Result<R>,
) -> Result<R> {
    if options.io_dll.is_some() {
        bail!("--io-dll is supported only on Windows");
    }
    if options.dev_port != Path::new("/dev/port") {
        bail!("Linux mailbox path is deliberately restricted to /dev/port");
    }
    let mailbox = Mailbox::open_dev_port(
        &options.dev_port,
        PrivilegedMailboxReadAccess::acknowledge_raw_port_io(),
    )?;
    operation(&mailbox)
}

#[cfg(not(any(
    windows,
    all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64"))
)))]
fn with_mailbox<R>(
    _options: &MailboxOptions,
    _operation: impl FnOnce(&Mailbox) -> Result<R>,
) -> Result<R> {
    bail!("mailbox access is supported only on Windows and Linux x86/x86_64")
}

fn emit_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn parse_zone(value: &str) -> std::result::Result<FanZone, String> {
    parse_u8(value).and_then(|zone| FanZone::try_from(zone).map_err(|error| error.to_string()))
}

fn parse_u8(value: &str) -> std::result::Result<u8, String> {
    parse_integer(value).and_then(|parsed| {
        u8::try_from(parsed).map_err(|_| format!("{value} is outside the byte range"))
    })
}

fn parse_u16(value: &str) -> std::result::Result<u16, String> {
    parse_integer(value).and_then(|parsed| {
        u16::try_from(parsed).map_err(|_| format!("{value} is outside the u16 range"))
    })
}

fn parse_timeout_ms(value: &str) -> std::result::Result<u64, String> {
    let parsed = parse_integer(value)?;
    if (1..=60_000).contains(&parsed) {
        Ok(parsed)
    } else {
        Err("timeout must be in 1..=60000 milliseconds".to_owned())
    }
}

fn parse_delay_ms(value: &str) -> std::result::Result<u64, String> {
    let parsed = parse_integer(value)?;
    if parsed <= 60_000 {
        Ok(parsed)
    } else {
        Err("USB delay must be in 0..=60000 milliseconds".to_owned())
    }
}

fn parse_integer(value: &str) -> std::result::Result<u64, String> {
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    };
    parsed.map_err(|error| format!("invalid integer {value:?}: {error}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn timestamp_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_decimal_and_hex_values_and_typed_zones() {
        assert_eq!(parse_u8("31").unwrap(), 31);
        assert_eq!(parse_u8("0x1f").unwrap(), 31);
        assert_eq!(parse_u16("0x0d82").unwrap(), 0x0d82);
        assert_eq!(parse_zone("1").unwrap(), FanZone::One);
        assert!(parse_zone("3").is_err());
        assert!(parse_u8("0x100").is_err());
    }

    #[test]
    fn write_authorization_requires_flag_and_exact_target_attestation() {
        let cli = Cli::try_parse_from(["rzctl", "fan", "set", "1", "1500"]).unwrap();
        assert!(validate_write_authorization(&cli).is_err());

        let cli = Cli::try_parse_from([
            "rzctl",
            "--enable-experimental-writes",
            "fan",
            "set",
            "1",
            "1500",
        ])
        .unwrap();
        assert!(validate_write_authorization(&cli).is_err());

        let cli = Cli::try_parse_from([
            "rzctl",
            "--enable-experimental-writes",
            "--confirm-target",
            "RZ09-0581x/SO6120/01.03",
            "fan",
            "set",
            "1",
            "1500",
        ])
        .unwrap();
        assert!(validate_write_authorization(&cli).is_err());

        let cli = Cli::try_parse_from([
            "rzctl",
            "--enable-experimental-writes",
            "--confirm-target",
            WRITE_TARGET_CONFIRMATION,
            "fan",
            "set",
            "1",
            "1500",
        ])
        .unwrap();
        assert!(validate_write_authorization(&cli).is_ok());
    }

    #[test]
    fn invalid_write_values_fail_during_argument_or_preflight_parsing() {
        assert!(
            Cli::try_parse_from([
                "rzctl",
                "--enable-experimental-writes",
                "--confirm-target",
                WRITE_TARGET_CONFIRMATION,
                "fan",
                "set",
                "3",
                "2000",
            ])
            .is_err()
        );
        let cli = Cli::try_parse_from([
            "rzctl",
            "--enable-experimental-writes",
            "--confirm-target",
            WRITE_TARGET_CONFIRMATION,
            "profile",
            "set",
            "1",
        ])
        .unwrap();
        assert!(preflight(&cli).is_err());
    }

    #[test]
    fn unsafe_raw_get_shape_fails_before_device_open() {
        let cli = Cli::try_parse_from(["rzctl", "usb-get", "0x0d81", "3"]).unwrap();
        assert!(preflight(&cli).is_err());

        let cli = Cli::try_parse_from(["rzctl", "usb-get", "0x0d81", "2"]).unwrap();
        assert!(preflight(&cli).is_ok());
    }
}
