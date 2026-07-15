use std::{
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use nusb::{
    Interface, MaybeFuture,
    transfer::{ControlIn, ControlOut, ControlType, Recipient},
};
use serde::Serialize;

use crate::{
    hardware_lock::{HardwareProcessLock, acquire_hardware_process_lock},
    host::require_supported_host,
    model::{
        CMD_GET_CAPABILITIES, CMD_GET_FAN_STATE, CMD_GET_FAN_VALUE, CMD_GET_LIMITS,
        CMD_GET_PROFILE, CMD_GET_TELEMETRY, CMD_SET_FAN_VALUE, CMD_SET_PROFILE, FanZone,
        USB_INTERFACE_NUMBER, USB_PRODUCT_ID, USB_VENDOR_ID, validate_fan_value,
    },
    report::{REPORT_LEN, Report},
};

const EXPECTED_INTERFACE_CLASS: u8 = 0xff;
const EXPECTED_INTERFACE_SUBCLASS: u8 = 0xff;
const EXPECTED_INTERFACE_PROTOCOL: u8 = 0x00;
const MAX_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize)]
pub struct UsbInterfaceSummary {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsbDeviceSummary {
    pub bus_id: String,
    pub device_address: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub product: Option<String>,
    pub manufacturer: Option<String>,
    pub serial_number: Option<String>,
    pub control_interface: Option<UsbInterfaceSummary>,
    pub compatible: bool,
}

#[derive(Debug)]
pub struct UsbExchange {
    pub request: Report,
    pub response: Report,
}

pub trait EcTransport {
    fn get(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange>;
}

pub(crate) trait EcWriteTransport: EcTransport {
    fn set(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UsbSelector<'a> {
    pub serial_number: Option<&'a str>,
    pub bus_id: Option<&'a str>,
    pub device_address: Option<u8>,
}

pub struct UsbConnection {
    interface: Interface,
    transaction_id: u8,
    transfer_timeout: Duration,
    response_delay: Duration,
    summary: UsbDeviceSummary,
    _process_lock: HardwareProcessLock,
    connection_id: u64,
}

impl UsbConnection {
    pub fn open(
        serial_number: Option<&str>,
        transfer_timeout: Duration,
        response_delay: Duration,
    ) -> Result<Self> {
        Self::open_selected(
            UsbSelector {
                serial_number,
                ..UsbSelector::default()
            },
            transfer_timeout,
            response_delay,
        )
    }

    pub fn open_selected(
        selector: UsbSelector<'_>,
        transfer_timeout: Duration,
        response_delay: Duration,
    ) -> Result<Self> {
        if transfer_timeout < Duration::from_millis(1) || transfer_timeout > MAX_COMMAND_TIMEOUT {
            bail!("USB command timeout must be in 1ms..=60s");
        }
        if response_delay >= transfer_timeout {
            bail!("USB response delay must be smaller than the command timeout");
        }
        require_supported_host()
            .context("refusing EC USB I/O on a host other than Razer RZ09-0581x")?;
        let devices = nusb::list_devices()
            .wait()
            .context("failed to enumerate USB devices")?;
        let mut matches = devices
            .filter(|device| {
                device.vendor_id() == USB_VENDOR_ID
                    && device.product_id() == USB_PRODUCT_ID
                    && selector
                        .serial_number
                        .is_none_or(|serial| device.serial_number() == Some(serial))
                    && selector.bus_id.is_none_or(|bus| device.bus_id() == bus)
                    && selector
                        .device_address
                        .is_none_or(|address| device.device_address() == address)
            })
            .collect::<Vec<_>>();

        if matches.is_empty() {
            bail!(
                "USB device {:04x}:{:04x}{} was not found",
                USB_VENDOR_ID,
                USB_PRODUCT_ID,
                selector
                    .serial_number
                    .map(|serial| format!(" with serial {serial}"))
                    .unwrap_or_default()
            );
        }
        if matches.len() > 1 {
            bail!(
                "found {} matching EC USB devices; select one with --bus-id/--device-address (or --serial when available)",
                matches.len()
            );
        }

        let info = matches.pop().expect("non-empty matches checked above");
        let summary = summarize(&info);
        if !summary.compatible {
            bail!(
                "{:04x}:{:04x} does not expose expected interface 2 as ff/ff/00; refusing I/O",
                USB_VENDOR_ID,
                USB_PRODUCT_ID
            );
        }

        let process_lock = acquire_hardware_process_lock()?;

        let device = info.open().wait().context("failed to open EC USB device")?;
        let interface = device
            .claim_interface(USB_INTERFACE_NUMBER)
            .wait()
            .context(
                "failed to claim USB interface 2; it must use WinUSB on Windows and be accessible through usbfs on Linux",
            )?;

        Ok(Self {
            interface,
            transaction_id: initial_transaction_id(),
            transfer_timeout,
            response_delay,
            summary,
            _process_lock: process_lock,
            connection_id: NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    pub const fn summary(&self) -> &UsbDeviceSummary {
        &self.summary
    }

    pub(crate) const fn connection_id(&self) -> u64 {
        self.connection_id
    }

    fn exchange(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange> {
        let command_deadline = Instant::now()
            .checked_add(self.transfer_timeout)
            .context("USB command timeout is too large")?;
        let transaction_id = self.transaction_id;
        self.transaction_id = self.transaction_id.wrapping_add(1).max(1);
        let request = Report::request(transaction_id, command, args).map_err(anyhow::Error::msg)?;
        let request_hex = hex(request.as_bytes());
        let set_timeout = remaining(command_deadline, command, "SET_REPORT")
            .with_context(|| format!("request was not sent; request={request_hex}"))?;

        self.interface
            .control_out(
                ControlOut {
                    control_type: ControlType::Class,
                    recipient: Recipient::Interface,
                    request: 0x09,
                    value: 0x0300,
                    index: u16::from(USB_INTERFACE_NUMBER),
                    data: request.as_bytes(),
                },
                set_timeout,
            )
            .wait()
            .with_context(|| {
                format!(
                    "SET_REPORT failed for command 0x{command:04x}; outcome may be ambiguous; request={request_hex}"
                )
            })?;

        sleep_within_deadline(self.response_delay, command_deadline, command)
            .with_context(|| format!("timed out after SET_REPORT; request={request_hex}"))?;
        loop {
            let poll_timeout = remaining(command_deadline, command, "GET_REPORT")
                .with_context(|| format!("timed out after SET_REPORT; request={request_hex}"))?;
            let bytes = self
                .interface
                .control_in(
                    ControlIn {
                        control_type: ControlType::Class,
                        recipient: Recipient::Interface,
                        request: 0x01,
                        value: 0x0300,
                        index: u16::from(USB_INTERFACE_NUMBER),
                        length: REPORT_LEN as u16,
                    },
                    poll_timeout,
                )
                .wait()
                .with_context(|| {
                    format!("GET_REPORT failed for command 0x{command:04x}; request={request_hex}")
                })?;

            let response = Report::response(&bytes, transaction_id, command).map_err(|error| {
                anyhow!(
                    "invalid response for command 0x{command:04x}: {error}; request={request_hex}; response={}",
                    hex(&bytes)
                )
            })?;

            if response.status().is_terminal() {
                return Ok(UsbExchange { request, response });
            }
            if Instant::now() >= command_deadline {
                bail!(
                    "timed out waiting for command 0x{command:04x}; last status was {:?}; request={request_hex}; last_response={}",
                    response.status(),
                    hex(response.as_bytes())
                );
            }
            sleep_within_deadline(
                self.response_delay.max(Duration::from_millis(1)),
                command_deadline,
                command,
            )
            .with_context(|| {
                format!(
                    "timed out polling command 0x{command:04x}; request={request_hex}; last_response={}",
                    hex(response.as_bytes())
                )
            })?;
        }
    }
}

fn remaining(deadline: Instant, command: u16, phase: &str) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| anyhow!("timed out before {phase} completed for command 0x{command:04x}"))
}

fn sleep_within_deadline(delay: Duration, deadline: Instant, command: u16) -> Result<()> {
    let remaining = remaining(deadline, command, "response poll")?;
    if delay >= remaining {
        thread::sleep(remaining);
        bail!("timed out waiting for command 0x{command:04x}");
    }
    thread::sleep(delay);
    Ok(())
}

fn initial_transaction_id() -> u8 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    ((nanos ^ std::process::id()) as u8).max(1)
}

impl EcTransport for UsbConnection {
    fn get(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange> {
        validate_get_request(command, args)?;
        self.exchange(command, args)
    }
}

impl EcWriteTransport for UsbConnection {
    fn set(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange> {
        validate_set_request(command, args)?;
        self.exchange(command, args)
    }
}

pub fn list_devices() -> Result<Vec<UsbDeviceSummary>> {
    Ok(nusb::list_devices()
        .wait()
        .context("failed to enumerate USB devices")?
        .filter(|device| {
            device.vendor_id() == USB_VENDOR_ID && device.product_id() == USB_PRODUCT_ID
        })
        .map(|device| summarize(&device))
        .collect())
}

pub fn is_safe_get_command(command: u16) -> bool {
    matches!(
        command,
        0x0081
            | 0x0082
            | 0x0083
            | 0x0084
            | 0x0086
            | 0x0087
            | CMD_GET_TELEMETRY
            | CMD_GET_CAPABILITIES
            | CMD_GET_FAN_VALUE
            | CMD_GET_PROFILE
            | CMD_GET_LIMITS
            | CMD_GET_FAN_STATE
            | 0x0d85
    )
}

fn validate_set_request(command: u16, args: &[u8]) -> Result<()> {
    match command {
        CMD_SET_FAN_VALUE if args.len() == 3 => {
            let zone = FanZone::try_from(args[0])?;
            validate_fan_value(zone, u16::from_be_bytes([args[1], args[2]]))?;
            Ok(())
        }
        CMD_SET_PROFILE if args.len() == 1 && matches!(args[0], 2 | 3 | 6) => Ok(()),
        CMD_SET_FAN_VALUE => bail!("fan set requires [zone 1|2, value_hi, value_lo]"),
        CMD_SET_PROFILE => bail!("profile set requires one naturally observed byte: 2, 3, or 6"),
        _ => bail!("command 0x{command:04x} is not in the confirmed write whitelist"),
    }
}

pub fn validate_get_request(command: u16, args: &[u8]) -> Result<()> {
    if !is_safe_get_command(command) {
        bail!("command 0x{command:04x} is not in the firmware-confirmed read whitelist");
    }
    match command {
        CMD_GET_FAN_VALUE | CMD_GET_FAN_STATE if args.len() == 1 && matches!(args[0], 1 | 2) => {
            Ok(())
        }
        CMD_GET_FAN_VALUE | CMD_GET_FAN_STATE => {
            bail!("command 0x{command:04x} requires exactly one zone byte: 1 or 2")
        }
        _ if args.is_empty() => Ok(()),
        _ => bail!("command 0x{command:04x} does not accept request arguments"),
    }
}

fn summarize(device: &nusb::DeviceInfo) -> UsbDeviceSummary {
    let control_interface = device
        .interfaces()
        .find(|interface| interface.interface_number() == USB_INTERFACE_NUMBER)
        .map(|interface| UsbInterfaceSummary {
            number: interface.interface_number(),
            class: interface.class(),
            subclass: interface.subclass(),
            protocol: interface.protocol(),
        });
    let compatible = control_interface.as_ref().is_some_and(|interface| {
        interface.class == EXPECTED_INTERFACE_CLASS
            && interface.subclass == EXPECTED_INTERFACE_SUBCLASS
            && interface.protocol == EXPECTED_INTERFACE_PROTOCOL
    });

    UsbDeviceSummary {
        bus_id: device.bus_id().to_owned(),
        device_address: device.device_address(),
        vendor_id: device.vendor_id(),
        product_id: device.product_id(),
        product: device.product_string().map(str::to_owned),
        manufacturer: device.manufacturer_string().map(str::to_owned),
        serial_number: device.serial_number().map(str::to_owned),
        control_interface,
        compatible,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_whitelist_excludes_every_set_and_dangerous_command() {
        assert!(is_safe_get_command(CMD_GET_PROFILE));
        assert!(is_safe_get_command(CMD_GET_TELEMETRY));
        assert!(!is_safe_get_command(CMD_SET_PROFILE));
        assert!(!is_safe_get_command(CMD_SET_FAN_VALUE));
        assert!(!is_safe_get_command(0x000b));
        assert!(!is_safe_get_command(0x0d87));
        assert!(validate_get_request(CMD_GET_FAN_VALUE, &[1]).is_ok());
        assert!(validate_get_request(CMD_GET_FAN_STATE, &[2]).is_ok());
        assert!(validate_get_request(CMD_GET_FAN_VALUE, &[0]).is_err());
        assert!(validate_get_request(CMD_GET_FAN_STATE, &[3]).is_err());
        assert!(validate_get_request(CMD_GET_PROFILE, &[1]).is_err());
    }

    #[test]
    fn write_whitelist_checks_payload_shape_and_zone() {
        assert!(validate_set_request(CMD_SET_FAN_VALUE, &[1, 0x05, 0xdc]).is_ok());
        assert!(validate_set_request(CMD_SET_FAN_VALUE, &[2, 0x06, 0x40]).is_ok());
        assert!(validate_set_request(CMD_SET_FAN_VALUE, &[3, 0, 1]).is_err());
        assert!(validate_set_request(CMD_SET_FAN_VALUE, &[1, 0, 0]).is_err());
        assert!(validate_set_request(CMD_SET_PROFILE, &[2]).is_ok());
        assert!(validate_set_request(CMD_SET_PROFILE, &[1]).is_err());
        assert!(validate_set_request(CMD_SET_PROFILE, &[8]).is_err());
        assert!(validate_set_request(0x0002, &[0; 22]).is_err());
    }

    #[test]
    fn connection_rejects_ambiguous_timing_before_host_or_usb_access() {
        assert!(
            UsbConnection::open_selected(UsbSelector::default(), Duration::ZERO, Duration::ZERO)
                .is_err()
        );
        assert!(
            UsbConnection::open_selected(
                UsbSelector::default(),
                Duration::from_millis(10),
                Duration::from_millis(10),
            )
            .is_err()
        );
        assert!(
            UsbConnection::open_selected(
                UsbSelector::default(),
                Duration::from_secs(61),
                Duration::ZERO,
            )
            .is_err()
        );
    }
}
