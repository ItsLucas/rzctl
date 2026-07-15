use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::{
    model::{
        CMD_GET_CAPABILITIES, CMD_GET_FAN_STATE, CMD_GET_FAN_VALUE, CMD_GET_LIMITS,
        CMD_GET_PROFILE, CMD_GET_TELEMETRY, CMD_SET_FAN_VALUE, CMD_SET_PROFILE, FanZone,
        WRITE_TARGET_CONFIRMATION, ZONE_1_FIRMWARE_LIMIT, ZONE_2_FIRMWARE_LIMIT,
        validate_fan_value, validate_profile,
    },
    usb::{EcTransport, EcWriteTransport, UsbConnection, UsbExchange},
};

#[derive(Debug)]
pub struct CommandResult<T> {
    pub value: T,
    pub exchange: UsbExchange,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Capabilities {
    pub raw: [u8; 3],
    pub firmware_data_size: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FanValue {
    pub zone: FanZone,
    /// Raw 16-bit value. It looks RPM-like but its units are not live-validated.
    pub value: u16,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FanState {
    pub zone: FanZone,
    /// Raw state byte from the zone record.
    pub state: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FanLimits {
    /// Firmware constant associated with the first zone/control channel.
    pub zone_1: u16,
    /// Firmware constant associated with the second zone/control channel.
    pub zone_2: u16,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Profile {
    /// Raw firmware profile index. Names have not been correlated with Synapse.
    pub value: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Telemetry {
    /// Undecoded nine-byte class-0 telemetry payload.
    pub raw: [u8; 9],
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RawRead {
    pub command: u16,
    pub status: u8,
    pub firmware_data_size: u8,
    pub args: Vec<u8>,
}

/// Deliberate opt-in token for the two firmware-confirmed but hardware-unvalidated writes.
///
/// The token can be obtained only from
/// [`EcController::<UsbConnection>::prepare_experimental_writes`], after exact
/// operator attestation and a live limits check. It is bound to that connection
/// and consumed by one write attempt, so it cannot authorize a retry or another
/// connection.
#[derive(Debug)]
pub struct ExperimentalWriteAccess {
    connection_id: u64,
}

pub struct EcController<T> {
    transport: T,
}

impl<T: EcTransport> EcController<T> {
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn capabilities(&mut self) -> Result<CommandResult<Capabilities>> {
        let exchange = self.read(CMD_GET_CAPABILITIES, &[])?;
        Ok(CommandResult {
            value: Capabilities {
                raw: exchange.response.args()[0..3]
                    .try_into()
                    .expect("fixed three-byte slice"),
                firmware_data_size: exchange.response.data_size(),
            },
            exchange,
        })
    }

    pub fn fan_value(&mut self, zone: FanZone) -> Result<CommandResult<FanValue>> {
        let exchange = self.read(CMD_GET_FAN_VALUE, &[zone.id()])?;
        let args = exchange.response.args();
        if args[0] != zone.id() {
            bail!(
                "fan response zone mismatch: requested {}, got {}",
                zone.id(),
                args[0]
            );
        }
        Ok(CommandResult {
            value: FanValue {
                zone,
                value: u16::from_be_bytes([args[1], args[2]]),
            },
            exchange,
        })
    }

    pub fn fan_state(&mut self, zone: FanZone) -> Result<CommandResult<FanState>> {
        let exchange = self.read(CMD_GET_FAN_STATE, &[zone.id()])?;
        let args = exchange.response.args();
        if args[0] != zone.id() {
            bail!(
                "fan state response zone mismatch: requested {}, got {}",
                zone.id(),
                args[0]
            );
        }
        Ok(CommandResult {
            value: FanState {
                zone,
                state: args[1],
            },
            exchange,
        })
    }

    pub fn limits(&mut self) -> Result<CommandResult<FanLimits>> {
        let exchange = self.read(CMD_GET_LIMITS, &[])?;
        let args = exchange.response.args();
        Ok(CommandResult {
            value: FanLimits {
                zone_1: u16::from_be_bytes([args[0], args[1]]),
                zone_2: u16::from_be_bytes([args[2], args[3]]),
            },
            exchange,
        })
    }

    pub fn profile(&mut self) -> Result<CommandResult<Profile>> {
        let exchange = self.read(CMD_GET_PROFILE, &[])?;
        Ok(CommandResult {
            value: Profile {
                value: exchange.response.args()[0],
            },
            exchange,
        })
    }

    pub fn telemetry(&mut self) -> Result<CommandResult<Telemetry>> {
        let exchange = self.read(CMD_GET_TELEMETRY, &[])?;
        Ok(CommandResult {
            value: Telemetry {
                raw: exchange.response.args()[0..9]
                    .try_into()
                    .expect("fixed nine-byte slice"),
            },
            exchange,
        })
    }

    pub fn raw_get(&mut self, command: u16, args: &[u8]) -> Result<CommandResult<RawRead>> {
        // Raw diagnostics deliberately retain a checksum/identity-valid EC error
        // response. Callers still decide whether its status counts as success.
        let exchange = self.transport.get(command, args)?;
        Ok(CommandResult {
            value: RawRead {
                command,
                status: exchange.response.status().code(),
                firmware_data_size: exchange.response.data_size(),
                // Several firmware handlers leave data_size inconsistent with the
                // fixed response layout, so raw mode retains the entire argument area.
                args: exchange.response.args().to_vec(),
            },
            exchange,
        })
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    fn read(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange> {
        let exchange = self.transport.get(command, args)?;
        exchange
            .response
            .require_success()
            .with_context(|| format!("EC rejected read command 0x{command:04x}"))?;
        Ok(exchange)
    }
}

impl EcController<UsbConnection> {
    /// Performs the reusable library write gate and returns the only token that
    /// can authorize the two typed write methods. `record_preflight` runs with
    /// the raw limits exchange before its values are accepted, so a caller can
    /// make evidence persistence a prerequisite for minting the token.
    pub fn prepare_experimental_writes<F>(
        &mut self,
        target_confirmation: &str,
        record_preflight: F,
    ) -> Result<ExperimentalWriteAccess>
    where
        F: FnOnce(&CommandResult<FanLimits>) -> Result<()>,
    {
        let limits = self.limits()?;
        record_preflight(&limits)?;
        validate_write_preflight(target_confirmation, &limits.value)?;
        Ok(ExperimentalWriteAccess {
            connection_id: self.transport.connection_id(),
        })
    }

    pub fn set_fan_value(
        &mut self,
        zone: FanZone,
        value: u16,
        access: ExperimentalWriteAccess,
    ) -> Result<CommandResult<()>> {
        let result = self.submit_fan_value(zone, value, access)?;
        result
            .exchange
            .response
            .require_success()
            .context("EC rejected fan-value write")?;
        Ok(result)
    }

    /// Submits a typed fan write but preserves a checksum-valid terminal EC
    /// response for callers that must audit it before promoting failure status.
    pub fn submit_fan_value(
        &mut self,
        zone: FanZone,
        value: u16,
        access: ExperimentalWriteAccess,
    ) -> Result<CommandResult<()>> {
        access.require_connection(self.transport.connection_id())?;
        submit_fan_value_inner(self, zone, value)
    }

    pub fn set_profile(
        &mut self,
        profile: u8,
        access: ExperimentalWriteAccess,
    ) -> Result<CommandResult<()>> {
        let result = self.submit_profile(profile, access)?;
        result
            .exchange
            .response
            .require_success()
            .context("EC rejected profile write")?;
        Ok(result)
    }

    /// Submits a typed profile write while retaining a terminal EC response so
    /// it can be durably audited even when the EC reports failure.
    pub fn submit_profile(
        &mut self,
        profile: u8,
        access: ExperimentalWriteAccess,
    ) -> Result<CommandResult<()>> {
        access.require_connection(self.transport.connection_id())?;
        submit_profile_inner(self, profile)
    }
}

impl ExperimentalWriteAccess {
    fn require_connection(self, connection_id: u64) -> Result<()> {
        if self.connection_id != connection_id {
            bail!("experimental write authorization belongs to a different USB connection");
        }
        Ok(())
    }
}

fn validate_write_preflight(target_confirmation: &str, limits: &FanLimits) -> Result<()> {
    if target_confirmation != WRITE_TARGET_CONFIRMATION {
        bail!("target confirmation must exactly equal {WRITE_TARGET_CONFIRMATION}");
    }
    if limits.zone_1 != ZONE_1_FIRMWARE_LIMIT || limits.zone_2 != ZONE_2_FIRMWARE_LIMIT {
        bail!(
            "live firmware limits differ from analyzed 5000/6000 (got {}/{}); refusing experimental write",
            limits.zone_1,
            limits.zone_2
        );
    }
    Ok(())
}

fn submit_fan_value_inner<T: EcWriteTransport>(
    controller: &mut EcController<T>,
    zone: FanZone,
    value: u16,
) -> Result<CommandResult<()>> {
    validate_fan_value(zone, value)?;
    let [high, low] = value.to_be_bytes();
    let exchange = controller
        .transport
        .set(CMD_SET_FAN_VALUE, &[zone.id(), high, low])?;
    Ok(CommandResult {
        value: (),
        exchange,
    })
}

fn submit_profile_inner<T: EcWriteTransport>(
    controller: &mut EcController<T>,
    profile: u8,
) -> Result<CommandResult<()>> {
    validate_profile(profile)?;
    let exchange = controller.transport.set(CMD_SET_PROFILE, &[profile])?;
    Ok(CommandResult {
        value: (),
        exchange,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use anyhow::anyhow;

    use super::*;
    use crate::{
        report::{EcStatus, Report, checksum},
        usb::UsbExchange,
    };

    struct MockTransport {
        responses: VecDeque<UsbExchange>,
        sets: Vec<(u16, Vec<u8>)>,
    }

    impl MockTransport {
        fn with_responses(responses: Vec<UsbExchange>) -> Self {
            Self {
                responses: responses.into(),
                sets: Vec::new(),
            }
        }
    }

    impl EcTransport for MockTransport {
        fn get(&mut self, _command: u16, _args: &[u8]) -> Result<UsbExchange> {
            self.responses
                .pop_front()
                .ok_or_else(|| anyhow!("missing mock response"))
        }
    }

    impl EcWriteTransport for MockTransport {
        fn set(&mut self, command: u16, args: &[u8]) -> Result<UsbExchange> {
            self.sets.push((command, args.to_vec()));
            self.responses
                .pop_front()
                .ok_or_else(|| anyhow!("missing mock response"))
        }
    }

    fn exchange(command: u16, response_args: &[u8]) -> UsbExchange {
        let request = Report::request(1, command, &[]).unwrap();
        let mut bytes = *Report::request(1, command, response_args)
            .unwrap()
            .as_bytes();
        bytes[0] = EcStatus::Success.code();
        bytes[0x58] = checksum(&bytes);
        let response = Report::response(&bytes, 1, command).unwrap();
        UsbExchange { request, response }
    }

    fn failure_exchange(command: u16) -> UsbExchange {
        let request = Report::request(1, command, &[]).unwrap();
        let mut bytes = *Report::request(1, command, &[]).unwrap().as_bytes();
        bytes[0] = EcStatus::Failure.code();
        bytes[0x58] = checksum(&bytes);
        let response = Report::response(&bytes, 1, command).unwrap();
        UsbExchange { request, response }
    }

    #[test]
    fn decodes_fan_values_limits_profile_and_telemetry() {
        let transport = MockTransport::with_responses(vec![
            exchange(CMD_GET_FAN_VALUE, &[1, 0x09, 0xc4]),
            exchange(CMD_GET_FAN_STATE, &[1, 0x7a]),
            exchange(CMD_GET_LIMITS, &[0x13, 0x88, 0x17, 0x70]),
            exchange(CMD_GET_PROFILE, &[6]),
            exchange(CMD_GET_TELEMETRY, &[1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ]);
        let mut controller = EcController::new(transport);

        assert_eq!(
            controller.fan_value(FanZone::One).unwrap().value.value,
            2500
        );
        assert_eq!(
            controller.fan_state(FanZone::One).unwrap().value.state,
            0x7a
        );
        assert_eq!(
            controller.limits().unwrap().value,
            FanLimits {
                zone_1: 5000,
                zone_2: 6000
            }
        );
        assert_eq!(controller.profile().unwrap().value.value, 6);
        assert_eq!(
            controller.telemetry().unwrap().value.raw,
            [1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
    }

    #[test]
    fn typed_write_encodes_only_confirmed_commands() {
        let transport = MockTransport::with_responses(vec![
            exchange(CMD_SET_FAN_VALUE, &[]),
            exchange(CMD_SET_PROFILE, &[]),
        ]);
        let mut controller = EcController::new(transport);

        submit_fan_value_inner(&mut controller, FanZone::Two, 3000).unwrap();
        submit_profile_inner(&mut controller, 3).unwrap();
        let transport = controller.into_inner();

        assert_eq!(
            transport.sets,
            vec![
                (CMD_SET_FAN_VALUE, vec![2, 0x0b, 0xb8]),
                (CMD_SET_PROFILE, vec![3])
            ]
        );
    }

    #[test]
    fn write_validation_happens_before_transport() {
        let transport = MockTransport::with_responses(vec![]);
        let mut controller = EcController::new(transport);

        assert!(submit_fan_value_inner(&mut controller, FanZone::One, 0).is_err());
        assert!(submit_profile_inner(&mut controller, 0).is_err());
        assert!(controller.into_inner().sets.is_empty());
    }

    #[test]
    fn submit_write_preserves_terminal_failure_for_audit() {
        let transport = MockTransport::with_responses(vec![failure_exchange(CMD_SET_PROFILE)]);
        let mut controller = EcController::new(transport);

        let result = submit_profile_inner(&mut controller, 2).unwrap();
        assert_eq!(result.exchange.response.status(), EcStatus::Failure);
        assert!(result.exchange.response.require_success().is_err());
    }

    #[test]
    fn reusable_write_gate_requires_exact_attestation_and_limits() {
        let expected = FanLimits {
            zone_1: ZONE_1_FIRMWARE_LIMIT,
            zone_2: ZONE_2_FIRMWARE_LIMIT,
        };
        assert!(validate_write_preflight(WRITE_TARGET_CONFIRMATION, &expected).is_ok());
        assert!(validate_write_preflight("RZ09-0581x/SO6120/01.03", &expected).is_err());
        assert!(
            validate_write_preflight(
                WRITE_TARGET_CONFIRMATION,
                &FanLimits {
                    zone_1: 1,
                    zone_2: 2,
                },
            )
            .is_err()
        );

        assert!(
            ExperimentalWriteAccess { connection_id: 1 }
                .require_connection(2)
                .is_err()
        );
    }
}
