use serde::Serialize;

pub const REPORT_LEN: usize = 90;
pub const ARGS_LEN: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EcStatus {
    New,
    Busy,
    Success,
    Failure,
    Timeout,
    NotSupported,
    Unknown(u8),
}

impl EcStatus {
    pub const fn code(self) -> u8 {
        match self {
            Self::New => 0x00,
            Self::Busy => 0x01,
            Self::Success => 0x02,
            Self::Failure => 0x03,
            Self::Timeout => 0x04,
            Self::NotSupported => 0x05,
            Self::Unknown(code) => code,
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::New | Self::Busy)
    }
}

impl From<u8> for EcStatus {
    fn from(value: u8) -> Self {
        match value {
            0x00 => Self::New,
            0x01 => Self::Busy,
            0x02 => Self::Success,
            0x03 => Self::Failure,
            0x04 => Self::Timeout,
            0x05 => Self::NotSupported,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReportError {
    #[error("expected a 90-byte response, got {0} bytes")]
    Length(usize),
    #[error("response checksum is invalid")]
    Checksum,
    #[error("response transaction ID mismatch: expected 0x{expected:02x}, got 0x{actual:02x}")]
    Transaction { expected: u8, actual: u8 },
    #[error("response command mismatch: expected 0x{expected:04x}, got 0x{actual:04x}")]
    Command { expected: u16, actual: u16 },
    #[error("multi-packet response is unsupported (remaining-packets field 0x{0:04x})")]
    RemainingPackets(u16),
    #[error("unsupported response protocol type 0x{0:02x}")]
    ProtocolType(u8),
    #[error("response data size {0} exceeds the 80-byte argument area")]
    DataSize(u8),
    #[error("response reserved byte is nonzero: 0x{0:02x}")]
    Reserved(u8),
    #[error("EC returned status {status:?} (0x{code:02x}) for command 0x{command:04x}")]
    DeviceStatus {
        command: u16,
        status: EcStatus,
        code: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    bytes: [u8; REPORT_LEN],
}

impl Report {
    pub fn request(transaction_id: u8, command: u16, args: &[u8]) -> Result<Self, &'static str> {
        if args.len() > ARGS_LEN {
            return Err("report arguments exceed 80 bytes");
        }

        let mut bytes = [0; REPORT_LEN];
        bytes[1] = transaction_id;
        bytes[5] = args.len() as u8;
        bytes[6..8].copy_from_slice(&command.to_be_bytes());
        bytes[8..8 + args.len()].copy_from_slice(args);
        bytes[0x58] = checksum(&bytes);

        Ok(Self { bytes })
    }

    pub fn response(
        bytes: &[u8],
        expected_transaction_id: u8,
        expected_command: u16,
    ) -> Result<Self, ReportError> {
        let bytes: [u8; REPORT_LEN] = bytes
            .try_into()
            .map_err(|_| ReportError::Length(bytes.len()))?;

        if !checksum_is_valid(&bytes) {
            return Err(ReportError::Checksum);
        }
        if bytes[1] != expected_transaction_id {
            return Err(ReportError::Transaction {
                expected: expected_transaction_id,
                actual: bytes[1],
            });
        }

        let command = u16::from_be_bytes([bytes[6], bytes[7]]);
        if command != expected_command {
            return Err(ReportError::Command {
                expected: expected_command,
                actual: command,
            });
        }
        let remaining_packets = u16::from_be_bytes([bytes[2], bytes[3]]);
        if remaining_packets != 0 {
            return Err(ReportError::RemainingPackets(remaining_packets));
        }
        if bytes[4] != 0 {
            return Err(ReportError::ProtocolType(bytes[4]));
        }
        if usize::from(bytes[5]) > ARGS_LEN {
            return Err(ReportError::DataSize(bytes[5]));
        }
        if bytes[0x59] != 0 {
            return Err(ReportError::Reserved(bytes[0x59]));
        }

        Ok(Self { bytes })
    }

    pub fn require_success(&self) -> Result<(), ReportError> {
        let status = self.status();
        if status == EcStatus::Success {
            Ok(())
        } else {
            Err(ReportError::DeviceStatus {
                command: self.command(),
                status,
                code: status.code(),
            })
        }
    }

    pub const fn as_bytes(&self) -> &[u8; REPORT_LEN] {
        &self.bytes
    }

    pub fn status(&self) -> EcStatus {
        self.bytes[0].into()
    }

    pub const fn transaction_id(&self) -> u8 {
        self.bytes[1]
    }

    pub fn command(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]])
    }

    pub const fn data_size(&self) -> u8 {
        self.bytes[5]
    }

    pub fn data(&self) -> &[u8] {
        let length = usize::from(self.data_size()).min(ARGS_LEN);
        &self.bytes[8..8 + length]
    }

    pub fn args(&self) -> &[u8; ARGS_LEN] {
        self.bytes[8..0x58].try_into().expect("fixed report layout")
    }
}

pub fn checksum(report: &[u8; REPORT_LEN]) -> u8 {
    report[0x02..0x58].iter().fold(0, |crc, byte| crc ^ byte)
}

pub fn checksum_is_valid(report: &[u8; REPORT_LEN]) -> bool {
    report[0x02..=0x58].iter().fold(0, |crc, byte| crc ^ byte) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn successful_response(transaction_id: u8, command: u16, args: &[u8]) -> [u8; REPORT_LEN] {
        let mut bytes = *Report::request(transaction_id, command, args)
            .unwrap()
            .as_bytes();
        bytes[0] = EcStatus::Success.code();
        bytes[0x58] = checksum(&bytes);
        bytes
    }

    #[test]
    fn encodes_fan_set_request_exactly() {
        let report = Report::request(0x1f, 0x0d01, &[2, 0x0b, 0xb8]).unwrap();
        let bytes = report.as_bytes();

        assert_eq!(bytes.len(), REPORT_LEN);
        assert_eq!(&bytes[0..8], &[0x00, 0x1f, 0, 0, 0, 3, 0x0d, 0x01]);
        assert_eq!(&bytes[8..11], &[2, 0x0b, 0xb8]);
        assert!(checksum_is_valid(bytes));
    }

    #[test]
    fn rejects_oversize_payload() {
        assert!(Report::request(1, 0x0d81, &[0; ARGS_LEN + 1]).is_err());
    }

    #[test]
    fn validates_identity_checksum_and_device_status() {
        let mut bytes = successful_response(0x22, 0x0d82, &[0x02]);
        let response = Report::response(&bytes, 0x22, 0x0d82).unwrap();
        assert_eq!(response.status(), EcStatus::Success);
        assert_eq!(response.data(), &[0x02]);
        response.require_success().unwrap();

        bytes[0] = EcStatus::Failure.code();
        bytes[0x58] = checksum(&bytes);
        let failure = Report::response(&bytes, 0x22, 0x0d82).unwrap();
        assert!(matches!(
            failure.require_success(),
            Err(ReportError::DeviceStatus {
                status: EcStatus::Failure,
                ..
            })
        ));

        bytes[8] ^= 1;
        assert_eq!(
            Report::response(&bytes, 0x22, 0x0d82),
            Err(ReportError::Checksum)
        );
    }

    #[test]
    fn rejects_wrong_length_transaction_and_command() {
        let bytes = successful_response(0x22, 0x0d82, &[0x02]);
        assert_eq!(
            Report::response(&bytes[..REPORT_LEN - 1], 0x22, 0x0d82),
            Err(ReportError::Length(REPORT_LEN - 1))
        );
        assert_eq!(
            Report::response(&bytes, 0x23, 0x0d82),
            Err(ReportError::Transaction {
                expected: 0x23,
                actual: 0x22,
            })
        );
        assert_eq!(
            Report::response(&bytes, 0x22, 0x0d83),
            Err(ReportError::Command {
                expected: 0x0d83,
                actual: 0x0d82,
            })
        );
    }

    #[test]
    fn rejects_unsupported_header_and_reserved_fields() {
        let base = successful_response(0x22, 0x0d82, &[0x02]);
        for (offset, value, expected) in [
            (3, 1, ReportError::RemainingPackets(1)),
            (4, 1, ReportError::ProtocolType(1)),
            (5, 81, ReportError::DataSize(81)),
            (0x59, 1, ReportError::Reserved(1)),
        ] {
            let mut bytes = base;
            bytes[offset] = value;
            bytes[0x58] = checksum(&bytes);
            assert_eq!(Report::response(&bytes, 0x22, 0x0d82), Err(expected));
        }
    }
}
