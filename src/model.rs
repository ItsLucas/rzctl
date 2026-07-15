use serde::Serialize;

pub const USB_VENDOR_ID: u16 = 0x1532;
pub const USB_PRODUCT_ID: u16 = 0xf003;
pub const USB_INTERFACE_NUMBER: u8 = 2;
pub const DEVICE_INTERFACE_GUID: &str = "{8FE6D4D7-49DD-41E7-9486-49AFC6BFE471}";

pub const MODEL_FAMILY: &str = "Razer Blade 16 (2026)";
pub const MODEL_NUMBER: &str = "RZ09-0581x";
pub const PLATFORM_ID: &str = "SO6120";
pub const EXPECTED_SSID: u16 = 0x3010;
pub const LATEST_ANALYZED_EC: &str = "01.04";
pub const LATEST_EC_IDENTITY: &str = "ITE8320EC-V01.04";
/// Literal operator attestation required before either experimental USB write.
///
/// The USB protocol does not expose an EC-version query, so this is deliberately
/// an explicit human confirmation rather than a claim of live version detection.
pub const WRITE_TARGET_CONFIRMATION: &str = "RZ09-0581x/SO6120/01.04";
pub const LATEST_EC_IMAGE_SHA256: &str =
    "8537e9fd55b7b35504d8d87b0191acc4391b67365b3fe72f6e1029a424c9e707";
pub const LATEST_UPDATER_SHA256: &str =
    "e6e105ca059b96c7dd0ae0bc2fbc0e259b29250b97f09447044624f2447cdae7";
/// The four 01.04 policy bytes repeated across 32 firmware records. Their units
/// remain unknown, so they are provenance metadata rather than host controls.
pub const EC_0104_FAN_POLICY_LEVELS: [u8; 4] = [0x26, 0x36, 0x36, 0x36];

pub const CMD_GET_CAPABILITIES: u16 = 0x0d80;
pub const CMD_SET_FAN_VALUE: u16 = 0x0d01;
pub const CMD_GET_FAN_VALUE: u16 = 0x0d81;
pub const CMD_SET_PROFILE: u16 = 0x0d02;
pub const CMD_GET_PROFILE: u16 = 0x0d82;
pub const CMD_GET_LIMITS: u16 = 0x0d83;
pub const CMD_GET_FAN_STATE: u16 = 0x0d84;
pub const CMD_GET_TELEMETRY: u16 = 0x009f;

pub const ZONE_1_CONSERVATIVE_MIN: u16 = 1500;
pub const ZONE_2_CONSERVATIVE_MIN: u16 = 1600;
pub const ZONE_1_FIRMWARE_LIMIT: u16 = 5000;
pub const ZONE_2_FIRMWARE_LIMIT: u16 = 6000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FanZone {
    One,
    Two,
}

impl FanZone {
    pub const ALL: [Self; 2] = [Self::One, Self::Two];

    pub const fn id(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    pub const fn conservative_min(self) -> u16 {
        match self {
            Self::One => ZONE_1_CONSERVATIVE_MIN,
            Self::Two => ZONE_2_CONSERVATIVE_MIN,
        }
    }

    pub const fn firmware_limit(self) -> u16 {
        match self {
            Self::One => ZONE_1_FIRMWARE_LIMIT,
            Self::Two => ZONE_2_FIRMWARE_LIMIT,
        }
    }
}

impl TryFrom<u8> for FanZone {
    type Error = ModelError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            _ => Err(ModelError::FanZone(value)),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModelError {
    #[error("fan zone must be 1 or 2, got {0}")]
    FanZone(u8),
    #[error("profile must be one of the naturally observed values 2, 3, or 6, got {0}")]
    Profile(u8),
    #[error(
        "fan value {value} is outside the conservative unvalidated range {min}..={max} for zone {zone}"
    )]
    FanValue {
        zone: u8,
        value: u16,
        min: u16,
        max: u16,
    },
}

pub fn validate_profile(profile: u8) -> Result<(), ModelError> {
    if matches!(profile, 2 | 3 | 6) {
        Ok(())
    } else {
        Err(ModelError::Profile(profile))
    }
}

pub fn validate_fan_value(zone: FanZone, value: u16) -> Result<(), ModelError> {
    let min = zone.conservative_min();
    let max = zone.firmware_limit();
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(ModelError::FanValue {
            zone: zone.id(),
            value,
            min,
            max,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareSupport {
    pub model_family: &'static str,
    pub model_number: &'static str,
    pub platform_id: &'static str,
    pub expected_ssid: String,
    pub latest_analyzed_ec: &'static str,
    pub write_target_confirmation: &'static str,
    pub embedded_ec_identity: &'static str,
    pub ec_image_sha256: &'static str,
    pub updater_sha256: &'static str,
    pub usb_id: String,
    pub usb_interface: u8,
    pub device_interface_guid: &'static str,
    pub ec_0104_fan_policy_levels: [u8; 4],
    pub fan_policy_units: &'static str,
}

impl Default for FirmwareSupport {
    fn default() -> Self {
        Self {
            model_family: MODEL_FAMILY,
            model_number: MODEL_NUMBER,
            platform_id: PLATFORM_ID,
            expected_ssid: format!("0x{EXPECTED_SSID:04x}"),
            latest_analyzed_ec: LATEST_ANALYZED_EC,
            write_target_confirmation: WRITE_TARGET_CONFIRMATION,
            embedded_ec_identity: LATEST_EC_IDENTITY,
            ec_image_sha256: LATEST_EC_IMAGE_SHA256,
            updater_sha256: LATEST_UPDATER_SHA256,
            usb_id: format!("{USB_VENDOR_ID:04x}:{USB_PRODUCT_ID:04x}"),
            usb_interface: USB_INTERFACE_NUMBER,
            device_interface_guid: DEVICE_INTERFACE_GUID,
            ec_0104_fan_policy_levels: EC_0104_FAN_POLICY_LEVELS,
            fan_policy_units: "unknown; metadata only",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_out_of_table_zones() {
        assert_eq!(FanZone::try_from(1), Ok(FanZone::One));
        assert_eq!(FanZone::try_from(2), Ok(FanZone::Two));
        assert_eq!(FanZone::try_from(0), Err(ModelError::FanZone(0)));
        assert_eq!(FanZone::try_from(3), Err(ModelError::FanZone(3)));
    }

    #[test]
    fn conservative_write_ranges_match_firmware_evidence() {
        assert!(validate_fan_value(FanZone::One, 1500).is_ok());
        assert!(validate_fan_value(FanZone::One, 5000).is_ok());
        assert!(validate_fan_value(FanZone::One, 1499).is_err());
        assert!(validate_fan_value(FanZone::Two, 6001).is_err());
        assert!(validate_profile(2).is_ok());
        assert!(validate_profile(3).is_ok());
        assert!(validate_profile(6).is_ok());
        assert!(validate_profile(1).is_err());
        assert!(validate_profile(7).is_err());
        assert!(validate_profile(0).is_err());
        assert!(validate_profile(8).is_err());
    }
}
