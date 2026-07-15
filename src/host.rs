//! Read-only host identity checks used before hardware-mutating or raw-I/O paths.

use anyhow::{Result, bail};
use serde::Serialize;

const SUPPORTED_MODEL_PREFIX: &str = "rz09-0581";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostIdentityField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostIdentity {
    pub fields: Vec<HostIdentityField>,
    pub supported_model: bool,
}

impl HostIdentity {
    fn from_fields(fields: Vec<HostIdentityField>) -> Self {
        let has_razer_manufacturer = fields.iter().any(|field| {
            matches!(field.name.as_str(), "sys_vendor" | "SystemManufacturer")
                && matches!(
                    field
                        .value
                        .chars()
                        .filter(|character| character.is_ascii_alphanumeric())
                        .collect::<String>()
                        .to_ascii_lowercase()
                        .as_str(),
                    "razer" | "razerinc"
                )
        });
        let has_supported_product = fields.iter().any(|field| {
            !matches!(field.name.as_str(), "sys_vendor" | "SystemManufacturer")
                && field.value.split_ascii_whitespace().any(|token| {
                    token
                        .trim_matches(|character: char| {
                            !character.is_ascii_alphanumeric() && character != '-'
                        })
                        .to_ascii_lowercase()
                        .starts_with(SUPPORTED_MODEL_PREFIX)
                })
        });
        let supported_model = has_razer_manufacturer && has_supported_product;
        Self {
            fields,
            supported_model,
        }
    }
}

/// Reads platform-provided DMI/SMBIOS identity without touching the EC.
pub fn detect_host_identity() -> Result<HostIdentity> {
    detect_platform_host_identity()
}

/// Refuses unsupported hosts before USB writes or privileged port I/O.
pub fn require_supported_host() -> Result<HostIdentity> {
    let identity = detect_host_identity()?;
    if !identity.supported_model {
        let observed = identity
            .fields
            .iter()
            .map(|field| format!("{}={:?}", field.name, field.value))
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "host DMI/SMBIOS identity does not contain supported model prefix RZ09-0581; observed [{}]",
            observed
        );
    }
    Ok(identity)
}

#[cfg(target_os = "linux")]
fn detect_platform_host_identity() -> Result<HostIdentity> {
    use std::{fs, path::Path};

    const FIELDS: &[(&str, &str)] = &[
        ("sys_vendor", "/sys/class/dmi/id/sys_vendor"),
        ("product_name", "/sys/class/dmi/id/product_name"),
        ("product_sku", "/sys/class/dmi/id/product_sku"),
        ("product_version", "/sys/class/dmi/id/product_version"),
        ("board_name", "/sys/class/dmi/id/board_name"),
    ];

    let fields = FIELDS
        .iter()
        .filter_map(|(name, path)| {
            fs::read_to_string(Path::new(path)).ok().and_then(|value| {
                let value = value.trim_matches(['\0', '\r', '\n', ' ']).to_owned();
                (!value.is_empty()).then(|| HostIdentityField {
                    name: (*name).to_owned(),
                    value,
                })
            })
        })
        .collect();
    Ok(HostIdentity::from_fields(fields))
}

#[cfg(windows)]
fn detect_platform_host_identity() -> Result<HostIdentity> {
    use std::{io, ptr::null_mut};

    use anyhow::Context;
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegOpenKeyExW,
            RegQueryValueExW,
        },
    };

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: The handle was returned by RegOpenKeyExW and is owned here.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide_nul(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    fn query_string(key: HKEY, name: &str) -> io::Result<String> {
        let name = wide_nul(name);
        let mut kind = 0;
        let mut byte_len = 0;
        // SAFETY: All pointers are valid for the stated sizes; the first query only obtains size.
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut byte_len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if !matches!(kind, REG_SZ | REG_EXPAND_SZ) || byte_len > 65_536 || byte_len % 2 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DMI registry value is not a bounded UTF-16 string",
            ));
        }
        let mut value = vec![0u16; byte_len as usize / 2];
        // SAFETY: The buffer was allocated from the byte size reported by the registry.
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                value.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if status != ERROR_SUCCESS || byte_len as usize > value.len() * 2 || byte_len % 2 != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        value.truncate(byte_len as usize / 2);
        while value.last() == Some(&0) {
            value.pop();
        }
        Ok(String::from_utf16_lossy(&value))
    }

    let subkey = wide_nul(r"HARDWARE\DESCRIPTION\System\BIOS");
    let mut raw_key = null_mut();
    // SAFETY: The subkey is NUL-terminated and raw_key points to writable storage.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut raw_key,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32))
            .context("failed to read Windows SMBIOS identity registry key");
    }
    let key = Key(raw_key);
    let fields = [
        "SystemManufacturer",
        "SystemProductName",
        "SystemSKU",
        "BaseBoardProduct",
    ]
    .into_iter()
    .filter_map(|name| {
        query_string(key.0, name).ok().and_then(|value| {
            let value = value.trim().to_owned();
            (!value.is_empty()).then(|| HostIdentityField {
                name: name.to_owned(),
                value,
            })
        })
    })
    .collect();
    Ok(HostIdentity::from_fields(fields))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn detect_platform_host_identity() -> Result<HostIdentity> {
    Ok(HostIdentity::from_fields(Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_match_is_case_insensitive_and_prefix_scoped() {
        let supported = HostIdentity::from_fields(vec![
            HostIdentityField {
                name: "sys_vendor".into(),
                value: "Razer Inc.".into(),
            },
            HostIdentityField {
                name: "product_name".into(),
                value: "Blade 16 - RZ09-0581ABC".into(),
            },
        ]);
        assert!(supported.supported_model);

        let unsupported = HostIdentity::from_fields(vec![HostIdentityField {
            name: "product_name".into(),
            value: "Intel NUC".into(),
        }]);
        assert!(!unsupported.supported_model);

        let misleading = HostIdentity::from_fields(vec![
            HostIdentityField {
                name: "sys_vendor".into(),
                value: "Other".into(),
            },
            HostIdentityField {
                name: "product_name".into(),
                value: "not-rz09-0581".into(),
            },
        ]);
        assert!(!misleading.supported_model);
    }
}
