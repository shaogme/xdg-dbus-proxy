use std::{
    ffi::OsString,
    io::{Error, ErrorKind, Result},
    os::unix::ffi::OsStringExt,
    path::PathBuf,
};

use proxy_transport::AuthIdentity;

pub(super) struct AddressParser;

impl AddressParser {
    pub(super) fn parse_auth_identity(value: &str) -> Result<AuthIdentity> {
        match value {
            "proxy" => Ok(AuthIdentity::Proxy),
            "peer" => Ok(AuthIdentity::Peer),
            _ => Err(Error::new(
                ErrorKind::InvalidInput,
                "authentication identity must be proxy or peer",
            )),
        }
    }

    pub(super) fn validate_auth_identity(identity: AuthIdentity) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let _ = identity;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            if identity == AuthIdentity::Peer {
                Err(Error::new(
                    ErrorKind::Unsupported,
                    "peer authentication is unavailable on this platform",
                ))
            } else {
                Ok(())
            }
        }
    }

    pub(super) fn parse_backend_addresses(address: &str) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for alternative in address.split(';') {
            let Some((transport, fields)) = alternative.split_once(':') else {
                continue;
            };
            if transport != "unix" {
                continue;
            }
            let mut endpoint = None;
            let mut guid_seen = false;
            for field in fields.split(',') {
                let Some((key, value)) = field.split_once('=') else {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "malformed D-Bus address",
                    ));
                };
                if key == "guid" {
                    if guid_seen || !Self::valid_guid(value) {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "invalid Unix D-Bus address GUID",
                        ));
                    }
                    guid_seen = true;
                    continue;
                }
                if !matches!(key, "path" | "abstract" | "runtime" | "dir" | "tmpdir") {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!("unsupported Unix D-Bus address field: {key}"),
                    ));
                }
                if endpoint.replace((key, value)).is_some() {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "Unix D-Bus address must specify exactly one endpoint",
                    ));
                }
            }
            let Some((key, value)) = endpoint else {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "Unix D-Bus address is missing an endpoint",
                ));
            };
            if key != "path" && key != "abstract" {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    format!("Unix D-Bus endpoint is not connectable: {key}"),
                ));
            }
            let value = Self::decode_address_value(value)?;
            if value.is_empty() || value.contains(&0) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "empty or NUL D-Bus address",
                ));
            }
            let mut path = value;
            if key == "abstract" {
                #[cfg(target_os = "linux")]
                path.insert(0, 0);
                #[cfg(not(target_os = "linux"))]
                continue;
            }
            paths.push(PathBuf::from(OsString::from_vec(path)));
        }
        if paths.is_empty() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "D-Bus address does not contain a supported Unix endpoint",
            ));
        }
        Ok(paths)
    }

    fn valid_guid(guid: &str) -> bool {
        guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn decode_address_value(value: &str) -> Result<Vec<u8>> {
        let bytes = value.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut position = 0;
        while position < bytes.len() {
            if bytes[position] != b'%' {
                decoded.push(bytes[position]);
                position += 1;
                continue;
            }
            let encoded = bytes
                .get(position + 1..position + 3)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "invalid address escape"))?;
            let high = Self::hex_digit(encoded[0])
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "invalid address escape"))?;
            let low = Self::hex_digit(encoded[1])
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "invalid address escape"))?;
            decoded.push((high << 4) | low);
            position += 3;
        }
        Ok(decoded)
    }

    fn hex_digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
}
