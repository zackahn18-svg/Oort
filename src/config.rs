#![allow(dead_code)]

use crate::lang::Language;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const CONFIG_FILENAME: &str = "config.toml";
const DEFAULT_SAM_ADDRESS: &str = "127.0.0.1:7656";
const DEFAULT_TUNNEL_HOPS: u8 = 2;
const MIN_TUNNEL_HOPS: u8 = 1;
const MAX_TUNNEL_HOPS: u8 = 6;
const DEFAULT_ANIMATION_INTENSITY: u8 = 100;
const MAX_ANIMATION_INTENSITY: u8 = 100;
const DEFAULT_QUBES_VAULT_VM: &str = "oortvault";
const DEFAULT_QUBES_SCREEN_VM: &str = "oortgui";
const DEFAULT_QUBES_NETWORK_VM: &str = "oortnet";
const DEFAULT_QUBES_SCREEN_SERVICE: &str = "oort.VaultScreen";
const DEFAULT_QUBES_NETWORK_SERVICE: &str = "oort.VaultNetwork";
const DEFAULT_QUBES_CLIENT_PATH: &str = "/usr/bin/qrexec-client-vm";

/// Top-level user configuration stored in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: Language,
    pub ui: UiConfig,
    pub transport: TransportConfig,
    pub qubes: QubesConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: Language::En,
            ui: UiConfig::default(),
            transport: TransportConfig::default(),
            qubes: QubesConfig::default(),
        }
    }
}

/// Presentation and motion preferences for Bus 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    /// Only set when the owner opts into showing a name before unlock.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// Continuous animation intensity from 0 (frozen/low-power) to 100 (full motion).
    pub animation_intensity: u8,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            animation_intensity: DEFAULT_ANIMATION_INTENSITY,
        }
    }
}

/// Transport and routing defaults for Bus 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    /// Strict fail-closed kill switch; never fall back to clearnet.
    pub fail_closed: bool,
    /// Local i2pd SAMv3 bridge address.
    pub sam_address: String,
    /// Number of hops for unidirectional I2P tunnels.
    pub tunnel_hops: u8,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            fail_closed: true,
            sam_address: DEFAULT_SAM_ADDRESS.to_owned(),
            tunnel_hops: DEFAULT_TUNNEL_HOPS,
        }
    }
}

/// Optional Qubes OS split-VM `qrexec` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QubesConfig {
    pub enabled: bool,
    pub vault_vm: String,
    pub screen_vm: String,
    pub network_vm: String,
    pub screen_service: String,
    pub network_service: String,
    pub qrexec_client_path: String,
}

impl Default for QubesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            vault_vm: DEFAULT_QUBES_VAULT_VM.to_owned(),
            screen_vm: DEFAULT_QUBES_SCREEN_VM.to_owned(),
            network_vm: DEFAULT_QUBES_NETWORK_VM.to_owned(),
            screen_service: DEFAULT_QUBES_SCREEN_SERVICE.to_owned(),
            network_service: DEFAULT_QUBES_NETWORK_SERVICE.to_owned(),
            qrexec_client_path: DEFAULT_QUBES_CLIENT_PATH.to_owned(),
        }
    }
}

/// Errors returned when reading, parsing, or writing `config.toml`.
#[derive(Debug)]
pub enum ConfigError {
    Io(io::Error),
    Parse(toml::de::Error),
    Serialize(toml::ser::Error),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "config I/O error: {err}"),
            Self::Parse(err) => write!(f, "config parse error: {err}"),
            Self::Serialize(err) => write!(f, "config serialize error: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<io::Error> for ConfigError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<toml::de::Error> for ConfigError {
    fn from(err: toml::de::Error) -> Self {
        Self::Parse(err)
    }
}

impl From<toml::ser::Error> for ConfigError {
    fn from(err: toml::ser::Error) -> Self {
        Self::Serialize(err)
    }
}

impl Config {
    /// Returns the OS-standard path to `config.toml`.
    pub fn config_path() -> Option<PathBuf> {
        ProjectDirs::from("org", "oort", "oort").map(|dirs| dirs.config_dir().join(CONFIG_FILENAME))
    }

    /// Loads `config.toml` from the OS-standard config directory.
    /// Creates a default file only if none exists yet; never overwrites
    /// an existing file on parse or I/O errors.
    pub fn load_or_create() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };

        match Self::load_from_path(&path) {
            Ok(config) => config,
            Err(ConfigError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                let defaults = Self::default();
                let _ = defaults.save_to_path(&path);
                defaults
            }
            Err(_) => Self::default(),
        }
    }

    /// Loads and sanitizes configuration from a specific TOML file path.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Parses and sanitizes configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(raw)?;
        config.sanitize();
        Ok(config)
    }

    /// Serializes configuration to pretty-printed TOML.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Writes configuration to a specific file path, creating parent directories if needed.
    pub fn save_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = self.to_toml_string()?;
        fs::write(path, body)?;
        Ok(())
    }

    /// Clamps numeric fields to safe bounds.
    pub fn sanitize(&mut self) {
        self.ui.animation_intensity = self.ui.animation_intensity.min(MAX_ANIMATION_INTENSITY);
        self.transport.tunnel_hops = self
            .transport
            .tunnel_hops
            .clamp(MIN_TUNNEL_HOPS, MAX_TUNNEL_HOPS);
        if self.transport.sam_address.trim().is_empty() {
            self.transport.sam_address = DEFAULT_SAM_ADDRESS.to_owned();
        }
        if self.qubes.vault_vm.trim().is_empty() {
            self.qubes.vault_vm = DEFAULT_QUBES_VAULT_VM.to_owned();
        }
        if self.qubes.screen_vm.trim().is_empty() {
            self.qubes.screen_vm = DEFAULT_QUBES_SCREEN_VM.to_owned();
        }
        if self.qubes.network_vm.trim().is_empty() {
            self.qubes.network_vm = DEFAULT_QUBES_NETWORK_VM.to_owned();
        }
        if self.qubes.screen_service.trim().is_empty() {
            self.qubes.screen_service = DEFAULT_QUBES_SCREEN_SERVICE.to_owned();
        }
        if self.qubes.network_service.trim().is_empty() {
            self.qubes.network_service = DEFAULT_QUBES_NETWORK_SERVICE.to_owned();
        }
        if self.qubes.qrexec_client_path.trim().is_empty() {
            self.qubes.qrexec_client_path = DEFAULT_QUBES_CLIENT_PATH.to_owned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_fail_closed_and_english() {
        let config = Config::default();
        assert_eq!(config.language, Language::En);
        assert_eq!(config.ui.animation_intensity, 100);
        assert!(config.transport.fail_closed);
        assert_eq!(config.transport.sam_address, "127.0.0.1:7656");
        assert_eq!(config.transport.tunnel_hops, 2);
        assert!(!config.qubes.enabled);
        assert_eq!(config.qubes.vault_vm, "oortvault");
        assert_eq!(config.qubes.screen_vm, "oortgui");
        assert_eq!(config.qubes.network_vm, "oortnet");
        assert_eq!(config.qubes.screen_service, "oort.VaultScreen");
        assert_eq!(config.qubes.network_service, "oort.VaultNetwork");
        assert_eq!(config.qubes.qrexec_client_path, "/usr/bin/qrexec-client-vm");
    }

    #[test]
    fn round_trips_toml_and_clamps_bounds() {
        let raw = r#"
language = "es"

[ui]
animation_intensity = 250

[transport]
tunnel_hops = 0
"#;
        let parsed = Config::from_toml_str(raw).expect("valid partial config");
        assert_eq!(parsed.language, Language::Es);
        assert_eq!(parsed.ui.animation_intensity, 100);
        assert!(parsed.transport.fail_closed);
        assert_eq!(parsed.transport.tunnel_hops, 1);
        assert!(!parsed.qubes.enabled);
        assert_eq!(parsed.qubes.vault_vm, "oortvault");

        let encoded = parsed.to_toml_string().expect("serialize config");
        let reparsed = Config::from_toml_str(&encoded).expect("reparse config");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn qubes_config_round_trips_and_sanitizes_empty_fields() {
        let raw = r#"
[qubes]
enabled = true
vault_vm = "vaultbox"
screen_vm = "   "
network_vm = "netbox"
screen_service = ""
network_service = "oort.NetSvc"
qrexec_client_path = "   "
"#;
        let parsed = Config::from_toml_str(raw).expect("valid qubes config");
        assert!(parsed.qubes.enabled);
        assert_eq!(parsed.qubes.vault_vm, "vaultbox");
        assert_eq!(parsed.qubes.screen_vm, "oortgui");
        assert_eq!(parsed.qubes.network_vm, "netbox");
        assert_eq!(parsed.qubes.screen_service, "oort.VaultScreen");
        assert_eq!(parsed.qubes.network_service, "oort.NetSvc");
        assert_eq!(parsed.qubes.qrexec_client_path, "/usr/bin/qrexec-client-vm");

        let encoded = parsed.to_toml_string().expect("serialize qubes config");
        let reparsed = Config::from_toml_str(&encoded).expect("reparse qubes config");
        assert_eq!(parsed, reparsed);
    }
}
