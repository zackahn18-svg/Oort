#![allow(dead_code)]

use crate::config::QubesConfig;
use crate::ipc::VaultCaller;
use std::fmt;
use std::io;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout};

pub const DEFAULT_QREXEC_CLIENT: &str = "/usr/bin/qrexec-client-vm";
pub const SERVICE_VAULT_SCREEN: &str = "oort.VaultScreen";
pub const SERVICE_VAULT_NETWORK: &str = "oort.VaultNetwork";
pub const MAX_VM_NAME_LEN: usize = 31;
pub const MAX_SERVICE_NAME_LEN: usize = 64;

/// Errors returned when validating Qubes OS settings or opening `qrexec` RPC pipes.
#[derive(Debug)]
pub enum QubesError {
    InvalidVmName(String),
    InvalidServiceName(String),
    InvalidClientPath(String),
    DuplicateRoleVm(String),
    MissingRemoteDomain,
    RemoteDomainMismatch { expected: String, actual: String },
    UnsupportedPlatform,
    Io(io::Error),
}

impl fmt::Display for QubesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVmName(name) => write!(f, "invalid Qubes VM name: {name}"),
            Self::InvalidServiceName(name) => write!(f, "invalid Qubes RPC service name: {name}"),
            Self::InvalidClientPath(path) => write!(f, "invalid qrexec client path: {path}"),
            Self::DuplicateRoleVm(name) => {
                write!(f, "each Oort Qubes role must run in its own VM: {name}")
            }
            Self::MissingRemoteDomain => {
                write!(f, "missing QREXEC_REMOTE_DOMAIN environment value")
            }
            Self::RemoteDomainMismatch { expected, actual } => {
                write!(
                    f,
                    "unexpected QREXEC_REMOTE_DOMAIN: expected {expected}, got {actual}"
                )
            }
            Self::UnsupportedPlatform => {
                write!(f, "Qubes qrexec transport is only supported on Linux")
            }
            Self::Io(err) => write!(f, "qrexec I/O error: {err}"),
        }
    }
}

impl std::error::Error for QubesError {}

impl From<io::Error> for QubesError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Validates a Qubes qube name strictly to prevent flag injection, wildcard targets,
/// shell characters, or accidental `dom0` targeting.
pub fn validate_qube_name(name: &str) -> Result<&str, QubesError> {
    if name.is_empty() || name.len() > MAX_VM_NAME_LEN {
        return Err(QubesError::InvalidVmName(name.to_owned()));
    }
    if name.eq_ignore_ascii_case("dom0") {
        return Err(QubesError::InvalidVmName(name.to_owned()));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err(QubesError::InvalidVmName(name.to_owned()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(QubesError::InvalidVmName(name.to_owned()));
    }
    Ok(name)
}

/// Validates an Oort Qubes RPC service name (`oort.<name>`).
pub fn validate_service_name(name: &str) -> Result<&str, QubesError> {
    if name.is_empty() || name.len() > MAX_SERVICE_NAME_LEN {
        return Err(QubesError::InvalidServiceName(name.to_owned()));
    }
    let Some(rest) = name.strip_prefix("oort.") else {
        return Err(QubesError::InvalidServiceName(name.to_owned()));
    };
    if rest.is_empty() || rest.starts_with('.') || rest.ends_with('.') || rest.contains("..") {
        return Err(QubesError::InvalidServiceName(name.to_owned()));
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(QubesError::InvalidServiceName(name.to_owned()));
    }
    Ok(name)
}

/// Validates the `qrexec-client-vm` executable path without allowing shell arguments.
pub fn validate_qrexec_binary(path: &str) -> Result<&Path, QubesError> {
    if path.is_empty()
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(QubesError::InvalidClientPath(path.to_owned()));
    }
    if path != "qrexec-client-vm" && !path.starts_with('/') {
        return Err(QubesError::InvalidClientPath(path.to_owned()));
    }
    Ok(Path::new(path))
}

/// Enforces exact caller identity inside the Vault qube via `QREXEC_REMOTE_DOMAIN`.
pub fn verify_remote_domain(expected_vm: &str, env_remote: Option<&str>) -> Result<(), QubesError> {
    let expected = validate_qube_name(expected_vm)?;
    let Some(raw_actual) = env_remote else {
        return Err(QubesError::MissingRemoteDomain);
    };
    if raw_actual.is_empty() {
        return Err(QubesError::MissingRemoteDomain);
    }
    let actual = validate_qube_name(raw_actual)?;
    if actual != expected {
        return Err(QubesError::RemoteDomainMismatch {
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        });
    }
    Ok(())
}

/// Returns the validated Qubes RPC service name corresponding to `caller`.
pub fn service_for_caller(config: &QubesConfig, caller: VaultCaller) -> Result<&str, QubesError> {
    let raw = match caller {
        VaultCaller::Screen => config.screen_service.as_str(),
        VaultCaller::Network => config.network_service.as_str(),
    };
    validate_service_name(raw)
}

/// Guard that kills and reaps a detached `qrexec-client-vm` child process on drop.
pub struct QubesChildGuard(Option<Child>);

impl Drop for QubesChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Bidirectional `OIPC` pipe carried over `qrexec-client-vm <vault-vm> <service>`.
pub struct QubesRpcPipe {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

impl QubesRpcPipe {
    /// Connects to the Vault qube over `qrexec-client-vm` without invoking a shell.
    pub fn connect(
        config: &QubesConfig,
        vault_vm_override: Option<&str>,
        caller: VaultCaller,
    ) -> Result<Self, QubesError> {
        let target_vm = validate_qube_name(vault_vm_override.unwrap_or(&config.vault_vm))?;
        let service = service_for_caller(config, caller)?;
        let client_path = validate_qrexec_binary(&config.qrexec_client_path)?;

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (target_vm, service, client_path);
            Err(QubesError::UnsupportedPlatform)
        }

        #[cfg(target_os = "linux")]
        {
            use std::process::{Command, Stdio};

            let mut child = Command::new(client_path)
                .args([target_vm, service])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()?;

            let stdin = match child.stdin.take() {
                Some(stdin) => stdin,
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "missing qrexec stdin pipe",
                    )
                    .into());
                }
            };
            let stdout = match child.stdout.take() {
                Some(stdout) => stdout,
                None => {
                    drop(stdin);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "missing qrexec stdout pipe",
                    )
                    .into());
                }
            };

            Ok(Self {
                child: Some(child),
                stdin: Some(stdin),
                stdout: Some(stdout),
            })
        }
    }

    /// Borrows the read and write ends mutably for synchronous `OIPC` request/response calls.
    pub fn reader_writer_mut(&mut self) -> io::Result<(&mut ChildStdout, &mut ChildStdin)> {
        let stdout = self
            .stdout
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "qrexec stdout closed"))?;
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "qrexec stdin closed"))?;
        Ok((stdout, stdin))
    }

    /// Splits the pipe into owned read/write handles alongside a guard that reaps the child.
    pub fn into_parts(mut self) -> io::Result<(ChildStdout, ChildStdin, QubesChildGuard)> {
        let stdout = self
            .stdout
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "qrexec stdout closed"))?;
        let stdin = self
            .stdin
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "qrexec stdin closed"))?;
        let child = self.child.take();
        Ok((stdout, stdin, QubesChildGuard(child)))
    }
}

impl Drop for QubesRpcPipe {
    fn drop(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Renders the Qubes OS dom0 RPC policy and Vault-qube service wrapper scripts.
/// Requires distinct VM names for Vault, Screen, and Network so isolation holds.
pub fn render_qubes_policy(config: &QubesConfig) -> Result<String, QubesError> {
    let vault_vm = validate_qube_name(&config.vault_vm)?;
    let screen_vm = validate_qube_name(&config.screen_vm)?;
    let network_vm = validate_qube_name(&config.network_vm)?;
    let screen_service = validate_service_name(&config.screen_service)?;
    let network_service = validate_service_name(&config.network_service)?;

    if vault_vm == screen_vm {
        return Err(QubesError::DuplicateRoleVm(vault_vm.to_owned()));
    }
    if vault_vm == network_vm {
        return Err(QubesError::DuplicateRoleVm(vault_vm.to_owned()));
    }
    if screen_vm == network_vm {
        return Err(QubesError::DuplicateRoleVm(screen_vm.to_owned()));
    }

    Ok(format!(
        "# /etc/qubes/policy.d/30-oort.policy (install in dom0)\n\
         {screen_service} * {screen_vm} {vault_vm} allow\n\
         {screen_service} * @anyvm @anyvm deny\n\
         {network_service} * {network_vm} {vault_vm} allow\n\
         {network_service} * @anyvm @anyvm deny\n\
         \n\
         # /etc/qubes-rpc/{screen_service} (install in {vault_vm}, chmod 0755)\n\
         #!/bin/sh\n\
         exec /usr/bin/oort --role vault --qubes --qubes-caller screen\n\
         \n\
         # /etc/qubes-rpc/{network_service} (install in {vault_vm}, chmod 0755)\n\
         #!/bin/sh\n\
         exec /usr/bin/oort --role vault --qubes --qubes-caller network\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> QubesConfig {
        QubesConfig::default()
    }

    #[test]
    fn validates_qube_names_strictly() {
        assert_eq!(validate_qube_name("oortvault").unwrap(), "oortvault");
        assert_eq!(validate_qube_name("oort-net_1").unwrap(), "oort-net_1");

        let too_long = "a".repeat(MAX_VM_NAME_LEN + 1);
        for bad in [
            "",
            "dom0",
            "DOM0",
            "-flag",
            "@anyvm",
            "@dispvm",
            "1bad",
            "bad name",
            "bad;id",
            too_long.as_str(),
        ] {
            assert!(
                matches!(validate_qube_name(bad), Err(QubesError::InvalidVmName(_))),
                "expected invalid VM name for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_service_names_and_client_paths() {
        assert_eq!(
            validate_service_name(SERVICE_VAULT_SCREEN).unwrap(),
            SERVICE_VAULT_SCREEN
        );
        assert_eq!(
            validate_service_name("oort.Custom-1_a").unwrap(),
            "oort.Custom-1_a"
        );

        for bad in [
            "",
            "qubes.VMShell",
            "oort.",
            "oort..foo",
            "oort.foo.",
            "oort.bad name",
        ] {
            assert!(
                matches!(
                    validate_service_name(bad),
                    Err(QubesError::InvalidServiceName(_))
                ),
                "expected invalid service name for {bad:?}"
            );
        }

        assert_eq!(
            validate_qrexec_binary(DEFAULT_QREXEC_CLIENT).unwrap(),
            Path::new(DEFAULT_QREXEC_CLIENT)
        );
        assert_eq!(
            validate_qrexec_binary("qrexec-client-vm").unwrap(),
            Path::new("qrexec-client-vm")
        );
        for bad in ["", "relative/qrexec", "/usr/bin/qrexec --flag", "/bin/a\nb"] {
            assert!(matches!(
                validate_qrexec_binary(bad),
                Err(QubesError::InvalidClientPath(_))
            ));
        }
    }

    #[test]
    fn verifies_remote_domain_fail_closed() {
        assert!(verify_remote_domain("oortgui", Some("oortgui")).is_ok());
        assert!(matches!(
            verify_remote_domain("oortgui", None),
            Err(QubesError::MissingRemoteDomain)
        ));
        assert!(matches!(
            verify_remote_domain("oortgui", Some("")),
            Err(QubesError::MissingRemoteDomain)
        ));
        assert!(matches!(
            verify_remote_domain("oortgui", Some("oortnet")),
            Err(QubesError::RemoteDomainMismatch { .. })
        ));
        assert!(matches!(
            verify_remote_domain("oortgui", Some("dom0")),
            Err(QubesError::InvalidVmName(_))
        ));
    }

    #[test]
    fn renders_policy_and_rejects_duplicate_role_vms() {
        let cfg = sample_config();
        let policy = render_qubes_policy(&cfg).expect("render policy");
        assert!(policy.contains("oort.VaultScreen * oortgui oortvault allow"));
        assert!(policy.contains("oort.VaultScreen * @anyvm @anyvm deny"));
        assert!(policy.contains("oort.VaultNetwork * oortnet oortvault allow"));
        assert!(policy.contains("oort.VaultNetwork * @anyvm @anyvm deny"));
        assert!(policy.contains("exec /usr/bin/oort --role vault --qubes --qubes-caller screen"));
        assert!(policy.contains("exec /usr/bin/oort --role vault --qubes --qubes-caller network"));

        let mut dup = sample_config();
        dup.network_vm = dup.screen_vm.clone();
        assert!(matches!(
            render_qubes_policy(&dup),
            Err(QubesError::DuplicateRoleVm(_))
        ));

        let mut dup_vault = sample_config();
        dup_vault.screen_vm = dup_vault.vault_vm.clone();
        assert!(matches!(
            render_qubes_policy(&dup_vault),
            Err(QubesError::DuplicateRoleVm(_))
        ));
    }

    #[test]
    fn connect_validates_inputs_before_spawning() {
        let mut cfg = sample_config();
        cfg.vault_vm = "dom0".to_owned();
        assert!(matches!(
            QubesRpcPipe::connect(&cfg, None, VaultCaller::Screen),
            Err(QubesError::InvalidVmName(_))
        ));
    }
}
