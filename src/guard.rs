#![allow(dead_code)]

use crate::bus::{Bus0Message, Bus1Message, Bus2Message, Bus3Message, Bus5Message};
use crate::config::Config;
use crate::db::LocalStore;
use crate::fastops::securezero;
use crate::vault::VaultKillSwitch;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

const VAULT_HEADER_FILENAME: &str = "vault.bin";
const WIPE_CHUNK_LEN: usize = 65_536;

/// Suspicious dynamic-library injection environment variables monitored strictly on
/// our own process environment (`SPEC.md` Section 4, Bus 0).
const INJECTION_ENV_VARS: [&str; 2] = ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD"];

/// Specific self-process integrity finding detected by Bus 0.
/// Never queries external processes, hardware serials, MAC addresses, or clipboard state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntegrityFinding {
    InjectedLibraryEnv {
        variable: String,
    },
    DebuggerAttached,
    BinaryHashChanged {
        expected: [u8; 32],
        observed: [u8; 32],
    },
    ExternalAlert {
        detail: String,
    },
}

impl fmt::Display for IntegrityFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InjectedLibraryEnv { variable } => {
                write!(f, "process library injection detected ({variable} is set)")
            }
            Self::DebuggerAttached => {
                write!(f, "debugger attachment flag detected on own process")
            }
            Self::BinaryHashChanged { .. } => {
                write!(
                    f,
                    "on-disk executable BLAKE3 digest changed while Oort was running"
                )
            }
            Self::ExternalAlert { detail } => write!(f, "{detail}"),
        }
    }
}

/// Human owner's explicit decision in the Bus 5 emergency tamper modal (Pillar 2).
/// Oort never auto-wipes files; deletion occurs only on `ConfirmEmergencyWipe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TamperDecision {
    /// Keep all local encrypted files intact while keys remain zeroed and transport frozen.
    KeepEncryptedFilesLocked,
    /// Human owner explicitly confirmed overwriting and unlinking local Oort data files.
    ConfirmEmergencyWipe,
}

/// Summary of files overwritten and unlinked after an owner-confirmed emergency wipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WipeReport {
    pub wiped_files: usize,
    pub missing_files: usize,
}

/// Errors returned by Bus 0 integrity or wipe operations.
#[derive(Debug)]
pub enum GuardError {
    Io(io::Error),
    BusDisconnected(&'static str),
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "guard I/O error: {err}"),
            Self::BusDisconnected(bus) => write!(f, "{bus} channel is closed"),
        }
    }
}

impl std::error::Error for GuardError {}

impl From<io::Error> for GuardError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Bus 0 — Isolated Self-Process Control & Guard supervisor (`SPEC.md` Section 4).
///
/// Upholds Pillar 2 ("Your hardware is your hardware"):
/// - Inspects strictly Oort's own process state (`DYLD_INSERT_LIBRARIES` / `LD_PRELOAD`,
///   own-process debugger flag, and own binary BLAKE3 hash).
/// - On alert: immediately stops and wipes the Bus 1 vault worker, freezes network routing
///   on Bus 3, and surfaces the urgent user-confirmed modal on Bus 5 with an honest
///   `keys_wiped` confirmation status.
/// - Never deletes or modifies any file unless the human owner explicitly sends
///   `Bus0Message::OwnerDecision(TamperDecision::ConfirmEmergencyWipe)`.
pub struct GuardSupervisor {
    binary_path: Option<PathBuf>,
    baseline_binary_hash: Option<[u8; 32]>,
    lockout_active: bool,
    keys_wiped_confirmed: bool,
    findings: Vec<IntegrityFinding>,
    wipe_targets: Vec<PathBuf>,
    last_wipe_report: Option<WipeReport>,
    vault_kill_switch: Option<VaultKillSwitch>,
    vault_process_killer: Option<Box<dyn FnMut() -> bool + Send>>,
    bus1_tx: mpsc::Sender<Bus1Message>,
    bus2_tx: mpsc::Sender<Bus2Message>,
    bus3_tx: mpsc::Sender<Bus3Message>,
    bus5_tx: mpsc::Sender<Bus5Message>,
}

impl GuardSupervisor {
    /// Initializes Bus 0 and records a baseline BLAKE3 digest of Oort's own executable
    /// if readable. Unreadable paths degrade gracefully without false-positive lockouts.
    pub fn new(
        bus1_tx: mpsc::Sender<Bus1Message>,
        bus2_tx: mpsc::Sender<Bus2Message>,
        bus3_tx: mpsc::Sender<Bus3Message>,
        bus5_tx: mpsc::Sender<Bus5Message>,
    ) -> Self {
        let binary_path = env::current_exe().ok();
        let baseline_binary_hash = binary_path
            .as_deref()
            .and_then(|p| hash_file_blake3(p).ok());

        Self {
            binary_path,
            baseline_binary_hash,
            lockout_active: false,
            keys_wiped_confirmed: false,
            findings: Vec::new(),
            wipe_targets: default_local_wipe_targets(),
            last_wipe_report: None,
            vault_kill_switch: None,
            vault_process_killer: None,
            bus1_tx,
            bus2_tx,
            bus3_tx,
            bus5_tx,
        }
    }

    /// Attaches an out-of-band kill switch to the live Bus 1 `VaultWorker` so lockout
    /// deterministically wipes RAM keys and stops the vault even if `bus1_tx` is congested.
    pub fn with_vault_kill_switch(mut self, kill_switch: VaultKillSwitch) -> Self {
        self.vault_kill_switch = Some(kill_switch);
        self
    }

    /// Attaches a process-level terminator used in 4-process isolation mode so Bus 0
    /// kills and reaps the isolated Vault child process on tamper lockout.
    pub fn with_vault_process_killer(
        mut self,
        killer: impl FnMut() -> bool + Send + 'static,
    ) -> Self {
        self.vault_process_killer = Some(Box::new(killer));
        self
    }

    /// Overrides the executable path and baseline BLAKE3 digest (used for deterministic tests).
    pub fn with_binary_baseline(mut self, path: PathBuf) -> io::Result<Self> {
        let digest = hash_file_blake3(&path)?;
        self.binary_path = Some(path);
        self.baseline_binary_hash = Some(digest);
        Ok(self)
    }

    /// Overrides the candidate local data paths subject to user-confirmed emergency wipe.
    pub fn with_wipe_targets(mut self, targets: Vec<PathBuf>) -> Self {
        self.wipe_targets = targets;
        self
    }

    pub fn is_lockout_active(&self) -> bool {
        self.lockout_active
    }

    pub fn keys_wiped_confirmed(&self) -> bool {
        self.keys_wiped_confirmed
    }

    pub fn baseline_binary_hash(&self) -> Option<[u8; 32]> {
        self.baseline_binary_hash
    }

    pub fn findings(&self) -> &[IntegrityFinding] {
        &self.findings
    }

    pub fn last_wipe_report(&self) -> Option<&WipeReport> {
        self.last_wipe_report.as_ref()
    }

    /// Performs a single non-intrusive self-integrity audit on Oort's own process:
    /// 1. `DYLD_INSERT_LIBRARIES` / `LD_PRELOAD` in own process environment.
    /// 2. Own-process debugger flag (`/proc/self/status` TracerPid on Linux; `IsDebuggerPresent` on Windows).
    /// 3. Streaming BLAKE3 verification of own executable against startup baseline.
    ///
    /// If any anomaly is found, immediately coordinates lockout across Bus 1, Bus 3, and Bus 5
    /// without touching or deleting any file on disk.
    pub fn run_audit_once(&mut self) -> Option<IntegrityFinding> {
        if let Some(finding) = self.inspect_self_integrity() {
            self.trigger_coordinated_lockout(finding.clone());
            Some(finding)
        } else {
            None
        }
    }

    /// Synchronously processes a single Bus 0 message (safe to call from an egui frame loop
    /// or inside the async `run` task). Returns `false` when `Bus0Message::Shutdown` arrives.
    pub fn handle_bus_message_now(&mut self, msg: Bus0Message) -> Result<bool, GuardError> {
        match msg {
            Bus0Message::Heartbeat => {
                let _ = self.run_audit_once();
                Ok(true)
            }
            Bus0Message::IntegrityAlert { detail } => {
                self.trigger_coordinated_lockout(IntegrityFinding::ExternalAlert { detail });
                Ok(true)
            }
            Bus0Message::OwnerDecision(decision) => {
                self.apply_owner_decision(decision)?;
                Ok(true)
            }
            Bus0Message::Shutdown => Ok(false),
        }
    }

    /// Runs the async Bus 0 supervisor loop over `bus0_rx`.
    pub async fn run(
        &mut self,
        mut bus0_rx: mpsc::Receiver<Bus0Message>,
    ) -> Result<(), GuardError> {
        let _ = self.run_audit_once();
        while let Some(msg) = bus0_rx.recv().await {
            if !self.handle_bus_message_now(msg)? {
                break;
            }
        }
        Ok(())
    }

    fn inspect_self_integrity(&self) -> Option<IntegrityFinding> {
        let env_pairs = env::vars_os();
        if let Some(finding) = detect_injected_library_vars(env_pairs) {
            return Some(finding);
        }

        if detect_self_debugger_attached() {
            return Some(IntegrityFinding::DebuggerAttached);
        }

        if let (Some(path), Some(expected)) = (&self.binary_path, self.baseline_binary_hash)
            && let Ok(observed) = hash_file_blake3(path)
            && observed != expected
        {
            return Some(IntegrityFinding::BinaryHashChanged { expected, observed });
        }

        None
    }

    fn terminate_vault_and_confirm(&mut self) -> bool {
        if let Some(ref mut killer) = self.vault_process_killer {
            if killer() {
                self.keys_wiped_confirmed = true;
            }
            return self.keys_wiped_confirmed;
        }
        if let Some(ref kill_switch) = self.vault_kill_switch {
            let _ = self.bus1_tx.try_send(Bus1Message::Shutdown);
            if kill_switch.terminate() {
                self.keys_wiped_confirmed = true;
            }
            return self.keys_wiped_confirmed;
        }
        if self.bus1_tx.try_send(Bus1Message::Shutdown).is_ok() {
            self.keys_wiped_confirmed = true;
        }
        self.keys_wiped_confirmed
    }

    /// Immediately stops/wipes the Bus 1 vault worker, freezes transport on Bus 3, and displays
    /// the human-confirmed emergency prompt on Bus 5 with an honest `keys_wiped` status.
    /// Never deletes files automatically.
    pub fn trigger_coordinated_lockout(&mut self, finding: IntegrityFinding) {
        let reason = finding.to_string();
        if !self.findings.contains(&finding) {
            self.findings.push(finding);
        }
        self.lockout_active = true;

        let keys_wiped = self.terminate_vault_and_confirm();
        let _ = self.bus3_tx.try_send(Bus3Message::FreezeTransport);
        let _ = self
            .bus5_tx
            .try_send(Bus5Message::ShowTamperPrompt { reason, keys_wiped });
    }

    fn apply_owner_decision(&mut self, decision: TamperDecision) -> Result<(), GuardError> {
        match decision {
            TamperDecision::KeepEncryptedFilesLocked => {
                // Re-assert vault termination/wipe and transport freeze; leave all files untouched.
                let _ = self.terminate_vault_and_confirm();
                let _ = self.bus3_tx.try_send(Bus3Message::FreezeTransport);
                Ok(())
            }
            TamperDecision::ConfirmEmergencyWipe => {
                // Require an active tamper lockout before honoring an emergency wipe command
                // so stray messages cannot wipe storage during normal operation.
                if !self.lockout_active {
                    return Ok(());
                }
                let _ = self.terminate_vault_and_confirm();
                let _ = self.bus3_tx.try_send(Bus3Message::FreezeTransport);
                let _ = self.bus2_tx.try_send(Bus2Message::FlushAndClose);

                let report = scrub_and_unlink_files(&self.wipe_targets)?;
                self.last_wipe_report = Some(report);
                Ok(())
            }
        }
    }
}

/// Computes a streaming BLAKE3 digest of `path` using a 64 KiB buffer (low RAM footprint).
pub fn hash_file_blake3(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; WIPE_CHUNK_LEN];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Checks an iterator of `(key, value)` environment pairs for non-empty library injection variables.
pub fn detect_injected_library_vars<I, K, V>(vars: I) -> Option<IntegrityFinding>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<std::ffi::OsStr>,
    V: AsRef<std::ffi::OsStr>,
{
    for (k, v) in vars {
        let Some(key_str) = k.as_ref().to_str() else {
            continue;
        };
        if INJECTION_ENV_VARS.contains(&key_str) && !v.as_ref().is_empty() {
            return Some(IntegrityFinding::InjectedLibraryEnv {
                variable: key_str.to_owned(),
            });
        }
    }
    None
}

/// Parses Linux `/proc/self/status` contents and returns `true` only when `TracerPid` is non-zero.
pub fn parse_proc_tracer_pid(status_text: &str) -> bool {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            let trimmed = rest.trim();
            if let Ok(pid) = trimmed.parse::<u64>() {
                return pid != 0;
            }
        }
    }
    false
}

#[cfg(all(target_os = "linux", not(debug_assertions)))]
fn detect_self_debugger_attached() -> bool {
    // Strictly reads our own `/proc/self/status` — never scans `/proc/<other>` or process lists.
    match fs::read_to_string("/proc/self/status") {
        Ok(contents) => parse_proc_tracer_pid(&contents),
        Err(_) => false,
    }
}

#[cfg(all(target_os = "windows", not(debug_assertions)))]
fn detect_self_debugger_attached() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn IsDebuggerPresent() -> i32;
    }
    // Queries strictly the calling process's own PEB BeingDebugged flag.
    unsafe { IsDebuggerPresent() != 0 }
}

#[cfg(any(debug_assertions, not(any(target_os = "linux", target_os = "windows"))))]
fn detect_self_debugger_attached() -> bool {
    false
}

/// Returns Oort's own local files (`oort.sqlite` + WAL/SHM sidecars, `vault.bin`, `config.toml`)
/// that are eligible for overwriting and unlinking ONLY upon explicit owner confirmation.
pub fn default_local_wipe_targets() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(db_path) = LocalStore::default_db_path() {
        let base = db_path.as_os_str();
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = base.to_os_string();
            sidecar.push(suffix);
            paths.push(PathBuf::from(sidecar));
        }
        paths.push(db_path);
    }
    if let Some(dirs) = ProjectDirs::from("org", "oort", "oort") {
        paths.push(
            dirs.data_local_dir()
                .join("vault")
                .join(VAULT_HEADER_FILENAME),
        );
    }
    if let Some(cfg_path) = Config::config_path() {
        paths.push(cfg_path);
    }
    paths
}

/// Overwrites each existing target file with cryptographic random bytes followed by zeros,
/// syncs to disk, and unlinks it. Called exclusively after `TamperDecision::ConfirmEmergencyWipe`.
fn scrub_and_unlink_files(targets: &[PathBuf]) -> io::Result<WipeReport> {
    let mut report = WipeReport::default();
    let mut scratch = vec![0u8; WIPE_CHUNK_LEN];

    for path in targets {
        if !path.exists() {
            report.missing_files += 1;
            continue;
        }

        let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            // Pass 1: overwrite with OS cryptographic randomness (or BLAKE3 stream fallback).
            let _ = file.seek(SeekFrom::Start(0));
            let mut remaining = len;
            while remaining > 0 {
                let step = usize::try_from(remaining.min(WIPE_CHUNK_LEN as u64)).unwrap_or(0);
                if getrandom::fill(&mut scratch[..step]).is_err() {
                    let mut xof = blake3::Hasher::new_derive_key("oort.guard.wipe.v1");
                    xof.update(&remaining.to_le_bytes());
                    xof.finalize_xof().fill(&mut scratch[..step]);
                }
                if file.write_all(&scratch[..step]).is_err() {
                    break;
                }
                remaining -= step as u64;
            }
            let _ = file.sync_all();

            // Pass 2: deterministic zero pass before unlinking.
            securezero(&mut scratch);
            let _ = file.seek(SeekFrom::Start(0));
            let mut remaining_zero = len;
            while remaining_zero > 0 {
                let step = usize::try_from(remaining_zero.min(WIPE_CHUNK_LEN as u64)).unwrap_or(0);
                if file.write_all(&scratch[..step]).is_err() {
                    break;
                }
                remaining_zero -= step as u64;
            }
            let _ = file.sync_all();
        }

        securezero(&mut scratch);
        fs::remove_file(path)?;
        report.wiped_files += 1;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::CHANNEL_CAPACITY;

    #[test]
    fn detects_injection_env_and_parses_proc_tracer_pid_accurately() {
        let clean = [("PATH", "/usr/bin"), ("LD_PRELOAD", "")];
        assert_eq!(detect_injected_library_vars(clean), None);

        let injected = [
            ("HOME", "/home/user"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/hook.dylib"),
        ];
        assert_eq!(
            detect_injected_library_vars(injected),
            Some(IntegrityFinding::InjectedLibraryEnv {
                variable: "DYLD_INSERT_LIBRARIES".to_owned(),
            })
        );

        assert!(!parse_proc_tracer_pid(
            "Name:\toort\nTracerPid:\t0\nUid:\t1000\n"
        ));
        assert!(parse_proc_tracer_pid(
            "Name:\toort\nTracerPid:\t4821\nUid:\t1000\n"
        ));
    }

    #[test]
    fn binary_tamper_locks_keys_and_freezes_transport_without_auto_wiping_files() {
        let unique = format!("oortguardtest{}", std::process::id());
        let dir = env::temp_dir().join(unique);
        fs::create_dir_all(&dir).expect("create temp dir");

        let fake_bin = dir.join("oortbin");
        let precious_db = dir.join("oort.sqlite");
        fs::write(&fake_bin, b"authentic-oort-binary-v1").expect("write bin");
        fs::write(&precious_db, b"encrypted-user-history").expect("write db");

        let (bus1_tx, mut bus1_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus2_tx, mut bus2_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (bus5_tx, mut bus5_rx) = mpsc::channel(CHANNEL_CAPACITY);

        let mut guard = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx)
            .with_binary_baseline(fake_bin.clone())
            .expect("baseline hash")
            .with_wipe_targets(vec![precious_db.clone()]);

        // Mutate the on-disk binary while running -> triggers coordinated lockout.
        fs::write(&fake_bin, b"tampered-oort-binary-v2").expect("tamper bin");
        let finding = guard
            .run_audit_once()
            .expect("binary hash mismatch detected");
        assert!(matches!(
            finding,
            IntegrityFinding::BinaryHashChanged { .. }
        ));
        assert!(guard.is_lockout_active());

        // Bus 1 received Shutdown, Bus 3 froze transport, Bus 5 received confirmed modal prompt.
        assert!(guard.keys_wiped_confirmed());
        assert!(matches!(
            bus1_rx.try_recv().ok(),
            Some(Bus1Message::Shutdown)
        ));
        assert!(matches!(
            bus3_rx.try_recv().ok(),
            Some(Bus3Message::FreezeTransport)
        ));
        assert!(matches!(
            bus5_rx.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: true,
                ..
            })
        ));

        // Pillar 2 guarantee: precious_db MUST still exist untouched before owner decision!
        assert_eq!(
            fs::read(&precious_db).expect("db still intact"),
            b"encrypted-user-history"
        );

        // Owner chooses KeepEncryptedFilesLocked -> file remains intact.
        guard
            .handle_bus_message_now(Bus0Message::OwnerDecision(
                TamperDecision::KeepEncryptedFilesLocked,
            ))
            .expect("keep files decision");
        assert!(precious_db.exists());
        assert!(bus2_rx.try_recv().is_err());

        // Owner explicitly confirms emergency wipe -> Bus 2 flushes/closes and file is scrubbed & unlinked.
        guard
            .handle_bus_message_now(Bus0Message::OwnerDecision(
                TamperDecision::ConfirmEmergencyWipe,
            ))
            .expect("confirm wipe decision");
        assert!(matches!(
            bus2_rx.try_recv().ok(),
            Some(Bus2Message::FlushAndClose)
        ));
        assert!(!precious_db.exists());
        assert_eq!(
            guard.last_wipe_report(),
            Some(&WipeReport {
                wiped_files: 1,
                missing_files: 0,
            })
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unconfirmed_wipe_reports_keys_wiped_false_when_bus1_is_closed() {
        use crate::vault::{TarpitPolicy, VaultWorker};

        let (bus1_tx, bus1_rx) = mpsc::channel(1);
        let (bus2_tx, _bus2_rx) = mpsc::channel(4);
        let (bus3_tx, mut bus3_rx) = mpsc::channel(4);
        let (bus5_tx, mut bus5_rx) = mpsc::channel(4);
        // Simulate nobody listening on Bus 1 and no in-process kill switch.
        drop(bus1_rx);

        let mut guard = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx);
        guard
            .handle_bus_message_now(Bus0Message::IntegrityAlert {
                detail: "test".to_owned(),
            })
            .expect("alert handled");
        assert!(!guard.keys_wiped_confirmed());
        assert!(matches!(
            bus3_rx.try_recv().ok(),
            Some(Bus3Message::FreezeTransport)
        ));
        assert!(matches!(
            bus5_rx.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: false,
                ..
            })
        ));

        // With an attached VaultKillSwitch, even a full/congested Bus 1 channel wipes RAM keys.
        let (full_tx, full_rx) = mpsc::channel(1);
        let (mut handle, kill) = VaultWorker::spawn(
            full_rx,
            TarpitPolicy {
                base_memory_kib: 1_024,
                max_memory_kib: 4_096,
                base_iterations: 1,
                max_extra_iterations: 2,
                parallelism: 1,
            },
        );
        // Pre-fill channel capacity so `try_send` returns Full if worker hasn't drained it yet.
        let _ = full_tx.try_send(Bus1Message::StatusRequest);
        let (b2_tx, _b2_rx) = mpsc::channel(4);
        let (b3_tx, _b3_rx) = mpsc::channel(4);
        let (b5_tx, mut b5_rx) = mpsc::channel(4);
        let mut guard_with_kill =
            GuardSupervisor::new(full_tx.clone(), b2_tx, b3_tx, b5_tx).with_vault_kill_switch(kill);
        guard_with_kill
            .handle_bus_message_now(Bus0Message::IntegrityAlert {
                detail: "congested".to_owned(),
            })
            .expect("alert handled");
        assert!(guard_with_kill.keys_wiped_confirmed());
        assert!(!handle.is_alive());
        assert!(matches!(
            b5_rx.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: true,
                ..
            })
        ));
        drop(full_tx);
        drop(guard_with_kill);
        handle.join();
    }

    #[test]
    fn process_killer_confirms_vault_termination_even_without_bus1_listener() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Case 1: killer returns true -> keys_wiped confirmed even with bus1_rx dropped.
        let (bus1_tx, bus1_rx) = mpsc::channel(1);
        drop(bus1_rx);
        let (bus2_tx, _bus2_rx) = mpsc::channel(4);
        let (bus3_tx, _bus3_rx) = mpsc::channel(4);
        let (bus5_tx, mut bus5_rx) = mpsc::channel(4);
        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);

        let mut guard_ok = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx)
            .with_vault_process_killer(move || {
                called_clone.store(true, Ordering::SeqCst);
                true
            });
        guard_ok
            .handle_bus_message_now(Bus0Message::IntegrityAlert {
                detail: "vault kill ok".to_owned(),
            })
            .expect("alert handled");
        assert!(called.load(Ordering::SeqCst));
        assert!(guard_ok.keys_wiped_confirmed());
        assert!(matches!(
            bus5_rx.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: true,
                ..
            })
        ));

        // Case 2: killer returns false -> keys_wiped honestly reported as false.
        let (bus1_tx2, bus1_rx2) = mpsc::channel(1);
        drop(bus1_rx2);
        let (bus2_tx2, _bus2_rx2) = mpsc::channel(4);
        let (bus3_tx2, _bus3_rx2) = mpsc::channel(4);
        let (bus5_tx2, mut bus5_rx2) = mpsc::channel(4);

        let mut guard_fail = GuardSupervisor::new(bus1_tx2, bus2_tx2, bus3_tx2, bus5_tx2)
            .with_vault_process_killer(|| false);
        guard_fail
            .handle_bus_message_now(Bus0Message::IntegrityAlert {
                detail: "vault kill failed".to_owned(),
            })
            .expect("alert handled");
        assert!(!guard_fail.keys_wiped_confirmed());
        assert!(matches!(
            bus5_rx2.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: false,
                ..
            })
        ));
    }

    #[test]
    fn process_killer_failure_does_not_claim_wipe_even_when_bus1_channel_is_open() {
        let (bus1_tx, _bus1_rx_unread) = mpsc::channel(4);
        let (bus2_tx, _bus2_rx) = mpsc::channel(4);
        let (bus3_tx, _bus3_rx) = mpsc::channel(4);
        let (bus5_tx, mut bus5_rx) = mpsc::channel(4);

        let mut guard = GuardSupervisor::new(bus1_tx, bus2_tx, bus3_tx, bus5_tx)
            .with_vault_process_killer(|| false);
        guard
            .handle_bus_message_now(Bus0Message::IntegrityAlert {
                detail: "kill failed with unread bus1".to_owned(),
            })
            .expect("alert handled");
        assert!(!guard.keys_wiped_confirmed());
        assert!(matches!(
            bus5_rx.try_recv().ok(),
            Some(Bus5Message::ShowTamperPrompt {
                keys_wiped: false,
                ..
            })
        ));
    }
}
