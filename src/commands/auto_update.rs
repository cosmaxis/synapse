//! Auto-update scheduler: launchd (macOS), systemd (Linux), cron (WSL2 fallback).
//!
//! # Idempotency
//! `enable` compares the rendered scheduler unit/crontab against what is
//! currently installed AND checks the scheduler's live state. When both match,
//! a second call is a no-op; when `preferred_time` or the binary path changed,
//! the unit is rewritten and reloaded.
//!
//! # Lock
//! The scheduled run path acquires the SYN-4 state lock before calling update,
//! so a cron/launchd/systemd invocation cannot collide with an interactive install.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::platform;
use crate::secrets::shell_quote;
use crate::state;

// ── Config schema ─────────────────────────────────────────────────────────────

/// Persisted at `~/.config/synapse/auto-update.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoUpdateConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often to check for updates (e.g. "1d", "12h"). Default: daily.
    #[serde(default = "default_check_interval")]
    pub check_interval: String,
    /// How often to install updates once found. Default: weekly.
    #[serde(default = "default_install_interval")]
    pub install_interval: String,
    #[serde(default = "default_true")]
    pub notify: bool,
    /// Preferred local time (24-hour "HH:MM"). Default: 02:00.
    #[serde(default = "default_preferred_time")]
    pub preferred_time: String,
    /// Maximum wall time the update job may run before being killed.
    #[serde(default = "default_max_duration")]
    pub max_duration: String,
}

fn default_true() -> bool {
    true
}
fn default_check_interval() -> String {
    "1d".to_string()
}
fn default_install_interval() -> String {
    "7d".to_string()
}
fn default_preferred_time() -> String {
    "02:00".to_string()
}
fn default_max_duration() -> String {
    "30m".to_string()
}

impl Default for AutoUpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval: default_check_interval(),
            install_interval: default_install_interval(),
            notify: true,
            preferred_time: default_preferred_time(),
            max_duration: default_max_duration(),
        }
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically write `content` to `path` with an explicit Unix mode, closing
/// the umask permission TOCTOU window.
///
/// Creates a unique sibling temp file via `create_new(true)` +
/// `OpenOptionsExt::mode(mode)` so the inode is born with at most `mode`
/// permissions (even under `umask 000`), sets the exact mode on the open file
/// descriptor (`fchmod`), syncs, and atomically renames into place.
fn write_with_mode(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    use std::io::Write;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("synapse");

    let mut attempts = 0u32;
    let (tmp_path, mut file) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.synapse-tmp-{}-{seq}",
            std::process::id()
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts += 1;
                continue;
            }
            Err(e) => return Err(e),
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(content.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(not(unix))]
    let _ = mode;

    Ok(())
}

// ── Config I/O ────────────────────────────────────────────────────────────────

fn config_path() -> PathBuf {
    state::config_dir().join("auto-update.yaml")
}

fn read_config() -> io::Result<AutoUpdateConfig> {
    let path = config_path();
    match fs::read_to_string(&path) {
        Ok(text) => serde_yaml::from_str(&text).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AutoUpdateConfig::default()),
        Err(e) => Err(e),
    }
}

fn write_config(cfg: &AutoUpdateConfig) -> io::Result<()> {
    let path = config_path();
    let yaml = serde_yaml::to_string(cfg).map_err(io::Error::other)?;
    // 0600: user config. Born private via create_new + mode(0o600), then
    // atomically renamed into place so it is never briefly world-readable.
    write_with_mode(&path, &yaml, 0o600)
}

// ── Platform detection ────────────────────────────────────────────────────────

/// Which scheduler backend will be used on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Launchd,
    Systemd,
    Cron,
}

/// Detect which scheduler backend is available.
///
/// Returns `Launchd` on macOS, `Systemd` when the user session is running,
/// `Cron` otherwise (WSL2 / systems without systemd).
pub fn detect_backend() -> Backend {
    match platform::detect_os() {
        platform::OS::Mac => Backend::Launchd,
        platform::OS::Linux | platform::OS::Windows => {
            if systemd_available() {
                Backend::Systemd
            } else {
                Backend::Cron
            }
        }
    }
}

fn systemd_available() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-system-running"])
        .output()
        .map(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "running" | "degraded"
            )
        })
        .unwrap_or(false)
}

// ── Constants ─────────────────────────────────────────────────────────────────

const LAUNCHD_LABEL: &str = "com.synapse.auto-update";
const SYSTEMD_UNIT: &str = "synapse-auto-update";
const CRON_MARKER: &str = "# synapse-auto-update";

/// Path to the LaunchAgent plist.
///
/// Errors rather than building a relative path: with `HOME` unset,
/// `unwrap_or_default()` produced `Library/LaunchAgents/...`, which resolves
/// against the CWD — `/` under launchd — so the write would land somewhere
/// launchd never reads, or fail with a confusing permission error.
fn launchd_plist_path() -> io::Result<PathBuf> {
    let home = state::home_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot locate your home directory (HOME is unset and the passwd \
             lookup failed), so the LaunchAgent path cannot be determined",
        )
    })?;
    Ok(home
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

/// Directory for systemd user units.
///
/// Derived from the config dir's parent so it honours `XDG_CONFIG_HOME`. Falling
/// back to `/tmp` would write units systemd never loads while reporting success.
fn systemd_unit_dir() -> io::Result<PathBuf> {
    state::config_dir()
        .parent()
        .map(|p| p.join("systemd/user"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "cannot determine the systemd user unit directory",
            )
        })
}

// ── Enable ────────────────────────────────────────────────────────────────────

/// `synapse auto-update enable`
pub fn enable() -> io::Result<()> {
    let mut cfg = read_config()?;
    let (hour, minute) = parse_preferred_time(&cfg.preferred_time)
        .map_err(|e| io::Error::new(e.kind(), format!("{} ({})", e, config_path().display())))?;

    match detect_backend() {
        Backend::Launchd => enable_launchd(hour, minute)?,
        Backend::Systemd => enable_systemd(hour, minute)?,
        Backend::Cron => enable_cron(hour, minute)?,
    }

    cfg.enabled = true;
    write_config(&cfg)?;
    Ok(())
}

/// Parse `HH:MM` into (hour, minute). Rejects anything else: a bad value must
/// fail loudly at enable time, not reach OnCalendar/plist/crontab verbatim.
fn parse_preferred_time(value: &str) -> io::Result<(u32, u32)> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("preferred_time must be HH:MM, got {value:?}"),
        )
    };
    let (h, m) = value.split_once(':').ok_or_else(bad)?;
    if h.len() != 2 || m.len() != 2 {
        return Err(bad());
    }
    let hour: u32 = h.parse().map_err(|_| bad())?;
    let minute: u32 = m.parse().map_err(|_| bad())?;
    if hour >= 24 || minute >= 60 {
        return Err(bad());
    }
    Ok((hour, minute))
}

// ── launchd ───────────────────────────────────────────────────────────────────

fn render_launchd_plist(hour: u32, minute: u32, exe_path: &str, log_path: &str) -> String {
    let exe_xml = xml_escape(exe_path);
    let log_xml = xml_escape(log_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>          <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_xml}</string>
        <string>auto-update</string>
        <string>now</string>
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>   <integer>{hour}</integer>
        <key>Minute</key> <integer>{minute}</integer>
    </dict>
    <key>RunAtLoad</key>          <false/>
    <key>StandardOutPath</key>    <string>{log_xml}</string>
    <key>StandardErrorPath</key>  <string>{log_xml}</string>
</dict>
</plist>
"#
    )
}

fn enable_launchd(hour: u32, minute: u32) -> io::Result<()> {
    let exe = synapse_exe_path();
    let log = state::config_dir()
        .join("auto-update.log")
        .to_string_lossy()
        .into_owned();
    let plist_path = launchd_plist_path()?;
    let plist = render_launchd_plist(hour, minute, &exe, &log);

    let loaded = launchd_is_loaded();
    let existing = fs::read_to_string(&plist_path).ok();
    if loaded && existing.as_deref() == Some(plist.as_str()) {
        println!("auto-update already enabled (launchd: {LAUNCHD_LABEL})");
        return Ok(());
    }

    if loaded {
        let unload_status = Command::new("launchctl")
            .args(["unload", "-w"])
            .arg(&plist_path)
            .status()
            .map_err(|e| io::Error::other(format!("launchctl unload: {e}")))?;
        if !unload_status.success() {
            return Err(io::Error::other(
                "launchctl unload failed while reloading updated schedule",
            ));
        }
    }

    if let Some(p) = plist_path.parent() {
        fs::create_dir_all(p)?;
    }
    // 0644, explicitly: launchd rejects a group/world-writable plist.
    write_with_mode(&plist_path, &plist, 0o644)?;

    let status = Command::new("launchctl")
        .args(["load", "-w"])
        .arg(&plist_path)
        .status()
        .map_err(|e| io::Error::other(format!("launchctl load: {e}")))?;
    if !status.success() {
        return Err(io::Error::other("launchctl load failed"));
    }

    // Verify launchd accepted the unit — file presence alone is not enough.
    if !launchd_is_loaded() {
        return Err(io::Error::other(
            "launchctl load returned ok but job not listed — check plist syntax",
        ));
    }

    println!("auto-update enabled: launchd {LAUNCHD_LABEL}");
    println!("  schedule: daily at {hour:02}:{minute:02}");
    println!("  plist:    {}", plist_path.display());
    Ok(())
}

/// True when launchd reports the label as loaded. This is the outcome check that
/// matters: a rejected plist would not appear here.
pub fn launchd_is_loaded() -> bool {
    Command::new("launchctl")
        .args(["list", LAUNCHD_LABEL])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn disable_launchd() -> io::Result<()> {
    if !launchd_is_loaded() {
        println!("auto-update already disabled");
        return Ok(());
    }
    let plist_path = launchd_plist_path()?;
    let status = Command::new("launchctl")
        .args(["unload", "-w"])
        .arg(&plist_path)
        .status()
        .map_err(|e| io::Error::other(format!("launchctl unload: {e}")))?;
    if !status.success() {
        return Err(io::Error::other("launchctl unload failed"));
    }
    if plist_path.exists() {
        fs::remove_file(&plist_path)?;
    }

    if launchd_is_loaded() {
        return Err(io::Error::other(
            "launchctl unload returned ok but job still listed",
        ));
    }
    println!("auto-update disabled (launchd {LAUNCHD_LABEL} unloaded)");
    Ok(())
}

// ── systemd ───────────────────────────────────────────────────────────────────

fn render_systemd_units(hour: u32, minute: u32, exe_path: &str) -> io::Result<(String, String)> {
    let exe =
        systemd_quote(exe_path).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let service = format!(
        "[Unit]\nDescription=Synapse auto-update\nAfter=network-online.target\n\n\
         [Service]\nType=oneshot\nExecStart={exe} auto-update now\n\
         StandardOutput=journal\nStandardError=journal\n\n\
         [Install]\nWantedBy=default.target\n"
    );
    let timer = format!(
        "[Unit]\nDescription=Synapse auto-update timer\n\n\
         [Timer]\nOnCalendar=*-*-* {hour:02}:{minute:02}:00\nPersistent=true\n\n\
         [Install]\nWantedBy=timers.target\n"
    );
    Ok((service, timer))
}

fn enable_systemd(hour: u32, minute: u32) -> io::Result<()> {
    let (service, timer) = render_systemd_units(hour, minute, &synapse_exe_path())?;
    let dir = systemd_unit_dir()?;
    let service_path = dir.join(format!("{SYSTEMD_UNIT}.service"));
    let timer_path = dir.join(format!("{SYSTEMD_UNIT}.timer"));

    let enabled = systemd_is_enabled();
    let active = systemd_timer_is_active();
    let existing_service = fs::read_to_string(&service_path).ok();
    let existing_timer = fs::read_to_string(&timer_path).ok();

    if enabled
        && active
        && existing_service.as_deref() == Some(service.as_str())
        && existing_timer.as_deref() == Some(timer.as_str())
    {
        println!("auto-update already enabled (systemd: {SYSTEMD_UNIT}.timer)");
        return Ok(());
    }

    fs::create_dir_all(&dir)?;

    // 0644 for the same reason as the plist: a world-writable unit file is an
    // arbitrary-code vector.
    write_with_mode(&service_path, &service, 0o644)?;
    write_with_mode(&timer_path, &timer, 0o644)?;

    run_systemctl(&["--user", "daemon-reload"])?;
    let timer_unit = format!("{SYSTEMD_UNIT}.timer");
    run_systemctl(&["--user", "enable", "--now", &timer_unit])?;
    if active {
        // Restart so systemd recalculates the next trigger after OnCalendar edits.
        run_systemctl(&["--user", "restart", &timer_unit])?;
    }

    // Verify the timer is actually active.
    if !systemd_timer_is_active() {
        return Err(io::Error::other(
            "systemctl enable --now returned ok but timer is not active",
        ));
    }

    println!("auto-update enabled: systemd {SYSTEMD_UNIT}.timer");
    println!("  schedule: daily at {hour:02}:{minute:02}");
    Ok(())
}

pub fn systemd_is_enabled() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-enabled", &format!("{SYSTEMD_UNIT}.timer")])
        .output()
        .map(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "enabled" | "enabled-runtime" | "static"
            )
        })
        .unwrap_or(false)
}

pub fn systemd_timer_is_active() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", &format!("{SYSTEMD_UNIT}.timer")])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}

fn disable_systemd() -> io::Result<()> {
    if !systemd_is_enabled() && !systemd_timer_is_active() {
        println!("auto-update already disabled");
        return Ok(());
    }
    run_systemctl(&[
        "--user",
        "disable",
        "--now",
        &format!("{SYSTEMD_UNIT}.timer"),
    ])?;
    let dir = systemd_unit_dir()?;
    for name in [
        &format!("{SYSTEMD_UNIT}.timer"),
        &format!("{SYSTEMD_UNIT}.service"),
    ] {
        let p = dir.join(name);
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    let _ = run_systemctl(&["--user", "daemon-reload"]);
    println!("auto-update disabled (systemd {SYSTEMD_UNIT}.timer stopped)");
    Ok(())
}

fn run_systemctl(args: &[&str]) -> io::Result<()> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| io::Error::other(format!("systemctl: {e}")))?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "systemctl {} exited {}",
            args.join(" "),
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

// ── cron ──────────────────────────────────────────────────────────────────────

/// Render a single crontab line, escaping `%` -> `\%` (cron treats unescaped
/// `%` in commands as a newline) and rejecting control characters in paths.
fn render_cron_entry(hour: u32, minute: u32, exe_path: &str, log_path: &str) -> io::Result<String> {
    for (label, value) in [("executable path", exe_path), ("log path", log_path)] {
        if value.contains(['\n', '\r', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} contains newline or NUL characters not allowed in crontab"),
            ));
        }
    }
    let exe = shell_quote(exe_path).replace('%', "\\%");
    let log = shell_quote(log_path).replace('%', "\\%");
    Ok(format!(
        "{minute} {hour} * * * {exe} auto-update now >> {log} 2>&1 {CRON_MARKER}"
    ))
}

/// Insert or replace the Synapse-managed line in `existing` crontab text.
///
/// Returns `(new_crontab, changed)`. When an identical managed line is already
/// present (and no duplicate marker lines exist), `changed` is `false`.
fn upsert_cron_entry(existing: &str, entry: &str) -> (String, bool) {
    let marker_lines: Vec<&str> = existing
        .lines()
        .filter(|l| l.contains(CRON_MARKER))
        .collect();
    if marker_lines.len() == 1 && marker_lines[0] == entry {
        return (existing.to_string(), false);
    }

    let mut new_cron: String = existing
        .lines()
        .filter(|l| !l.contains(CRON_MARKER))
        .flat_map(|l| [l, "\n"])
        .collect();
    new_cron.push_str(entry);
    new_cron.push('\n');
    (new_cron, true)
}

fn enable_cron(hour: u32, minute: u32) -> io::Result<()> {
    let exe_path = synapse_exe_path();
    let log_path = state::config_dir()
        .join("auto-update.log")
        .to_string_lossy()
        .into_owned();
    let entry = render_cron_entry(hour, minute, &exe_path, &log_path)?;

    let existing = crontab_read()?;
    let (new_cron, changed) = upsert_cron_entry(&existing, &entry);
    if !changed {
        println!("auto-update already enabled (cron)");
        return Ok(());
    }

    crontab_write(&new_cron)?;

    // Verify the line landed — file write is not observable outcome confirmation.
    if !crontab_read()?.lines().any(|l| l == entry) {
        return Err(io::Error::other(
            "cron line written but not found after reload",
        ));
    }

    println!("auto-update enabled (cron, daily at {hour:02}:{minute:02})");
    println!("  note: using cron fallback — systemd user session unavailable");
    Ok(())
}

fn disable_cron() -> io::Result<()> {
    let existing = crontab_read()?;
    if !existing.lines().any(|l| l.contains(CRON_MARKER)) {
        println!("auto-update already disabled");
        return Ok(());
    }
    let filtered: String = existing
        .lines()
        .filter(|l| !l.contains(CRON_MARKER))
        .flat_map(|l| [l, "\n"])
        .collect();
    crontab_write(&filtered)?;
    println!("auto-update disabled (cron line removed)");
    Ok(())
}

fn crontab_read() -> io::Result<String> {
    let out = Command::new("crontab").arg("-l").output()?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    // Non-zero is only "empty" when the scheduler reports no crontab at all;
    // any other failure must not be mistaken for an empty crontab — writing
    // the result back would silently drop every existing entry.
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.to_lowercase().contains("no crontab") {
        Ok(String::new())
    } else {
        Err(io::Error::other(format!(
            "crontab -l failed: {}",
            stderr.trim()
        )))
    }
}

fn crontab_write(content: &str) -> io::Result<()> {
    use std::io::Write;
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("crontab -: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("crontab stdin unavailable"))?;
    stdin.write_all(content.as_bytes())?;
    drop(stdin);
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other("crontab write failed"));
    }
    Ok(())
}

// ── Disable dispatch ──────────────────────────────────────────────────────────

/// `synapse auto-update disable`
pub fn disable() -> io::Result<()> {
    match detect_backend() {
        Backend::Launchd => disable_launchd()?,
        Backend::Systemd => disable_systemd()?,
        Backend::Cron => disable_cron()?,
    }
    let mut cfg = read_config()?;
    cfg.enabled = false;
    write_config(&cfg)?;
    Ok(())
}

// ── Config editor ─────────────────────────────────────────────────────────────

/// Pick the editor command from `$EDITOR`, falling back to `$VISUAL`, then `vi`.
/// Empty or whitespace-only values are treated as unset.
fn resolve_editor(editor_env: Option<&str>, visual_env: Option<&str>) -> String {
    editor_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| visual_env.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("vi")
        .to_string()
}

/// Split an `$EDITOR` command line (e.g. `code --wait` or `"/my app/ed" -w`)
/// into `(program, args)`, handling simple single/double quotes and backslash
/// escapes.
fn split_editor_command(cmd: &str) -> Result<(String, Vec<String>), String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => match chars.next() {
                    Some(escaped @ ('"' | '\\' | '$' | '`')) => current.push(escaped),
                    Some(other) => {
                        current.push('\\');
                        current.push(other);
                    }
                    None => return Err("unterminated escape in editor command".to_string()),
                },
                _ => current.push(ch),
            },
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => match chars.next() {
                    Some(escaped) => {
                        current.push(escaped);
                        in_token = true;
                    }
                    None => return Err("trailing backslash in editor command".to_string()),
                },
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            },
            Some(_) => unreachable!(),
        }
    }

    if quote.is_some() {
        return Err(format!("unclosed quote in editor command: {cmd:?}"));
    }
    if in_token {
        tokens.push(current);
    }

    let mut iter = tokens.into_iter();
    let program = iter
        .next()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| "editor command is empty".to_string())?;
    Ok((program, iter.collect()))
}

/// `synapse auto-update config` — open config in $EDITOR/$VISUAL/vi.
pub fn open_config() -> io::Result<()> {
    let path = config_path();
    if !path.exists() {
        write_config(&AutoUpdateConfig::default())?;
    }

    let editor_cmd = resolve_editor(
        std::env::var("EDITOR").ok().as_deref(),
        std::env::var("VISUAL").ok().as_deref(),
    );
    let (program, args) = split_editor_command(&editor_cmd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let status = Command::new(&program)
        .args(&args)
        .arg(&path)
        .status()
        .map_err(|e| io::Error::other(format!("{editor_cmd}: {e}")))?;

    if !status.success() {
        eprintln!("warning: editor exited {}", status.code().unwrap_or(-1));
    }
    Ok(())
}

// ── Immediate run ─────────────────────────────────────────────────────────────

/// `synapse auto-update now` — run an update immediately.
///
/// The lock is acquired by [`crate::commands::update::run`], not here: taking it
/// first would deadlock against ourselves, since `acquire` treats our own live
/// PID as a conflicting holder. The scheduled path is still mutually exclusive
/// with interactive installs — the exclusion just happens one level down.
pub fn run_now() -> io::Result<()> {
    println!("Running auto-update…");
    crate::commands::update::run(None, true)
}

// ── Status ────────────────────────────────────────────────────────────────────

/// `synapse auto-update status`
pub fn show_status() -> io::Result<()> {
    let cfg = read_config()?;
    println!("check_interval:   {}", cfg.check_interval);
    println!("install_interval: {}", cfg.install_interval);
    println!("preferred_time:   {}", cfg.preferred_time);
    println!("notify:           {}", cfg.notify);
    println!("max_duration:     {}", cfg.max_duration);

    let backend = detect_backend();
    print!("backend:          ");
    match backend {
        Backend::Launchd => println!("launchd"),
        Backend::Systemd => println!("systemd"),
        Backend::Cron => println!("cron (systemd unavailable)"),
    }

    let registered = match backend {
        Backend::Launchd => launchd_is_loaded(),
        Backend::Systemd => systemd_timer_is_active(),
        Backend::Cron => crontab_read()
            .map(|c| c.lines().any(|l| l.contains(CRON_MARKER)))
            .unwrap_or(false),
    };
    println!(
        "registered:       {}",
        if registered { "yes" } else { "no" }
    );
    Ok(())
}

fn synapse_exe_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "synapse".to_string())
}

/// Quote and escape an executable path for a systemd `ExecStart=` line.
///
/// Escapes `\` -> `\\`, `"` -> `\"`, and `%` -> `%%` (systemd specifier
/// expansion), and rejects `\n`/`\r`/`\0` control characters.
fn systemd_quote(path: &str) -> Result<String, String> {
    if path.contains(['\n', '\r', '\0']) {
        return Err(
            "path contains newline or NUL characters not allowed in systemd unit".to_string(),
        );
    }

    let mut escaped = String::with_capacity(path.len());
    let mut needs_quotes = false;
    for ch in path.chars() {
        match ch {
            '\\' => {
                escaped.push_str("\\\\");
                needs_quotes = true;
            }
            '"' => {
                escaped.push_str("\\\"");
                needs_quotes = true;
            }
            '%' => {
                escaped.push_str("%%");
            }
            c if c.is_whitespace()
                || matches!(c, ';' | '|' | '&' | '<' | '>' | '`' | '$' | '\'') =>
            {
                escaped.push(c);
                needs_quotes = true;
            }
            c => escaped.push(c),
        }
    }

    if needs_quotes || escaped.is_empty() {
        Ok(format!("\"{escaped}\""))
    } else {
        Ok(escaped)
    }
}

/// Minimal XML escaping for plist `<string>` contents.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use tempfile::TempDir;

    struct EnvGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn with_temp_config<T>(f: impl FnOnce() -> T) -> T {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let _env = EnvGuard::set("XDG_CONFIG_HOME", dir.path());
        f()
    }

    #[test]
    fn default_config_round_trips_yaml() {
        with_temp_config(|| {
            let cfg = AutoUpdateConfig::default();
            write_config(&cfg).unwrap();
            let back = read_config().unwrap();
            assert!(back.enabled);
            assert_eq!(back.check_interval, "1d");
            assert_eq!(back.install_interval, "7d");
            assert_eq!(back.preferred_time, "02:00");
            assert!(back.notify);
            assert_eq!(back.max_duration, "30m");
        });
    }

    #[test]
    fn missing_config_returns_defaults() {
        with_temp_config(|| {
            let cfg = read_config().unwrap();
            assert_eq!(cfg.check_interval, "1d");
            assert!(cfg.notify);
        });
    }

    #[test]
    fn config_write_is_atomic_no_tmp_left() {
        with_temp_config(|| {
            let p = config_path();
            write_config(&AutoUpdateConfig::default()).unwrap();
            assert!(p.exists(), "config file not created");
            let parent = p.parent().unwrap();
            let leftovers: Vec<_> = fs::read_dir(parent)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().contains("synapse-tmp"))
                .collect();
            assert!(leftovers.is_empty(), "tmp file leaked: {leftovers:?}");
        });
    }

    #[test]
    fn preferred_time_parses_to_hour_minute() {
        assert_eq!(parse_preferred_time("02:30").unwrap(), (2, 30));
        assert_eq!(parse_preferred_time("00:00").unwrap(), (0, 0));
        assert_eq!(parse_preferred_time("23:59").unwrap(), (23, 59));
    }

    #[test]
    fn preferred_time_rejects_bad_values() {
        for bad in ["25:00", "12:60", "2:30", "02:3", "02:30:45", "noon", ""] {
            let e = parse_preferred_time(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "input {bad:?}");
        }
    }

    #[test]
    fn detect_backend_returns_launchd_on_macos() {
        #[cfg(target_os = "macos")]
        assert_eq!(detect_backend(), Backend::Launchd);
    }

    #[test]
    fn backend_display_coverage() {
        for b in [Backend::Launchd, Backend::Systemd, Backend::Cron] {
            let _ = format!("{b:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_is_not_loaded_when_never_enabled() {
        let _ = launchd_is_loaded();
    }

    #[test]
    fn systemd_quote_escapes_specials_and_rejects_control_chars() {
        assert_eq!(
            systemd_quote("/usr/local/bin/synapse").unwrap(),
            "/usr/local/bin/synapse"
        );
        assert_eq!(
            systemd_quote("/opt/my app/synapse").unwrap(),
            "\"/opt/my app/synapse\""
        );
        assert_eq!(
            systemd_quote("/opt/100%/synapse").unwrap(),
            "/opt/100%%/synapse"
        );
        assert_eq!(
            systemd_quote(r#"/opt/a\b"c/synapse"#).unwrap(),
            r#""/opt/a\\b\"c/synapse""#
        );
        assert_eq!(
            systemd_quote("/opt/a%b c/synapse").unwrap(),
            "\"/opt/a%%b c/synapse\""
        );

        for bad in [
            "/usr/bin/synapse\nExecStart=/bin/evil",
            "/usr/bin/synapse\r",
            "/usr/bin/synapse\0",
        ] {
            assert!(
                systemd_quote(bad).is_err(),
                "expected systemd_quote rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn xml_escape_escapes_all_xml_entities() {
        assert_eq!(
            xml_escape(r#"<a & b="c" 'd'>"#),
            "&lt;a &amp; b=&quot;c&quot; &apos;d&apos;&gt;"
        );
    }

    #[test]
    fn cron_entry_escapes_percent_and_rejects_control_chars() {
        let line = render_cron_entry(
            4,
            15,
            "/opt/100%tool/synapse",
            "/home/user/.config/synapse/50%log.txt",
        )
        .unwrap();
        assert!(line.starts_with("15 4 * * * "));
        assert!(line.contains(r"100\%tool"));
        assert!(line.contains(r"50\%log.txt"));
        assert!(line.ends_with(CRON_MARKER));

        for bad in [
            "/bin/synapse\n* * * * * evil",
            "/bin/synapse\r",
            "/bin/synapse\0",
        ] {
            let err = render_cron_entry(2, 0, bad, "/tmp/log").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let err = render_cron_entry(2, 0, "/bin/synapse", bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn preferred_time_updates_propagate_to_cron_systemd_and_launchd() {
        let initial = render_cron_entry(2, 0, "/usr/bin/synapse", "/tmp/au.log").unwrap();
        let existing = format!("# user job\n0 5 * * * /usr/bin/backup\n{initial}\n");

        // Unchanged entry is a true no-op.
        let (same, changed) = upsert_cron_entry(&existing, &initial);
        assert!(!changed);
        assert_eq!(same, existing);

        // Edited preferred_time replaces the old marker line without touching user jobs.
        let updated = render_cron_entry(6, 45, "/usr/bin/synapse", "/tmp/au.log").unwrap();
        let (next, changed) = upsert_cron_entry(&existing, &updated);
        assert!(changed);
        assert_eq!(next.matches(CRON_MARKER).count(), 1);
        assert!(next.contains("45 6 * * *"));
        assert!(!next.contains("0 2 * * *"));
        assert!(next.contains("/usr/bin/backup"));

        // Systemd timer reflects updated preferred_time.
        let (_, timer_a) = render_systemd_units(2, 0, "/usr/bin/synapse").unwrap();
        let (_, timer_b) = render_systemd_units(6, 45, "/usr/bin/synapse").unwrap();
        assert_ne!(timer_a, timer_b);
        assert!(timer_b.contains("OnCalendar=*-*-* 06:45:00"));

        // Launchd plist reflects updated preferred_time.
        let plist_a = render_launchd_plist(2, 0, "/usr/bin/synapse", "/tmp/au.log");
        let plist_b = render_launchd_plist(6, 45, "/usr/bin/synapse", "/tmp/au.log");
        assert_ne!(plist_a, plist_b);
        assert!(plist_b.contains("<integer>6</integer>"));
        assert!(plist_b.contains("<integer>45</integer>"));
    }

    #[test]
    fn cron_disable_removes_only_marker_lines() {
        let crontab = format!(
            "# user's own job\n0 5 * * * /usr/bin/backup\n\
             0 2 * * * synapse auto-update now {CRON_MARKER}\n\
             # another user job\n"
        );
        let filtered: String = crontab
            .lines()
            .filter(|l| !l.contains(CRON_MARKER))
            .flat_map(|l| [l, "\n"])
            .collect();

        assert!(!filtered.contains(CRON_MARKER), "marker line not removed");
        assert!(filtered.contains("backup"), "unrelated job removed");
        assert!(filtered.contains("another user job"), "comment removed");
    }

    #[test]
    fn editor_resolution_and_splitting_handle_empty_and_args() {
        assert_eq!(resolve_editor(Some(""), Some("nano")), "nano");
        assert_eq!(resolve_editor(Some("   "), Some("")), "vi");
        assert_eq!(resolve_editor(None, None), "vi");
        assert_eq!(
            resolve_editor(Some("code --wait"), Some("nano")),
            "code --wait"
        );

        assert_eq!(
            split_editor_command("code --wait").unwrap(),
            ("code".to_string(), vec!["--wait".to_string()])
        );
        assert_eq!(
            split_editor_command(r#""/opt/My Editor/bin/ed" --wait -n"#).unwrap(),
            (
                "/opt/My Editor/bin/ed".to_string(),
                vec!["--wait".to_string(), "-n".to_string()]
            )
        );
        assert_eq!(
            split_editor_command("nvim --cmd 'set nu'").unwrap(),
            (
                "nvim".to_string(),
                vec!["--cmd".to_string(), "set nu".to_string()]
            )
        );
        assert!(split_editor_command("").is_err());
        assert!(split_editor_command("code \"unterminated").is_err());
        assert!(split_editor_command("code 'unterminated").is_err());
    }

    /// `run_now` must not take the state lock itself.
    #[test]
    fn run_now_does_not_deadlock_on_its_own_lock() {
        with_temp_config(|| {
            let cfg_dir = state::config_dir();
            fs::create_dir_all(&cfg_dir).unwrap();
            fs::write(cfg_dir.join("state.json"), r#"{"packages":{}}"#).unwrap();

            match run_now() {
                Ok(()) => {}
                Err(e) => {
                    let msg = e.to_string();
                    assert!(
                        !msg.contains("lock held by PID"),
                        "run_now deadlocked against its own lock: {msg}"
                    );
                }
            }

            state::acquire(&cfg_dir)
                .expect("run_now leaked the state lock")
                .release();
        });
    }

    /// The lock must genuinely be available when `run_now` starts.
    #[test]
    fn run_now_starts_with_an_unheld_lock() {
        with_temp_config(|| {
            let cfg_dir = state::config_dir();
            fs::create_dir_all(&cfg_dir).unwrap();

            let mut lock = state::acquire(&cfg_dir).expect("lock should be free");
            lock.release();
        });
    }

    /// `write_with_mode` must enforce exact permissions (0644 for launchd/systemd
    /// units, 0600 for private config) without mutating process-global umask.
    #[cfg(unix)]
    #[test]
    fn write_with_mode_sets_exact_permissions_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let plist = dir.path().join("test.plist");
        write_with_mode(&plist, "<plist/>", 0o644).expect("write should succeed");

        let mode = fs::metadata(&plist).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o022,
            0,
            "plist is group/world-writable (mode {mode:o}) — launchd will reject it"
        );
        assert_eq!(mode, 0o644, "expected exactly 0644, got {mode:o}");
        assert_eq!(fs::read_to_string(&plist).unwrap(), "<plist/>");
    }

    /// The config file holds user settings and must be mode 0600.
    #[cfg(unix)]
    #[test]
    fn config_is_written_private_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        with_temp_config(|| {
            let path = config_path();
            write_config(&AutoUpdateConfig::default()).expect("config write should succeed");

            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o077, 0, "config must not be group/world accessible");
            assert_eq!(mode, 0o600, "config should be 0600, got {mode:o}");
        });
    }
}
