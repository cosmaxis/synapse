//! Shared OMP layout, Skillshare config parsing, path rebasing, and dependency inspection helpers.
//!
//! Centralizes conventions shared across `stack`, `backup`, and `doctor` so
//! profile discovery, Skillshare config resolution, ephemeral socket filtering,
//! cross-home path rebasing, and executable inventory cannot drift apart.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

/// Name of the root (non-namespaced) OMP profile.
pub const DEFAULT_PROFILE: &str = "default";

// ── 1. OMP Root & Profile Discovery ──────────────────────────────────────────

/// Expand a leading `~` or `~/` path prefix against `home`.
pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn resolve_env_path(var: &str, home: &Path) -> Option<PathBuf> {
    let raw = env::var(var).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_tilde(trimmed, home);
    if expanded.is_absolute() {
        Some(expanded)
    } else {
        Some(home.join(expanded))
    }
}

/// Resolve the OMP configuration root for `home`.
///
/// Precedence: `PI_CONFIG_DIR` -> `SYNAPSE_OMP_DIR` -> `<home>/.omp`.
///
/// Callers that also need the standalone agent-directory override should check
/// [`coding_agent_dir_override`] (`PI_CODING_AGENT_DIR`), which redirects only
/// the `agent/` tree without replacing the OMP profile root.
pub fn resolve_omp_root(home: &Path) -> PathBuf {
    if let Some(path) = resolve_env_path("PI_CONFIG_DIR", home) {
        return path;
    }
    if let Some(path) = resolve_env_path("SYNAPSE_OMP_DIR", home) {
        return path;
    }
    home.join(".omp")
}

/// Return the resolved `PI_CODING_AGENT_DIR` override when set and non-empty.
pub fn coding_agent_dir_override(home: &Path) -> Option<PathBuf> {
    resolve_env_path("PI_CODING_AGENT_DIR", home)
}

/// An OMP profile directory discovered under an OMP root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmpProfileDir {
    pub name: String,
    pub path: PathBuf,
    pub is_default: bool,
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 100
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Discover `default` (at `omp_root`) plus every valid directory under
/// `<omp_root>/profiles/*`, including symlinked directories.
///
/// Always returns `default` first, followed by named profiles sorted
/// alphabetically.
pub fn discover_profiles(omp_root: &Path) -> Result<Vec<OmpProfileDir>, String> {
    let mut profiles = vec![OmpProfileDir {
        name: DEFAULT_PROFILE.to_string(),
        path: omp_root.to_path_buf(),
        is_default: true,
    }];

    let profiles_dir = omp_root.join("profiles");
    let dir_meta = match fs::metadata(&profiles_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(profiles),
        Err(err) => {
            return Err(format!(
                "cannot inspect OMP profiles directory {}: {err}",
                profiles_dir.display()
            ))
        }
    };
    if !dir_meta.is_dir() {
        return Ok(profiles);
    }

    let entries = fs::read_dir(&profiles_dir).map_err(|err| {
        format!(
            "cannot read OMP profiles directory {}: {err}",
            profiles_dir.display()
        )
    })?;

    let mut named = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "cannot read entry in OMP profiles directory {}: {err}",
                profiles_dir.display()
            )
        })?;
        let path = entry.path();
        // Follow symlinks via `fs::metadata` so symlinked profile directories
        // are included; broken symlinks or non-directories are skipped.
        let is_dir = fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == DEFAULT_PROFILE || !valid_profile_name(&name) {
            continue;
        }
        named.push(OmpProfileDir {
            name,
            path,
            is_default: false,
        });
    }

    named.sort_by(|a, b| a.name.cmp(&b.name));
    profiles.extend(named);
    Ok(profiles)
}

/// Detect the active OMP profile name from the environment or profile marker
/// files under `omp_root`.
///
/// Checks `OMP_PROFILE`, then `PI_PROFILE`, then common marker/config files
/// (`active-profile`, `current-profile`, `profile`, `config.yml`, `config.yaml`,
/// `settings.json`, `config.json`).
pub fn detect_active_profile(omp_root: &Path) -> Option<String> {
    for var in ["OMP_PROFILE", "PI_PROFILE"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if valid_profile_name(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }

    for filename in ["active-profile", "current-profile", "profile"] {
        let path = omp_root.join(filename);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Some(line) = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))
            {
                if valid_profile_name(line) {
                    return Some(line.to_string());
                }
            }
        }
    }

    for filename in ["config.yml", "config.yaml"] {
        let path = omp_root.join(filename);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(yaml) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
                for key in ["activeProfile", "active_profile"] {
                    if let Some(name) = yaml
                        .get(key)
                        .and_then(serde_yaml::Value::as_str)
                        .map(str::trim)
                        .filter(|name| valid_profile_name(name))
                    {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }

    for filename in ["settings.json", "config.json"] {
        let path = omp_root.join(filename);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                for key in ["activeProfile", "active_profile"] {
                    if let Some(name) = json
                        .get(key)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|name| valid_profile_name(name))
                    {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }

    None
}

// ── 2. Unified Skillshare config.yaml Parser ─────────────────────────────────

/// Parsed Skillshare `config.yaml` layout with resolved absolute paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillshareConfig {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub git_root: Option<PathBuf>,
    pub skills_source: Option<PathBuf>,
    pub agents_source: Option<PathBuf>,
    pub extras_source: Option<PathBuf>,
    pub mcp_source: Option<PathBuf>,
    pub raw_sources: BTreeMap<String, PathBuf>,
}

fn resolve_skillshare_path(
    value: &serde_yaml::Value,
    config_dir: &Path,
    home: &Path,
) -> Result<PathBuf, String> {
    let raw = value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Skillshare source path must be a nonempty string".to_string())?;
    if (raw.starts_with('~') && raw != "~" && !raw.starts_with("~/")) || raw.starts_with('$') {
        return Err(format!(
            "unsupported Skillshare source path expansion: {raw:?}"
        ));
    }
    let expanded = expand_tilde(raw, home);
    Ok(if expanded.is_absolute() {
        expanded
    } else {
        config_dir.join(expanded)
    })
}

/// Load and parse Skillshare's `config.yaml` for `home`.
///
/// Looks in `SYNAPSE_SKILLSHARE_CONFIG`, then `$XDG_CONFIG_HOME/skillshare/config.yaml`,
/// then `<home>/.config/skillshare/config.yaml`. Returns `Ok(None)` when the
/// configuration file does not exist.
pub fn load_skillshare_config(home: &Path) -> Result<Option<SkillshareConfig>, String> {
    let config_file = if let Some(path) = resolve_env_path("SYNAPSE_SKILLSHARE_CONFIG", home) {
        path
    } else if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed).join("skillshare/config.yaml")
        } else {
            home.join(".config/skillshare/config.yaml")
        }
    } else {
        home.join(".config/skillshare/config.yaml")
    };

    load_skillshare_config_from(&config_file, home)
}

/// Load and parse a specific Skillshare `config.yaml` file, expanding `~/`
/// against `home` and relative paths against the file's parent directory.
pub fn load_skillshare_config_from(
    config_file: &Path,
    home: &Path,
) -> Result<Option<SkillshareConfig>, String> {
    let text = match fs::read_to_string(config_file) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot read Skillshare config {}: {err}",
                config_file.display()
            ))
        }
    };

    let yaml: serde_yaml::Value = serde_yaml::from_str(&text)
        .map_err(|err| format!("invalid Skillshare config {}: {err}", config_file.display()))?;
    if !yaml.is_mapping() {
        return Err(format!(
            "Skillshare config {} must be a YAML mapping",
            config_file.display()
        ));
    }

    let config_dir = config_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut raw_sources = BTreeMap::new();
    let sources_map = match yaml.get("sources").filter(|v| !v.is_null()) {
        Some(val) => Some(
            val.as_mapping()
                .ok_or_else(|| "Skillshare `sources` must be a mapping".to_string())?,
        ),
        None => None,
    };

    if let Some(mapping) = sources_map {
        for (key, value) in mapping {
            let key_str = key
                .as_str()
                .ok_or_else(|| "Skillshare `sources` keys must be strings".to_string())?;
            if value.is_null() {
                continue;
            }
            let resolved = resolve_skillshare_path(value, &config_dir, home)?;
            raw_sources.insert(key_str.to_string(), resolved);
        }
    }

    let legacy_source = |key: &str| -> Result<Option<PathBuf>, String> {
        match yaml.get(key).filter(|v| !v.is_null()) {
            Some(val) => Ok(Some(resolve_skillshare_path(val, &config_dir, home)?)),
            None => Ok(None),
        }
    };

    let skills_source = match raw_sources.get("skills").cloned() {
        Some(path) => Some(path),
        None => {
            let legacy = legacy_source("source")?;
            if let Some(path) = &legacy {
                raw_sources.insert("skills".to_string(), path.clone());
            }
            legacy
        }
    };
    let agents_source = match raw_sources.get("agents").cloned() {
        Some(path) => Some(path),
        None => {
            let legacy = legacy_source("agents_source")?;
            if let Some(path) = &legacy {
                raw_sources.insert("agents".to_string(), path.clone());
            }
            legacy
        }
    };
    let extras_source = match raw_sources.get("extras").cloned() {
        Some(path) => Some(path),
        None => {
            let legacy = legacy_source("extras_source")?;
            if let Some(path) = &legacy {
                raw_sources.insert("extras".to_string(), path.clone());
            }
            legacy
        }
    };
    let mcp_source = raw_sources.get("mcp").cloned();

    let git_root_scope = match yaml.get("git_root").filter(|v| !v.is_null()) {
        None => "skills",
        Some(val) => val
            .as_str()
            .ok_or_else(|| "Skillshare `git_root` must be a string".to_string())?,
    };
    let git_root = match git_root_scope {
        "root" => Some(config_dir.clone()),
        "skills" => Some(
            skills_source
                .clone()
                .unwrap_or_else(|| config_dir.join("skills")),
        ),
        "agents" => Some(
            agents_source
                .clone()
                .unwrap_or_else(|| config_dir.join("agents")),
        ),
        "extras" => Some(
            extras_source
                .clone()
                .unwrap_or_else(|| config_dir.join("extras")),
        ),
        other => {
            return Err(format!("unsupported Skillshare git_root {other:?}"));
        }
    };

    Ok(Some(SkillshareConfig {
        config_dir,
        config_file: config_file.to_path_buf(),
        git_root,
        skills_source,
        agents_source,
        extras_source,
        mcp_source,
        raw_sources,
    }))
}

// ── 3. Ephemeral Runtime Socket & Browser Lock Classification ────────────────

fn is_browser_singleton_name(name: Option<&OsStr>) -> bool {
    matches!(
        name.and_then(OsStr::to_str),
        Some("SingletonSocket" | "SingletonLock" | "SingletonCookie")
    )
}

fn is_omp_ephemeral_subpath(subpath: &Path) -> bool {
    let file_name = subpath.file_name();
    let parent = subpath.parent();

    // <root>/run/daemon/{daemon,touch}.sock
    if parent == Some(Path::new("run/daemon"))
        && matches!(
            file_name.and_then(OsStr::to_str),
            Some("daemon.sock" | "touch.sock")
        )
    {
        return true;
    }

    // <root>/run/daemons/*/broker.sock
    if subpath.starts_with("run/daemons")
        && parent != Some(Path::new("run/daemons"))
        && file_name == Some(OsStr::new("broker.sock"))
    {
        return true;
    }

    // <root>/run/.../omp.browser.headless.profile/Singleton{Socket,Lock,Cookie}
    if subpath.starts_with("run")
        && parent.and_then(Path::file_name) == Some(OsStr::new("omp.browser.headless.profile"))
        && is_browser_singleton_name(file_name)
    {
        return true;
    }

    // <root>/browser-profiles/.../Singleton{Socket,Lock,Cookie}
    if subpath.starts_with("browser-profiles") && is_browser_singleton_name(file_name) {
        return true;
    }

    false
}

/// Return `true` when `rel_to_home` is an ephemeral runtime socket or Chromium
/// singleton lock that should be skipped during capture/backup.
///
/// Covers root OMP (`<omp>/...`), per-profile OMP (`<omp>/profiles/<name>/...`),
/// and OpenSSH multiplexed agent sockets (`.ssh/agent/s.*`).
pub fn is_ephemeral_runtime_path(rel_to_home: &Path, omp_rel: &Path) -> bool {
    // .ssh/agent/s.*
    if rel_to_home.parent() == Some(Path::new(".ssh/agent"))
        && rel_to_home
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with("s."))
    {
        return true;
    }

    let Ok(under_omp) = rel_to_home.strip_prefix(omp_rel) else {
        return false;
    };

    if is_omp_ephemeral_subpath(under_omp) {
        return true;
    }

    // Check per-profile layout: <omp>/profiles/<name>/<rest...>
    if let Ok(after_profiles) = under_omp.strip_prefix("profiles") {
        let mut components = after_profiles.components();
        if matches!(components.next(), Some(Component::Normal(_))) {
            let profile_subpath = components.as_path();
            if !profile_subpath.as_os_str().is_empty() && is_omp_ephemeral_subpath(profile_subpath)
            {
                return true;
            }
        }
    }

    false
}

// ── 4. Cross-Home Path Rebasing & Non-Migratable Path Detection ──────────────

/// Summary of cross-home path rebasing and non-migratable path findings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebaseReport {
    pub rebased_count: usize,
    pub non_migratable: Vec<NonMigratablePath>,
}

/// An absolute host-specific path referenced in a migrated file that does not
/// exist on the target machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonMigratablePath {
    pub source_file: PathBuf,
    pub referenced_path: String,
    pub reason: String,
}

fn trim_trailing_slashes(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_path_boundary_before(ch: Option<char>) -> bool {
    ch.is_none_or(|c| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '=' | ':' | '(' | '[' | '{' | ',' | ';')
    })
}

fn is_path_boundary_after(ch: Option<char>) -> bool {
    ch.is_none_or(|c| {
        c == '/'
            || c == ':'
            || c.is_whitespace()
            || matches!(c, '\'' | '"' | ')' | ']' | '}' | ',' | ';')
    })
}

/// Rewrite boundary-delimited occurrences of `old_home` (raw and canonicalized)
/// in `value` to `new_home`, returning `(rewritten, replacement_count)`.
///
/// Partial prefix matches such as `/Users/alice` inside `/Users/alice2` are
/// never rewritten.
pub fn rebase_path_string(value: &str, old_home: &Path, new_home: &Path) -> (String, usize) {
    let Some(new_str) = trim_trailing_slashes(new_home) else {
        return (value.to_string(), 0);
    };
    let mut needles = Vec::new();
    if let Some(raw) = trim_trailing_slashes(old_home) {
        if raw != new_str {
            needles.push(raw);
        }
    }
    if let Ok(canonical) = fs::canonicalize(old_home) {
        if let Some(canon_str) = trim_trailing_slashes(&canonical) {
            if canon_str != new_str && !needles.contains(&canon_str) {
                needles.push(canon_str);
            }
        }
    }
    if needles.is_empty() {
        return (value.to_string(), 0);
    }
    // Match longer form first (e.g. `/private/var/...` before `/var/...`).
    needles.sort_by_key(|a| std::cmp::Reverse(a.len()));

    let mut out = String::with_capacity(value.len());
    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < value.len() {
        let before = value[..idx].chars().next_back();
        let rest = &value[idx..];
        let mut matched: Option<usize> = None;
        if is_path_boundary_before(before) {
            for needle in &needles {
                if rest.starts_with(needle.as_str()) {
                    let after = rest[needle.len()..].chars().next();
                    if is_path_boundary_after(after) {
                        matched = Some(needle.len());
                        break;
                    }
                }
            }
        }

        if let Some(len) = matched {
            out.push_str(&new_str);
            count += 1;
            idx += len;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            idx += ch.len_utf8();
        }
    }

    (out, count)
}

/// Recursively rebase string values inside a JSON tree from `old_home` to
/// `new_home`, preserving portable `${HOME}` references intact.
///
/// Returns the total number of rebased occurrences.
pub fn rebase_json_value(value: &mut Value, old_home: &Path, new_home: &Path) -> usize {
    match value {
        Value::Object(map) => map
            .values_mut()
            .map(|child| rebase_json_value(child, old_home, new_home))
            .sum(),
        Value::Array(items) => items
            .iter_mut()
            .map(|child| rebase_json_value(child, old_home, new_home))
            .sum(),
        Value::String(text) => {
            let (rebased, count) = rebase_path_string(text, old_home, new_home);
            if count > 0 {
                *text = rebased;
            }
            count
        }
        _ => 0,
    }
}

/// Rebase boundary-delimited occurrences of `old_home` to `new_home` in YAML or
/// plain-text configuration files.
pub fn rebase_yaml_or_text(content: &str, old_home: &Path, new_home: &Path) -> (String, usize) {
    rebase_path_string(content, old_home, new_home)
}

fn is_benign_system_path(path: &Path) -> bool {
    const BENIGN_PREFIXES: &[&str] = &[
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/dev",
        "/tmp",
        "/var/tmp",
        "/private/tmp",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/passwd",
        "/proc",
        "/sys",
    ];
    BENIGN_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

fn is_migratable_host_root(path: &Path) -> bool {
    const HOST_ROOTS: &[&str] = &[
        "/opt",
        "/Volumes",
        "/Users",
        "/home",
        "/usr/local",
        "/Applications",
        "/Library",
        "/nix",
        "/mnt",
        "/media",
        "/srv",
        "/var",
        "/private",
        "/root",
    ];
    HOST_ROOTS
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

/// Scan `text` for absolute host-specific paths outside `old_home` and
/// `new_home` that do not exist on the target machine.
///
/// Standard system paths (`/usr/bin`, `/bin`, `/dev/null`, `/tmp`, `/etc/ssl`,
/// etc.), URLs (`https://...`), and paths existing on disk are excluded.
pub fn scan_non_migratable_paths(
    source_file: &Path,
    text: &str,
    old_home: &Path,
    new_home: &Path,
) -> Vec<NonMigratablePath> {
    let mut home_roots: Vec<PathBuf> = vec![old_home.to_path_buf(), new_home.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(old_home) {
        home_roots.push(canon);
    }
    if let Ok(canon) = fs::canonicalize(new_home) {
        home_roots.push(canon);
    }

    let mut seen = HashSet::new();
    let mut findings = Vec::new();

    for raw_token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | ';' | ',' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '`'
            )
    }) {
        if raw_token.is_empty() || raw_token.contains("://") {
            continue;
        }
        // Handle KEY=VALUE / --flag=/path/here and colon-delimited path lists.
        let rhs = raw_token
            .rsplit_once('=')
            .map_or(raw_token, |(_, value)| value);
        for segment in rhs.split(':') {
            if !segment.starts_with('/')
                || segment.len() < 2
                || segment.starts_with("//")
                || segment.starts_with("/*")
                || segment.contains('$')
            {
                continue;
            }
            let candidate = Path::new(segment);
            if home_roots.iter().any(|root| candidate.starts_with(root)) {
                continue;
            }
            if is_benign_system_path(candidate) || !is_migratable_host_root(candidate) {
                continue;
            }
            if candidate.exists() {
                continue;
            }
            if seen.insert(segment.to_string()) {
                findings.push(NonMigratablePath {
                    source_file: source_file.to_path_buf(),
                    referenced_path: segment.to_string(),
                    reason: "absolute path outside home does not exist on this machine".to_string(),
                });
            }
        }
    }

    findings
}

// ── 5. External Executable Inventory & Managed Binary Resolution ─────────────

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Pure-Rust `PATH` lookup that checks Unix executable permission bits
/// (`mode & 0o111 != 0`) without spawning `which`.
pub fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    if name.contains('/') {
        let candidate = PathBuf::from(name);
        return is_executable_file(&candidate).then_some(candidate);
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resolve a Synapse-managed binary (`omp`, `skillshare`, `herdr`, etc.).
///
/// Lookup order:
/// 1. `SYNAPSE_<UPPER>_BIN` environment variable override
/// 2. `$SYNAPSE_PROFILE/bin/<name>`
/// 3. `~/.local/share/synapse/profile/bin/<name>`
/// 4. `PATH` via [`find_executable_in_path`]
pub fn resolve_managed_bin(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let env_key = format!(
        "SYNAPSE_{}_BIN",
        name.to_ascii_uppercase().replace('-', "_")
    );
    if let Ok(override_val) = env::var(&env_key) {
        let trimmed = override_val.trim();
        if !trimmed.is_empty() {
            return find_executable_in_path(trimmed);
        }
    }

    if let Ok(profile) = env::var("SYNAPSE_PROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("bin").join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    if let Some(home) = crate::state::home_dir() {
        let candidate = home.join(".local/share/synapse/profile/bin").join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }

    find_executable_in_path(name)
}

/// Availability record for an external executable or dependency referenced by
/// an OMP profile or MCP configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalDependency {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub available: bool,
    pub resolved_path: Option<PathBuf>,
}

/// Extract sorted `(server_name, command)` pairs from an MCP JSON document's
/// `mcpServers` object.
pub fn extract_mcp_commands(mcp: &Value) -> Vec<(String, String)> {
    let Some(servers) = mcp.get("mcpServers").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut commands: Vec<(String, String)> = servers
        .iter()
        .filter_map(|(server_name, server)| {
            let cmd = server
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|cmd| !cmd.is_empty())?;
            Some((server_name.clone(), cmd.to_string()))
        })
        .collect();
    commands.sort_by(|a, b| a.0.cmp(&b.0));
    commands
}

/// Build an availability inventory of [`ExternalDependency`] entries for all
/// stdio MCP server commands in `mcp`.
pub fn inspect_mcp_dependencies(source: &str, mcp: &Value) -> Vec<ExternalDependency> {
    extract_mcp_commands(mcp)
        .into_iter()
        .map(|(server, command)| {
            let resolved_path = find_executable_in_path(&command);
            ExternalDependency {
                name: command,
                kind: "mcp-command".to_string(),
                source: format!("{source}:{server}"),
                available: resolved_path.is_some(),
                resolved_path,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    struct EnvSnapshot {
        vars: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvSnapshot {
        fn capture(keys: &[&'static str]) -> Self {
            Self {
                vars: keys.iter().map(|&k| (k, env::var_os(k))).collect(),
            }
        }
    }

    impl Drop for EnvSnapshot {
        fn drop(&mut self) {
            for (k, v) in &self.vars {
                match v {
                    Some(val) => env::set_var(k, val),
                    None => env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn resolve_omp_root_respects_precedence_and_coding_agent_override() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["PI_CONFIG_DIR", "SYNAPSE_OMP_DIR", "PI_CODING_AGENT_DIR"]);
        let home = TempDir::new().unwrap();

        env::remove_var("PI_CONFIG_DIR");
        env::remove_var("SYNAPSE_OMP_DIR");
        env::remove_var("PI_CODING_AGENT_DIR");
        assert_eq!(resolve_omp_root(home.path()), home.path().join(".omp"));
        assert_eq!(coding_agent_dir_override(home.path()), None);

        // SYNAPSE_OMP_DIR overrides default.
        let custom_omp = home.path().join("custom-omp");
        env::set_var("SYNAPSE_OMP_DIR", &custom_omp);
        assert_eq!(resolve_omp_root(home.path()), custom_omp);

        // PI_CONFIG_DIR (relative to home) overrides SYNAPSE_OMP_DIR.
        env::set_var("PI_CONFIG_DIR", ".omp-alt");
        assert_eq!(resolve_omp_root(home.path()), home.path().join(".omp-alt"));

        // PI_CONFIG_DIR with ~/ expansion.
        env::set_var("PI_CONFIG_DIR", "~/pi-dir");
        assert_eq!(resolve_omp_root(home.path()), home.path().join("pi-dir"));

        // PI_CODING_AGENT_DIR is surfaced separately.
        env::set_var("PI_CODING_AGENT_DIR", "~/agent-override");
        assert_eq!(
            coding_agent_dir_override(home.path()),
            Some(home.path().join("agent-override"))
        );
    }

    #[test]
    #[cfg(unix)]
    fn discover_profiles_includes_symlinked_dirs_sorted_deterministically() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let omp_root = dir.path().join(".omp");
        let profiles_dir = omp_root.join("profiles");
        fs::create_dir_all(profiles_dir.join("zebra")).unwrap();
        fs::create_dir_all(profiles_dir.join("alpha")).unwrap();
        // Regular file under profiles/ should be ignored.
        fs::write(profiles_dir.join("not-a-dir"), "hello").unwrap();

        // Symlinked directory should be discovered.
        let external = dir.path().join("external-profile");
        fs::create_dir_all(&external).unwrap();
        symlink(&external, profiles_dir.join("beta-link")).unwrap();

        // Broken symlink should be ignored without error.
        symlink(dir.path().join("nonexistent"), profiles_dir.join("broken")).unwrap();

        let profiles = discover_profiles(&omp_root).unwrap();
        let names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["default", "alpha", "beta-link", "zebra"]);
        assert!(profiles[0].is_default);
        assert_eq!(profiles[0].path, omp_root);
        assert!(!profiles[2].is_default);
        assert_eq!(profiles[2].path, profiles_dir.join("beta-link"));
    }

    #[test]
    fn detect_active_profile_checks_env_and_marker_files() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&["OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = TempDir::new().unwrap();
        let omp_root = dir.path();
        assert_eq!(detect_active_profile(omp_root), None);

        // JSON config fallback.
        fs::write(
            omp_root.join("settings.json"),
            r#"{"activeProfile":"json-prof"}"#,
        )
        .unwrap();
        assert_eq!(
            detect_active_profile(omp_root).as_deref(),
            Some("json-prof")
        );

        // YAML config takes precedence over JSON.
        fs::write(omp_root.join("config.yml"), "active_profile: yaml-prof\n").unwrap();
        assert_eq!(
            detect_active_profile(omp_root).as_deref(),
            Some("yaml-prof")
        );

        // Plain active-profile file takes precedence over YAML/JSON.
        fs::write(omp_root.join("active-profile"), "# comment\nwork\n").unwrap();
        assert_eq!(detect_active_profile(omp_root).as_deref(), Some("work"));

        // OMP_PROFILE env var takes top precedence.
        env::set_var("OMP_PROFILE", "env-prof");
        assert_eq!(detect_active_profile(omp_root).as_deref(), Some("env-prof"));
    }

    #[test]
    fn load_skillshare_config_supports_xdg_tilde_relative_and_sources() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "XDG_CONFIG_HOME"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");

        let home = TempDir::new().unwrap();
        let xdg = home.path().join("xdg");
        env::set_var("XDG_CONFIG_HOME", &xdg);

        // Missing config returns Ok(None).
        assert_eq!(load_skillshare_config(home.path()).unwrap(), None);

        let ss_dir = xdg.join("skillshare");
        fs::create_dir_all(&ss_dir).unwrap();
        fs::write(
            ss_dir.join("config.yaml"),
            concat!(
                "git_root: root\n",
                "source: ~/my-skills\n",
                "sources:\n",
                "  agents: rel-agents\n",
                "  extras: /abs/extras\n",
                "  mcp: ~/my-mcp\n",
            ),
        )
        .unwrap();

        let cfg = load_skillshare_config(home.path()).unwrap().unwrap();
        assert_eq!(cfg.config_dir, ss_dir);
        assert_eq!(cfg.config_file, ss_dir.join("config.yaml"));
        assert_eq!(cfg.git_root, Some(ss_dir.clone()));
        assert_eq!(cfg.skills_source, Some(home.path().join("my-skills")));
        assert_eq!(cfg.agents_source, Some(ss_dir.join("rel-agents")));
        assert_eq!(cfg.extras_source, Some(PathBuf::from("/abs/extras")));
        assert_eq!(cfg.mcp_source, Some(home.path().join("my-mcp")));
        assert_eq!(cfg.raw_sources.len(), 4);

        // Fallback to ~/.config/skillshare/config.yaml when XDG_CONFIG_HOME is unset.
        env::remove_var("XDG_CONFIG_HOME");
        let default_ss = home.path().join(".config/skillshare");
        fs::create_dir_all(&default_ss).unwrap();
        fs::write(default_ss.join("config.yaml"), "source: ./skills-local\n").unwrap();

        let cfg2 = load_skillshare_config(home.path()).unwrap().unwrap();
        assert_eq!(cfg2.config_dir, default_ss);
        assert_eq!(cfg2.skills_source, Some(default_ss.join("./skills-local")));
        assert_eq!(cfg2.git_root, Some(default_ss.join("./skills-local")));
    }

    #[test]
    fn ephemeral_runtime_paths_classified_for_root_profiles_and_ssh() {
        let omp = Path::new(".omp");

        let ephemeral = [
            ".omp/run/daemon/daemon.sock",
            ".omp/run/daemon/touch.sock",
            ".omp/run/daemons/worker-1/broker.sock",
            ".omp/run/omp.browser.headless.profile/SingletonSocket",
            ".omp/run/sub/omp.browser.headless.profile/SingletonLock",
            ".omp/run/sub/omp.browser.headless.profile/SingletonCookie",
            ".omp/browser-profiles/default/SingletonSocket",
            ".omp/browser-profiles/work/SingletonLock",
            ".omp/browser-profiles/work/SingletonCookie",
            ".omp/profiles/work/run/daemon/daemon.sock",
            ".omp/profiles/work/run/daemon/touch.sock",
            ".omp/profiles/work/run/daemons/abc/broker.sock",
            ".omp/profiles/work/run/omp.browser.headless.profile/SingletonSocket",
            ".omp/profiles/work/browser-profiles/p1/SingletonLock",
            ".omp/profiles/work/browser-profiles/p1/SingletonCookie",
            ".ssh/agent/s.12345.agent.67890",
        ];
        for path in ephemeral {
            assert!(
                is_ephemeral_runtime_path(Path::new(path), omp),
                "expected ephemeral: {path}"
            );
        }

        let persistent = [
            ".omp/agent/mcp.json",
            ".omp/profiles/work/agent/mcp.json",
            ".omp/browser-profiles/default/Preferences",
            ".omp/profiles/work/browser-profiles/p1/Local State",
            ".omp/run/daemon/other.sock",
            ".omp/run/daemons/broker.sock",
            ".ssh/id_ed25519",
            ".ssh/agent/config",
        ];
        for path in persistent {
            assert!(
                !is_ephemeral_runtime_path(Path::new(path), omp),
                "expected persistent: {path}"
            );
        }
    }

    #[test]
    fn rebase_path_string_json_and_yaml_respect_boundaries() {
        let old_home = Path::new("/Users/alice");
        let new_home = Path::new("/home/bob");

        // Must NOT corrupt partial prefix matches like /Users/alice2 or /Users/alice_bak.
        let (rebased, count) = rebase_path_string(
            "PATH=/Users/alice/bin:/Users/alice2/bin:/Users/alice_bak/bin:/Users/alice",
            old_home,
            new_home,
        );
        assert_eq!(count, 2);
        assert_eq!(
            rebased,
            "PATH=/home/bob/bin:/Users/alice2/bin:/Users/alice_bak/bin:/home/bob"
        );

        // JSON rebasing preserves ${HOME} and rewrites nested strings.
        let mut doc = json!({
            "mcpServers": {
                "demo": {
                    "command": "/Users/alice/.local/bin/server",
                    "args": ["--data", "/Users/alice/data", "--keep", "${HOME}/ok", "--other", "/Users/alice2/x"],
                    "cwd": "/Users/alice"
                }
            }
        });
        let json_count = rebase_json_value(&mut doc, old_home, new_home);
        assert_eq!(json_count, 3);
        assert_eq!(
            doc["mcpServers"]["demo"]["command"],
            "/home/bob/.local/bin/server"
        );
        assert_eq!(doc["mcpServers"]["demo"]["args"][1], "/home/bob/data");
        assert_eq!(doc["mcpServers"]["demo"]["args"][3], "${HOME}/ok");
        assert_eq!(doc["mcpServers"]["demo"]["args"][5], "/Users/alice2/x");
        assert_eq!(doc["mcpServers"]["demo"]["cwd"], "/home/bob");

        // YAML / text rebasing.
        let yaml = "source: /Users/alice/.config/skillshare/skills\nother: '/Users/alice2/x'\n";
        let (rebased_yaml, yaml_count) = rebase_yaml_or_text(yaml, old_home, new_home);
        assert_eq!(yaml_count, 1);
        assert_eq!(
            rebased_yaml,
            "source: /home/bob/.config/skillshare/skills\nother: '/Users/alice2/x'\n"
        );
    }

    #[test]
    fn scan_non_migratable_paths_flags_missing_host_paths_and_ignores_benign_ones() {
        let old_home = Path::new("/Users/alice");
        let new_home = Path::new("/home/bob");
        let text = r#"{
            "url": "https://example.com/opt/homebrew/ignored",
            "cmd": "/opt/synapse-definitely-missing/bin/tool",
            "vol": "/Volumes/ExternalDrive/project",
            "other_user": "/Users/charlie/scripts/run.sh",
            "local_bin": "/usr/local/synapse-missing-tool",
            "home_old": "/Users/alice/.omp/agent",
            "home_new": "/home/bob/.omp/agent",
            "benign_bin": "/usr/bin/env",
            "benign_sh": "/bin/sh",
            "benign_null": "/dev/null",
            "benign_tmp": "/tmp/scratch",
            "benign_ssl": "/etc/ssl/certs/nonexistent-test-cert.pem",
            "api_route": "/v1/messages"
        }"#;

        let findings = scan_non_migratable_paths(Path::new("mcp.json"), text, old_home, new_home);
        let paths: Vec<&str> = findings
            .iter()
            .map(|f| f.referenced_path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/opt/synapse-definitely-missing/bin/tool",
                "/Volumes/ExternalDrive/project",
                "/Users/charlie/scripts/run.sh",
                "/usr/local/synapse-missing-tool",
            ]
        );
        assert!(findings
            .iter()
            .all(|f| f.source_file == Path::new("mcp.json")));
    }

    #[test]
    #[cfg(unix)]
    fn find_executable_and_resolve_managed_bin_respect_permissions_and_precedence() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&["PATH", "HOME", "SYNAPSE_PROFILE", "SYNAPSE_OMP_BIN"]);

        let dir = TempDir::new().unwrap();
        let path_dir = dir.path().join("path-bin");
        let profile_dir = dir.path().join("profile");
        let home_dir = dir.path().join("home");
        let override_dir = dir.path().join("override-bin");
        fs::create_dir_all(&path_dir).unwrap();
        fs::create_dir_all(profile_dir.join("bin")).unwrap();
        fs::create_dir_all(home_dir.join(".local/share/synapse/profile/bin")).unwrap();
        fs::create_dir_all(&override_dir).unwrap();

        let make_exec = |p: &Path| {
            fs::write(p, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Non-executable file on PATH must NOT match.
        let non_exec = path_dir.join("not-exec");
        fs::write(&non_exec, "data").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let path_omp = path_dir.join("omp");
        make_exec(&path_omp);

        env::set_var("PATH", &path_dir);
        env::set_var("HOME", &home_dir);
        env::remove_var("SYNAPSE_PROFILE");
        env::remove_var("SYNAPSE_OMP_BIN");

        assert_eq!(find_executable_in_path("not-exec"), None);
        assert_eq!(find_executable_in_path("omp"), Some(path_omp.clone()));
        assert_eq!(resolve_managed_bin("omp"), Some(path_omp));

        // ~/.local/share/synapse/profile/bin/omp beats PATH.
        let default_profile_omp = home_dir.join(".local/share/synapse/profile/bin/omp");
        make_exec(&default_profile_omp);
        assert_eq!(resolve_managed_bin("omp"), Some(default_profile_omp));

        // $SYNAPSE_PROFILE/bin/omp beats default profile.
        let custom_profile_omp = profile_dir.join("bin/omp");
        make_exec(&custom_profile_omp);
        env::set_var("SYNAPSE_PROFILE", &profile_dir);
        assert_eq!(resolve_managed_bin("omp"), Some(custom_profile_omp));

        // SYNAPSE_OMP_BIN beats $SYNAPSE_PROFILE.
        let override_omp = override_dir.join("custom-omp");
        make_exec(&override_omp);
        env::set_var("SYNAPSE_OMP_BIN", &override_omp);
        assert_eq!(resolve_managed_bin("omp"), Some(override_omp));
    }

    #[test]
    #[cfg(unix)]
    fn extract_and_inspect_mcp_commands() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&["PATH"]);

        let dir = TempDir::new().unwrap();
        let present = dir.path().join("my-mcp-runner");
        fs::write(&present, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&present, fs::Permissions::from_mode(0o755)).unwrap();
        env::set_var("PATH", dir.path());

        let mcp = json!({
            "mcpServers": {
                "zeta": { "command": "definitely-missing-cmd", "args": [] },
                "alpha": { "command": "my-mcp-runner", "args": ["--stdio"] },
                "http_only": { "type": "http", "url": "https://example.com/mcp" }
            }
        });

        let commands = extract_mcp_commands(&mcp);
        assert_eq!(
            commands,
            vec![
                ("alpha".to_string(), "my-mcp-runner".to_string()),
                ("zeta".to_string(), "definitely-missing-cmd".to_string()),
            ]
        );

        let deps = inspect_mcp_dependencies("default", &mcp);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "my-mcp-runner");
        assert_eq!(deps[0].source, "default:alpha");
        assert!(deps[0].available);
        assert_eq!(deps[0].resolved_path, Some(present));
        assert_eq!(deps[1].name, "definitely-missing-cmd");
        assert!(!deps[1].available);
        assert_eq!(deps[1].resolved_path, None);
    }
}
