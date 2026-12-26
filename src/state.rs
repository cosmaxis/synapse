//! State persistence for `~/.config/synapse/state.json`.
//!
//! Every write is atomic: a temp file next to the target is written then
//! renamed into place, so a crash mid-write never corrupts the state file.
//!
//! Concurrent access is guarded by an exclusive `flock` on the stable inode at
//! `~/.config/synapse/.lock`. The kernel releases the lock automatically when
//! the owning process exits or crashes, so the file is never unlinked; the PID
//! written inside is diagnostics only.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

// ── Public data types ─────────────────────────────────────────────────────────

/// How many prior versions are retained per package for rollback.
pub const HISTORY_LIMIT: usize = 3;

/// A previously installed version, retained so rollback has somewhere to go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorVersion {
    pub version: String,
    pub installed_at: u64,
    /// Nix store path, when it was recorded. Rollback reuses this path if it is
    /// still in the store, which avoids rebuilding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,
}

/// A managed package tracked in state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecord {
    /// Package version string, e.g. `"0.7.5"`.
    pub version: String,
    /// Unix timestamp of the most recent successful install.
    pub installed_at: u64,
    /// Nix store path of the current version, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,
    /// Prior versions, newest first, capped at [`HISTORY_LIMIT`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<PriorVersion>,
}

/// Root of `state.json`. Fields are additive; unknown keys are ignored on read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Map of package name → record.
    #[serde(default)]
    pub packages: HashMap<String, PackageRecord>,
}

impl State {
    #[cfg(test)]
    /// Record a successful install or update of a package.
    pub fn set_package(&mut self, name: impl Into<String>, version: impl Into<String>) {
        self.set_package_with_path(name, version, None);
    }

    /// Record a successful install or update together with its Nix store path.
    ///
    /// When the package was already installed at a *different* version, that
    /// version is pushed onto the history (newest first, capped at
    /// [`HISTORY_LIMIT`]). Re-installing the same version adds no history entry:
    /// there would be nothing to roll back to.
    pub fn set_package_with_path(
        &mut self,
        name: impl Into<String>,
        version: impl Into<String>,
        store_path: Option<String>,
    ) {
        let name = name.into();
        let version = version.into();

        let history = match self.packages.get(&name) {
            Some(prev) if prev.version != version => {
                let mut h = Vec::with_capacity((prev.history.len() + 1).min(HISTORY_LIMIT));
                h.push(PriorVersion {
                    version: prev.version.clone(),
                    installed_at: prev.installed_at,
                    store_path: prev.store_path.clone(),
                });
                h.extend(prev.history.iter().cloned());
                h.truncate(HISTORY_LIMIT);
                h
            }
            Some(prev) => prev.history.clone(),
            None => Vec::new(),
        };

        self.packages.insert(
            name,
            PackageRecord {
                version,
                installed_at: now_secs(),
                store_path,
                history,
            },
        );
    }

    /// Roll `name` back to its most recent prior version.
    ///
    /// The version being replaced is *discarded* rather than pushed onto the
    /// history: rolling back means the current version is unwanted, so keeping
    /// it as a target would let two rollbacks return to it.
    ///
    /// Returns `(previous_version, restored)` or `None` when there is no history.
    pub fn rollback_package(&mut self, name: &str) -> Option<(String, PriorVersion)> {
        let record = self.packages.get_mut(name)?;
        if record.history.is_empty() {
            return None;
        }

        let target = record.history.remove(0);
        let replaced = record.version.clone();

        record.version = target.version.clone();
        record.installed_at = now_secs();
        record.store_path = target.store_path.clone();

        Some((replaced, target))
    }

    /// Remove a package from the state (used by uninstall).
    pub fn remove_package(&mut self, name: &str) {
        self.packages.remove(name);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── Config directory ──────────────────────────────────────────────────────────

/// Resolve the Synapse config directory, `~/.config/synapse`.
///
/// Respects an absolute `XDG_CONFIG_HOME`, then an absolute `HOME`, then the
/// passwd database. Relative paths are ignored so a scheduler running with
/// `PWD=/` can never resolve state against the working directory.
pub fn try_config_dir() -> Result<PathBuf, String> {
    try_dirs_from(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        passwd_home,
    )
    .map(|d| d.join("synapse"))
}

/// Path to the Synapse config directory, `~/.config/synapse`.
///
/// Panics if no absolute config or home directory can be resolved from
/// `XDG_CONFIG_HOME`, `HOME`, or the passwd database. Prefer [`try_config_dir`]
/// when the caller can propagate an error.
pub fn config_dir() -> PathBuf {
    try_config_dir().unwrap_or_else(|e| panic!("{e}"))
}

/// The current user's home directory.
///
/// Prefers an absolute `HOME`, then the passwd database. Returns `None` only
/// when neither is available, so callers can report that rather than building a
/// relative path like `Library/LaunchAgents` that resolves against whatever the
/// CWD happens to be — under launchd, `/`.
pub fn home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            let path = PathBuf::from(home);
            if path.is_absolute() {
                return Some(path);
            }
        }
    }
    passwd_home().filter(|p| p.is_absolute())
}

/// Resolve `~/.config` from candidate environment values and a passwd fallback.
///
/// Per the XDG Base Directory Specification, a relative `XDG_CONFIG_HOME` is
/// invalid and must be ignored. Writing to `/tmp` or a relative `.config`
/// instead would silently place state somewhere tamperable or CWD-dependent, so
/// failing explicitly is preferred when no absolute base directory exists.
fn try_dirs_from(
    xdg: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    passwd: impl FnOnce() -> Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg {
        if !xdg.is_empty() {
            let path = PathBuf::from(xdg);
            if path.is_absolute() {
                return Ok(path);
            }
        }
    }

    if let Some(home) = home {
        if !home.is_empty() {
            let path = PathBuf::from(home);
            if path.is_absolute() {
                return Ok(path.join(".config"));
            }
        }
    }

    // HOME unset, empty, or relative — consult the passwd database so we never
    // fabricate a relative path that resolves against the CWD (under launchd that is /).
    if let Some(home) = passwd() {
        if home.is_absolute() {
            return Ok(home.join(".config"));
        }
    }

    Err(
        "cannot resolve Synapse config directory: XDG_CONFIG_HOME and HOME are unset or relative, and passwd lookup failed"
            .to_string(),
    )
}

/// The current user's home directory according to the passwd database.
///
/// Uses thread-safe `getpwuid_r` rather than `getpwuid` (which returns a
/// pointer to a shared static buffer and is MT-Unsafe).
#[cfg(unix)]
fn passwd_home() -> Option<PathBuf> {
    use std::ffi::{CStr, OsStr};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    const DEFAULT_BUF_SIZE: usize = 16_384;
    const MAX_BUF_SIZE: usize = 1024 * 1024;

    // SAFETY: sysconf with _SC_GETPW_R_SIZE_MAX is safe and returns -1 if indeterminate.
    let initial_size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let mut buf_size = if initial_size > 0 {
        (initial_size as usize).min(MAX_BUF_SIZE)
    } else {
        DEFAULT_BUF_SIZE
    };

    // SAFETY: getuid() has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let mut pwd = MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = ptr::null_mut();

    loop {
        let mut buf = vec![0u8; buf_size];
        // SAFETY: `pwd` and `result` are valid writable pointers; `buf` is valid
        // for `buf.len()` bytes and remains live until `pw_dir` is copied out.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == 0 {
            if result.is_null() {
                return None;
            }
            // SAFETY: rc == 0 and result is non-null, so `*result` is initialized
            // and any non-null string pointers reference `buf`, which is still live.
            let dir = unsafe { (*result).pw_dir };
            if dir.is_null() {
                return None;
            }
            let bytes = unsafe { CStr::from_ptr(dir).to_bytes() };
            if bytes.is_empty() {
                return None;
            }
            let path = PathBuf::from(OsStr::from_bytes(bytes));
            return path.is_absolute().then_some(path);
        }

        if rc == libc::ERANGE && buf_size < MAX_BUF_SIZE {
            buf_size = buf_size.saturating_mul(2).min(MAX_BUF_SIZE);
            continue;
        }

        return None;
    }
}

#[cfg(not(unix))]
fn passwd_home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

// ── Executable lookup ─────────────────────────────────────────────────────────

/// Return whether `path` resolves to an existing regular file with execute
/// permissions (on Unix, at least one execute bit set).
pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Locate an executable binary on `PATH` without spawning an external `which`.
///
/// If `name` already contains a path separator, checks that path directly.
/// Returns the first regular file with execute permissions found.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    if name.contains(std::path::MAIN_SEPARATOR) || name.contains('/') {
        let path = PathBuf::from(name);
        return is_executable_file(&path).then_some(path);
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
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

// ── State I/O ─────────────────────────────────────────────────────────────────

/// Read state from `<dir>/state.json`.
///
/// Returns `Ok(State::default())` when the file does not yet exist; any other
/// I/O error or JSON parse failure is propagated.
pub fn read(dir: &Path) -> io::Result<State> {
    let path = dir.join("state.json");
    match fs::read_to_string(&path) {
        Ok(text) => {
            serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e),
    }
}

/// Write `state` to `<dir>/state.json` atomically.
///
/// The file is created exclusively (`create_new`) as a unique sibling temp file
/// with explicit non-world-writable permissions (`0o644` by default, or the
/// existing file's mode with world-write and execute bits cleared), synced, and
/// renamed into place. This prevents partial writes, symlink clobbering, and
/// world-writable files under a permissive `umask`.
pub fn write(dir: &Path, state: &State) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fs::create_dir_all(dir)?;
    let dest = dir.join("state.json");
    let json = serde_json::to_string_pretty(state).map_err(io::Error::other)?;

    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&dest)
            .ok()
            .map(|m| (m.permissions().mode() & 0o664) | 0o600)
            .unwrap_or(0o644)
    };

    let (tmp, mut file) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".state.json.tmp.{}.{seq}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(json.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    Ok(())
}

// ── Lock file ─────────────────────────────────────────────────────────────────

/// An exclusive advisory lock held on `<dir>/.lock`.
///
/// The lock is an OS-level `flock` on a stable inode: the file is created
/// once and NEVER unlinked, so there is no check-then-act window — a
/// contender either wins the kernel lock or gets `EWOULDBLOCK`. The kernel
/// releases the lock automatically if the process dies, which also removes
/// the stale-lock and PID-reuse problems a PID file cannot solve. The PID
/// written inside is diagnostics only; exclusion never depends on it.
///
/// Dropped via [`Drop`]; `release` can also be called explicitly.
pub struct Lock {
    file: std::fs::File,
    released: bool,
}

impl std::fmt::Debug for Lock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lock")
            .field("released", &self.released)
            .finish()
    }
}

/// Errors that can occur while acquiring the lock.
#[derive(Debug)]
pub enum LockError {
    /// Another process holds the lock.
    Held { owner_pid: u32 },
    /// I/O failure unrelated to contention.
    Io(io::Error),
}

impl From<io::Error> for LockError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { owner_pid } => write!(f, "lock held by PID {owner_pid}"),
            Self::Io(e) => write!(f, "lock I/O error: {e}"),
        }
    }
}

/// Try to acquire the lock at `<dir>/.lock`.
///
/// `create(true)` without `create_new` is deliberate: every contender opens
/// the SAME inode, and `flock` arbitrates. Unlinking the file (the old
/// PID-file scheme's stale cleanup) would let a contender lock an inode the
/// winner already replaced — the TOCTOU this design removes.
pub fn acquire(dir: &Path) -> Result<Lock, LockError> {
    fs::create_dir_all(dir).map_err(LockError::Io)?;
    let path = dir.join(".lock");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(LockError::Io)?;

    flock_exclusive(&file, &path)?;

    // Record our PID for diagnostics only — a stale or empty file never
    // affects exclusion because the flock, not the contents, is the lock.
    let _ = file.set_len(0);
    let _ = file.write_all(std::process::id().to_string().as_bytes());
    let _ = file.sync_all();

    Ok(Lock {
        file,
        released: false,
    })
}

/// `flock(LOCK_EX|LOCK_NB)` on an already-open file.
#[cfg(unix)]
fn flock_exclusive(file: &fs::File, path: &Path) -> Result<(), LockError> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: flock on a valid open fd; LOCK_NB makes it non-blocking.
    let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if ret == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(LockError::Held {
            owner_pid: lock_owner_pid(path),
        });
    }
    Err(LockError::Io(error))
}

/// Non-Unix targets have no flock; the file is still created so callers see a
/// consistent layout, but exclusion is advisory-only there. The crate is
/// unix-only in practice (secrets.rs imports std::os::unix unconditionally).
#[cfg(not(unix))]
fn flock_exclusive(_file: &fs::File, _path: &Path) -> Result<(), LockError> {
    Ok(())
}

/// Best-effort PID read for the `Held` diagnostic — never authoritative.
fn lock_owner_pid(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

/// `flock(LOCK_UN)` — closing the fd would also release, but explicit unlock
/// lets `release()` free the lock while the file stays open.
#[cfg(unix)]
fn flock_unlock(file: &fs::File) {
    use std::os::unix::io::AsRawFd;
    // SAFETY: flock on a valid open fd.
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(not(unix))]
fn flock_unlock(_file: &fs::File) {}

impl Lock {
    /// Explicitly release the lock. Idempotent. The `.lock` file itself stays:
    /// it is a stable inode, and unlinking it is exactly what would reopen the
    /// race this design closes.
    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        flock_unlock(&self.file);
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmpdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("synapse-state-test-")
            .tempdir()
            .unwrap()
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }

        fn remove(key: &'static str) -> Self {
            let prev = std::env::var_os(key);
            std::env::remove_var(key);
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

    #[test]
    fn round_trips_empty_state() {
        let d = tmpdir();
        let orig = State::default();
        write(d.path(), &orig).unwrap();
        assert_eq!(read(d.path()).unwrap(), orig);
    }

    #[test]
    fn round_trips_populated_state() {
        let d = tmpdir();
        let mut s = State::default();
        s.set_package("herdr", "0.7.5");
        s.set_package("omp", "17.2.2");
        write(d.path(), &s).unwrap();
        let s2 = read(d.path()).unwrap();
        assert_eq!(s2.packages["herdr"].version, "0.7.5");
        assert_eq!(s2.packages["omp"].version, "17.2.2");
    }

    #[test]
    fn returns_default_when_file_missing() {
        let d = tmpdir();
        let s = read(d.path()).unwrap();
        assert!(s.packages.is_empty());
    }

    /// State must never land in `/tmp` when `HOME` is unset.
    ///
    /// The old fallback was `/tmp/.config`, which is world-writable and cleared
    /// on reboot — so a scheduler running without HOME would quietly write the
    /// record of installed packages somewhere tamperable that would not survive
    /// a restart.
    #[test]
    fn config_dir_never_falls_back_to_tmp() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
        let _home = EnvGuard::remove("HOME");

        let dir = config_dir();
        assert!(dir.is_absolute(), "config_dir must be absolute: {dir:?}");
        assert!(
            !dir.starts_with("/tmp"),
            "state would be written under /tmp: {dir:?}"
        );
    }

    /// With `HOME` unset, the passwd database should still yield a real home, so
    /// paths built from it are absolute rather than relative to the CWD.
    #[cfg(unix)]
    #[test]
    fn home_dir_falls_back_to_passwd() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let _home = EnvGuard::remove("HOME");
        let home = home_dir().expect("passwd lookup should provide a home directory");
        assert!(
            home.is_absolute(),
            "home must be absolute or scheduler paths resolve against PWD=/: {home:?}"
        );
    }

    /// `HOME` takes precedence when set and non-empty.
    #[test]
    fn home_dir_prefers_the_environment() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let _home = EnvGuard::set("HOME", "/custom/home");
        assert_eq!(home_dir(), Some(PathBuf::from("/custom/home")));
    }

    /// An empty `HOME` must not produce a path rooted at the filesystem root.
    #[test]
    fn empty_home_is_not_treated_as_valid() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
        let _home = EnvGuard::set("HOME", "");
        let dir = config_dir();

        assert!(dir.is_absolute(), "config_dir must be absolute: {dir:?}");
        assert_ne!(
            dir,
            PathBuf::from("/.config/synapse"),
            "empty HOME was treated as the filesystem root"
        );
    }

    /// Per XDG Base Directory Specification, a relative `XDG_CONFIG_HOME` must
    /// be ignored so paths never resolve against an arbitrary CWD.
    #[test]
    fn relative_xdg_config_home_is_ignored() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let _xdg = EnvGuard::set("XDG_CONFIG_HOME", "relative/config");
        let _home = EnvGuard::set("HOME", "/custom/home");
        assert_eq!(
            try_config_dir().unwrap(),
            PathBuf::from("/custom/home/.config/synapse")
        );
    }

    #[test]
    fn try_dirs_from_errors_when_no_absolute_dir_available() {
        use std::ffi::OsStr;

        let err = try_dirs_from(
            Some(OsStr::new("rel/xdg")),
            Some(OsStr::new("rel/home")),
            || None,
        )
        .unwrap_err();
        assert!(
            err.contains("cannot resolve Synapse config directory"),
            "unexpected error: {err}"
        );

        let err_none = try_dirs_from(None, None, || None).unwrap_err();
        assert!(err_none.contains("cannot resolve Synapse config directory"));
    }

    #[test]
    fn write_is_atomic_no_tmp_left_on_success() {
        let d = tmpdir();
        write(d.path(), &State::default()).unwrap();
        let tmp_entries: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".state.json.tmp")
            })
            .collect();
        assert!(tmp_entries.is_empty(), "tmp file leaked: {tmp_entries:?}");
        assert!(d.path().join("state.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_sets_non_world_writable_permissions_and_preserves_restrictive_mode() {
        use std::os::unix::fs::PermissionsExt;

        let d = tmpdir();
        let dest = d.path().join("state.json");

        write(d.path(), &State::default()).unwrap();
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o002,
            0,
            "state.json must never be world-writable: {mode:o}"
        );

        // If the user restricted state.json to 0600, subsequent writes preserve it.
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
        write(d.path(), &State::default()).unwrap();
        let mode_after = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after, 0o600,
            "restrictive state.json permissions should be preserved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn find_in_path_skips_non_executable_and_finds_executable() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let d1 = tmpdir();
        let d2 = tmpdir();
        let d3 = tmpdir();

        // d1 has a directory with the target name (must be skipped).
        fs::create_dir(d1.path().join("mytool")).unwrap();
        // d2 has a non-executable regular file (must be skipped).
        let non_exec = d2.path().join("mytool");
        fs::write(&non_exec, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        // d3 has an executable regular file (must be selected).
        let exec = d3.path().join("mytool");
        fs::write(&exec, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).unwrap();

        let joined = std::env::join_paths([d1.path(), d2.path(), d3.path()]).unwrap();
        let _path = EnvGuard::set("PATH", joined);

        assert_eq!(find_in_path("mytool"), Some(exec));
        assert_eq!(find_in_path("definitely-missing-tool"), None);
        assert_eq!(find_in_path(""), None);
    }

    #[test]
    fn set_and_remove_package() {
        let mut s = State::default();
        s.set_package("skillshare", "0.20.23");
        assert!(s.packages.contains_key("skillshare"));
        s.remove_package("skillshare");
        assert!(!s.packages.contains_key("skillshare"));
    }

    #[test]
    fn lock_acquire_and_release() {
        let d = tmpdir();
        let mut lock = acquire(d.path()).expect("should acquire fresh lock");
        // The inode is stable: the file persists after release by design.
        assert!(d.path().join(".lock").exists());
        lock.release();
        assert!(d.path().join(".lock").exists());
        // Re-acquiring proves the flock was actually released.
        acquire(d.path())
            .expect("re-acquire after release")
            .release();
    }

    #[test]
    fn lock_drops_on_drop() {
        let d = tmpdir();
        {
            let _lock = acquire(d.path()).expect("should acquire");
            assert!(d.path().join(".lock").exists());
        }
        // Drop closed the fd, so the kernel released the flock: a fresh
        // acquire must succeed even though .lock still exists on disk.
        acquire(d.path()).expect("re-acquire after drop").release();
    }

    #[test]
    fn lock_rejects_live_owner() {
        let d = tmpdir();
        // A second acquire while the first is held must report contention,
        // naming the PID the holder wrote for diagnostics.
        let _lock = acquire(d.path()).expect("first acquire");
        match acquire(d.path()) {
            Err(LockError::Held { owner_pid }) => {
                assert_eq!(owner_pid, std::process::id());
            }
            other => panic!("expected Held, got {other:?}"),
        }
    }

    #[test]
    fn stale_pid_file_does_not_block() {
        let d = tmpdir();
        // A leftover PID file is just bytes: no flock is held, so acquire
        // succeeds regardless of what the contents claim.
        fs::write(d.path().join(".lock"), "99999").unwrap();
        acquire(d.path())
            .expect("stale pid file must not block")
            .release();
    }

    #[test]
    fn held_error_never_renders_as_file_exists() {
        // The Display impl is user-facing; contention must not surface as a
        // raw "File exists (os error 17)".
        let rendered = LockError::Held { owner_pid: 4242 }.to_string();
        assert!(rendered.contains("4242"), "should name the owning PID");
        assert!(
            !rendered.contains("File exists"),
            "contention must not leak the raw OS error"
        );
    }

    // ── Version history and rollback tests ────────────────────────────────

    #[test]
    fn first_install_has_no_history() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.5");
        assert!(s.packages["herdr"].history.is_empty());
    }

    #[test]
    fn update_pushes_old_version_to_history() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.4");
        s.set_package("herdr", "0.7.5");
        let rec = &s.packages["herdr"];
        assert_eq!(rec.version, "0.7.5");
        assert_eq!(rec.history.len(), 1);
        assert_eq!(rec.history[0].version, "0.7.4");
    }

    #[test]
    fn history_is_capped_at_limit() {
        let mut s = State::default();
        for v in ["0.7.1", "0.7.2", "0.7.3", "0.7.4", "0.7.5"] {
            s.set_package("herdr", v);
        }
        let rec = &s.packages["herdr"];
        assert_eq!(rec.version, "0.7.5");
        assert_eq!(
            rec.history.len(),
            HISTORY_LIMIT,
            "history grew past HISTORY_LIMIT"
        );
        // Most recent prior version is first.
        assert_eq!(rec.history[0].version, "0.7.4");
    }

    #[test]
    fn reinstall_same_version_does_not_grow_history() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.5");
        s.set_package("herdr", "0.7.5");
        s.set_package("herdr", "0.7.5");
        assert!(
            s.packages["herdr"].history.is_empty(),
            "same-version reinstall should not push history"
        );
    }

    #[test]
    fn rollback_restores_previous_version() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.4");
        s.set_package("herdr", "0.7.5");

        let (from, to) = s.rollback_package("herdr").expect("should have history");
        assert_eq!(from, "0.7.5");
        assert_eq!(to.version, "0.7.4");
        assert_eq!(s.packages["herdr"].version, "0.7.4");
    }

    #[test]
    fn rollback_discards_bad_version_not_adds_to_history() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.4");
        s.set_package("herdr", "0.7.5");
        s.rollback_package("herdr");
        // 0.7.5 must not appear in history — it was bad
        let hist = &s.packages["herdr"].history;
        assert!(
            hist.iter().all(|h| h.version != "0.7.5"),
            "rolled-back version should not be a rollback target: {hist:?}"
        );
    }

    #[test]
    fn rollback_returns_none_without_history() {
        let mut s = State::default();
        s.set_package("herdr", "0.7.5");
        assert!(s.rollback_package("herdr").is_none());
    }

    #[test]
    fn rollback_returns_none_for_unknown_package() {
        let mut s = State::default();
        assert!(s.rollback_package("nonexistent").is_none());
    }

    #[test]
    fn state_with_history_round_trips_through_json() {
        let d = tmpdir();
        let mut s = State::default();
        s.set_package("herdr", "0.7.4");
        s.set_package("herdr", "0.7.5");
        write(d.path(), &s).unwrap();
        let s2 = read(d.path()).unwrap();
        assert_eq!(s, s2, "state with history did not survive JSON round-trip");
        assert_eq!(s2.packages["herdr"].history[0].version, "0.7.4");
    }
}
