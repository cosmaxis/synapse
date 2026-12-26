use std::io;
use std::path::{Component, Path};

use crate::state;

/// `synapse rollback [package]`
///
/// Reverts one package, or every installed package, to its most recent prior
/// version. Nix keeps old store paths until a garbage collection, so when the
/// recorded path is still present this is a re-point rather than a rebuild.
pub fn run(package: Option<&str>) -> io::Result<()> {
    let cfg = state::config_dir();
    // Lock before reading state so target selection and rollback_package's
    // history mutation observe one consistent snapshot.
    let _lock = state::acquire(&cfg).map_err(|e| io::Error::other(e.to_string()))?;
    let mut st = state::read(&cfg)?;

    if st.packages.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }

    let targets: Vec<String> = match package {
        Some(name) => {
            if !st.packages.contains_key(name) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("'{name}' is not installed"),
                ));
            }
            vec![name.to_string()]
        }
        None => {
            let mut keys: Vec<_> = st.packages.keys().cloned().collect();
            keys.sort();
            keys
        }
    };

    // Report packages with no history up front rather than mid-run.
    let rollable: Vec<String> = targets
        .iter()
        .filter(|n| st.packages.get(*n).is_some_and(|r| !r.history.is_empty()))
        .cloned()
        .collect();

    if rollable.is_empty() {
        println!("Nothing to roll back to — no previous versions recorded.");
        if package.is_none() {
            println!("A rollback target is recorded the first time a package is updated.");
        }
        return Ok(());
    }

    for skipped in targets.iter().filter(|n| !rollable.contains(n)) {
        println!("  {skipped}: no previous version, skipping");
    }

    let flake_dir = crate::commands::update::locate_flake_dir();
    let nix_bin = crate::nix::resolve_bin()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "nix not found"))?;
    let mut failures = Vec::new();

    for name in &rollable {
        let Some(target) = st
            .packages
            .get(name)
            .and_then(|record| record.history.first().cloned())
        else {
            continue;
        };
        // The version being replaced — its store path is what undo restores
        // if the profile transaction or the state write fails.
        let prior_store_path = st
            .packages
            .get(name)
            .and_then(|record| record.store_path.clone());

        let path = match target.store_path.as_deref() {
            Some(raw) => match validate_store_path(raw) {
                Ok(()) => raw,
                Err(reason) => {
                    let message = format!(
                        "rollback path for {} is invalid or unavailable: {reason}",
                        target.version
                    );
                    eprintln!("  {name}: {message}");
                    failures.push(format!("{name}: {message}"));
                    continue;
                }
            },
            None => {
                let message = format!(
                    "rollback path for {} is unavailable; no Nix store path was recorded",
                    target.version
                );
                eprintln!("  {name}: {message}");
                failures.push(format!("{name}: {message}"));
                continue;
            }
        };

        println!("  {name}: restoring profile path for {}", target.version);
        let had_previous = match crate::commands::update::replace_profile_package(
            &nix_bin,
            name,
            path,
            &flake_dir,
            prior_store_path.as_deref(),
        ) {
            Ok(had_previous) => had_previous,
            Err(error) => {
                eprintln!("  {name}: rollback failed: {error}");
                failures.push(format!("{name}: {error}"));
                continue;
            }
        };

        let Some((from, to)) = st.rollback_package(name) else {
            let _ = crate::commands::update::undo_profile_replace(
                &nix_bin,
                name,
                prior_store_path.as_deref(),
                had_previous,
                &flake_dir,
            );
            return Err(io::Error::other("rollback state changed unexpectedly"));
        };
        if let Err(error) = state::write(&cfg, &st) {
            let rollback = crate::commands::update::undo_profile_replace(
                &nix_bin,
                name,
                prior_store_path.as_deref(),
                had_previous,
                &flake_dir,
            )
            .err();
            return Err(io::Error::new(
                error.kind(),
                match rollback {
                    Some(rollback) => {
                        format!("write state: {error}; profile rollback: {rollback}")
                    }
                    None => format!("write state: {error}"),
                },
            ));
        }
        println!("  {name}: {from} → {} (rolled back)", to.version);
        let _ = crate::commands::log::append(&format!(
            "{} rolled back {name} {from} -> {}",
            now_secs(),
            to.version
        ));
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "package rollback failed: {}",
            failures.join("; ")
        )))
    }
}

/// Validate a recorded Nix store path syntactically before touching the
/// filesystem or passing it to `nix profile install`.
fn validate_store_path_syntax(path: &str) -> Result<(), String> {
    if path
        .chars()
        .any(|c| c.is_whitespace() || c == '\0' || c.is_control())
    {
        return Err("store path contains whitespace or control characters".to_string());
    }
    let Some(rest) = path.strip_prefix("/nix/store/") else {
        return Err(format!("store path must start with /nix/store/: {path:?}"));
    };
    if rest.is_empty() {
        return Err("store path is missing the /nix/store/<entry> name".to_string());
    }
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || Path::new(path)
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "store path must not contain empty, '.', or '..' components: {path:?}"
        ));
    }
    Ok(())
}

/// Validate that `path` is a safe `/nix/store/...` path and still exists on
/// disk.
fn validate_store_path(path: &str) -> Result<(), String> {
    validate_store_path_syntax(path)?;
    if !Path::new(path).exists() {
        return Err(format!(
            "{path} no longer exists on disk (it may have been garbage-collected)"
        ));
    }
    Ok(())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

    #[test]
    fn store_path_syntax_accepts_valid_nix_store_paths() {
        assert!(validate_store_path_syntax(
            "/nix/store/0123456789abcdef0123456789abcdef-herdr-0.9.0"
        )
        .is_ok());
    }

    #[test]
    fn store_path_syntax_rejects_non_store_paths() {
        for bad in [
            "",
            "/tmp/evil",
            "relative/path",
            "/nix/store",
            "/nix/store/",
            "github:evil/repo#herdr",
            "--option",
        ] {
            assert!(
                validate_store_path_syntax(bad).is_err(),
                "expected syntax rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn store_path_syntax_rejects_parent_and_cur_dir_components() {
        for bad in [
            "/nix/store/../etc/passwd",
            "/nix/store/abc/../def",
            "/nix/store/./abc",
            "/nix/store/..",
        ] {
            assert!(
                validate_store_path_syntax(bad).is_err(),
                "expected traversal rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn store_path_syntax_rejects_whitespace_nul_and_control_chars() {
        for bad in [
            "/nix/store/abc def",
            "/nix/store/abc\tdef",
            "/nix/store/abc\ndef",
            "/nix/store/abc\rdef",
            "/nix/store/abc\0def",
            "/nix/store/abc\x1bdef",
        ] {
            assert!(
                validate_store_path_syntax(bad).is_err(),
                "expected control/whitespace rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn store_path_validation_reports_missing_path_cleanly() {
        let err = validate_store_path("/nix/store/00000000000000000000000000000000-nonexistent")
            .unwrap_err();
        assert!(err.contains("no longer exists"));
    }

    #[test]
    fn rollback_unknown_package_returns_error_and_releases_lock() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let _env = EnvGuard::set("XDG_CONFIG_HOME", dir.path());

        let cfg = state::config_dir();
        let mut st = state::State::default();
        st.set_package("herdr", "0.9.0");
        state::write(&cfg, &st).unwrap();

        let err = run(Some("unknown-pkg")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("unknown-pkg"));
        // Lock must have been dropped cleanly (no std::process::exit).
        state::acquire(&cfg)
            .expect("lock should be free after error")
            .release();
    }

    #[test]
    fn rollback_with_empty_history_succeeds_without_mutating_state() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let _env = EnvGuard::set("XDG_CONFIG_HOME", dir.path());

        let cfg = state::config_dir();
        let mut st = state::State::default();
        st.set_package("herdr", "0.9.0");
        state::write(&cfg, &st).unwrap();

        assert!(run(Some("herdr")).is_ok());
        assert_eq!(state::read(&cfg).unwrap(), st);
    }
}
