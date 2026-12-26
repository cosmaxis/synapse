use std::io;
use std::path::{Path, PathBuf};

use crate::shell;
use crate::state;

/// `synapse uninstall [package] [--all]`
///
/// Removes packages from Synapse's dedicated Nix profile and state. Store paths
/// remain available through older profile generations until garbage collection.
pub fn run(package: Option<&str>, all: bool) -> io::Result<()> {
    // Reject invalid CLI combinations before acquiring the lock.
    match (package, all) {
        (Some(_), true) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--all cannot be combined with a package name",
            ));
        }
        // Bare `uninstall` must not implicitly mean --all: the CLI contract
        // requires --all for everything, and silently removing every managed
        // package is a footgun.
        (None, false) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nothing to uninstall: pass a package name or --all",
            ));
        }
        _ => {}
    }

    let cfg = state::config_dir();
    // Lock before reading state so target selection and the per-package
    // state::write observe one consistent snapshot.
    let _lock = state::acquire(&cfg).map_err(|e| io::Error::other(e.to_string()))?;
    let mut st = state::read(&cfg)?;

    let targets: Vec<String> = match (package, all) {
        (Some(name), false) => {
            if !st.packages.contains_key(name) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("'{name}' is not installed"),
                ));
            }
            vec![name.to_string()]
        }
        // `--all` with an empty state still reaches shell cleanup below, so a
        // previous run that removed packages but failed cleanup can be retried.
        (None, true) => {
            let mut keys: Vec<_> = st.packages.keys().cloned().collect();
            keys.sort();
            keys
        }
        _ => unreachable!(),
    };

    let mut failures = Vec::new();
    if !targets.is_empty() {
        let nix_bin = crate::nix::resolve_bin()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "nix not found"))?;
        let flake_dir = crate::commands::update::locate_flake_dir();

        for name in &targets {
            let version = st
                .packages
                .get(name)
                .map(|r| r.version.clone())
                .unwrap_or_default();
            // The removed element's store path lets a failed state write
            // reinstall the exact closure rather than guessing generations.
            let prior_store_path = st
                .packages
                .get(name)
                .and_then(|record| record.store_path.clone());
            if let Err(error) = crate::commands::update::remove_profile_package(&nix_bin, name) {
                eprintln!("warning: could not remove {name} from the Nix profile: {error}");
                failures.push(format!("{name}: {error}"));
                continue;
            }
            st.remove_package(name);
            if let Err(error) = state::write(&cfg, &st) {
                let rollback = crate::commands::update::undo_profile_remove(
                    &nix_bin,
                    name,
                    prior_store_path.as_deref(),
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
            println!("  {name} {version} removed from the Synapse profile");
            let _ = crate::commands::log::append(&format!(
                "{} uninstalled {name} {version}",
                now_secs()
            ));
        }
    }

    // Only strip shell config once nothing is managed; otherwise the remaining
    // packages lose their PATH entry.
    if st.packages.is_empty() {
        match remove_shell_config(&cfg) {
            Ok(outcome) => {
                if !outcome.rc_files.is_empty() {
                    if outcome.preserved_secrets {
                        println!("\nUpdated Synapse block (preserved secret loader) in:");
                    } else {
                        println!("\nRemoved Synapse block from:");
                    }
                    for path in &outcome.rc_files {
                        println!("  {}", path.display());
                    }
                }
                if outcome.preserved_secrets {
                    eprintln!(
                        "warning: local secrets file exists in {}; preserved the Synapse \
                         secrets loader block in your shell config so secret loading does \
                         not silently break. Remove the secrets file and re-run \
                         `synapse uninstall --all` to strip the block completely.",
                        cfg.display()
                    );
                }
            }
            Err(error) => {
                eprintln!("warning: could not clean shell config: {error}");
                failures.push(format!("shell config: {error}"));
            }
        }
    }

    println!("\nOlder profile generations retain rollback paths.");
    println!("Run `nix-collect-garbage -d` to reclaim them.");

    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "package uninstall failed: {}",
            failures.join("; ")
        )))
    }
}

struct ShellCleanupOutcome {
    rc_files: Vec<PathBuf>,
    preserved_secrets: bool,
}

fn has_local_secrets(cfg_dir: &Path) -> bool {
    cfg_dir.join("secrets.env").exists() || cfg_dir.join("secrets.fish").exists()
}

/// Strip the managed marker block from every configured shell rc and clean up
/// orphaned Synapse completion scripts on disk.
///
/// When `secrets.env` (or `secrets.fish`) exists in `cfg_dir`, the managed
/// block is narrowed to the secrets-loading snippet instead of stripped
/// completely so secret loading does not silently break.
fn remove_shell_config(cfg_dir: &Path) -> io::Result<ShellCleanupOutcome> {
    let home = state::home_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot resolve home directory (HOME is unset and passwd lookup failed)",
        )
    })?;
    let preserve_secrets = has_local_secrets(cfg_dir);

    let mut modified_rcs = Vec::new();
    for sh in shell::detect_shells(&home, std::env::var("SHELL").ok().as_deref()) {
        let rc = sh.rc_path(&home);
        let content = match std::fs::read_to_string(&rc) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };

        if !content.contains(shell::MARKER_START) && !content.contains(shell::MARKER_END) {
            continue;
        }

        let updated = if preserve_secrets {
            shell::splice_block(&content, sh.secret_environment_snippet())
        } else {
            shell::strip_block(&content)
        };
        if updated == content {
            continue;
        }

        // Write through to the resolved target: `read_to_string` follows a
        // symlinked rc, so renaming over `rc` itself would replace the link
        // with a regular file and leave the managed block in the dotfile
        // target. Canonicalizing keeps dotfile-manager setups intact.
        let target = std::fs::canonicalize(&rc).unwrap_or_else(|_| rc.clone());
        let tmp = target.with_extension("synapse-tmp");
        std::fs::write(&tmp, updated.as_bytes())?;
        // Preserve the rc file's own permissions — a plain write+rename would
        // widen a private 0600 file to the umask default.
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(&target) {
            let _ = std::fs::set_permissions(&tmp, metadata.permissions());
        }
        std::fs::rename(&tmp, &target)?;
        modified_rcs.push(rc);
    }

    // Remove orphaned Synapse completion scripts on disk.
    for sh in shell::ALL_SHELLS {
        let comp = shell::completion_dir(sh, &home).join(shell::completion_file(sh));
        match std::fs::remove_file(&comp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }

    Ok(ShellCleanupOutcome {
        rc_files: modified_rcs,
        preserved_secrets: preserve_secrets,
    })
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
    use crate::shell::Shell;
    use std::ffi::OsString;
    use tempfile::TempDir;

    struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        fn new() -> Self {
            Self { saved: Vec::new() }
        }

        fn set(&mut self, key: &'static str, value: impl AsRef<std::ffi::OsStr>) {
            if !self.saved.iter().any(|(k, _)| *k == key) {
                self.saved.push((key, std::env::var_os(key)));
            }
            std::env::set_var(key, value);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.iter().rev() {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[test]
    fn uninstall_rejects_package_combined_with_all() {
        let err = run(Some("herdr"), true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--all"));
    }

    #[test]
    fn uninstall_rejects_bare_invocation() {
        let err = run(None, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--all"));
    }

    #[test]
    fn uninstall_missing_package_returns_error_and_releases_lock() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let mut env = EnvGuard::new();
        env.set("XDG_CONFIG_HOME", dir.path());

        let cfg = state::config_dir();
        let mut st = state::State::default();
        st.set_package("herdr", "0.9.0");
        state::write(&cfg, &st).unwrap();

        let err = run(Some("nonexistent"), false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("nonexistent"));
        // Lock must be released when returning Err (never stuck via exit(1)).
        state::acquire(&cfg)
            .expect("lock should be free after error")
            .release();
    }

    #[test]
    fn uninstall_all_strips_rc_block_and_removes_completion_scripts_when_no_secrets() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let home = TempDir::new().unwrap();
        let xdg = TempDir::new().unwrap();
        let mut env = EnvGuard::new();
        env.set("HOME", home.path());
        env.set("SHELL", "/bin/bash");
        env.set("XDG_CONFIG_HOME", xdg.path());

        let rc = Shell::Bash.rc_path(home.path());
        std::fs::write(&rc, "# USER LINE\n").unwrap();
        shell::configure_rc(
            Shell::Bash,
            home.path(),
            shell::completion_rc_line(Shell::Bash).as_deref(),
        )
        .unwrap();

        let comp = shell::completion_dir(Shell::Bash, home.path())
            .join(shell::completion_file(Shell::Bash));
        std::fs::create_dir_all(comp.parent().unwrap()).unwrap();
        std::fs::write(&comp, "# bash completion\n").unwrap();

        run(None, true).unwrap();

        let after = std::fs::read_to_string(&rc).unwrap();
        assert_eq!(after, "# USER LINE\n");
        assert!(!after.contains(shell::MARKER_START));
        assert!(
            !comp.exists(),
            "orphaned bash completion script was not removed"
        );
    }

    #[test]
    fn uninstall_preserves_secrets_loader_when_secrets_env_exists() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let home = TempDir::new().unwrap();
        let xdg = TempDir::new().unwrap();
        let mut env = EnvGuard::new();
        env.set("HOME", home.path());
        env.set("SHELL", "/bin/bash");
        env.set("XDG_CONFIG_HOME", xdg.path());

        let cfg = state::config_dir();
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("secrets.env"), "export TOKEN='abc'\n").unwrap();

        let rc = Shell::Bash.rc_path(home.path());
        std::fs::write(&rc, "# USER LINE\n").unwrap();
        shell::configure_rc(
            Shell::Bash,
            home.path(),
            shell::completion_rc_line(Shell::Bash).as_deref(),
        )
        .unwrap();

        let comp = shell::completion_dir(Shell::Bash, home.path())
            .join(shell::completion_file(Shell::Bash));
        std::fs::create_dir_all(comp.parent().unwrap()).unwrap();
        std::fs::write(&comp, "# bash completion\n").unwrap();

        let outcome = remove_shell_config(&cfg).unwrap();
        assert!(outcome.preserved_secrets);
        assert_eq!(outcome.rc_files, vec![rc.clone()]);

        let after = std::fs::read_to_string(&rc).unwrap();
        assert!(after.contains("# USER LINE"));
        assert!(after.contains("secrets.env"), "secrets loader must survive");
        assert!(
            !after.contains("SYNAPSE_PROFILE"),
            "PATH snippet should be removed when no packages remain"
        );
        assert!(
            !after.contains("synapse.bash"),
            "completion loader should be removed when no packages remain"
        );
        assert!(!comp.exists(), "completion script should be cleaned up");
    }

    #[cfg(unix)]
    #[test]
    fn empty_home_does_not_fabricate_relative_rc_path() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let xdg = TempDir::new().unwrap();
        let mut env = EnvGuard::new();
        // Setting HOME="" previously produced PathBuf::from("") -> relative `.bashrc`.
        env.set("HOME", "");
        env.set("XDG_CONFIG_HOME", xdg.path());

        let resolved = state::home_dir().expect("passwd lookup should provide absolute home");
        assert!(
            resolved.is_absolute(),
            "home_dir must never return a relative path: {resolved:?}"
        );
    }

    #[test]
    fn uninstall_preserves_fish_secrets_loader_when_secrets_exist() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let home = TempDir::new().unwrap();
        let xdg = TempDir::new().unwrap();
        let mut env = EnvGuard::new();
        env.set("HOME", home.path());
        env.set("SHELL", "/usr/bin/fish");
        env.set("XDG_CONFIG_HOME", xdg.path());

        let cfg = state::config_dir();
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("secrets.fish"), "set -gx TOKEN 'abc\\\\'\n").unwrap();

        let rc = Shell::Fish.rc_path(home.path());
        std::fs::create_dir_all(rc.parent().unwrap()).unwrap();
        std::fs::write(&rc, "# USER FISH\n").unwrap();
        shell::configure_rc(Shell::Fish, home.path(), None).unwrap();

        let outcome = remove_shell_config(&cfg).unwrap();
        assert!(outcome.preserved_secrets);
        assert_eq!(outcome.rc_files, vec![rc.clone()]);

        let after = std::fs::read_to_string(&rc).unwrap();
        assert!(after.contains("# USER FISH"));
        assert!(
            after.contains("secrets.fish"),
            "Fish uninstall must keep sourcing secrets.fish, got:\n{after}"
        );
        assert!(
            !after.contains("secrets.env"),
            "Fish uninstall must not reference POSIX secrets.env, got:\n{after}"
        );
        assert!(!after.contains("SYNAPSE_PROFILE"));
    }
}
