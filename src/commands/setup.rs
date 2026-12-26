use std::fs;
use std::io;
use std::path::PathBuf;

use clap::CommandFactory;
use clap_complete::{generate_to, shells};

use crate::shell::{self, RcOutcome, Shell};

/// `synapse setup-shell` — PATH entries, completions, and verification.
///
/// Idempotent: re-running replaces the managed rc block instead of appending.
pub fn run(dry_run: bool) -> io::Result<()> {
    let home = crate::state::home_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot locate your home directory (HOME is unset and passwd lookup failed)",
        )
    })?;
    let shell_env = std::env::var("SHELL").ok();

    let shells_found = shell::detect_shells(&home, shell_env.as_deref());
    if shells_found.is_empty() {
        println!("No supported shell detected (bash, zsh, or fish).");
        println!("Add ~/.local/share/synapse/profile/bin to PATH manually.");
        return Ok(());
    }

    let cfg_dir = crate::state::config_dir();
    let mut secret_dirs = vec![cfg_dir.clone()];
    let default_cfg_dir = home.join(".config").join("synapse");
    if default_cfg_dir != cfg_dir {
        secret_dirs.push(default_cfg_dir);
    }

    if dry_run {
        println!("Would configure:");
        for sh in &shells_found {
            let rc = sh.rc_path(&home);
            let completion_line = shell::completion_rc_line(*sh);
            // Same pure computation the real run uses, so the prediction cannot
            // disagree with what `setup-shell` would actually do.
            let verdict = match shell::plan_rc(*sh, &home, completion_line.as_deref()) {
                Ok(RcOutcome::Added) => "would add managed block".to_string(),
                Ok(RcOutcome::Updated) => "would replace existing managed block".to_string(),
                Ok(RcOutcome::Unchanged) => "already configured, no change".to_string(),
                Err(e) => format!("could not read: {e}"),
            };
            println!("  {:<5} {} — {verdict}", sh.name(), rc.display());

            let comp = shell::completion_dir(*sh, &home).join(shell::completion_file(*sh));
            let comp_verdict = if comp.exists() {
                "would regenerate"
            } else {
                "would create"
            };
            println!("        completions: {} — {comp_verdict}", comp.display());

            if *sh == Shell::Fish {
                for dir in &secret_dirs {
                    let env_path = dir.join("secrets.env");
                    let fish_path = crate::secrets::local_fish_environment_path_for(dir);
                    if env_path.exists() && !fish_path.exists() {
                        println!(
                            "        secrets: {} → {} — would generate",
                            env_path.display(),
                            fish_path.display()
                        );
                    }
                }
            }
        }
        return Ok(());
    }

    let mut touched: Vec<PathBuf> = Vec::new();
    let mut rc_failures: Vec<String> = Vec::new();

    for sh in &shells_found {
        if *sh == Shell::Fish {
            let mut migration_failed = false;
            for dir in &secret_dirs {
                match crate::secrets::ensure_fish_environment_migrated_at(dir) {
                    Ok(Some(fish_path)) => {
                        println!(
                            "  fish  → {} (migrated from secrets.env)",
                            fish_path.display()
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!(
                            "  warning: could not migrate {} for fish: {e}",
                            dir.join("secrets.env").display()
                        );
                        rc_failures.push(format!("{}: {e}", dir.join("secrets.env").display()));
                        migration_failed = true;
                    }
                }
            }
            if migration_failed {
                continue;
            }
        }

        // Completions first: the rc line we write must point at a real file.
        match write_completions(*sh, &home) {
            Ok(path) => println!("  completions → {}", path.display()),
            Err(e) => eprintln!("  warning: {} completions failed: {e}", sh.name()),
        }

        let completion_line = shell::completion_rc_line(*sh);
        match shell::configure_rc(*sh, &home, completion_line.as_deref()) {
            Ok(RcOutcome::Added) => {
                println!("  {} → {} (added)", sh.name(), sh.rc_path(&home).display());
                touched.push(sh.rc_path(&home));
            }
            Ok(RcOutcome::Updated) => {
                println!(
                    "  {} → {} (updated)",
                    sh.name(),
                    sh.rc_path(&home).display()
                );
                touched.push(sh.rc_path(&home));
            }
            Ok(RcOutcome::Unchanged) => {
                println!("  {} → already configured", sh.name());
            }
            Err(e) => {
                eprintln!(
                    "  warning: could not update {}: {e}",
                    sh.rc_path(&home).display()
                );
                rc_failures.push(format!("{}: {e}", sh.rc_path(&home).display()));
            }
        }
    }

    // Verify the managed binaries respond, reporting each one.
    let installed = verify_installed()?;

    let current = shell_env
        .as_deref()
        .and_then(|s| {
            let base = s.rsplit('/').next().unwrap_or(s);
            shell::ALL_SHELLS
                .iter()
                .copied()
                .find(|sh| sh.name() == base)
        })
        .or_else(|| shells_found.first().copied());

    print!("\n{}", shell::next_steps(&installed, &touched, current));

    // A failed rc write means PATH and the secrets snippet never landed, so
    // callers like `stack restore --with-secrets` must not report success.
    // The summary above already printed; the error names what to fix.
    if !rc_failures.is_empty() {
        return Err(io::Error::other(format!(
            "could not update shell config: {}",
            rc_failures.join("; ")
        )));
    }
    Ok(())
}

/// Generate the completion script for `shell` and return where it landed.
fn write_completions(sh: Shell, home: &std::path::Path) -> io::Result<PathBuf> {
    let dir = shell::completion_dir(sh, home);
    fs::create_dir_all(&dir)?;

    let mut cmd = crate::Cli::command();
    let bin = "synapse";

    let generated = match sh {
        Shell::Bash => generate_to(shells::Bash, &mut cmd, bin, &dir)?,
        Shell::Zsh => generate_to(shells::Zsh, &mut cmd, bin, &dir)?,
        Shell::Fish => generate_to(shells::Fish, &mut cmd, bin, &dir)?,
    };

    // The rc lines we write assume a specific filename per shell (zsh in
    // particular only autoloads `_synapse`). If clap_complete ever changes its
    // naming, fail loudly here rather than silently shipping dead completions.
    let expected = shell::completion_file(sh);
    if generated.file_name().and_then(|n| n.to_str()) != Some(expected) {
        return Err(io::Error::other(format!(
            "{} completion written as {:?}, expected {expected}",
            sh.name(),
            generated.file_name().unwrap_or_default()
        )));
    }

    Ok(generated)
}

/// Run `<bin> --version` for each package recorded in state.
///
/// Checks the Synapse managed profile (`<profile>/bin/<name>`) first so a
/// fresh install is detected before the user has reloaded their shell, then
/// falls back to `PATH`. Failures are reported to stderr without aborting
/// setup.
fn verify_installed() -> io::Result<Vec<(String, String)>> {
    use crate::state;

    let cfg = state::config_dir();
    let st = state::read(&cfg)?;
    let profile = crate::commands::update::synapse_profile().ok();

    let mut names: Vec<&String> = st.packages.keys().collect();
    names.sort();

    let mut ok = Vec::new();
    for name in names {
        let profile_bin = profile.as_ref().map(|p| p.join("bin").join(name));
        let verified = match &profile_bin {
            Some(path) if crate::commands::update::is_executable(path) => {
                shell::verify_binary(&path.to_string_lossy())
                    .or_else(|_| shell::verify_binary(name))
            }
            _ => shell::verify_binary(name),
        };
        match verified {
            Ok(line) => {
                println!("  ✓  {line}");
                let recorded = st
                    .packages
                    .get(name)
                    .map(|r| r.version.clone())
                    .unwrap_or_default();
                ok.push((name.clone(), recorded));
            }
            Err(e) => {
                eprintln!("  ✗  {e} (not on PATH yet?)");
            }
        }
    }

    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn completion_scripts_generate_for_every_shell() {
        let home = TempDir::new().unwrap();

        for sh in shell::ALL_SHELLS {
            let path = write_completions(sh, home.path())
                .unwrap_or_else(|e| panic!("{} completions: {e}", sh.name()));
            assert!(path.exists(), "{} completion file missing", sh.name());

            let content = fs::read_to_string(&path).unwrap();
            assert!(
                !content.is_empty(),
                "{} completion script is empty",
                sh.name()
            );
            // Every generated script must know the binary name.
            assert!(
                content.contains("synapse"),
                "{} completion missing binary name",
                sh.name()
            );
        }

        // zsh's script must use the autoload-compatible filename.
        assert!(
            shell::completion_dir(Shell::Zsh, home.path())
                .join("_synapse")
                .exists(),
            "zsh completion not named _synapse"
        );
    }

    #[test]
    fn generated_completions_cover_subcommands() {
        let home = TempDir::new().unwrap();

        let path = write_completions(Shell::Fish, home.path()).unwrap();
        let content = fs::read_to_string(&path).unwrap();

        // If a subcommand is added without regenerating, this catches it.
        for cmd in ["status", "doctor", "list", "update", "log", "version"] {
            assert!(
                content.contains(cmd),
                "fish completions missing subcommand: {cmd}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn verify_installed_detects_profile_binary_before_shell_reload() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("profile");
        let bin_dir = profile.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let pkg_name = "synapse-test-pkg-not-on-path";
        let bin = bin_dir.join(pkg_name);
        fs::write(
            &bin,
            "#!/bin/sh\necho 'synapse-test-pkg-not-on-path 1.2.3'\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = EnvGuard::new();
        env.set("XDG_CONFIG_HOME", dir.path().join("config"));
        env.set("SYNAPSE_PROFILE", &profile);
        // Deliberately exclude `profile/bin` from PATH to simulate a fresh
        // install before the user reloads their shell.
        env.set("PATH", "/usr/bin:/bin");

        let cfg = crate::state::config_dir();
        let mut st = crate::state::State::default();
        st.set_package(pkg_name, "1.2.3");
        crate::state::write(&cfg, &st).unwrap();

        let found = verify_installed().unwrap();
        assert_eq!(found, vec![(pkg_name.to_string(), "1.2.3".to_string())]);

        let rc = dir.path().join(".zshrc");
        let steps = shell::next_steps(&found, &[rc], Some(Shell::Zsh));
        assert!(steps.contains("Updated shell config"));
        assert!(steps.contains("source ~/.zshrc"));
        assert!(!steps.contains("Nothing was installed."));
    }

    #[cfg(unix)]
    #[test]
    fn setup_run_migrates_secrets_env_before_switching_fish_loader() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let cfg = dir.path().join("xdg/synapse");
        let fish_rc = shell::Shell::Fish.rc_path(&home);
        fs::create_dir_all(fish_rc.parent().unwrap()).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            &fish_rc,
            "# >>> synapse >>>\n# Synapse encrypted secrets\nset -g synapse_secrets \"$HOME/.config/synapse/secrets.env\"\n# <<< synapse <<<\n",
        )
        .unwrap();
        let env_path = cfg.join("secrets.env");
        fs::write(&env_path, "export DEMO_API_KEY='legacy-secret-value'\n").unwrap();
        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut env = EnvGuard::new();
        env.set("HOME", &home);
        env.set("XDG_CONFIG_HOME", dir.path().join("xdg"));
        env.set("SHELL", "/usr/bin/fish");

        // Dry run must leave disk untouched.
        run(true).unwrap();
        let fish_path = cfg.join("secrets.fish");
        assert!(!fish_path.exists());

        // Real run migrates secrets.env -> secrets.fish (0600) and switches config.fish to secrets.fish.
        run(false).unwrap();
        assert!(fish_path.exists());
        assert_eq!(
            fs::metadata(&fish_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let fish_secrets = fs::read_to_string(&fish_path).unwrap();
        assert!(fish_secrets.contains("set -gx DEMO_API_KEY 'legacy-secret-value'"));
        let rc_text = fs::read_to_string(&fish_rc).unwrap();
        assert!(rc_text.contains("secrets.fish"));
        assert!(!rc_text.contains("secrets.env"));
    }
}
