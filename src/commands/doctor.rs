use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::nix;
use crate::state;

/// `synapse doctor` — diagnose PATH and profile symlinks.
pub fn run() -> io::Result<()> {
    let mut stdout = io::stdout();
    let cfg = state::config_dir();
    let st = state::read(&cfg)?;
    let profile = crate::commands::update::synapse_profile().ok();
    let issues = run_checks(&mut stdout, nix::detect(), &st, profile.as_deref())?;

    if issues == 0 {
        writeln!(stdout, "\nAll checks passed.")?;
        Ok(())
    } else {
        writeln!(stdout, "\n{issues} issue(s) found.")?;
        Err(io::Error::other(format!("doctor found {issues} issue(s)")))
    }
}

fn run_checks(
    out: &mut impl Write,
    nix_status: nix::NixStatus,
    st: &state::State,
    profile: Option<&Path>,
) -> io::Result<usize> {
    let mut issues = 0usize;

    // 1. Nix available and supported.
    match nix_status {
        nix::NixStatus::Supported(v) => writeln!(out, "  ✓  nix {v}")?,
        nix::NixStatus::TooOld(v) => {
            writeln!(out, "  ✗  nix {v} is too old (need {}+)", nix::MIN_VERSION)?;
            issues += 1;
        }
        nix::NixStatus::Missing => {
            writeln!(out, "  ✗  nix not found")?;
            issues += 1;
        }
    }

    // 2. Installed binaries reachable on PATH (sorted for deterministic output).
    let mut names: Vec<&String> = st.packages.keys().collect();
    names.sort();
    for name in names {
        if on_path(name) {
            writeln!(out, "  ✓  {name} on PATH")?;
        } else {
            writeln!(
                out,
                "  ✗  {name} not found on PATH (is Synapse profile on PATH?)"
            )?;
            issues += 1;
        }
    }

    // `.lock` is a persistent flock inode — its existence is normal and
    // probing it would require creating it, which violates doctor's
    // lock-free contract. Contention surfaces on the next mutating command.

    // 3. Broken symlinks in Synapse profile (best-effort).
    if let Some(profile_dir) = profile {
        check_profile_symlinks(profile_dir, out, &mut issues)?;
    }

    Ok(issues)
}

/// Pure-Rust `PATH` executable probe (no external `which` subprocess).
fn on_path(bin: &str) -> bool {
    if bin.is_empty() {
        return false;
    }
    let path = Path::new(bin);
    if path.components().count() > 1 {
        return crate::commands::update::is_executable(path);
    }
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(bin)
        } else {
            dir.join(bin)
        };
        crate::commands::update::is_executable(&candidate)
    })
}

fn check_profile_symlinks(
    profile: &Path,
    out: &mut impl Write,
    issues: &mut usize,
) -> io::Result<()> {
    // Check if the profile root itself is a broken symlink.
    if let Ok(meta) = fs::symlink_metadata(profile) {
        if meta.file_type().is_symlink() && fs::metadata(profile).is_err() {
            writeln!(out, "  ✗  broken symlink: {}", profile.display())?;
            *issues += 1;
            return Ok(());
        }
    }

    let profile_bin = profile.join("bin");
    // Use symlink_metadata rather than `.exists()`, because `.exists()`
    // follows symlinks and returns false for a broken `<profile>/bin` link.
    let bin_meta = match fs::symlink_metadata(&profile_bin) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Ok(()),
    };
    if bin_meta.file_type().is_symlink() && fs::metadata(&profile_bin).is_err() {
        writeln!(out, "  ✗  broken symlink: {}", profile_bin.display())?;
        *issues += 1;
        return Ok(());
    }

    let rd = match fs::read_dir(&profile_bin) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();

    for path in entries {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() && fs::metadata(&path).is_err() {
                writeln!(out, "  ✗  broken symlink: {}", path.display())?;
                *issues += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn on_path_finds_binary() {
        assert!(
            on_path("true"),
            "`true` must be available in the build/test environment"
        );
    }

    #[test]
    fn on_path_misses_nonexistent() {
        assert!(!on_path("synapse-totally-absent-binary-xyzzy"));
        assert!(!on_path(""));
    }

    #[test]
    fn doctor_checks_packages_in_sorted_order_and_uses_min_version() {
        let mut st = state::State::default();
        st.set_package("zzz-missing-pkg", "1.0.0");
        st.set_package("aaa-missing-pkg", "1.0.0");
        st.set_package("mmm-missing-pkg", "1.0.0");

        let mut buf = Vec::new();
        let issues = run_checks(
            &mut buf,
            nix::NixStatus::TooOld(nix::Version {
                major: 2,
                minor: 18,
            }),
            &st,
            None,
        )
        .unwrap();

        let rendered = String::from_utf8(buf).unwrap();
        assert_eq!(issues, 4);
        assert!(rendered.contains(&format!("need {}+", nix::MIN_VERSION)));
        assert!(rendered.contains("is Synapse profile on PATH?"));

        let idx_a = rendered.find("aaa-missing-pkg").unwrap();
        let idx_m = rendered.find("mmm-missing-pkg").unwrap();
        let idx_z = rendered.find("zzz-missing-pkg").unwrap();
        assert!(
            idx_a < idx_m && idx_m < idx_z,
            "packages must be checked in sorted order:\n{rendered}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_detects_broken_profile_bin_symlink() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("profile");
        fs::create_dir_all(&profile).unwrap();
        let broken_bin = profile.join("bin");
        symlink(dir.path().join("does-not-exist"), &broken_bin).unwrap();

        let mut buf = Vec::new();
        let issues = run_checks(
            &mut buf,
            nix::NixStatus::Supported(nix::MIN_VERSION),
            &state::State::default(),
            Some(&profile),
        )
        .unwrap();

        let rendered = String::from_utf8(buf).unwrap();
        assert_eq!(issues, 1, "broken <profile>/bin symlink must be counted");
        assert!(
            rendered.contains("broken symlink:")
                && rendered.contains(&broken_bin.display().to_string()),
            "unexpected output:\n{rendered}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_detects_broken_entry_symlinks_inside_profile_bin() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("profile");
        let bin_dir = profile.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let valid_target = dir.path().join("ok-bin");
        fs::write(&valid_target, "ok").unwrap();
        symlink(&valid_target, bin_dir.join("good")).unwrap();
        symlink(dir.path().join("gone-a"), bin_dir.join("broken-z")).unwrap();
        symlink(dir.path().join("gone-b"), bin_dir.join("broken-a")).unwrap();

        let mut buf = Vec::new();
        let issues = run_checks(
            &mut buf,
            nix::NixStatus::Supported(nix::MIN_VERSION),
            &state::State::default(),
            Some(&profile),
        )
        .unwrap();

        let rendered = String::from_utf8(buf).unwrap();
        assert_eq!(issues, 2);
        assert!(!rendered.contains("good"));
        let idx_a = rendered.find("broken-a").unwrap();
        let idx_z = rendered.find("broken-z").unwrap();
        assert!(idx_a < idx_z, "broken symlinks should be reported sorted");
    }

    #[test]
    fn doctor_missing_nix_reports_clean_message_and_issue() {
        let mut buf = Vec::new();
        let issues = run_checks(
            &mut buf,
            nix::NixStatus::Missing,
            &state::State::default(),
            None,
        )
        .unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert_eq!(issues, 1);
        assert!(rendered.contains("nix not found"));
        assert!(!rendered.contains("nix not found on PATH"));
    }
}
