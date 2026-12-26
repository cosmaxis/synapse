use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::state;
use crate::tui::PACKAGES;

/// `synapse update [package] [--all]`
pub fn run(package: Option<&str>, all: bool) -> io::Result<()> {
    if package.is_some() && all {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--all cannot be combined with a package name",
        ));
    }

    let cfg = state::config_dir();
    // Lock before reading state: target selection and the final write must
    // observe one consistent snapshot, or a concurrent uninstall's removal
    // can be resurrected by the stale `st` written back below.
    let _lock = state::acquire(&cfg).map_err(|e| io::Error::other(e.to_string()))?;
    let mut st = state::read(&cfg)?;

    if st.packages.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }

    // Determine which packages to update.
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
        // `--all`, or no package named: every installed package.
        None => {
            let mut keys: Vec<_> = st.packages.keys().cloned().collect();
            keys.sort();
            keys
        }
    };

    // Resolve the explicit local flake override (`SYNAPSE_FLAKE_DIR`), if any.
    // Otherwise Nix evaluates the public remote flake ref rather than trusting
    // an implicit checkout in the CWD or executable ancestors.
    let flake_dir = locate_flake_dir();

    let nix_bin = match crate::nix::resolve_bin() {
        Some(b) => b,
        None => {
            let advice = crate::nix::advice(&crate::nix::NixStatus::Missing)
                .unwrap_or_else(|| "nix is required".to_string());
            return Err(io::Error::new(io::ErrorKind::NotFound, advice));
        }
    };

    // Resolve the flake once up front so version evaluation, profile install,
    // and store-path resolution all observe one atomic revision.
    let resolved_flake = resolve_flake(&flake_dir, &nix_bin);
    let mut failures = Vec::new();

    for name in &targets {
        let pkg = PACKAGES.iter().find(|p| p.name == name);
        let nix_attr = pkg.map(|p| p.nix_attr).unwrap_or(name.as_str());
        // The recorded store path lets a failed update reinstall the exact
        // prior closure — one profile generation, this element only — instead
        // of `nix profile rollback`, which is generation-relative and reverts
        // every element to whatever that generation happened to contain.
        let prior_store_path = st
            .packages
            .get(name)
            .and_then(|record| record.store_path.clone());

        let old_version = st
            .packages
            .get(name)
            .map(|r| r.version.clone())
            .unwrap_or_else(|| "unknown".into());

        print!("  {name}: updating…");
        io::Write::flush(&mut io::stdout())?;

        match build_package(
            name,
            nix_attr,
            &resolved_flake,
            &nix_bin,
            prior_store_path.as_deref(),
        ) {
            Ok((new_version, store_path, had_previous)) => {
                st.set_package_with_path(name.clone(), new_version.clone(), store_path);
                if let Err(error) = state::write(&cfg, &st) {
                    let rollback = undo_profile_replace(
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
                if new_version == old_version {
                    println!(" already up to date ({old_version})");
                } else {
                    println!(" {old_version} → {new_version}");
                    let entry = format!(
                        "{} updated {name} {old_version} -> {new_version}",
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0)
                    );
                    let _ = crate::commands::log::append(&entry);
                }
            }
            Err(message) => {
                println!(" FAILED: {message}");
                failures.push(format!("{name}: {message}"));
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "package update failed: {}",
            failures.join("; ")
        )))
    }
}

/// True only when `SYNAPSE_FLAKE_DIR` explicitly points to `flake_dir` and
/// contains a `flake.nix`.
fn is_explicit_local_flake(flake_dir: &Path) -> bool {
    std::env::var_os("SYNAPSE_FLAKE_DIR")
        .map(PathBuf::from)
        .is_some_and(|path| path == flake_dir && path.join("flake.nix").is_file())
}

fn remote_flake_ref() -> String {
    std::env::var("SYNAPSE_FLAKE_REF")
        .ok()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .unwrap_or_else(|| "github:Cosmaxis/synapse".to_string())
        .trim_end_matches('#')
        .to_string()
}

pub fn flake_attr(flake_dir: &Path, attribute: &str) -> String {
    if is_explicit_local_flake(flake_dir) {
        return format!(".#{attribute}");
    }
    format!("{}#{attribute}", remote_flake_ref())
}

/// A flake target resolved once per update transaction so `eval`, `profile
/// install`, and fallback `path-info` all address the exact same revision.
#[derive(Debug, Clone)]
struct ResolvedFlake {
    flake_dir: PathBuf,
    /// `None` means local explicit flake (`.#<attr>` in `flake_dir`);
    /// `Some(ref_str)` means remote flake reference (`<ref_str>#<attr>`).
    remote_ref: Option<String>,
    /// True only when a remote ref could not be locked ahead of time via
    /// `nix flake metadata --refresh`.
    needs_refresh: bool,
}

impl ResolvedFlake {
    fn attr(&self, attribute: &str) -> String {
        match &self.remote_ref {
            Some(reference) => format!("{reference}#{attribute}"),
            None => format!(".#{attribute}"),
        }
    }
}

fn resolve_flake(flake_dir: &Path, nix_bin: &str) -> ResolvedFlake {
    if is_explicit_local_flake(flake_dir) {
        return ResolvedFlake {
            flake_dir: flake_dir.to_path_buf(),
            remote_ref: None,
            needs_refresh: false,
        };
    }

    let base_ref = remote_flake_ref();
    if let Some(locked_url) = lock_remote_flake_url(nix_bin, &base_ref) {
        ResolvedFlake {
            flake_dir: flake_dir.to_path_buf(),
            remote_ref: Some(locked_url),
            needs_refresh: false,
        }
    } else {
        ResolvedFlake {
            flake_dir: flake_dir.to_path_buf(),
            remote_ref: Some(base_ref),
            needs_refresh: true,
        }
    }
}

fn lock_remote_flake_url(nix_bin: &str, base_ref: &str) -> Option<String> {
    let out = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--no-accept-flake-config",
            "flake",
            "metadata",
            "--json",
            "--no-write-lock-file",
            "--refresh",
            "--",
            base_ref,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let url = parsed.get("url")?.as_str()?.trim();
    if url.is_empty() || url.chars().any(char::is_whitespace) {
        return None;
    }
    Some(url.trim_end_matches('#').to_string())
}

/// Set `.current_dir` only when invoking a local `.#...` flake in an existing
/// explicit `SYNAPSE_FLAKE_DIR`. Remote flake refs and `/nix/store/...`
/// rollbacks do not depend on the caller's working directory and must not fail
/// if the CWD was deleted.
fn maybe_set_flake_cwd(cmd: &mut Command, working_dir: &Path, installable: &str) {
    if installable.starts_with(".#") && is_explicit_local_flake(working_dir) && working_dir.is_dir()
    {
        cmd.current_dir(working_dir);
    }
}

pub fn synapse_profile() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("SYNAPSE_PROFILE") {
        if !path.is_empty() {
            return Ok(path.into());
        }
    }
    crate::state::home_dir()
        .map(|home| home.join(".local/share/synapse/profile"))
        .ok_or_else(|| "cannot resolve Synapse Nix profile path".to_string())
}

pub fn replace_profile_package(
    nix_bin: &str,
    name: &str,
    installable: &str,
    working_dir: &Path,
    prior_store_path: Option<&str>,
) -> Result<bool, String> {
    let refresh = !installable.starts_with("/nix/store/") && !installable.starts_with(".#");
    replace_profile_package_with_refresh(
        nix_bin,
        name,
        installable,
        working_dir,
        prior_store_path,
        refresh,
    )
}

fn replace_profile_package_with_refresh(
    nix_bin: &str,
    name: &str,
    installable: &str,
    working_dir: &Path,
    prior_store_path: Option<&str>,
    refresh: bool,
) -> Result<bool, String> {
    let profile = synapse_profile()?;
    let parent = profile
        .parent()
        .ok_or_else(|| "Synapse Nix profile has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create profile directory: {error}"))?;
    let binary = profile.join("bin").join(name);
    let removed_previous = is_executable(&binary);
    if removed_previous {
        remove_profile_package(nix_bin, name)?;
    }

    let mut cmd = Command::new(nix_bin);
    cmd.args([
        "--extra-experimental-features",
        "nix-command flakes",
        "--no-accept-flake-config",
        "profile",
        "install",
        "--profile",
    ])
    .arg(&profile)
    .arg("--no-write-lock-file");
    if refresh {
        cmd.arg("--refresh");
    }
    cmd.arg("--").arg(installable).stdin(Stdio::null());
    maybe_set_flake_cwd(&mut cmd, working_dir, installable);

    let status = match cmd.status() {
        Ok(status) => status,
        Err(error) => {
            if removed_previous {
                let _ = undo_profile_replace_inner(
                    nix_bin,
                    name,
                    prior_store_path,
                    removed_previous,
                    false,
                    working_dir,
                );
            }
            return Err(format!("start nix profile install: {error}"));
        }
    };
    if !status.success() {
        if removed_previous {
            let _ = undo_profile_replace_inner(
                nix_bin,
                name,
                prior_store_path,
                removed_previous,
                false,
                working_dir,
            );
        }
        return Err(format!(
            "nix profile install exited {}",
            status.code().unwrap_or(-1)
        ));
    }

    if !is_executable(&binary) {
        // Install succeeded (creating a new profile generation) but exposed no
        // usable binary — undo must remove the broken element (or roll back the
        // exact number of generations created) before restoring the prior path.
        let _ = undo_profile_replace_inner(
            nix_bin,
            name,
            prior_store_path,
            removed_previous,
            true,
            working_dir,
        );
        return Err(format!(
            "profile install did not expose executable {}",
            binary.display()
        ));
    }
    Ok(removed_previous)
}

pub fn remove_profile_package(nix_bin: &str, name: &str) -> Result<(), String> {
    let profile = synapse_profile()?;
    let status = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--no-accept-flake-config",
            "profile",
            "remove",
            "--profile",
        ])
        .arg(profile)
        .arg("--")
        .arg(name)
        .status()
        .map_err(|error| format!("start nix profile remove: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "nix profile remove exited {}",
            status.code().unwrap_or(-1)
        ))
    }
}

fn rollback_profile(nix_bin: &str) -> Result<(), String> {
    let profile = synapse_profile()?;
    let status = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--no-accept-flake-config",
            "profile",
            "rollback",
            "--profile",
        ])
        .arg(profile)
        .status()
        .map_err(|error| format!("start nix profile rollback: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "nix profile rollback exited {}",
            status.code().unwrap_or(-1)
        ))
    }
}

fn install_store_path_direct(nix_bin: &str, name: &str, store_path: &str) -> Result<(), String> {
    let profile = synapse_profile()?;
    let parent = profile
        .parent()
        .ok_or_else(|| "Synapse Nix profile has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create profile directory: {error}"))?;

    let status = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--no-accept-flake-config",
            "profile",
            "install",
            "--profile",
        ])
        .arg(&profile)
        .args(["--no-write-lock-file", "--", store_path])
        .stdin(Stdio::null())
        .status()
        .map_err(|error| format!("start nix profile install: {error}"))?;
    if !status.success() {
        return Err(format!(
            "nix profile install exited {}",
            status.code().unwrap_or(-1)
        ));
    }

    let binary = profile.join("bin").join(name);
    if !is_executable(&binary) {
        return Err(format!(
            "profile restore did not expose executable {}",
            binary.display()
        ));
    }
    Ok(())
}

/// Undo a completed profile replace after a later step (such as `state::write`)
/// failed.
///
/// Prefers reinstalling the exact prior store path: one profile generation,
/// touching only this element. `nix profile rollback` selects the numerically
/// previous generation — not the pre-transaction one — so after another
/// package's failed update it can land on that package's abandoned removal
/// generation and silently uninstall it. Rollback remains only as a fallback
/// for records that predate store-path tracking.
pub fn undo_profile_replace(
    nix_bin: &str,
    name: &str,
    prior_store_path: Option<&str>,
    had_previous: bool,
    working_dir: &Path,
) -> Result<(), String> {
    undo_profile_replace_inner(
        nix_bin,
        name,
        prior_store_path,
        had_previous,
        true,
        working_dir,
    )
}

/// Core undo logic accounting explicitly for both generations a replace can
/// create:
/// - `removed_previous`: whether `remove_profile_package` ran and created a
///   removal generation.
/// - `installed_new`: whether `nix profile install` succeeded and created an
///   install generation (even if the resulting binary was missing/broken).
fn undo_profile_replace_inner(
    nix_bin: &str,
    name: &str,
    prior_store_path: Option<&str>,
    removed_previous: bool,
    installed_new: bool,
    _working_dir: &Path,
) -> Result<(), String> {
    if !removed_previous && !installed_new {
        return Ok(());
    }

    if let Some(path) = prior_store_path.filter(|p| Path::new(p).exists()) {
        if installed_new {
            // Unconditionally remove the newly installed element (which may be
            // broken / non-executable, so checking `is_executable` would miss
            // it) before reinstalling the prior store path.
            remove_profile_package(nix_bin, name)?;
        }
        return install_store_path_direct(nix_bin, name, path);
    }

    match (removed_previous, installed_new) {
        (true, true) => {
            // Two generations were created: remove then install.
            rollback_profile(nix_bin)?;
            rollback_profile(nix_bin)?;
            let binary = synapse_profile()?.join("bin").join(name);
            if !is_executable(&binary) {
                return Err(format!(
                    "profile rollback did not restore executable {}",
                    binary.display()
                ));
            }
            Ok(())
        }
        (true, false) => {
            // Only the removal generation was created; roll back at most once.
            rollback_profile(nix_bin)?;
            let binary = synapse_profile()?.join("bin").join(name);
            if !is_executable(&binary) {
                return Err(format!(
                    "profile rollback did not restore executable {}",
                    binary.display()
                ));
            }
            Ok(())
        }
        (false, true) => {
            // Fresh install created one broken/unwanted generation: remove the
            // element, falling back to a single generation rollback if needed.
            remove_profile_package(nix_bin, name).or_else(|_| rollback_profile(nix_bin))
        }
        (false, false) => Ok(()),
    }
}

/// Undo a profile element removal after a later step failed.
///
/// Same contract as [`undo_profile_replace`]: the recorded store path is
/// reinstalled exactly; generation rollback is only the fallback for records
/// that predate path tracking.
pub fn undo_profile_remove(
    nix_bin: &str,
    name: &str,
    prior_store_path: Option<&str>,
    working_dir: &Path,
) -> Result<(), String> {
    undo_profile_replace_inner(nix_bin, name, prior_store_path, true, false, working_dir)
}

pub(crate) fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn build_package(
    name: &str,
    nix_attr: &str,
    flake: &ResolvedFlake,
    nix_bin: &str,
    prior_store_path: Option<&str>,
) -> Result<(String, Option<String>, bool), String> {
    let attr = flake.attr(nix_attr);
    let version_attr = flake.attr(&format!("{nix_attr}.version"));
    let mut cmd = Command::new(nix_bin);
    cmd.args([
        "--extra-experimental-features",
        "nix-command flakes",
        "--no-accept-flake-config",
        "eval",
        "--raw",
        "--no-write-lock-file",
    ]);
    if flake.needs_refresh {
        cmd.arg("--refresh");
    }
    cmd.arg("--").arg(&version_attr);
    maybe_set_flake_cwd(&mut cmd, &flake.flake_dir, &version_attr);

    let out = cmd.output().map_err(|e| format!("nix eval: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nix eval exited {}",
            out.status.code().unwrap_or(-1)
        ));
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if version.is_empty() {
        return Err("nix eval returned an empty package version".to_string());
    }

    let had_previous = replace_profile_package_with_refresh(
        nix_bin,
        name,
        &attr,
        &flake.flake_dir,
        prior_store_path,
        flake.needs_refresh,
    )?;

    let store_path = installed_store_path_from_profile(name, nix_attr, nix_bin)
        .or_else(|| path_info_of(&attr, &flake.flake_dir, nix_bin));
    Ok((version, store_path, had_previous))
}

/// Read the actually-installed `/nix/store/...` path directly from the Synapse
/// profile via `nix profile list --json`, falling back to canonicalizing the
/// `<profile>/bin/<name>` symlink.
fn installed_store_path_from_profile(name: &str, nix_attr: &str, nix_bin: &str) -> Option<String> {
    let profile = synapse_profile().ok()?;

    if let Ok(out) = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--no-accept-flake-config",
            "profile",
            "list",
            "--json",
            "--profile",
        ])
        .arg(&profile)
        .output()
    {
        if out.status.success() {
            if let Some(path) = parse_profile_list_store_path(&out.stdout, name, nix_attr) {
                return Some(path);
            }
        }
    }

    let binary = profile.join("bin").join(name);
    let canonical = std::fs::canonicalize(&binary).ok()?;
    extract_nix_store_path(&canonical)
}

fn parse_profile_list_store_path(json_bytes: &[u8], name: &str, nix_attr: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_slice(json_bytes).ok()?;
    let elements = parsed.get("elements")?.as_object()?;

    let first_store_path = |elem: &serde_json::Value| -> Option<String> {
        elem.get("storePaths")?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .find(|s| s.starts_with("/nix/store/"))
            .map(str::to_string)
    };

    // Prefer exact element key match on package name or Nix attr name.
    for key in [name, nix_attr] {
        if let Some(elem) = elements.get(key) {
            if let Some(sp) = first_store_path(elem) {
                return Some(sp);
            }
        }
    }

    // Fallback: match by attrPath suffix (e.g. `packages.aarch64-linux.herdr`)
    // or by a store path containing `bin/<name>`.
    let attr_suffix = format!(".{nix_attr}");
    for elem in elements.values() {
        let attr_matches = elem
            .get("attrPath")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p == nix_attr || p.ends_with(&attr_suffix));
        if attr_matches {
            if let Some(sp) = first_store_path(elem) {
                return Some(sp);
            }
        }
        if let Some(paths) = elem.get("storePaths").and_then(|v| v.as_array()) {
            for p in paths.iter().filter_map(|v| v.as_str()) {
                if p.starts_with("/nix/store/") && Path::new(p).join("bin").join(name).exists() {
                    return Some(p.to_string());
                }
            }
        }
    }

    None
}

/// Extract `/nix/store/<drv>` from a canonical path such as
/// `/nix/store/<drv>/bin/herdr`.
fn extract_nix_store_path(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    let rest = s.strip_prefix("/nix/store/")?;
    let entry = rest.split('/').next()?;
    if entry.is_empty() || entry == "." || entry == ".." {
        return None;
    }
    Some(format!("/nix/store/{entry}"))
}

fn path_info_of(attr: &str, flake_dir: &Path, nix_bin: &str) -> Option<String> {
    let mut cmd = Command::new(nix_bin);
    cmd.args([
        "--extra-experimental-features",
        "nix-command flakes",
        "--no-accept-flake-config",
        "path-info",
        "--no-write-lock-file",
        "--",
        attr,
    ]);
    maybe_set_flake_cwd(&mut cmd, flake_dir, attr);

    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }

    // path-info prints one store path per line; the package's own is the first.
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| s.starts_with("/nix/store/"))
        .map(str::to_string)
}

/// Resolve the Nix store path for an installed package.
///
/// Reads directly from the Synapse profile (`nix profile list --json` or the
/// `<profile>/bin/<name>` symlink target) so the recorded store path matches
/// the exact closure installed into the profile without triggering another
/// flake `--refresh`. Falls back to `nix path-info` when the profile cannot
/// report it.
pub fn store_path_of(nix_attr: &str, flake_dir: &Path, nix_bin: &str) -> Option<String> {
    let pkg_name = PACKAGES
        .iter()
        .find(|p| p.nix_attr == nix_attr || p.name == nix_attr)
        .map(|p| p.name)
        .unwrap_or(nix_attr);
    if let Some(path) = installed_store_path_from_profile(pkg_name, nix_attr, nix_bin) {
        return Some(path);
    }
    let attr = flake_attr(flake_dir, nix_attr);
    path_info_of(&attr, flake_dir, nix_bin)
}

/// Resolve a working directory for Nix.
///
/// A local flake is trusted ONLY through the explicit `SYNAPSE_FLAKE_DIR`
/// override (and only when it contains `flake.nix`). Implicit local flake
/// discovery from executable ancestors or the current working directory is
/// never trusted by `flake_attr`; when `SYNAPSE_FLAKE_DIR` is not set, Nix
/// evaluates the public remote flake reference instead.
pub fn locate_flake_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SYNAPSE_FLAKE_DIR") {
        let path = PathBuf::from(dir);
        if path.join("flake.nix").is_file() {
            return path;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use tempfile::TempDir;

    /// RAII guard that restores environment variables on drop, even if a test
    /// panics. Callers must hold `crate::test_utils::XDG_ENV_LOCK` for the
    /// lifetime of this guard.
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

        fn remove(&mut self, key: &'static str) {
            if !self.saved.iter().any(|(k, _)| *k == key) {
                self.saved.push((key, std::env::var_os(key)));
            }
            std::env::remove_var(key);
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
    fn locate_flake_dir_returns_usable_path() {
        let p = locate_flake_dir();
        assert!(p.is_absolute() || p == Path::new("."));
    }

    /// The override must win, and must be honoured even when the CWD has no
    /// flake — which is the situation a scheduled run is always in.
    #[test]
    fn flake_dir_override_is_honoured() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("flake.nix"), "{}").unwrap();

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_FLAKE_DIR", dir.path());
        let found = locate_flake_dir();

        assert_eq!(found, dir.path(), "override was ignored");
    }

    /// An override pointing somewhere without a flake must be ignored rather
    /// than returned, so we never hand `nix` a directory we know is wrong.
    #[test]
    fn flake_dir_override_without_a_flake_is_ignored() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let empty = TempDir::new().unwrap();

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_FLAKE_DIR", empty.path());
        let found = locate_flake_dir();

        assert_ne!(
            found,
            empty.path(),
            "returned an override directory that contains no flake.nix"
        );
    }

    #[test]
    fn implicit_checkout_flake_is_not_trusted() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut env = EnvGuard::new();
        env.remove("SYNAPSE_FLAKE_DIR");
        env.set("SYNAPSE_FLAKE_REF", "github:example/synapse");

        let attr = flake_attr(&locate_flake_dir(), "omp");
        assert_eq!(attr, "github:example/synapse#omp");
    }

    #[test]
    fn flake_attr_uses_explicit_local_flake() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("flake.nix"), "{}").unwrap();

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_FLAKE_DIR", dir.path());
        assert_eq!(flake_attr(dir.path(), "omp"), ".#omp");
    }

    #[test]
    fn flake_attr_uses_remote_when_no_local_flake_exists() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = EnvGuard::new();
        env.remove("SYNAPSE_FLAKE_DIR");
        env.set("SYNAPSE_FLAKE_REF", "github:example/synapse");

        let attr = flake_attr(Path::new("/"), "omp");
        assert_eq!(attr, "github:example/synapse#omp");
    }

    #[test]
    fn update_rejects_package_combined_with_all() {
        let err = run(Some("herdr"), true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--all"));
    }

    #[test]
    fn update_unknown_package_returns_error_and_releases_lock() {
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
    fn parse_profile_list_extracts_matching_store_path() {
        let json = br#"{
            "version": 3,
            "elements": {
                "herdr": {
                    "active": true,
                    "attrPath": "packages.aarch64-linux.herdr",
                    "storePaths": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-herdr-0.9.0"]
                },
                "custom-key": {
                    "active": true,
                    "attrPath": "packages.aarch64-linux.omp",
                    "storePaths": ["/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-omp-18.1.21"]
                }
            }
        }"#;

        assert_eq!(
            parse_profile_list_store_path(json, "herdr", "herdr").as_deref(),
            Some("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-herdr-0.9.0")
        );
        assert_eq!(
            parse_profile_list_store_path(json, "omp", "omp").as_deref(),
            Some("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-omp-18.1.21")
        );
        assert_eq!(
            parse_profile_list_store_path(json, "missing", "missing"),
            None
        );
    }

    #[test]
    fn extract_nix_store_path_handles_bin_targets() {
        assert_eq!(
            extract_nix_store_path(Path::new(
                "/nix/store/0123456789abcdef-herdr-0.9.0/bin/herdr"
            ))
            .as_deref(),
            Some("/nix/store/0123456789abcdef-herdr-0.9.0")
        );
        assert_eq!(extract_nix_store_path(Path::new("/usr/bin/herdr")), None);
        assert_eq!(extract_nix_store_path(Path::new("/nix/store/")), None);
        assert_eq!(extract_nix_store_path(Path::new("/nix/store/../etc")), None);
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn package_install_uses_locked_remote_flake_once_and_reads_store_path() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let fake_nix = dir.path().join("nix");
        let log = dir.path().join("nix.log");
        let profile = dir.path().join("profile");

        write_executable(
            &fake_nix,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_NIX_TEST_LOG\"\n\
             case \" $* \" in\n\
               *' flake metadata '*)\n\
                 printf '{\"url\":\"github:example/synapse/deadbeef1234\"}\\n'\n\
                 ;;\n\
               *' profile install '*)\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf '#!/bin/sh\\n' > \"$SYNAPSE_PROFILE/bin/omp\"\n\
                 chmod 755 \"$SYNAPSE_PROFILE/bin/omp\"\n\
                 ;;\n\
               *' profile list '*)\n\
                 printf '{\"elements\":{\"omp\":{\"storePaths\":[\"/nix/store/1111-omp-18.0.4\"]}}}\\n'\n\
                 ;;\n\
               *' eval '*) printf '18.0.4' ;;\n\
             esac\n",
        );

        let mut env = EnvGuard::new();
        env.remove("SYNAPSE_FLAKE_DIR");
        env.set("SYNAPSE_FLAKE_REF", "github:example/synapse");
        env.set("SYNAPSE_NIX_TEST_LOG", &log);
        env.set("SYNAPSE_PROFILE", &profile);

        // Even with a non-existent working_dir, remote flake operations succeed.
        let missing_cwd = dir.path().join("deleted-cwd");
        let flake = resolve_flake(&missing_cwd, fake_nix.to_str().unwrap());
        let (version, store_path, had_previous) =
            build_package("omp", "omp", &flake, fake_nix.to_str().unwrap(), None).unwrap();

        assert_eq!(version, "18.0.4");
        assert_eq!(store_path.as_deref(), Some("/nix/store/1111-omp-18.0.4"));
        assert!(!had_previous);

        let calls = std::fs::read_to_string(&log).unwrap();
        let refresh_count = calls.matches("--refresh").count();
        assert_eq!(
            refresh_count, 1,
            "expected exactly one --refresh (in flake metadata), got:\n{calls}"
        );
        assert!(!calls.contains("profile remove"));
        assert!(calls.contains("profile install"));
        assert!(calls.contains("-- github:example/synapse/deadbeef1234#omp"));
        assert!(!calls.contains(" build "));
        assert!(profile.join("bin/omp").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn failed_install_after_remove_rolls_back_at_most_once() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let fake_nix = dir.path().join("nix");
        let log = dir.path().join("nix.log");
        let profile = dir.path().join("profile");

        // Pre-populate executable binary so replace_profile_package removes it.
        write_executable(&profile.join("bin/herdr"), "#!/bin/sh\necho old\n");

        write_executable(
            &fake_nix,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_NIX_TEST_LOG\"\n\
             case \" $* \" in\n\
               *' profile remove '*)\n\
                 rm -f \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
               *' profile install '*)\n\
                 exit 1\n\
                 ;;\n\
               *' profile rollback '*)\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf '#!/bin/sh\\necho old\\n' > \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 chmod 755 \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
             esac\n",
        );

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_NIX_TEST_LOG", &log);
        env.set("SYNAPSE_PROFILE", &profile);

        let err = replace_profile_package(
            fake_nix.to_str().unwrap(),
            "herdr",
            "github:example/synapse#herdr",
            dir.path(),
            None,
        )
        .unwrap_err();
        assert!(err.contains("exited 1"));

        let calls = std::fs::read_to_string(&log).unwrap();
        let rollback_count = calls
            .lines()
            .filter(|l| l.contains("profile rollback"))
            .count();
        assert_eq!(
            rollback_count, 1,
            "failed install after remove must roll back ONCE, never twice:\n{calls}"
        );
        assert!(is_executable(&profile.join("bin/herdr")));
    }

    #[cfg(unix)]
    #[test]
    fn broken_non_executable_install_removes_broken_element_before_reinstalling_prior() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let fake_nix = dir.path().join("nix");
        let log = dir.path().join("nix.log");
        let profile = dir.path().join("profile");
        let prior_store = dir.path().join("fake-store-prior");
        std::fs::create_dir_all(&prior_store).unwrap();

        write_executable(&profile.join("bin/herdr"), "#!/bin/sh\necho old\n");

        write_executable(
            &fake_nix,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_NIX_TEST_LOG\"\n\
             case \" $* \" in\n\
               *' profile remove '*)\n\
                 rm -f \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
               *' profile install '*'github:example/synapse#herdr'*)\n\
                 # Succeeds but writes a non-executable broken file.\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf 'broken' > \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 chmod 644 \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
               *' profile install '*)\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf '#!/bin/sh\\necho restored\\n' > \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 chmod 755 \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
             esac\n",
        );

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_NIX_TEST_LOG", &log);
        env.set("SYNAPSE_PROFILE", &profile);

        let err = replace_profile_package(
            fake_nix.to_str().unwrap(),
            "herdr",
            "github:example/synapse#herdr",
            dir.path(),
            Some(prior_store.to_str().unwrap()),
        )
        .unwrap_err();
        assert!(err.contains("did not expose executable"));

        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        // Order must be: remove old -> install broken new -> remove broken new -> reinstall prior.
        assert_eq!(lines.len(), 4, "unexpected nix call sequence:\n{lines:#?}");
        assert!(lines[0].contains("profile remove"));
        assert!(
            lines[1].contains("profile install")
                && lines[1].contains("github:example/synapse#herdr")
        );
        assert!(
            lines[2].contains("profile remove"),
            "must unconditionally remove broken element before reinstalling prior:\n{lines:#?}"
        );
        assert!(
            lines[3].contains("profile install")
                && lines[3].contains(prior_store.to_str().unwrap())
        );
        assert!(is_executable(&profile.join("bin/herdr")));
    }

    #[cfg(unix)]
    #[test]
    fn broken_non_executable_install_without_prior_rolls_back_exact_generations() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let fake_nix = dir.path().join("nix");
        let log = dir.path().join("nix.log");
        let profile = dir.path().join("profile");

        // Case 1: update (removed_previous = true) -> 2 generations created -> 2 rollbacks.
        write_executable(&profile.join("bin/herdr"), "#!/bin/sh\necho old\n");
        write_executable(
            &fake_nix,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_NIX_TEST_LOG\"\n\
             case \" $* \" in\n\
               *' profile remove '*)\n\
                 rm -f \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
               *' profile install '*)\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf 'broken' > \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 chmod 644 \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
               *' profile rollback '*)\n\
                 mkdir -p \"$SYNAPSE_PROFILE/bin\"\n\
                 printf '#!/bin/sh\\necho old\\n' > \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 chmod 755 \"$SYNAPSE_PROFILE/bin/herdr\"\n\
                 ;;\n\
             esac\n",
        );

        let mut env = EnvGuard::new();
        env.set("SYNAPSE_NIX_TEST_LOG", &log);
        env.set("SYNAPSE_PROFILE", &profile);

        let err = replace_profile_package(
            fake_nix.to_str().unwrap(),
            "herdr",
            "github:example/synapse#herdr",
            dir.path(),
            None,
        )
        .unwrap_err();
        assert!(err.contains("did not expose executable"));

        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            calls
                .lines()
                .filter(|l| l.contains("profile rollback"))
                .count(),
            2,
            "expected 2 rollbacks (remove + broken install):\n{calls}"
        );

        // Case 2: fresh install (removed_previous = false) -> removes broken element, 0 rollbacks.
        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(profile.join("bin/herdr")).unwrap();
        let err = replace_profile_package(
            fake_nix.to_str().unwrap(),
            "herdr",
            "github:example/synapse#herdr",
            dir.path(),
            None,
        )
        .unwrap_err();
        assert!(err.contains("did not expose executable"));

        let fresh_calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            fresh_calls
                .lines()
                .filter(|l| l.contains("profile remove"))
                .count(),
            1,
            "fresh broken install must remove the stray element:\n{fresh_calls}"
        );
        assert_eq!(
            fresh_calls
                .lines()
                .filter(|l| l.contains("profile rollback"))
                .count(),
            0,
            "fresh broken install should not roll back when remove succeeded:\n{fresh_calls}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn update_failure_is_nonzero_and_preserves_state_and_profile() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let dir = TempDir::new().unwrap();
        let fake_nix = dir.path().join("nix");
        let config = dir.path().join("config");
        let profile = dir.path().join("profile");

        write_executable(
            &fake_nix,
            "#!/bin/sh\n\
             if [ \"$1\" = --version ]; then\n\
               echo 'nix (Nix) 2.34.0'\n\
               exit 0\n\
             fi\n\
             exit 1\n",
        );

        let mut env = EnvGuard::new();
        let previous_path = std::env::var_os("PATH");
        // Prepend rather than replace: the fake nix shadows the real one for
        // resolve_bin, while other PATH lookups (sh, …) keep working so
        // concurrent tests that spawn subprocesses are unaffected.
        let path_with_fake = match &previous_path {
            Some(p) => format!("{}:{}", dir.path().display(), p.to_string_lossy()),
            None => dir.path().display().to_string(),
        };
        env.set("PATH", path_with_fake);
        env.set("XDG_CONFIG_HOME", &config);
        env.set("SYNAPSE_PROFILE", &profile);

        let cfg = state::config_dir();
        let mut before = state::State::default();
        before.set_package_with_path("herdr", "0.7.4", Some("/nix/store/old-herdr".into()));
        state::write(&cfg, &before).unwrap();
        let error = run(Some("herdr"), false).unwrap_err();
        let after = state::read(&cfg).unwrap();

        assert!(error.to_string().contains("package update failed"));
        assert_eq!(after, before);
        assert!(!profile.exists());
    }
}
