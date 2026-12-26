use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::secrets;

const STACK_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "stack.json";
const DEFAULT_PROFILE: &str = "default";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StackManifest {
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    omp_profiles: Vec<OmpProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skillshare: Option<SkillshareSource>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OmpProfile {
    name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<PortablePlugin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mcp: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortablePlugin {
    name: String,
    source: PluginSource,
    enabled: bool,
    enabled_features: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum PluginSource {
    Package { spec: String },
    Git { url: String, rev: String },
    Snapshot { path: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillshareSource {
    remote: String,
    git_root: String,
}

pub fn capture(output: Option<&Path>) -> io::Result<()> {
    capture_inner(output, None)
}

pub fn capture_with_secrets(output: Option<&Path>, passphrase_stdin: bool) -> io::Result<()> {
    let passphrase = secrets::prompt_new_passphrase(passphrase_stdin)?;
    capture_inner(output, Some(&passphrase))
}

fn capture_inner(
    output: Option<&Path>,
    passphrase: Option<&age::secrecy::SecretString>,
) -> io::Result<()> {
    let output = match output {
        Some(output) => output.to_path_buf(),
        None => default_stack_dir()?,
    };
    let (manifest, secret_count) = capture_into_inner(&output, passphrase)?;
    let plugin_count: usize = manifest
        .omp_profiles
        .iter()
        .map(|profile| profile.plugins.len())
        .sum();
    println!(
        "Captured {} OMP profile(s), {plugin_count} plugin(s) to {}",
        manifest.omp_profiles.len(),
        output.display()
    );
    if passphrase.is_some() {
        println!(
            "Captured {secret_count} encrypted environment value(s) to {}",
            output.join(secrets::STACK_SECRETS_FILE).display()
        );
    }
    if manifest.skillshare.is_none() {
        println!("Skillshare has no Git remote; skills remain local.");
    }
    Ok(())
}

pub fn restore(
    input: Option<&Path>,
    remote: Option<&str>,
    git_root: &str,
    trust: bool,
    force: bool,
) -> io::Result<()> {
    restore_inner(input, remote, git_root, trust, force, false, false)
}

pub fn restore_with_secrets(
    input: Option<&Path>,
    remote: Option<&str>,
    git_root: &str,
    trust: bool,
    force: bool,
    passphrase_stdin: bool,
) -> io::Result<()> {
    restore_inner(
        input,
        remote,
        git_root,
        trust,
        force,
        true,
        passphrase_stdin,
    )
}

fn restore_inner(
    input: Option<&Path>,
    remote: Option<&str>,
    git_root: &str,
    trust: bool,
    force: bool,
    restore_secrets: bool,
    passphrase_stdin: bool,
) -> io::Result<()> {
    if let Some(remote) = remote {
        let already_initialized = skillshare_repository()?.is_some();
        ensure_skillshare_repository(remote, git_root)?;
        if !already_initialized {
            let stack = default_stack_dir()?;
            println!("Cloned Skillshare stack source.");
            println!(
                "Review {} and local-plugins/ before restoring.",
                stack.display()
            );
            println!(
                "Then run: synapse stack restore --trust{}",
                if restore_secrets {
                    " --with-secrets"
                } else {
                    ""
                }
            );
            return Ok(());
        }
    }
    if !trust {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "stack restore installs executable plugins and MCP commands; review the capture and pass --trust",
        ));
    }
    let input = match input {
        Some(input) => input.to_path_buf(),
        None => default_stack_dir()?,
    };
    let manifest = read_manifest(&input)?;
    validate_manifest(&manifest)?;
    validate_skillshare_preflight(&manifest)?;
    let secret_values = if restore_secrets {
        let snapshot = input.join(secrets::STACK_SECRETS_FILE);
        if !snapshot.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "encrypted secret snapshot is missing at {}; recapture with `synapse stack capture --with-secrets`",
                    snapshot.display()
                ),
            ));
        }
        Some(secrets::read_snapshot(
            &snapshot,
            secrets::prompt_passphrase(passphrase_stdin)?,
        )?)
    } else {
        None
    };
    // Secrets and shell config land BEFORE the stack is rewritten: if either
    // fails, nothing has changed yet and the error is actionable instead of
    // leaving a restored stack whose credentials never arrived.
    if let Some(values) = &secret_values {
        let local = install_secret_environment(values)?;
        println!(
            "Restored {} encrypted environment value(s) to {}; restart your shell to load them.",
            values.len(),
            local.display()
        );
    }
    restore_from(&input, &manifest, force)?;
    if secret_values.is_none() && input.join(secrets::STACK_SECRETS_FILE).is_file() {
        println!("Encrypted secrets are available; rerun with --with-secrets to restore them.");
    }
    println!("Restored AI stack from {}", input.display());
    Ok(())
}

fn install_secret_environment(values: &BTreeMap<String, String>) -> io::Result<PathBuf> {
    let local = secrets::write_local_environment(values)?;
    super::setup::run(false)?;
    Ok(local)
}

pub fn status(input: Option<&Path>) -> io::Result<()> {
    let input = match input {
        Some(input) => input.to_path_buf(),
        None => default_stack_dir()?,
    };
    let manifest = read_manifest(&input)?;
    validate_manifest(&manifest)?;

    let mut missing = BTreeSet::new();
    for profile in &manifest.omp_profiles {
        for name in &profile.required_env {
            if env::var_os(name).is_none_or(|value| value.is_empty()) {
                missing.insert(name);
            }
        }
    }
    println!("Stack: {}", input.display());
    println!("OMP profiles: {}", manifest.omp_profiles.len());
    println!(
        "Plugins: {}",
        manifest
            .omp_profiles
            .iter()
            .map(|profile| profile.plugins.len())
            .sum::<usize>()
    );
    println!(
        "Skillshare: {}",
        manifest
            .skillshare
            .as_ref()
            .map(|source| source.remote.as_str())
            .unwrap_or("no Git remote")
    );
    if missing.is_empty() {
        println!("Required environment: ready");
    } else {
        println!(
            "Required environment: missing {}",
            missing.into_iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

fn default_stack_dir() -> io::Result<PathBuf> {
    skillshare_repository()?
        .map(|(repo, _)| repo.join(".synapse").join("stack"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Skillshare Git remote not configured; pass an explicit tracked stack path",
            )
        })
}

#[cfg(test)]
fn capture_into(output: &Path) -> io::Result<StackManifest> {
    capture_into_inner(output, None).map(|(manifest, _)| manifest)
}

fn capture_into_inner(
    output: &Path,
    passphrase: Option<&age::secrecy::SecretString>,
) -> io::Result<(StackManifest, usize)> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid_input("stack output must have a file name"))?;
    fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir(&staging)?;

    let result = (|| {
        let omp_root = omp_root()?;
        let mut profiles = vec![(DEFAULT_PROFILE.to_string(), omp_root.clone())];
        let profiles_dir = omp_root.join("profiles");
        if profiles_dir.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(&profiles_dir)?.collect::<Result<_, _>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                if entry.file_type()?.is_dir() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if valid_profile_name(&name) {
                        profiles.push((name, entry.path()));
                    }
                }
            }
        }

        let mut omp_profiles = Vec::new();
        let mut secret_values = BTreeMap::new();
        for (name, root) in profiles {
            let profile = if passphrase.is_some() {
                capture_profile(&name, &root, &staging, Some(&mut secret_values))?
            } else {
                capture_profile(&name, &root, &staging, None)?
            };
            if !profile.plugins.is_empty() || profile.mcp.is_some() {
                omp_profiles.push(profile);
            }
        }
        let manifest = StackManifest {
            version: STACK_VERSION,
            omp_profiles,
            skillshare: capture_skillshare()?,
        };
        write_json(&staging.join(MANIFEST_FILE), &manifest)?;
        if let Some(passphrase) = passphrase {
            secrets::write_snapshot(
                &staging.join(secrets::STACK_SECRETS_FILE),
                &secret_values,
                passphrase,
            )?;
        } else {
            preserve_secret_snapshot(output, &staging)?;
        }
        Ok((manifest, secret_values.len()))
    })();

    match result {
        Ok(result) => {
            if output.exists() {
                if !output.is_dir() {
                    fs::remove_dir_all(&staging).ok();
                    return Err(invalid_input(format!(
                        "stack output {} is not a directory",
                        output.display()
                    )));
                }
                let previous = parent.join(format!(".{name}.previous-{}", std::process::id()));
                if previous.exists() {
                    fs::remove_dir_all(&previous)?;
                }
                fs::rename(output, &previous)?;
                if let Err(error) = fs::rename(&staging, output) {
                    fs::rename(&previous, output).ok();
                    return Err(error);
                }
                fs::remove_dir_all(previous)?;
            } else {
                fs::rename(&staging, output)?;
            }
            Ok(result)
        }
        Err(error) => {
            fs::remove_dir_all(&staging).ok();
            Err(error)
        }
    }
}

fn preserve_secret_snapshot(output: &Path, staging: &Path) -> io::Result<()> {
    let source = output.join(secrets::STACK_SECRETS_FILE);
    if !source.exists() {
        return Ok(());
    }
    if !fs::symlink_metadata(&source)?.file_type().is_file() {
        return Err(invalid_data(format!(
            "encrypted secret snapshot {} must be a regular file",
            source.display()
        )));
    }
    fs::copy(source, staging.join(secrets::STACK_SECRETS_FILE))?;
    Ok(())
}

fn capture_profile(
    name: &str,
    root: &Path,
    staging: &Path,
    secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<OmpProfile> {
    let plugins_dir = root.join("plugins");
    let package = read_json_optional(&plugins_dir.join("package.json"))?;
    let lock = read_json_optional(&plugins_dir.join("omp-plugins.lock.json"))?;
    let dependencies = string_map(package.as_ref().and_then(|value| value.get("dependencies")))?;
    let lock_plugins = lock
        .as_ref()
        .and_then(|value| value.get("plugins"))
        .and_then(Value::as_object);
    let mut names: BTreeSet<String> = dependencies.keys().cloned().collect();
    if let Some(plugins) = lock_plugins {
        names.extend(plugins.keys().cloned());
    }

    let mut plugins = Vec::new();
    for plugin_name in names {
        validate_plugin_name(&plugin_name)?;
        let state = lock_plugins.and_then(|plugins| plugins.get(&plugin_name));
        let enabled = state
            .and_then(|state| state.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let enabled_features = match state.and_then(|state| state.get("enabledFeatures")) {
            Some(Value::Array(features)) => Some(
                features
                    .iter()
                    .map(|feature| {
                        feature.as_str().map(str::to_string).ok_or_else(|| {
                            invalid_data(format!(
                                "plugin {plugin_name:?} enabledFeatures must contain strings"
                            ))
                        })
                    })
                    .collect::<io::Result<Vec<_>>>()?,
            ),
            Some(Value::Null) | None => None,
            Some(_) => {
                return Err(invalid_data(format!(
                    "plugin {plugin_name:?} enabledFeatures must be an array or null"
                )))
            }
        };
        let source = capture_plugin_source(
            name,
            &plugin_name,
            dependencies.get(&plugin_name).map(String::as_str),
            state
                .and_then(|state| state.get("version"))
                .and_then(Value::as_str),
            &plugins_dir,
            staging,
        )?;
        plugins.push(PortablePlugin {
            name: plugin_name,
            source,
            enabled,
            enabled_features,
        });
    }

    let mcp_path = root.join("agent").join("mcp.json");
    let (mcp, required_env) = match read_json_optional(&mcp_path)? {
        Some(value) => match secret_values {
            Some(secret_values) => {
                let (portable, required_env) = portable_mcp_with_secrets(&value, secret_values)?;
                (Some(portable), required_env)
            }
            None => {
                let (portable, required_env) = portable_mcp(&value)?;
                (Some(portable), required_env)
            }
        },
        None => (None, Vec::new()),
    };

    Ok(OmpProfile {
        name: name.to_string(),
        plugins,
        mcp,
        required_env,
    })
}

fn capture_plugin_source(
    profile: &str,
    name: &str,
    dependency: Option<&str>,
    installed_version: Option<&str>,
    plugins_dir: &Path,
    staging: &Path,
) -> io::Result<PluginSource> {
    if let Some((url, rev)) = dependency.and_then(pinned_git_dependency) {
        return Ok(PluginSource::Git { url, rev });
    }
    if let Some(spec) = dependency.filter(|spec| registry_dependency(spec)) {
        let version = installed_version
            .filter(|version| exact_registry_version(version))
            .map(str::to_string)
            .or_else(|| installed_package_version(plugins_dir, name).ok().flatten())
            .ok_or_else(|| {
                invalid_data(format!(
                    "plugin {name:?} has no exact installed registry version"
                ))
            })?;
        let spec = npm_restore_spec(name, spec, &version)?;
        return Ok(PluginSource::Package { spec });
    }

    let source = dependency
        .and_then(local_dependency_path)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                plugins_dir.join(path)
            }
        })
        .unwrap_or_else(|| plugins_dir.join("node_modules").join(name));
    let source = fs::canonicalize(&source).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot resolve local plugin {name:?}: {error}"),
        )
    })?;

    if let Some((url, rev)) = clean_git_source(&source) {
        return Ok(PluginSource::Git { url, rev });
    }
    ensure_snapshot_reproducible(&source)?;

    let relative = PathBuf::from("local-plugins")
        .join(path_component(profile))
        .join(path_component(name));
    copy_tree(&source, &staging.join(&relative), &source)?;
    Ok(PluginSource::Snapshot {
        path: relative.to_string_lossy().replace('\\', "/"),
    })
}

fn ensure_snapshot_reproducible(source: &Path) -> io::Result<()> {
    if !source.is_dir() {
        return Err(invalid_data(format!(
            "local plugin {} is not a directory and cannot be snapshotted",
            source.display()
        )));
    }
    if snapshot_has_dependencies(source)?
        && !source.join("bun.lock").is_file()
        && !source.join("bun.lockb").is_file()
    {
        return Err(invalid_data(format!(
            "local plugin {} has dependencies but no Bun lockfile",
            source.display()
        )));
    }
    Ok(())
}

fn snapshot_has_dependencies(path: &Path) -> io::Result<bool> {
    let Some(package) = read_json_optional(&path.join("package.json"))? else {
        return Ok(false);
    };
    Ok([
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|field| package.get(field))
    .any(|value| {
        value
            .as_object()
            .is_some_and(|dependencies| !dependencies.is_empty())
    }))
}

fn installed_package_version(plugins_dir: &Path, name: &str) -> io::Result<Option<String>> {
    let package = read_json_optional(
        &plugins_dir
            .join("node_modules")
            .join(name)
            .join("package.json"),
    )?;
    let version = package
        .as_ref()
        .and_then(|package| package.get("version"))
        .and_then(Value::as_str);
    match version {
        Some(version) if exact_registry_version(version) => Ok(Some(version.to_string())),
        Some(_) => Err(invalid_data(format!(
            "plugin {name:?} has a non-exact installed version"
        ))),
        None => Ok(None),
    }
}

fn exact_registry_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 128 {
        return false;
    }
    let (without_build, build) = version
        .split_once('+')
        .map_or((version, None), |(core, build)| (core, Some(build)));
    if build.is_some_and(|value| !valid_semver_identifiers(value)) {
        return false;
    }
    let (core, prerelease) = without_build
        .split_once('-')
        .map_or((without_build, None), |(core, prerelease)| {
            (core, Some(prerelease))
        });
    if prerelease.is_some_and(|value| !valid_semver_identifiers(value)) {
        return false;
    }
    let parts: Vec<_> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

fn valid_semver_identifiers(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|part| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn npm_restore_spec(name: &str, dependency: &str, version: &str) -> io::Result<String> {
    let Some(alias) = dependency.strip_prefix("npm:") else {
        return Ok(format!("{name}@{version}"));
    };
    let target = if let Some(scoped) = alias.strip_prefix('@') {
        scoped
            .rfind('@')
            .map(|index| &alias[..index + 1])
            .unwrap_or(alias)
    } else {
        alias
            .rsplit_once('@')
            .map(|(target, _)| target)
            .unwrap_or(alias)
    };
    validate_plugin_name(target)?;
    Ok(format!("{name}@npm:{target}@{version}"))
}

fn validate_package_source(name: &str, spec: &str) -> io::Result<()> {
    validate_argument("package spec", spec)?;
    if !valid_npm_package_name(name) {
        return Err(invalid_data(format!("invalid npm package name {name:?}")));
    }
    let rest = spec.strip_prefix(&format!("{name}@")).ok_or_else(|| {
        invalid_data(format!(
            "plugin {name:?} package spec does not install the same package"
        ))
    })?;
    if let Some(alias) = rest.strip_prefix("npm:") {
        let (target, version) = alias
            .rsplit_once('@')
            .ok_or_else(|| invalid_data(format!("plugin {name:?} has malformed npm alias")))?;
        if !valid_npm_package_name(target) || !exact_registry_version(version) {
            return Err(invalid_data(format!(
                "plugin {name:?} npm alias is not pinned to an exact registry package"
            )));
        }
        return Ok(());
    }
    if !exact_registry_version(rest) {
        return Err(invalid_data(format!(
            "plugin {name:?} package spec is not pinned to an exact version"
        )));
    }
    Ok(())
}

fn valid_npm_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let valid_part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if let Some(scoped) = name.strip_prefix('@') {
        let mut parts = scoped.split('/');
        matches!((parts.next(), parts.next(), parts.next()), (Some(scope), Some(package), None) if valid_part(scope) && valid_part(package))
    } else {
        !name.contains(['/', '@']) && valid_part(name)
    }
}

fn pinned_git_dependency(spec: &str) -> Option<(String, String)> {
    let (origin, revision) = spec.rsplit_once('#')?;
    if !valid_revision(revision) {
        return None;
    }
    let origin = normalized_declared_git_origin(origin)?;
    validate_remote(&origin).ok()?;
    Some((origin, revision.to_string()))
}

fn normalized_declared_git_origin(origin: &str) -> Option<String> {
    if declared_git_origin(origin) {
        return Some(origin.to_string());
    }
    let mut parts = origin.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_none()
        && !owner.is_empty()
        && !repo.is_empty()
        && owner
            .chars()
            .chain(repo.chars())
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Some(format!("github:{owner}/{repo}"))
    } else {
        None
    }
}

fn declared_git_origin(origin: &str) -> bool {
    [
        "github:",
        "gitlab:",
        "bitbucket:",
        "codeberg:",
        "sourcehut:",
        "srht:",
        "git:",
        "git+",
        "ssh://",
        "http://",
        "https://",
        "git@",
    ]
    .iter()
    .any(|prefix| origin.starts_with(prefix))
}

fn registry_dependency(spec: &str) -> bool {
    ![
        "file:",
        "link:",
        "workspace:",
        "git:",
        "git+",
        "github:",
        "gitlab:",
        "bitbucket:",
        "codeberg:",
        "sourcehut:",
        "srht:",
        "http://",
        "https://",
        "ssh://",
        "./",
        "../",
        "/",
    ]
    .iter()
    .any(|prefix| spec.starts_with(prefix))
}

fn local_dependency_path(spec: &str) -> Option<PathBuf> {
    ["file:", "link:"]
        .iter()
        .find_map(|prefix| spec.strip_prefix(prefix))
        .map(PathBuf::from)
}

fn clean_git_source(path: &Path) -> Option<(String, String)> {
    let top_level = git_output(path, &["rev-parse", "--show-toplevel"])
        .and_then(|top_level| fs::canonicalize(top_level).ok())?;
    if top_level != path {
        return None;
    }
    let status = git_output(path, &["status", "--porcelain", "--untracked-files=all"])?;
    if !status.is_empty() {
        return None;
    }
    let url = git_output(path, &["remote", "get-url", "origin"])?;
    if validate_remote(&url).is_err() {
        return None;
    }
    let rev = git_output(path, &["rev-parse", "HEAD"])?;
    if !valid_revision(&rev) {
        return None;
    }
    let remote_branches = git_output(path, &["branch", "-r", "--contains", &rev])?;
    if !remote_branches
        .lines()
        .map(str::trim)
        .any(|branch| branch.starts_with("origin/"))
    {
        return None;
    }
    Some((url, rev))
}

fn git_output(path: &Path, args: &[&str]) -> Option<String> {
    let git = env::var_os("SYNAPSE_GIT_BIN").unwrap_or_else(|| "git".into());
    let output = Command::new(git)
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn copy_tree(source: &Path, destination: &Path, root: &Path) -> io::Result<()> {
    fs::create_dir_all(destination)?;
    let mut entries: Vec<_> = fs::read_dir(source)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_name = entry.file_name();
        if secret_snapshot_entry(&file_name) {
            return Err(invalid_data(format!(
                "local plugin snapshot contains credential-like file {}",
                entry.path().display()
            )));
        }
        if excluded_snapshot_entry(&file_name) {
            continue;
        }

        let from = entry.path();
        let to = destination.join(&file_name);
        let metadata = fs::symlink_metadata(&from)?;
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&from)?;
            if target.is_absolute() {
                return Err(invalid_data(format!(
                    "plugin symlink {} is absolute and not portable",
                    from.display()
                )));
            }
            let resolved = fs::canonicalize(from.parent().unwrap_or(source).join(&target))?;
            if !resolved.starts_with(root) {
                return Err(invalid_data(format!(
                    "plugin symlink {} escapes its source directory",
                    from.display()
                )));
            }
            let relative_target = resolved.strip_prefix(root).map_err(|_| {
                invalid_data(format!(
                    "plugin symlink {} escapes its source directory",
                    from.display()
                ))
            })?;
            if relative_target
                .components()
                .filter_map(|component| match component {
                    Component::Normal(name) => Some(name),
                    _ => None,
                })
                .any(excluded_snapshot_entry)
            {
                return Err(invalid_data(format!(
                    "plugin symlink {} points into an excluded cache",
                    from.display()
                )));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, to)?;
            #[cfg(not(unix))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local plugin symlinks require a Unix-compatible platform",
            ));
        } else if metadata.is_dir() {
            copy_tree(&from, &to, root)?;
        } else if metadata.is_file() {
            fs::copy(from, to)?;
        }
    }
    Ok(())
}
fn secret_snapshot_entry(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    (lower == ".env"
        || (lower.starts_with(".env.")
            && !matches!(
                lower.as_str(),
                ".env.example" | ".env.sample" | ".env.template"
            )))
        || matches!(
            lower.as_str(),
            ".npmrc"
                | ".netrc"
                | ".yarnrc.yml"
                | ".pypirc"
                | ".docker"
                | ".aws"
                | "credentials.json"
                | "secrets.json"
                | "id_rsa"
                | "id_ed25519"
                | "service-account.json"
        )
        || [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

fn excluded_snapshot_entry(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            ".git"
                | "node_modules"
                | "target"
                | ".cache"
                | "__pycache__"
                | ".npm"
                | ".pnpm-store"
                | ".turbo"
                | ".pytest_cache"
        )
    )
}

/// Resolve the Skillshare repo path and git_root from config.yaml without
/// consulting git — used when origin may not exist yet.
pub(super) fn skillshare_config_location() -> io::Result<Option<(PathBuf, String)>> {
    let config_path = env::var_os("SYNAPSE_SKILLSHARE_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            crate::state::config_dir()
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("skillshare")
                .join("config.yaml")
        });
    let text = match fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let config: serde_yaml::Value =
        serde_yaml::from_str(&text).map_err(|error| invalid_data(error.to_string()))?;
    let git_root = match config.get("git_root") {
        None => "skills".to_string(),
        Some(value) => value
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| invalid_data("Skillshare git_root must be a string"))?,
    };
    if !matches!(git_root.as_str(), "root" | "skills" | "agents" | "extras") {
        return Err(invalid_data(format!(
            "unsupported Skillshare git_root {git_root:?}"
        )));
    }
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let repo = match git_root.as_str() {
        "root" => config_dir.to_path_buf(),
        "skills" => {
            yaml_path(&config, "source", config_dir).unwrap_or_else(|| config_dir.join("skills"))
        }
        "agents" => config_dir.join("agents"),
        "extras" => yaml_path(&config, "extras_source", config_dir)
            .unwrap_or_else(|| config_dir.join("extras")),
        _ => unreachable!(),
    };
    Ok(Some((repo, git_root)))
}

fn skillshare_repository() -> io::Result<Option<(PathBuf, SkillshareSource)>> {
    let Some((repo, git_root)) = skillshare_config_location()? else {
        return Ok(None);
    };
    let Some(remote) = git_output(&repo, &["remote", "get-url", "origin"]) else {
        return Ok(None);
    };
    validate_remote(&remote)?;
    Ok(Some((repo, SkillshareSource { remote, git_root })))
}

fn capture_skillshare() -> io::Result<Option<SkillshareSource>> {
    Ok(skillshare_repository()?.map(|(_, source)| source))
}

fn yaml_path(config: &serde_yaml::Value, key: &str, base: &Path) -> Option<PathBuf> {
    config
        .get(key)
        .and_then(serde_yaml::Value::as_str)
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                base.join(path)
            }
        })
}

fn read_manifest(input: &Path) -> io::Result<StackManifest> {
    let path = input.join(MANIFEST_FILE);
    let metadata = fs::metadata(&path)?;
    if metadata.len() > 1024 * 1024 {
        return Err(invalid_data("stack manifest exceeds 1 MiB"));
    }
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|error| invalid_data(error.to_string()))
}

fn validate_manifest(manifest: &StackManifest) -> io::Result<()> {
    if manifest.version != STACK_VERSION {
        return Err(invalid_data(format!(
            "unsupported stack version {}; expected {STACK_VERSION}",
            manifest.version
        )));
    }
    // Detect duplicate MCP across profiles (common copy-paste error in stack.json).
    {
        let mut seen_mcp: BTreeMap<String, String> = BTreeMap::new();
        for profile in &manifest.omp_profiles {
            if let Some(mcp) = &profile.mcp {
                let key = serde_json::to_string(mcp).unwrap_or_default();
                if let Some(prev) = seen_mcp.get(&key) {
                    eprintln!(
                        "warning: profile {:?} has identical MCP to profile {:?} — consider deduping (see examples/stack-optimized.json)",
                        profile.name, prev
                    );
                } else {
                    seen_mcp.insert(key, profile.name.clone());
                }
            }
        }
    }
    let mut profile_names = BTreeSet::new();
    for profile in &manifest.omp_profiles {
        if !valid_profile_name(&profile.name) || !profile_names.insert(&profile.name) {
            return Err(invalid_data(format!(
                "invalid or duplicate OMP profile {:?}",
                profile.name
            )));
        }
        let mut plugin_names = BTreeSet::new();
        for plugin in &profile.plugins {
            validate_plugin_name(&plugin.name)?;
            if !plugin_names.insert(&plugin.name) {
                return Err(invalid_data(format!(
                    "duplicate plugin {:?} in profile {:?}",
                    plugin.name, profile.name
                )));
            }
            match &plugin.source {
                PluginSource::Package { spec } => validate_package_source(&plugin.name, spec)?,
                PluginSource::Git { url, rev } => {
                    validate_remote(url)?;
                    if !declared_git_origin(url) {
                        return Err(invalid_data(format!(
                            "plugin {:?} has an unsupported Git origin",
                            plugin.name
                        )));
                    }
                    if !valid_revision(rev) {
                        return Err(invalid_data(format!(
                            "plugin {:?} has a non-immutable Git revision",
                            plugin.name
                        )));
                    }
                }
                PluginSource::Snapshot { path } => validate_relative_path(Path::new(path))?,
            }
        }
        if let Some(mcp) = &profile.mcp {
            let (portable, required_env) = portable_mcp(mcp)?;
            if &portable != mcp || required_env != profile.required_env {
                return Err(invalid_data(format!(
                    "profile {:?} MCP config is not portable or required_env is stale",
                    profile.name
                )));
            }
            // Detect literal env placeholder bugs like "JIRA_URL": "JIRA_URL"
            // which should be "!printenv JIRA_URL" or similar.
            if let Some(servers) = mcp.get("mcpServers").and_then(Value::as_object) {
                for (srv, cfg) in servers {
                    if let Some(env) = cfg.get("env").and_then(Value::as_object) {
                        for (k, v) in env {
                            if let Some(s) = v.as_str() {
                                if s == k && is_env_var_name(s) {
                                    eprintln!(
                                        "warning: profile {:?} MCP server {:?} env {:?} is literal \"{}\" — likely should be \"!printenv {}\" or \"!cat ...\"",
                                        profile.name, srv, k, s, s
                                    );
                                }
                                // Detect SONAR_TOKEN vs SONARQUBE_TOKEN mismatch
                                if k == "SONARQUBE_TOKEN" && s == "!printenv SONAR_TOKEN" {
                                    eprintln!(
                                        "warning: profile {:?} MCP server {:?} SONARQUBE_TOKEN uses SONAR_TOKEN; required_env expects SONARQUBE_TOKEN — mismatch",
                                        profile.name, srv
                                    );
                                }
                            }
                        }
                    }
                }
            }
        } else if !profile.required_env.is_empty() {
            return Err(invalid_data(format!(
                "profile {:?} has required_env without MCP config",
                profile.name
            )));
        }
    }
    if let Some(skillshare) = &manifest.skillshare {
        validate_remote(&skillshare.remote)?;
        if !matches!(
            skillshare.git_root.as_str(),
            "root" | "skills" | "agents" | "extras"
        ) {
            return Err(invalid_data("invalid Skillshare git_root"));
        }
    }
    Ok(())
}

fn validate_skillshare_preflight(manifest: &StackManifest) -> io::Result<()> {
    let Some(expected) = &manifest.skillshare else {
        return Ok(());
    };
    let Some((_, current)) = skillshare_repository()? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Skillshare Git source is not initialized; pass --remote on a new machine",
        ));
    };
    if current != *expected {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "current Skillshare Git source differs from the captured stack",
        ));
    }
    Ok(())
}

fn restore_from(input: &Path, manifest: &StackManifest, force: bool) -> io::Result<()> {
    // Preflight: ensure required runtimes are present before attempting
    // plugin installs that would otherwise fail with opaque "No such file".
    // These checks are skipped in tests (which mock OMP/skillshare).
    #[cfg(not(test))]
    {
        if let crate::nix::NixStatus::Missing = crate::nix::detect() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Nix not found — install Nix via https://install.determinate.systems/nix then run `synapse install` to get OMP/herdr/skillshare",
            ));
        }
        // OMP must be resolvable for plugin restores; otherwise `omp plugin install`
        // fails with ENOENT. Check explicitly so the error is actionable.
        let has_which = |bin: &str| {
            std::process::Command::new("which")
                .arg(bin)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let omp_bin = std::env::var_os("SYNAPSE_OMP_BIN")
            .map(std::path::PathBuf::from)
            .filter(|p| p.exists())
            .or_else(|| {
                if has_which("omp") {
                    Some(std::path::PathBuf::from("omp"))
                } else {
                    None
                }
            })
            .or_else(|| {
                // Also check the Nix profile bin
                let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
                let p = home.join(".local/share/synapse/profile/bin/omp");
                if p.is_file() {
                    Some(p)
                } else {
                    None
                }
            });
        let has_omp = omp_bin.is_some() || omp_root().map(|p| p.exists()).unwrap_or(false);
        if !has_omp {
            // Check if any profile actually needs OMP (has plugins)
            let needs_omp = manifest.omp_profiles.iter().any(|p| !p.plugins.is_empty());
            if needs_omp {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "OMP not found — run `synapse install` to install OMP (requires Nix) before `stack restore`",
                ));
            }
        }
        // Validate MCP commands are at least present or warn (non-fatal, but helpful)
        for profile in &manifest.omp_profiles {
            if let Some(mcp) = &profile.mcp {
                if let Some(servers) = mcp.get("mcpServers").and_then(|v| v.as_object()) {
                    for (name, srv) in servers {
                        if let Some(cmd) = srv.get("command").and_then(|v| v.as_str()) {
                            // Skip placeholders like "${HOME}" and docker
                            if cmd.contains("${HOME}") || cmd == "docker" {
                                continue;
                            }
                            let found = has_which(cmd) || std::path::Path::new(cmd).exists();
                            if !found {
                                eprintln!(
                                    "warning: MCP server {:?} command {:?} not found on PATH — install it before using profile {:?}",
                                    name, cmd, profile.name
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let omp_root = omp_root()?;
    for profile in &manifest.omp_profiles {
        let root = profile_root(&omp_root, &profile.name);
        let plugins_dir = root.join("plugins");
        fs::create_dir_all(&plugins_dir)?;
        for plugin in &profile.plugins {
            if !plugin_is_current(&plugins_dir, plugin)? {
                restore_plugin(input, &profile.name, plugin)?;
            }
            apply_plugin_state(&plugins_dir, plugin)?;
        }
        if let Some(mcp) = &profile.mcp {
            restore_mcp(&root.join("agent").join("mcp.json"), mcp, force)?;
        }
    }
    if let Some(skillshare) = &manifest.skillshare {
        restore_skillshare(skillshare)?;
    }
    Ok(())
}

fn plugin_is_current(plugins_dir: &Path, plugin: &PortablePlugin) -> io::Result<bool> {
    let PluginSource::Package { spec } = &plugin.source else {
        return Ok(false);
    };
    let expected = spec
        .rsplit_once('@')
        .map(|(_, version)| version)
        .unwrap_or(spec);
    let lock_current = read_json_optional(&plugins_dir.join("omp-plugins.lock.json"))?
        .and_then(|lock| {
            lock.get("plugins")?
                .get(&plugin.name)?
                .get("version")?
                .as_str()
                .map(|version| version == expected)
        })
        .unwrap_or(false);
    let package_current = installed_package_version(plugins_dir, &plugin.name)?
        .is_some_and(|version| version == expected);
    Ok(lock_current && package_current)
}

fn restore_plugin(input: &Path, profile: &str, plugin: &PortablePlugin) -> io::Result<()> {
    let mut command = omp_command(profile);
    command.arg("plugin");
    match &plugin.source {
        PluginSource::Package { spec } => {
            command.arg("install").arg(spec);
        }
        PluginSource::Git { url, rev } => {
            command.arg("install").arg(format!("{url}#{rev}"));
        }
        PluginSource::Snapshot { path } => {
            let source = input.join(path);
            let source = fs::canonicalize(&source)?;
            let input = fs::canonicalize(input)?;
            if !source.starts_with(&input) {
                return Err(invalid_data(format!(
                    "plugin snapshot {path:?} escapes the stack directory"
                )));
            }
            let destination = crate::state::config_dir()
                .join("restored-plugins")
                .join(path_component(profile))
                .join(path_component(&plugin.name));
            replace_tree(&source, &destination)?;
            install_local_dependencies(&destination, profile)?;
            command.arg("link").arg(destination);
        }
    }
    let status = command.status().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "failed to start OMP while restoring {:?}: {error}",
                plugin.name
            ),
        )
    })?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "OMP failed to restore plugin {:?} for profile {profile:?}",
            plugin.name
        )));
    }
    Ok(())
}

fn install_local_dependencies(path: &Path, profile: &str) -> io::Result<()> {
    if !snapshot_has_dependencies(path)? {
        return Ok(());
    }
    let bun = env::var_os("SYNAPSE_BUN_BIN").unwrap_or_else(|| "bun".into());
    let mut command = Command::new(bun);
    command.arg("install");
    if path.join("bun.lock").is_file() || path.join("bun.lockb").is_file() {
        command.arg("--frozen-lockfile");
    }
    let status = command.current_dir(path).status().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("failed to install local plugin dependencies for profile {profile:?}: {error}"),
        )
    })?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Bun failed to install local plugin dependencies for profile {profile:?}"
        )))
    }
}

fn apply_plugin_state(plugins_dir: &Path, plugin: &PortablePlugin) -> io::Result<()> {
    let path = plugins_dir.join("omp-plugins.lock.json");
    let mut lock = read_json_optional(&path)?.unwrap_or_else(|| {
        serde_json::json!({
            "plugins": {},
            "settings": {}
        })
    });
    let plugins = lock
        .get_mut("plugins")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| invalid_data("OMP plugin lock must contain a plugins object"))?;
    let entry = plugins
        .entry(plugin.name.clone())
        .or_insert_with(|| serde_json::json!({}));
    let entry = entry
        .as_object_mut()
        .ok_or_else(|| invalid_data("OMP plugin lock entry must be an object"))?;
    entry.insert("enabled".into(), Value::Bool(plugin.enabled));
    entry.insert(
        "enabledFeatures".into(),
        plugin
            .enabled_features
            .as_ref()
            .map(|features| Value::Array(features.iter().cloned().map(Value::String).collect()))
            .unwrap_or(Value::Null),
    );

    write_json_value(&path, &lock)
}

fn restore_mcp(path: &Path, portable: &Value, force: bool) -> io::Result<()> {
    let existing = read_json_optional(path)?;
    let merged = merge_mcp(existing.as_ref(), portable, force)?;
    if let Some(existing) = existing {
        if existing != merged {
            let backup = path.with_file_name(format!(
                "{}.synapse-backup",
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("mcp.json")
            ));
            if !backup.exists() {
                fs::create_dir_all(path.parent().unwrap_or_else(|| Path::new(".")))?;
                fs::copy(path, backup)?;
            }
        }
    }
    write_json_value(path, &merged)
}

fn merge_mcp(existing: Option<&Value>, portable: &Value, force: bool) -> io::Result<Value> {
    let mut merged = existing
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let merged_object = merged
        .as_object_mut()
        .ok_or_else(|| invalid_data("existing MCP config must be an object"))?;
    let portable_object = portable
        .as_object()
        .ok_or_else(|| invalid_data("portable MCP config must be an object"))?;

    let merged_servers = merged_object
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| invalid_data("existing mcpServers must be an object"))?;
    let portable_servers = portable_object
        .get("mcpServers")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid_data("portable mcpServers must be an object"))?;
    for (name, server) in portable_servers {
        if let Some(current) = merged_servers.get(name) {
            if current != server && !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "MCP server {name:?} already exists with different settings; use --force"
                    ),
                ));
            }
        }
        merged_servers.insert(name.clone(), server.clone());
    }

    for list_name in ["disabledServers", "enabledServers"] {
        if let Some(portable_list) = portable_object.get(list_name).and_then(Value::as_array) {
            let list = merged_object
                .entry(list_name)
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| invalid_data(format!("{list_name} must be an array")))?;
            for item in portable_list {
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
        }
    }
    let disabled = mcp_name_list(portable_object, "disabledServers")?;
    let enabled = mcp_name_list(portable_object, "enabledServers")?;
    if !disabled.is_disjoint(&enabled) {
        return Err(invalid_data(
            "MCP server cannot be both enabled and disabled",
        ));
    }
    if let Some(list) = merged_object
        .get_mut("enabledServers")
        .and_then(Value::as_array_mut)
    {
        list.retain(|item| item.as_str().is_none_or(|name| !disabled.contains(name)));
    }
    if let Some(list) = merged_object
        .get_mut("disabledServers")
        .and_then(Value::as_array_mut)
    {
        list.retain(|item| item.as_str().is_none_or(|name| !enabled.contains(name)));
    }
    if !merged_object.contains_key("$schema") {
        if let Some(schema) = portable_object.get("$schema") {
            merged_object.insert("$schema".into(), schema.clone());
        }
    }
    Ok(merged)
}

fn restore_skillshare(source: &SkillshareSource) -> io::Result<()> {
    ensure_skillshare_repository(&source.remote, &source.git_root)?;
    let binary = env::var_os("SYNAPSE_SKILLSHARE_BIN").unwrap_or_else(|| "skillshare".into());
    // Targets are wired only here, after --trust: the pre-trust bootstrap
    // runs `skillshare init --no-targets` so remote skills cannot sync into
    // AI tools before review. Discover this machine's tools, then sync.
    let status = Command::new(&binary)
        .args(["init", "--discover"])
        .status()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to start Skillshare target discovery: {error}"),
            )
        })?;
    if !status.success() {
        return Err(io::Error::other("Skillshare target discovery failed"));
    }
    let status = Command::new(binary)
        .args(["sync", "--all"])
        .status()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to start Skillshare sync: {error}"),
            )
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("Skillshare sync failed"))
    }
}

fn ensure_skillshare_repository(remote: &str, git_root: &str) -> io::Result<()> {
    validate_remote(remote)?;
    if !matches!(git_root, "root" | "skills" | "agents" | "extras") {
        return Err(invalid_input("invalid Skillshare git_root"));
    }
    if let Some((repo, configured_root)) = skillshare_config_location()? {
        if configured_root != git_root {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "existing Skillshare Git source differs from the requested stack",
            ));
        }
        match git_output(&repo, &["remote", "get-url", "origin"]) {
            Some(current) if current == remote => {}
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "existing Skillshare Git source differs from the requested stack",
                ));
            }
            // Partial bootstrap: config exists but origin was never added.
            None => git_run(&repo, &["remote", "add", "origin", remote])?,
        }
        // A previous attempt may have failed before fetching, leaving no
        // stack locally. Materialize the remote default branch's content so
        // the retry can restore; established repos keep their local state.
        if !repo
            .join(".synapse")
            .join("stack")
            .join(MANIFEST_FILE)
            .is_file()
        {
            fetch_skillshare_remote(&repo)?;
        }
        // Realign whenever HEAD is still the scaffold commit — covers both
        // fresh bootstraps and retries where a failed fetch left origin
        // configured on a never-aligned repo.
        if let Some(branch) = remote_default_branch(&repo) {
            align_branch_to_remote(&repo, &branch)?;
        }
        return Ok(());
    }

    let binary = env::var_os("SYNAPSE_SKILLSHARE_BIN").unwrap_or_else(|| "skillshare".into());
    // `--remote` would trigger skillshare's own pull/firstSync paths, which
    // honor neither --git-root nor the pre-trust boundary. Initialize the
    // repo ourselves and attach origin with plain git instead.
    let status = Command::new(binary)
        .args([
            "init",
            "--git",
            "--git-root",
            git_root,
            "--no-targets",
            "--no-copy",
            "--no-skill",
        ])
        .status()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to start Skillshare restore: {error}"),
            )
        })?;
    if !status.success() {
        return Err(io::Error::other(
            "Skillshare could not initialize its Git source",
        ));
    }
    let Some((repo, configured_root)) = skillshare_config_location()? else {
        return Err(io::Error::other(
            "Skillshare initialization did not produce a config",
        ));
    };
    if configured_root != git_root {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "existing Skillshare Git source differs from the requested stack",
        ));
    }
    // Record the scaffold commit before fetch so realignment can prove
    // provenance without trusting author or worktree markers.
    record_bootstrap(&repo);
    git_run(&repo, &["remote", "add", "origin", remote])?;
    // Materialize the remote default branch so the captured stack is
    // actually present for the follow-up `stack restore --trust`.
    fetch_skillshare_remote(&repo)?;
    // A fresh `init --git` repo has no commits in common with the remote;
    // path checkout alone leaves an orphan branch that can never push.
    if let Some(branch) = remote_default_branch(&repo) {
        align_branch_to_remote(&repo, &branch)?;
    }
    Ok(())
}

/// Fetch the remote's default branch and materialize its tree into the
/// worktree — skills, agents, extras, and the captured stack alike, without
/// depending on skillshare's hasSkills() pull heuristic. History is never
/// touched, so this is safe for boilerplate, established, and diverged
/// repositories alike — no local work can be lost.
fn fetch_skillshare_remote(repo: &Path) -> io::Result<()> {
    git_run(repo, &["fetch", "origin"])?;
    // ls-remote reports the remote's symbolic HEAD; an empty remote has no
    // branch to restore, which the caller surfaces as a missing stack dir.
    let Some(branch) = remote_default_branch(repo) else {
        return Ok(());
    };
    let target = format!("origin/{branch}");
    // An empty remote tree is a graceful no-op; checkout of an empty tree
    // would delete local files, so the guard is required.
    let Some(tree) = git_output(repo, &["ls-tree", "-r", "--name-only", target.as_str()]) else {
        return Ok(());
    };
    if tree.is_empty() {
        return Ok(());
    }
    // Whole-tree checkout overwrites worktree files; refuse rather than
    // destroy uncommitted or untracked local work before --trust consent.
    // Committed work stays recoverable through HEAD.
    let dirty = git_output(repo, &["status", "--porcelain"]).unwrap_or_default();
    if !dirty.is_empty() {
        return Err(io::Error::other(
            "Skillshare repository has uncommitted changes; commit or stash them before restoring remote content",
        ));
    }
    // Ignored files (config.yaml, env files) are invisible to --porcelain
    // but checkout still overwrites them when the remote tracks them.
    if let Some(ignored) = git_output(
        repo,
        &["ls-files", "--others", "--ignored", "--exclude-standard"],
    ) {
        let remote_paths: HashSet<&str> = tree.lines().collect();
        let collisions: Vec<&str> = ignored
            .lines()
            .filter(|path| remote_paths.contains(path))
            .collect();
        if !collisions.is_empty() {
            let shown = collisions[..collisions.len().min(3)].join(", ");
            return Err(io::Error::other(format!(
                "Skillshare remote tracks file(s) ignored locally ({shown}); refusing to overwrite them"
            )));
        }
    }
    git_run(repo, &["checkout", target.as_str(), "--", "."])
}

fn remote_default_branch(repo: &Path) -> Option<String> {
    git_output(repo, &["ls-remote", "--symref", "origin", "HEAD"])?
        .lines()
        .find_map(|line| line.strip_prefix("ref:"))
        .and_then(|reference| reference.split_whitespace().next())
        .and_then(|reference| reference.strip_prefix("refs/heads/"))
        .map(str::to_string)
}

/// Move HEAD onto the remote branch when it is still the scaffold commit —
/// a fresh `init --git` repo shares no history with the remote, so a plain
/// checkout would leave an orphan branch that can never push. Soft reset
/// keeps the scaffold's worktree/index untouched (the remote tree is then
/// checked out by fetch_skillshare_remote). Established repos keep their
/// history.
fn align_branch_to_remote(repo: &Path, branch: &str) -> io::Result<()> {
    let target = format!("origin/{branch}");
    if git_output(repo, &["merge-base", "HEAD", target.as_str()]).is_none()
        && is_scaffold_head(repo)
    {
        git_run(repo, &["reset", "--soft", target.as_str()])?;
    }
    git_run(repo, &["branch", "--set-upstream-to", target.as_str()])
}

/// Ref recording the scaffold commit `skillshare init --git` creates, so
/// realignment can distinguish bootstrap from a user's own history without
/// relying on author, subject, or worktree markers (config.yaml lives
/// outside the repo for non-root git_roots). Written right after init,
/// before fetch; survives fetch and soft reset; never pushed.
const BOOTSTRAP_REF: &str = "refs/synapse/bootstrap";

/// Record HEAD as the bootstrap commit. Called once, right after
/// `skillshare init --git` succeeds and before any fetch.
fn record_bootstrap(repo: &Path) {
    if let Some(head) = git_output(repo, &["rev-parse", "HEAD"]) {
        let _ = git_run(repo, &["update-ref", BOOTSTRAP_REF, head.trim()]);
    }
}

/// True when HEAD is still the bootstrap commit. Primary signal is the
/// refs/synapse/bootstrap ref recorded at init. Repos bootstrapped before
/// the ref existed fall back to structure alone: a single root commit whose
/// tree holds only .gitignore is the `skillshare init --git` scaffold shape
/// across every version that supports --git-root (v0.20.0+). Identity cannot
/// discriminate — skillshare pins user.name/email locally only when no
/// identity is configured anywhere, so users with a global git identity
/// (the common case) produce scaffold commits with no local pin. Residual
/// risk: a user's own repo whose entire history is one .gitignore-only
/// commit inside a skillshare-configured source with a matching origin
/// would also realign; that repo holds no user data beyond the ignore
/// rules, and the displaced commit stays recoverable via reflog.
fn is_scaffold_head(repo: &Path) -> bool {
    if let Some(recorded) = git_output(repo, &["rev-parse", BOOTSTRAP_REF]) {
        return git_output(repo, &["rev-parse", "HEAD"])
            .is_some_and(|head| head.trim() == recorded.trim());
    }
    let single =
        git_output(repo, &["rev-list", "--count", "HEAD"]).is_some_and(|count| count.trim() == "1");
    let root = git_output(repo, &["rev-list", "--max-parents=0", "HEAD"])
        .is_some_and(|roots| !roots.is_empty());
    let tree = git_output(repo, &["ls-tree", "-r", "--name-only", "HEAD"])
        .is_some_and(|files| files == ".gitignore");
    single && root && tree
}

fn git_run(repo: &Path, args: &[&str]) -> io::Result<()> {
    let git = env::var_os("SYNAPSE_GIT_BIN").unwrap_or_else(|| "git".into());
    let status = Command::new(git)
        .arg("-C")
        .arg(repo)
        .args(args)
        .status()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "failed to run git {} in {}: {error}",
                    args.join(" "),
                    repo.display()
                ),
            )
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "git {} failed in {}",
            args.join(" "),
            repo.display()
        )))
    }
}

fn omp_command(profile: &str) -> Command {
    let binary = env::var_os("SYNAPSE_OMP_BIN").unwrap_or_else(|| "omp".into());
    let mut command = Command::new(binary);
    if profile == DEFAULT_PROFILE {
        command.env_remove("OMP_PROFILE").env_remove("PI_PROFILE");
    } else {
        command.env("OMP_PROFILE", profile);
    }
    command
}

pub(super) fn omp_root() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("SYNAPSE_OMP_DIR").map(PathBuf::from) {
        return Ok(path);
    }
    if let Some(path) = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .map(|path| path.join("omp"))
        .filter(|path| path.exists())
    {
        return Ok(path);
    }
    crate::state::home_dir()
        .map(|home| home.join(".omp"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot resolve OMP data directory"))
}

fn profile_root(omp_root: &Path, profile: &str) -> PathBuf {
    if profile == DEFAULT_PROFILE {
        omp_root.to_path_buf()
    } else {
        omp_root.join("profiles").join(profile)
    }
}

fn replace_tree(source: &Path, destination: &Path) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| invalid_input("restored plugin destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let staging = parent.join(format!(
        ".{}.tmp-{}",
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("plugin"),
        std::process::id()
    ));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    copy_tree(source, &staging, source)?;
    if destination.exists() {
        fs::remove_dir_all(destination)?;
    }
    fs::rename(staging, destination)
}

fn read_json_optional(path: &Path) -> io::Result<Option<Value>> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| invalid_data(error.to_string())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn string_map(value: Option<&Value>) -> io::Result<BTreeMap<String, String>> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let object = value
        .as_object()
        .ok_or_else(|| invalid_data("plugin dependencies must be an object"))?;
    object
        .iter()
        .map(|(name, value)| {
            value
                .as_str()
                .map(|value| (name.clone(), value.to_string()))
                .ok_or_else(|| invalid_data(format!("plugin dependency {name:?} must be a string")))
        })
        .collect()
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let json = serde_json::to_value(value).map_err(|error| invalid_data(error.to_string()))?;
    write_json_value(path, &json)
}

fn write_json_value(path: &Path, value: &Value) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_input("JSON destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid_input("JSON destination has no file name"))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|error| invalid_data(error.to_string()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

fn validate_plugin_name(name: &str) -> io::Result<()> {
    validate_argument("plugin name", name)?;
    let path = Path::new(name);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(invalid_data(format!("invalid plugin name {name:?}")));
    }
    Ok(())
}

fn valid_profile_name(name: &str) -> bool {
    name == DEFAULT_PROFILE
        || (!name.is_empty()
            && name != "."
            && name != ".."
            && name.len() <= 100
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
}

fn is_env_var_name(s: &str) -> bool {
    // Env var names are typically UPPER_SNAKE like JIRA_URL, SONARQUBE_TOKEN
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn validate_relative_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(invalid_data(format!(
            "stack path {:?} must be relative and cannot traverse",
            path
        )));
    }
    Ok(())
}

fn validate_argument(label: &str, value: &str) -> io::Result<()> {
    if value.is_empty()
        || value.len() > 4096
        || value.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
    {
        return Err(invalid_data(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_remote(remote: &str) -> io::Result<()> {
    validate_argument("Git remote", remote)?;
    if remote.chars().any(char::is_whitespace) {
        return Err(invalid_data("Git remote cannot contain whitespace"));
    }
    if remote
        .split_once("://")
        .and_then(|(_, remainder)| remainder.split('/').next())
        .is_some_and(|authority| authority.contains('@'))
    {
        return Err(invalid_data(
            "Git remote contains embedded credentials; use SSH or a credential helper",
        ));
    }
    Ok(())
}

fn valid_revision(revision: &str) -> bool {
    matches!(revision.len(), 40 | 64) && revision.chars().all(|c| c.is_ascii_hexdigit())
}

fn path_component(value: &str) -> String {
    let component: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if component.is_empty() {
        "unnamed".into()
    } else if matches!(component.as_str(), "." | "..") {
        component.replace('.', "_")
    } else {
        component
    }
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn portable_mcp(input: &Value) -> io::Result<(Value, Vec<String>)> {
    portable_mcp_inner(input, None)
}

fn portable_mcp_with_secrets(
    input: &Value,
    secret_values: &mut BTreeMap<String, String>,
) -> io::Result<(Value, Vec<String>)> {
    portable_mcp_inner(input, Some(secret_values))
}

fn portable_mcp_inner(
    input: &Value,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<(Value, Vec<String>)> {
    let mut portable = input.clone();
    let mut required_env = BTreeSet::new();
    {
        let object = portable
            .as_object_mut()
            .ok_or_else(|| invalid_data("MCP config must be an object"))?;
        reject_unknown_keys(
            object,
            &["$schema", "mcpServers", "disabledServers", "enabledServers"],
            "MCP config",
        )?;
        if let Some(schema) = object.get("$schema") {
            let schema = schema
                .as_str()
                .ok_or_else(|| invalid_data("MCP $schema must be a string"))?;
            if url_has_literal_secret(schema) || looks_like_secret_literal(schema) {
                return Err(invalid_data("MCP $schema contains a credential"));
            }
        }
        let disabled = mcp_name_list(object, "disabledServers")?;
        let enabled = mcp_name_list(object, "enabledServers")?;
        if !disabled.is_disjoint(&enabled) {
            return Err(invalid_data(
                "MCP server cannot be both enabled and disabled",
            ));
        }
        let servers = object
            .get_mut("mcpServers")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| invalid_data("MCP config must contain an mcpServers object"))?;

        for (server_name, server) in servers {
            let Some(server) = server.as_object_mut() else {
                return Err(invalid_data(format!(
                    "MCP server {server_name:?} must be an object"
                )));
            };
            reject_unknown_keys(
                server,
                &[
                    "enabled",
                    "timeout",
                    "requestIdFormat",
                    "type",
                    "command",
                    "args",
                    "env",
                    "cwd",
                    "url",
                    "headers",
                    "auth",
                    "oauth",
                ],
                &format!("MCP server {server_name:?}"),
            )?;
            validate_mcp_server_shape(server_name, server)?;

            if let Some(env) = server.get_mut("env") {
                sanitize_env(
                    server_name,
                    env,
                    &mut required_env,
                    secret_values.as_deref_mut(),
                )?;
            }
            if let Some(headers) = server.get_mut("headers") {
                sanitize_headers(
                    server_name,
                    headers,
                    &mut required_env,
                    secret_values.as_deref_mut(),
                )?;
            }
            collect_arg_environment(
                server_name,
                server.get("args"),
                &mut required_env,
                secret_values.as_deref_mut(),
            )?;
            for field in ["auth", "oauth"] {
                if let Some(value) = server.get_mut(field) {
                    sanitize_secret_fields(
                        server_name,
                        &[field.to_string()],
                        value,
                        &mut required_env,
                        secret_values.as_deref_mut(),
                    )?;
                }
            }
            reject_unhandled_secrets(server_name, server)?;
            collect_environment_references(
                &Value::Object(server.clone()),
                &mut required_env,
                secret_values.as_deref_mut(),
            )?;
        }
    }

    if let Some(home) = crate::state::home_dir()
        .and_then(|path| path.to_str().map(str::to_string))
        .filter(|path| path.starts_with('/') && path != "/")
    {
        rewrite_home_paths(&mut portable, &home);
    }
    required_env.remove("HOME");
    Ok((portable, required_env.into_iter().collect()))
}

fn validate_mcp_server_shape(name: &str, server: &Map<String, Value>) -> io::Result<()> {
    if !valid_mcp_server_name(name) {
        return Err(invalid_data(format!("invalid MCP server name {name:?}")));
    }
    if server
        .get("enabled")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(invalid_data(format!(
            "MCP server {name:?} enabled must be boolean"
        )));
    }
    if server
        .get("timeout")
        .is_some_and(|value| value.as_u64().is_none())
    {
        return Err(invalid_data(format!(
            "MCP server {name:?} timeout must be a non-negative integer"
        )));
    }
    if server
        .get("requestIdFormat")
        .is_some_and(|value| !matches!(value.as_str(), Some("number" | "string")))
    {
        return Err(invalid_data(format!(
            "MCP server {name:?} has invalid requestIdFormat"
        )));
    }
    for field in ["command", "cwd", "url"] {
        if server.get(field).is_some_and(|value| !value.is_string()) {
            return Err(invalid_data(format!(
                "MCP server {name:?} {field} must be a string"
            )));
        }
    }

    let transport = server.get("type").map_or(Ok("stdio"), |value| {
        value
            .as_str()
            .filter(|transport| matches!(*transport, "stdio" | "http" | "sse"))
            .ok_or_else(|| invalid_data(format!("MCP server {name:?} has invalid type")))
    })?;
    let required = if transport == "stdio" {
        "command"
    } else {
        "url"
    };
    if !server
        .get(required)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
    {
        return Err(invalid_data(format!(
            "MCP server {name:?} {transport} transport requires {required}"
        )));
    }
    Ok(())
}

fn valid_mcp_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn mcp_name_list(object: &Map<String, Value>, key: &str) -> io::Result<BTreeSet<String>> {
    let Some(value) = object.get(key) else {
        return Ok(BTreeSet::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| invalid_data(format!("{key} must be an array")))?;
    items
        .iter()
        .map(|item| {
            let name = item
                .as_str()
                .ok_or_else(|| invalid_data(format!("{key} must contain strings")))?;
            if !valid_mcp_server_name(name) {
                return Err(invalid_data(format!("{key} contains invalid server name")));
            }
            Ok(name.to_string())
        })
        .collect()
}

fn reject_unknown_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> io::Result<()> {
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid_data(format!(
            "{context} contains unsupported field {key:?}"
        )));
    }
    Ok(())
}

fn collect_environment_references(
    value: &Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    match value {
        Value::Object(object) => {
            for child in object.values() {
                collect_environment_references(child, required_env, secret_values.as_deref_mut())?;
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_environment_references(child, required_env, secret_values.as_deref_mut())?;
            }
        }
        Value::String(text) => {
            if let Some(references) = indirection_references(text)? {
                for name in references {
                    record_environment_value(&name, required_env, secret_values.as_deref_mut())?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn capture_mcp_environment(
    root: &Path,
    agent_override: Option<&Path>,
) -> io::Result<BTreeMap<String, String>> {
    let mut profiles = vec![root.join("agent")];
    if let Some(agent) = agent_override {
        profiles.push(agent.to_path_buf());
    }
    let profiles_dir = root.join("profiles");
    if profiles_dir.is_dir() {
        for entry in fs::read_dir(profiles_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                profiles.push(entry.path().join("agent"));
            }
        }
    }

    let mut required = BTreeSet::new();
    let mut values = BTreeMap::new();
    for profile in profiles {
        let Some(mcp) = read_json_optional(&profile.join("mcp.json"))? else {
            continue;
        };
        collect_environment_references(&mcp, &mut required, Some(&mut values))?;
        if let Some(servers) = mcp.get("mcpServers").and_then(Value::as_object) {
            for (name, server) in servers {
                collect_arg_environment(
                    name,
                    server.get("args"),
                    &mut required,
                    Some(&mut values),
                )?;
            }
        }
    }
    Ok(values)
}

fn rewrite_home_paths(value: &mut Value, home: &str) {
    match value {
        Value::Object(object) => {
            for child in object.values_mut() {
                rewrite_home_paths(child, home);
            }
        }
        Value::Array(items) => {
            for child in items {
                rewrite_home_paths(child, home);
            }
        }
        Value::String(text) if text.contains(home) => {
            *text = replace_home_path(text, home);
        }
        _ => {}
    }
}

fn replace_home_path(text: &str, home: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find(home) {
        let before = rest[..index].chars().next_back();
        let after = rest[index + home.len()..].chars().next();
        let boundary_before = before
            .is_none_or(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '=' | ':' | '(' | '['));
        let boundary_after = after.is_none_or(|c| c == '/');
        output.push_str(&rest[..index]);
        if boundary_before && boundary_after {
            output.push_str("${HOME}");
            rest = &rest[index + home.len()..];
        } else {
            let first = rest[index..].chars().next().unwrap();
            output.push(first);
            rest = &rest[index + first.len_utf8()..];
        }
    }
    output.push_str(rest);
    output
}

fn collect_arg_environment(
    server_name: &str,
    value: Option<&Value>,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let args = value
        .as_array()
        .ok_or_else(|| invalid_data(format!("MCP server {server_name:?} args must be an array")))?;
    let mut strings = Vec::with_capacity(args.len());
    for argument in args {
        strings.push(argument.as_str().ok_or_else(|| {
            invalid_data(format!(
                "MCP server {server_name:?} args must contain strings"
            ))
        })?);
    }
    for pair in strings.windows(2) {
        if matches!(pair[0], "-e" | "--env") && valid_env_name(pair[1]) {
            record_environment_value(pair[1], required_env, secret_values.as_deref_mut())?;
        }
    }
    Ok(())
}

fn record_environment_value(
    name: &str,
    required_env: &mut BTreeSet<String>,
    secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    required_env.insert(name.to_string());
    if name == "HOME" {
        return Ok(());
    }
    let Some(secret_values) = secret_values else {
        return Ok(());
    };
    if secret_values.contains_key(name) {
        return Ok(());
    }
    let value = env::var(name).map_err(|_| {
        invalid_data(format!(
            "required environment value {name:?} is unavailable; set it before capturing encrypted secrets"
        ))
    })?;
    record_secret_value(secret_values, name, value)
}

fn record_secret_value(
    secret_values: &mut BTreeMap<String, String>,
    name: &str,
    value: String,
) -> io::Result<()> {
    if let Some(existing) = secret_values.get(name) {
        if existing != &value {
            return Err(invalid_data(format!(
                "encrypted secret snapshot has conflicting values for {name:?}"
            )));
        }
        return Ok(());
    }
    secret_values.insert(name.to_string(), value);
    Ok(())
}

fn resolve_secret_command(value: &str) -> io::Result<String> {
    if !safe_secret_command(value) {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    let command = value.trim_start_matches('!').trim_start();
    // OMP resolves these with a bounded wait; mirror that so a resolver that
    // blocks (e.g. `cat` on a FIFO) cannot hang capture forever.
    const RESOLVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    const MAX_RESOLVER_OUTPUT: u64 = 1024 * 1024;
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), "failed to resolve MCP secret command"))?;
    // Drain stdout on a thread so a large-but-finite output cannot deadlock on
    // a full pipe; the cap stops the read so the writer dies on EPIPE instead
    // of exhausting memory.
    let mut stdout = child.stdout.take().expect("stdout was piped");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = std::io::Read::take(&mut stdout, MAX_RESOLVER_OUTPUT);
        let _ = std::io::Read::read_to_end(&mut limited, &mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + RESOLVER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "MCP secret command timed out after 10s",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => {
                break Err(io::Error::new(
                    error.kind(),
                    "failed to wait for MCP secret command",
                ))
            }
        }
    };
    let buf = reader.join().unwrap_or_default();
    let status = status?;
    if !status.success() {
        return Err(invalid_data(
            "MCP secret command failed while capturing encrypted secrets",
        ));
    }
    let value = String::from_utf8(buf)
        .map_err(|_| invalid_data("MCP secret command returned non-UTF-8 output"))?;
    Ok(value.trim_end_matches(['\r', '\n']).to_string())
}

fn sanitize_env(
    server_name: &str,
    value: &mut Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let env = value
        .as_object_mut()
        .ok_or_else(|| invalid_data(format!("MCP server {server_name:?} env must be an object")))?;

    for (name, value) in env {
        if !valid_env_name(name) {
            return Err(invalid_data(format!(
                "MCP server {server_name:?} has invalid env name {name:?}"
            )));
        }
        let current = value
            .as_str()
            .ok_or_else(|| {
                invalid_data(format!(
                    "MCP server {server_name:?} env value {name:?} must be a string"
                ))
            })?
            .to_string();
        if current.starts_with('!') && secret_values.is_some() {
            // Resolved command output is a server-scoped secret: namespace it
            // like headers/auth so it cannot collide with a real env var of
            // the same name on another server or in the user's shell.
            let resolved = resolve_secret_command(&current)?;
            let variable = generated_variable(server_name, &["env", name]);
            record_secret_value(secret_values.as_deref_mut().unwrap(), &variable, resolved)?;
            *value = Value::String(variable.clone());
            required_env.insert(variable);
            continue;
        }
        if let Some(references) = secret_indirection_references(&current, false)? {
            for name in references {
                record_environment_value(&name, required_env, secret_values.as_deref_mut())?;
            }
            continue;
        }
        // Already-portable manifests carry our own generated name back as the
        // value. Treat it as an env reference so validation and recapture stay
        // idempotent instead of storing the variable name as the secret.
        let namespaced = generated_variable(server_name, &["env", name]);
        if current == namespaced {
            record_environment_value(&namespaced, required_env, secret_values.as_deref_mut())?;
            continue;
        }
        if current == *name {
            record_environment_value(name, required_env, secret_values.as_deref_mut())?;
            continue;
        }

        if let Some(secret_values) = secret_values.as_deref_mut() {
            // Literal env values are server-scoped, not global: a server's
            // PATH=/custom must not become `export PATH=...` in every shell,
            // and two servers using the same env name must not share one
            // snapshot slot. Namespace per server, matching headers/auth.
            let variable = generated_variable(server_name, &["env", name]);
            record_secret_value(secret_values, &variable, current)?;
            *value = Value::String(variable.clone());
            required_env.insert(variable);
        } else {
            // Without --with-secrets the literal cannot travel; keep the
            // self-name reference so the value comes from the real env var.
            *value = Value::String(name.clone());
            required_env.insert(name.clone());
        }
    }
    Ok(())
}

fn sanitize_headers(
    server_name: &str,
    value: &mut Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let headers = value.as_object_mut().ok_or_else(|| {
        invalid_data(format!(
            "MCP server {server_name:?} headers must be an object"
        ))
    })?;

    for (name, value) in headers {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(invalid_data(format!(
                "MCP server {server_name:?} has invalid header name {name:?}"
            )));
        }
        let current = value
            .as_str()
            .ok_or_else(|| {
                invalid_data(format!(
                    "MCP server {server_name:?} header {name:?} must be a string"
                ))
            })?
            .to_string();
        let authorization = name.eq_ignore_ascii_case("Authorization");
        let variable = generated_variable(server_name, &["headers", name]);
        if current.starts_with('!') && secret_values.is_some() {
            let resolved = resolve_secret_command(&current)?;
            record_secret_value(secret_values.as_deref_mut().unwrap(), &variable, resolved)?;
            *value = Value::String(format!("${{{variable}}}"));
            required_env.insert(variable);
            continue;
        }
        if let Some(references) = secret_indirection_references(&current, authorization)? {
            for name in references {
                record_environment_value(&name, required_env, secret_values.as_deref_mut())?;
            }
            continue;
        }

        let prefix = authorization
            .then(|| auth_scheme_prefix(&current))
            .flatten()
            .unwrap_or("");
        record_secret_value_if_requested(
            secret_values.as_deref_mut(),
            &variable,
            current[prefix.len()..].to_string(),
        )?;
        *value = Value::String(format!("{prefix}${{{variable}}}"));
        required_env.insert(variable);
    }
    Ok(())
}

fn auth_scheme_prefix(value: &str) -> Option<&str> {
    ["Bearer ", "Basic ", "Token "]
        .into_iter()
        .find(|prefix| value.starts_with(prefix))
}

fn sanitize_secret_fields(
    server_name: &str,
    path: &[String],
    value: &mut Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let field = path.first().map(String::as_str).unwrap_or_default();
    let object = value.as_object_mut().ok_or_else(|| {
        invalid_data(format!(
            "MCP server {server_name:?} {field} must be an object"
        ))
    })?;
    let allowed = match field {
        "auth" => [
            "type",
            "credentialId",
            "tokenUrl",
            "clientId",
            "clientSecret",
            "resource",
        ]
        .as_slice(),
        "oauth" => [
            "clientId",
            "clientSecret",
            "redirectUri",
            "callbackPort",
            "callbackPath",
            "prompt",
        ]
        .as_slice(),
        _ => return Err(invalid_data("unknown MCP secret container")),
    };
    reject_unknown_keys(
        object,
        allowed,
        &format!("MCP server {server_name:?} {field}"),
    )?;
    object.remove("credentialId");

    for (name, child) in object {
        if sensitive_key(name) {
            let current = child
                .as_str()
                .ok_or_else(|| {
                    invalid_data(format!(
                        "MCP server {server_name:?} secret field {field}.{name} must be a string"
                    ))
                })?
                .to_string();
            let variable = generated_variable(server_name, &[field, name]);
            if current.starts_with('!') && secret_values.is_some() {
                let resolved = resolve_secret_command(&current)?;
                record_secret_value(secret_values.as_deref_mut().unwrap(), &variable, resolved)?;
                *child = Value::String(format!("${{{variable}}}"));
                required_env.insert(variable);
            } else if let Some(references) = secret_indirection_references(&current, false)? {
                for name in references {
                    record_environment_value(&name, required_env, secret_values.as_deref_mut())?;
                }
            } else {
                record_secret_value_if_requested(secret_values.as_deref_mut(), &variable, current)?;
                *child = Value::String(format!("${{{variable}}}"));
                required_env.insert(variable);
            }
        } else if let Some(text) = child.as_str() {
            if url_has_literal_secret(text) || looks_like_secret_literal(text) {
                return Err(invalid_data(format!(
                    "MCP server {server_name:?} contains a credential in {field}.{name}"
                )));
            }
        }
    }
    Ok(())
}

fn record_secret_value_if_requested(
    secret_values: Option<&mut BTreeMap<String, String>>,
    name: &str,
    value: String,
) -> io::Result<()> {
    if let Some(secret_values) = secret_values {
        record_secret_value(secret_values, name, value)?;
    }
    Ok(())
}

fn indirection_references(value: &str) -> io::Result<Option<Vec<String>>> {
    let mut references = Vec::new();
    let mut rest = value;
    let mut found = false;
    while let Some(start) = rest.find("${") {
        let after_start = &rest[start + 2..];
        let end = after_start
            .find('}')
            .ok_or_else(|| invalid_data("unterminated MCP environment placeholder"))?;
        let expression = &after_start[..end];
        let (name, default) = expression
            .split_once(":-")
            .map_or((expression, None), |(name, default)| (name, Some(default)));
        if !valid_env_name(name) {
            return Err(invalid_data(format!(
                "invalid MCP environment placeholder {expression:?}"
            )));
        }
        if let Some(default) = default {
            if looks_like_secret_literal(default) {
                return Err(invalid_data(format!(
                    "MCP environment placeholder {name:?} contains a secret-like default"
                )));
            }
        } else {
            references.push(name.to_string());
        }
        found = true;
        rest = &after_start[end + 1..];
    }
    Ok(found.then_some(references))
}

fn secret_indirection_references(
    value: &str,
    allow_auth_scheme: bool,
) -> io::Result<Option<Vec<String>>> {
    if value.starts_with('!') {
        if safe_secret_command(value) {
            return Ok(Some(Vec::new()));
        }
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    let Some(references) = indirection_references(value)? else {
        return Ok(None);
    };

    let mut literal = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        literal.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let end = after_start
            .find('}')
            .ok_or_else(|| invalid_data("unterminated MCP environment placeholder"))?;
        let expression = &after_start[..end];
        if expression
            .split_once(":-")
            .is_some_and(|(_, default)| !default.is_empty())
        {
            return Err(invalid_data(
                "secret-bearing MCP placeholders cannot contain literal defaults",
            ));
        }
        rest = &after_start[end + 1..];
    }
    literal.push_str(rest);

    let allowed_literal = literal.is_empty()
        || (allow_auth_scheme
            && ["Bearer ", "Basic ", "Token "]
                .iter()
                .any(|scheme| literal.eq_ignore_ascii_case(scheme)));
    if !allowed_literal {
        return Err(invalid_data(
            "secret-bearing MCP values cannot mix literals with placeholders",
        ));
    }
    Ok(Some(references))
}

fn safe_secret_command(value: &str) -> bool {
    if looks_like_secret_literal(value) {
        return false;
    }
    let command = value.trim_start_matches('!').trim_start();
    if command.contains([';', '|', '&', '>', '<', '`', '\n', '\r']) || command.contains("$(") {
        return false;
    }
    command == "gh auth token"
        || [
            "printenv ",
            "gh auth token ",
            "cat ",
            "security find-generic-password ",
            "pass show ",
            "op read ",
            "aws secretsmanager ",
        ]
        .iter()
        .any(|prefix| command.starts_with(prefix))
}

fn reject_unhandled_secrets(
    server_name: &str,
    server: &serde_json::Map<String, Value>,
) -> io::Result<()> {
    if let Some(args) = server.get("args").and_then(Value::as_array) {
        let strings: Vec<&str> = args
            .iter()
            .map(|argument| {
                argument.as_str().ok_or_else(|| {
                    invalid_data(format!(
                        "MCP server {server_name:?} args must contain strings"
                    ))
                })
            })
            .collect::<io::Result<_>>()?;
        for argument in &strings {
            if let Some((flag, candidate)) = argument.split_once('=') {
                match flag {
                    "-H" | "--header" => validate_mcp_header_argument(server_name, candidate)?,
                    "-e" | "--env" => validate_mcp_env_argument(server_name, candidate)?,
                    _ if (matches!(flag, "-u" | "--user" | "--proxy-user")
                        || (flag.starts_with('-') && sensitive_key(flag)))
                        && secret_indirection_references(candidate, false)?.is_none() =>
                    {
                        return Err(invalid_data(format!(
                            "MCP server {server_name:?} has a literal secret in argument {flag:?}"
                        )));
                    }
                    _ => {}
                }
            }
        }
        for pair in strings.windows(2) {
            let flag = pair[0];
            let candidate = pair[1];
            match flag {
                "-H" | "--header" => validate_mcp_header_argument(server_name, candidate)?,
                "-e" | "--env" => validate_mcp_env_argument(server_name, candidate)?,
                _ if (matches!(flag, "-u" | "--user" | "--proxy-user")
                    || (flag.starts_with('-') && sensitive_key(flag)))
                    && secret_indirection_references(candidate, false)?.is_none() =>
                {
                    return Err(invalid_data(format!(
                        "MCP server {server_name:?} has a literal secret after argument {flag:?}"
                    )));
                }
                _ => {}
            }
        }
    }
    reject_secret_value(server_name, &mut Vec::new(), &Value::Object(server.clone()))
}

fn validate_mcp_header_argument(server_name: &str, candidate: &str) -> io::Result<()> {
    let (name, value) = candidate.split_once(':').ok_or_else(|| {
        invalid_data(format!(
            "MCP server {server_name:?} has a malformed header argument"
        ))
    })?;
    if candidate.contains(['\r', '\n']) {
        return Err(invalid_data(format!(
            "MCP server {server_name:?} header argument contains a line break"
        )));
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "accept" | "content-type" | "user-agent" | "mcp-protocol-version"
    ) {
        return Ok(());
    }
    let authorization = name.eq_ignore_ascii_case("Authorization");
    if value.trim_start().starts_with('!')
        || secret_indirection_references(value.trim_start(), authorization)?.is_none()
    {
        return Err(invalid_data(format!(
            "MCP server {server_name:?} has a literal header argument"
        )));
    }
    Ok(())
}

fn validate_mcp_env_argument(server_name: &str, candidate: &str) -> io::Result<()> {
    if valid_env_name(candidate) {
        return Ok(());
    }
    let (name, value) = candidate.split_once('=').ok_or_else(|| {
        invalid_data(format!(
            "MCP server {server_name:?} has a malformed environment argument"
        ))
    })?;
    if !valid_env_name(name) {
        return Err(invalid_data(format!(
            "MCP server {server_name:?} has an invalid environment name"
        )));
    }
    if value.starts_with('!') || secret_indirection_references(value, false)?.is_none() {
        return Err(invalid_data(format!(
            "MCP server {server_name:?} environment assignments must use a placeholder"
        )));
    }
    Ok(())
}

fn reject_secret_value(server_name: &str, path: &mut Vec<String>, value: &Value) -> io::Result<()> {
    match value {
        Value::Object(object) => {
            for (name, child) in object {
                path.push(name.clone());
                if sensitive_key(name) {
                    let text = child.as_str().ok_or_else(|| {
                        invalid_data(format!(
                            "MCP server {server_name:?} secret field {} must be a string",
                            path.join(".")
                        ))
                    })?;
                    let parent = path
                        .get(path.len().saturating_sub(2))
                        .map(String::as_str)
                        .unwrap_or_default();
                    // Env values may reference the real variable (self-name)
                    // or the server-scoped generated name secrets capture
                    // writes; anything else literal is rejected.
                    let env_reference = parent == "env"
                        && valid_env_name(text)
                        && (text == name
                            || text == generated_variable(server_name, &["env", name]));
                    let authorization =
                        parent == "headers" && name.eq_ignore_ascii_case("Authorization");
                    if !env_reference
                        && secret_indirection_references(text, authorization)?.is_none()
                    {
                        return Err(invalid_data(format!(
                            "MCP server {server_name:?} still contains a literal secret in {}",
                            path.join(".")
                        )));
                    }
                } else {
                    reject_secret_value(server_name, path, child)?;
                }
                path.pop();
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                path.push(index.to_string());
                reject_secret_value(server_name, path, child)?;
                path.pop();
            }
        }
        Value::String(text) => {
            if url_has_literal_secret(text) {
                return Err(invalid_data(format!(
                    "MCP server {server_name:?} URL contains a literal credential"
                )));
            }
            if looks_like_secret_literal(text)
                && secret_indirection_references(text, false)?.is_none()
            {
                return Err(invalid_data(format!(
                    "MCP server {server_name:?} contains a secret-like literal in {}",
                    path.join(".")
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn url_has_literal_secret(value: &str) -> bool {
    let Some((_, remainder)) = value.split_once("://") else {
        return false;
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return true;
    }
    let Some((_, query_and_fragment)) = remainder.split_once('?') else {
        return false;
    };
    let query = query_and_fragment.split('#').next().unwrap_or_default();
    query.split('&').any(|pair| {
        let Some((_, value)) = pair.split_once('=') else {
            return false;
        };
        !value.is_empty()
            && secret_indirection_references(value, false)
                .ok()
                .flatten()
                .is_none()
    })
}

fn looks_like_secret_literal(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("github_pat_")
        || lower.contains("ghp_")
        || lower.contains("gho_")
        || lower.contains("ghu_")
        || lower.contains("ghs_")
        || lower.contains("ghr_")
        || lower.contains("xoxb-")
        || lower.contains("xoxp-")
        || lower.contains("xoxa-")
        || lower.contains("xoxr-")
        || lower.contains("glpat-")
        || lower.contains("npm_")
        || value.contains("AIza")
        || value.contains("AKIA")
        || value.contains("ASIA")
        || lower.contains("-----begin private key-----")
        || lower.starts_with("sk-")
}

fn sensitive_key(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "authorization"
            | "cookie"
            | "password"
            | "secret"
            | "clientsecret"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "apikey"
            | "privatekey"
            | "credential"
            | "awsaccesskeyid"
            | "awssecretaccesskey"
    )
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('A'..='Z' | 'a'..='z' | '_'))
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn generated_variable(server_name: &str, path: &[&str]) -> String {
    let mut variable = format!("SYNAPSE_MCP_{}", env_component(server_name));
    for part in path {
        variable.push('_');
        variable.push_str(&env_component(part));
    }
    variable
}

fn env_component(name: &str) -> String {
    let mut out = String::new();
    let mut previous_lowercase = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && previous_lowercase && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_uppercase());
            previous_lowercase = c.is_ascii_lowercase();
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
            previous_lowercase = false;
        }
    }
    out.trim_matches('_').to_string()
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct EnvGuard {
        name: &'static str,
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(name: &'static str, value: &Path) -> Self {
            let previous = env::var_os(name);
            env::set_var(name, value);
            Self { name, previous }
        }

        fn set_text(name: &'static str, value: &str) -> Self {
            let previous = env::var_os(name);
            env::set_var(name, value);
            Self { name, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.name, value),
                None => env::remove_var(self.name),
            }
        }
    }

    fn tmpdir(label: &str) -> PathBuf {
        let path = env::temp_dir().join(format!(
            "synapse-stack-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn portable_mcp_removes_local_credentials() {
        let input = json!({
            "$schema": "https://example.test/mcp-schema.json",
            "mcpServers": {
                "github": {
                    "type": "http",
                    "url": "https://api.githubcopilot.com/mcp/",
                    "headers": {
                        "Authorization": "Bearer github_pat_secret",
                        "X-Mode": "stable"
                    },
                    "auth": {
                        "type": "oauth",
                        "credentialId": "local-row",
                        "clientSecret": "oauth-secret"
                    }
                },
                "jira": {
                    "command": "npx",
                    "args": ["-y", "@example/jira-mcp"],
                    "env": {
                        "JIRA_URL": "https://jira.example.test",
                        "JIRA_API_TOKEN": "token-value"
                    }
                }
            }
        });

        let (portable, required_env) = portable_mcp(&input).unwrap();
        let encoded = serde_json::to_string(&portable).unwrap();

        assert!(!encoded.contains("github_pat_secret"));
        assert!(!encoded.contains("oauth-secret"));
        assert!(!encoded.contains("local-row"));
        assert!(!encoded.contains("token-value"));
        assert_eq!(
            portable["mcpServers"]["jira"]["env"]["JIRA_URL"],
            "JIRA_URL"
        );
        assert_eq!(
            portable["mcpServers"]["github"]["headers"]["Authorization"],
            "Bearer ${SYNAPSE_MCP_GITHUB_HEADERS_AUTHORIZATION}"
        );
        assert_eq!(
            portable["mcpServers"]["github"]["headers"]["X-Mode"],
            "${SYNAPSE_MCP_GITHUB_HEADERS_X_MODE}"
        );
        assert!(portable["mcpServers"]["github"]["auth"]
            .get("credentialId")
            .is_none());
        assert_eq!(
            required_env,
            vec![
                "JIRA_API_TOKEN",
                "JIRA_URL",
                "SYNAPSE_MCP_GITHUB_AUTH_CLIENT_SECRET",
                "SYNAPSE_MCP_GITHUB_HEADERS_AUTHORIZATION",
                "SYNAPSE_MCP_GITHUB_HEADERS_X_MODE",
            ]
        );
    }

    #[test]
    fn portable_mcp_with_secrets_tracks_literal_indirect_and_command_values() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _host = EnvGuard::set_text("SYNAPSE_STACK_TEST_HOST", "mcp.example.test");
        let _external = EnvGuard::set_text("SYNAPSE_STACK_TEST_EXTERNAL", "external-secret");
        let _command = EnvGuard::set_text("SYNAPSE_STACK_TEST_COMMAND", "command-secret");
        let _argument = EnvGuard::set_text("SYNAPSE_STACK_TEST_ARGUMENT", "argument-secret");
        let input = json!({
            "mcpServers": {
                "service": {
                    "type": "http",
                    "url": "https://${SYNAPSE_STACK_TEST_HOST}/mcp",
                    "args": ["-e", "SYNAPSE_STACK_TEST_ARGUMENT"],
                    "env": {
                        "PASSWORD": "literal-password",
                        "REFERENCED": "${SYNAPSE_STACK_TEST_EXTERNAL}",
                        "FROM_COMMAND": "!printenv SYNAPSE_STACK_TEST_COMMAND"
                    },
                    "headers": {
                        "Authorization": "Bearer header-secret",
                        "X-Mode": "stable"
                    },
                    "auth": {
                        "clientSecret": "auth-secret"
                    },
                    "oauth": {
                        "clientSecret": "oauth-secret"
                    }
                }
            }
        });
        let mut values = BTreeMap::new();

        let (portable, required_env) = portable_mcp_with_secrets(&input, &mut values).unwrap();
        let encoded = serde_json::to_string(&portable).unwrap();

        assert!(!encoded.contains("literal-password"));
        assert!(!encoded.contains("header-secret"));
        assert!(!encoded.contains("auth-secret"));
        assert_eq!(
            portable["mcpServers"]["service"]["env"]["FROM_COMMAND"],
            "SYNAPSE_MCP_SERVICE_ENV_FROM_COMMAND"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["env"]["PASSWORD"],
            "SYNAPSE_MCP_SERVICE_ENV_PASSWORD"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["headers"]["Authorization"],
            "Bearer ${SYNAPSE_MCP_SERVICE_HEADERS_AUTHORIZATION}"
        );
        assert_eq!(
            values,
            BTreeMap::from([
                (
                    "SYNAPSE_MCP_SERVICE_ENV_FROM_COMMAND".to_string(),
                    "command-secret".to_string(),
                ),
                (
                    "SYNAPSE_MCP_SERVICE_ENV_PASSWORD".to_string(),
                    "literal-password".to_string(),
                ),
                (
                    "SYNAPSE_STACK_TEST_EXTERNAL".to_string(),
                    "external-secret".to_string(),
                ),
                (
                    "SYNAPSE_MCP_SERVICE_AUTH_CLIENT_SECRET".to_string(),
                    "auth-secret".to_string(),
                ),
                (
                    "SYNAPSE_MCP_SERVICE_HEADERS_AUTHORIZATION".to_string(),
                    "header-secret".to_string(),
                ),
                (
                    "SYNAPSE_MCP_SERVICE_HEADERS_X_MODE".to_string(),
                    "stable".to_string(),
                ),
                (
                    "SYNAPSE_MCP_SERVICE_OAUTH_CLIENT_SECRET".to_string(),
                    "oauth-secret".to_string(),
                ),
                (
                    "SYNAPSE_STACK_TEST_ARGUMENT".to_string(),
                    "argument-secret".to_string(),
                ),
                (
                    "SYNAPSE_STACK_TEST_HOST".to_string(),
                    "mcp.example.test".to_string(),
                ),
            ])
        );
        assert!(required_env.contains(&"SYNAPSE_STACK_TEST_HOST".to_string()));
        assert!(required_env.contains(&"SYNAPSE_STACK_TEST_ARGUMENT".to_string()));
    }

    #[test]
    fn portable_mcp_preserves_existing_secret_indirection() {
        let input = json!({
            "mcpServers": {
                "github": {
                    "type": "http",
                    "url": "https://${MCP_HOST}/mcp",
                    "headers": {
                        "Authorization": "Bearer ${GITHUB_TOKEN}",
                        "X-API-Key": "!security find-generic-password -w -s mcp-key"
                    }
                },
                "local": {
                    "command": "node",
                    "args": ["-e", "DOCKER_TOKEN"],
                    "env": {
                        "TOKEN": "${LOCAL_TOKEN}",
                        "PASSWORD": "!pass show local/password"
                    }
                }
            }
        });

        let (portable, required_env) = portable_mcp(&input).unwrap();

        assert_eq!(
            portable["mcpServers"]["github"]["headers"]["Authorization"],
            "Bearer ${GITHUB_TOKEN}"
        );
        assert_eq!(
            portable["mcpServers"]["github"]["headers"]["X-API-Key"],
            "!security find-generic-password -w -s mcp-key"
        );
        assert_eq!(
            portable["mcpServers"]["local"]["env"]["TOKEN"],
            "${LOCAL_TOKEN}"
        );
        assert_eq!(
            portable["mcpServers"]["local"]["env"]["PASSWORD"],
            "!pass show local/password"
        );
        assert_eq!(
            required_env,
            vec!["DOCKER_TOKEN", "GITHUB_TOKEN", "LOCAL_TOKEN", "MCP_HOST"]
        );
    }

    #[test]
    fn portable_mcp_rewrites_home_paths() {
        let home = crate::state::home_dir().unwrap();
        let input = json!({
            "mcpServers": {
                "local": {
                    "command": "node",
                    "args": [home.join("server.js").to_string_lossy()],
                    "env": {
                        "TOKEN": format!("!cat {}/.config/token", home.display())
                    }
                }
            }
        });

        let (portable, _) = portable_mcp(&input).unwrap();
        assert_eq!(
            portable["mcpServers"]["local"]["args"][0],
            "${HOME}/server.js"
        );
        assert_eq!(
            portable["mcpServers"]["local"]["env"]["TOKEN"],
            "!cat ${HOME}/.config/token"
        );
    }

    #[test]
    fn full_backup_collects_referenced_mcp_environment() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let directory = tempfile::tempdir().unwrap();
        let agent = directory.path().join("agent");
        fs::create_dir_all(&agent).unwrap();
        fs::write(
            agent.join("mcp.json"),
            r#"{"mcpServers":{"service":{"command":"tool","env":{"TOKEN":"${SYNAPSE_BACKUP_TEST_TOKEN}"}}}}"#,
        )
        .unwrap();
        let custom_agent = directory.path().join("custom-agent");
        fs::create_dir_all(&custom_agent).unwrap();
        fs::write(
            custom_agent.join("mcp.json"),
            r#"{"mcpServers":{"other":{"command":"tool","env":{"TOKEN":"${SYNAPSE_BACKUP_CUSTOM_TOKEN}"}}}}"#,
        )
        .unwrap();
        let _default_token = EnvGuard::set_text("SYNAPSE_BACKUP_TEST_TOKEN", "credential");
        let _custom_token = EnvGuard::set_text("SYNAPSE_BACKUP_CUSTOM_TOKEN", "custom credential");
        let values = capture_mcp_environment(directory.path(), Some(&custom_agent)).unwrap();
        assert_eq!(
            values.get("SYNAPSE_BACKUP_TEST_TOKEN").map(String::as_str),
            Some("credential")
        );
        assert_eq!(
            values
                .get("SYNAPSE_BACKUP_CUSTOM_TOKEN")
                .map(String::as_str),
            Some("custom credential")
        );
    }

    #[test]
    fn portable_mcp_qualifies_generated_names_by_field_path() {
        let input = json!({
            "mcpServers": {
                "service": {
                    "type": "http",
                    "url": "https://example.test/mcp",
                    "headers": {
                        "Cookie": "session=ordinary-secret; theme=dark",
                        "X-API-Key": "header-secret"
                    },
                    "auth": {
                        "clientSecret": "auth-secret",
                        "tokenUrl": "https://example.test/oauth/token"
                    },
                    "oauth": {"clientSecret": "oauth-secret"}
                }
            }
        });

        let (portable, required_env) = portable_mcp(&input).unwrap();

        assert_eq!(
            portable["mcpServers"]["service"]["headers"]["X-API-Key"],
            "${SYNAPSE_MCP_SERVICE_HEADERS_X_API_KEY}"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["headers"]["Cookie"],
            "${SYNAPSE_MCP_SERVICE_HEADERS_COOKIE}"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["auth"]["clientSecret"],
            "${SYNAPSE_MCP_SERVICE_AUTH_CLIENT_SECRET}"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["auth"]["tokenUrl"],
            "https://example.test/oauth/token"
        );
        assert_eq!(
            portable["mcpServers"]["service"]["oauth"]["clientSecret"],
            "${SYNAPSE_MCP_SERVICE_OAUTH_CLIENT_SECRET}"
        );
        assert_eq!(
            required_env,
            vec![
                "SYNAPSE_MCP_SERVICE_AUTH_CLIENT_SECRET",
                "SYNAPSE_MCP_SERVICE_HEADERS_COOKIE",
                "SYNAPSE_MCP_SERVICE_HEADERS_X_API_KEY",
                "SYNAPSE_MCP_SERVICE_OAUTH_CLIENT_SECRET",
            ]
        );
    }

    #[test]
    fn portable_mcp_rejects_unhandled_inline_secrets() {
        for input in [
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp?access_token=secret"
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": "node",
                        "args": ["--token", "ordinary-secret-value"]
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "headers": {
                            "Authorization": "Bearer ${TOKEN:-ordinary-secret}"
                        }
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "headers": {
                            "Authorization": "prefix=${TOKEN}"
                        }
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": "node",
                        "env": {
                            "TOKEN": "${TOKEN:-ordinary-secret}"
                        }
                    }
                }
            }),
            json!({
                "token": "ordinary-secret",
                "mcpServers": {}
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": "node",
                        "args": ["--api-key=ordinary-secret"]
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "auth": "ordinary-secret"
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "auth": {"password": ["ordinary-secret"]}
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "headers": {
                            "Authorization": "!echo ordinary-secret"
                        }
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "headers": {
                            "Authorization": "!printenv TOKEN; echo ordinary-secret"
                        }
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": "docker",
                        "args": ["--env=API_TOKEN=ordinary-secret"]
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": "node",
                        "args": ["--header=Authorization: Bearer ordinary-secret"]
                    }
                }
            }),
            json!({
                "mcpServers": {
                    "local": {
                        "command": {},
                        "enabled": "yes"
                    }
                }
            }),
        ] {
            assert!(portable_mcp(&input).is_err());
        }
    }

    #[test]
    fn capture_pins_plugins_and_externalizes_mcp_environment() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("capture");
        let omp = temp.join("omp");
        let output = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &omp);
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);

        fs::create_dir_all(omp.join("plugins")).unwrap();
        fs::create_dir_all(omp.join("agent")).unwrap();
        fs::write(
            omp.join("plugins/package.json"),
            serde_json::to_vec(&json!({
                "dependencies": {"@example/plugin": "^1.0.0"}
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            omp.join("plugins/omp-plugins.lock.json"),
            serde_json::to_vec(&json!({
                "plugins": {
                    "@example/plugin": {
                        "version": "1.2.3",
                        "enabled": false,
                        "enabledFeatures": ["fast"]
                    }
                },
                "settings": {
                    "@example/plugin": {"mode": "full"}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            omp.join("agent/mcp.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "service": {
                        "command": "npx",
                        "env": {"SERVICE_TOKEN": "literal-secret"}
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let manifest = capture_into(&output).unwrap();
        assert_eq!(
            manifest.omp_profiles[0].plugins[0],
            PortablePlugin {
                name: "@example/plugin".into(),
                source: PluginSource::Package {
                    spec: "@example/plugin@1.2.3".into()
                },
                enabled: false,
                enabled_features: Some(vec!["fast".into()]),
            }
        );
        assert_eq!(
            manifest.omp_profiles[0].mcp.as_ref().unwrap()["mcpServers"]["service"]["env"]
                ["SERVICE_TOKEN"],
            "SERVICE_TOKEN"
        );
        assert_eq!(manifest.omp_profiles[0].required_env, vec!["SERVICE_TOKEN"]);
        assert!(!fs::read_to_string(output.join(MANIFEST_FILE))
            .unwrap()
            .contains("literal-secret"));
        fs::write(
            output.join(secrets::STACK_SECRETS_FILE),
            b"existing encrypted snapshot",
        )
        .unwrap();
        capture_into(&output).unwrap();
        assert_eq!(
            fs::read(output.join(secrets::STACK_SECRETS_FILE)).unwrap(),
            b"existing encrypted snapshot"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn capture_with_secrets_writes_an_encrypted_snapshot() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("encrypted-capture");
        let omp = temp.join("omp");
        let output = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &omp);
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);
        fs::create_dir_all(omp.join("agent")).unwrap();
        fs::write(
            omp.join("agent/mcp.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "service": {
                        "command": "npx",
                        "env": {"SERVICE_TOKEN": "literal-secret"}
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let passphrase = age::secrecy::SecretString::from("test passphrase".to_string());

        let (manifest, count) = capture_into_inner(&output, Some(&passphrase)).unwrap();
        let ciphertext = fs::read(output.join(secrets::STACK_SECRETS_FILE)).unwrap();

        assert_eq!(count, 1);
        assert_eq!(
            manifest.omp_profiles[0].required_env,
            vec!["SYNAPSE_MCP_SERVICE_ENV_SERVICE_TOKEN"]
        );
        assert!(!ciphertext
            .windows(b"literal-secret".len())
            .any(|window| window == b"literal-secret"));
        assert_eq!(
            secrets::read_snapshot(
                &output.join(secrets::STACK_SECRETS_FILE),
                age::secrecy::SecretString::from("test passphrase".to_string()),
            )
            .unwrap(),
            BTreeMap::from([(
                "SYNAPSE_MCP_SERVICE_ENV_SERVICE_TOKEN".to_string(),
                "literal-secret".to_string(),
            )])
        );

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn encrypted_stack_round_trip_restores_a_clean_shell() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("encrypted-stack-e2e");
        let source_omp = temp.join("source-omp");
        let target_omp = temp.join("target-omp");
        let target_home = temp.join("target-home");
        let target_config = temp.join("target-config");
        let stack = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");
        const SECRET: &str = "synthetic e2e credential 'with quote'";
        const ENV_NAME: &str = "SYNAPSE_STACK_E2E_TOKEN";
        // Env literals are server-scoped: the portable value and the
        // secrets.env export use this generated name, not ENV_NAME.
        const ENV_VAR: &str = "SYNAPSE_MCP_SYNTHETIC_ENV_SYNAPSE_STACK_E2E_TOKEN";

        fs::create_dir_all(source_omp.join("agent")).unwrap();
        fs::write(
            source_omp.join("agent/mcp.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "synthetic": {
                        "command": "printf",
                        "env": {ENV_NAME: SECRET}
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let passphrase = age::secrecy::SecretString::from("test passphrase".to_string());
        let (manifest, count) = {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &source_omp);
            let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);
            capture_into_inner(&stack, Some(&passphrase)).unwrap()
        };

        let manifest_text = fs::read_to_string(stack.join(MANIFEST_FILE)).unwrap();
        let ciphertext = fs::read(stack.join(secrets::STACK_SECRETS_FILE)).unwrap();
        assert_eq!(count, 1);
        assert!(!manifest_text.contains(SECRET));
        assert!(!ciphertext
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes()));

        let values = secrets::read_snapshot(
            &stack.join(secrets::STACK_SECRETS_FILE),
            age::secrecy::SecretString::from("test passphrase".to_string()),
        )
        .unwrap();
        assert_eq!(values[ENV_VAR], SECRET);

        fs::create_dir_all(&target_home).unwrap();
        fs::write(target_home.join(".bashrc"), "# target shell\n").unwrap();
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &target_omp);
        let _home = EnvGuard::set("HOME", &target_home);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &target_config);
        let _shell = EnvGuard::set_text("SHELL", "/bin/bash");
        restore_from(&stack, &manifest, false).unwrap();
        let local = install_secret_environment(&values).unwrap();

        assert_eq!(
            fs::metadata(&local).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_json_optional(&target_omp.join("agent/mcp.json"))
                .unwrap()
                .unwrap()["mcpServers"]["synthetic"]["env"][ENV_NAME],
            ENV_VAR
        );
        let output = Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-c",
                ". \"$1\"; printf '%s' \"$SYNAPSE_MCP_SYNTHETIC_ENV_SYNAPSE_STACK_E2E_TOKEN\"",
                "bash",
                target_home.join(".bashrc").to_str().unwrap(),
            ])
            .env("HOME", &target_home)
            .env("XDG_CONFIG_HOME", &target_config)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, SECRET.as_bytes());

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn capture_omits_plugin_settings_from_manifest() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("plugin-secret");
        let omp = temp.join("omp");
        let output = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &omp);
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);
        fs::create_dir_all(omp.join("plugins")).unwrap();
        fs::write(
            omp.join("plugins/package.json"),
            r#"{"dependencies":{"example-plugin":"1.2.3"}}"#,
        )
        .unwrap();
        fs::write(
            omp.join("plugins/omp-plugins.lock.json"),
            r#"{
              "plugins":{"example-plugin":{"version":"1.2.3","enabled":true}},
              "settings":{"example-plugin":{"github_token_value":"ordinary-secret"}}
            }"#,
        )
        .unwrap();

        let manifest = capture_into(&output).unwrap();
        let encoded = fs::read_to_string(output.join(MANIFEST_FILE)).unwrap();
        assert_eq!(manifest.omp_profiles[0].plugins.len(), 1);
        assert!(!encoded.contains("github_token_value"));
        assert!(!encoded.contains("ordinary-secret"));
        assert!(!encoded.contains("\"settings\""));

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn package_sources_are_exact_and_keep_alias_identity() {
        assert!(!exact_registry_version("latest"));
        assert!(!exact_registry_version("^1.2.3"));
        assert!(!exact_registry_version("1"));
        assert!(!exact_registry_version("1.2"));
        assert!(!exact_registry_version("1latest"));
        assert!(exact_registry_version("1.2.3-beta.1"));
        assert_eq!(
            npm_restore_spec("alias", "npm:@scope/plugin@^1", "1.4.0").unwrap(),
            "alias@npm:@scope/plugin@1.4.0"
        );
        assert!(validate_package_source("safe", "safe@1.2.3").is_ok());
        assert!(
            validate_package_source("safe", "safe@https://attacker.example/plugin.tgz@1.2.3")
                .is_err()
        );
        assert!(validate_package_source("alias", "alias@npm:@scope/plugin@1.4.0").is_ok());
        assert_eq!(
            pinned_git_dependency("owner/repo#0123456789abcdef0123456789abcdef01234567"),
            Some((
                "github:owner/repo".into(),
                "0123456789abcdef0123456789abcdef01234567".into()
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn pinned_declared_git_origin_restores_without_installed_checkout() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("git-origin");
        let staging = temp.join("stack");
        let log = temp.join("omp.log");
        let fake_omp = temp.join("omp-fake");
        let revision = "0123456789abcdef0123456789abcdef01234567";
        fs::create_dir_all(&staging).unwrap();
        fs::write(
            &fake_omp,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYNAPSE_TEST_LOG\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_omp, fs::Permissions::from_mode(0o755)).unwrap();
        let _omp_bin = EnvGuard::set("SYNAPSE_OMP_BIN", &fake_omp);
        let _log = EnvGuard::set("SYNAPSE_TEST_LOG", &log);

        let source = capture_plugin_source(
            DEFAULT_PROFILE,
            "example-plugin",
            Some(&format!("github:owner/repo#{revision}")),
            Some("1.0.0"),
            &temp.join("missing-plugins"),
            &staging,
        )
        .unwrap();
        assert_eq!(
            source,
            PluginSource::Git {
                url: "github:owner/repo".into(),
                rev: revision.into(),
            }
        );

        restore_plugin(
            &staging,
            DEFAULT_PROFILE,
            &PortablePlugin {
                name: "example-plugin".into(),
                source,
                enabled: true,
                enabled_features: None,
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            format!("plugin install github:owner/repo#{revision}\n")
        );

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn capture_snapshots_unmanaged_local_plugins() {
        use std::os::unix::fs::symlink;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("snapshot");
        let omp = temp.join("omp");
        let source = temp.join("local-plugin");
        let output = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &omp);
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);

        fs::create_dir_all(omp.join("plugins/node_modules")).unwrap();
        fs::create_dir_all(source.join("src")).unwrap();
        fs::write(source.join("package.json"), r#"{"name":"local"}"#).unwrap();
        fs::write(source.join("src/index.js"), "export default {};\n").unwrap();
        fs::write(omp.join("plugins/package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(
            omp.join("plugins/omp-plugins.lock.json"),
            r#"{"plugins":{"local":{"version":"0.1.0","enabled":true,"enabledFeatures":null}},"settings":{}}"#,
        )
        .unwrap();
        symlink(&source, omp.join("plugins/node_modules/local")).unwrap();

        let manifest = capture_into(&output).unwrap();
        assert!(matches!(
            manifest.omp_profiles[0].plugins[0].source,
            PluginSource::Snapshot { .. }
        ));
        assert_eq!(
            fs::read_to_string(output.join("local-plugins/default/local/src/index.js")).unwrap(),
            "export default {};\n"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn mcp_restore_requires_force_for_conflicting_servers() {
        let existing = json!({
            "mcpServers": {
                "existing": {"command": "old"},
                "local": {"command": "keep"}
            }
        });
        let portable = json!({
            "mcpServers": {
                "existing": {"command": "new"},
                "remote": {"url": "https://example.test/mcp", "type": "http"}
            }
        });

        assert_eq!(
            merge_mcp(Some(&existing), &portable, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let merged = merge_mcp(Some(&existing), &portable, true).unwrap();
        assert_eq!(merged["mcpServers"]["existing"]["command"], "new");
        assert_eq!(merged["mcpServers"]["local"]["command"], "keep");
        assert_eq!(
            merged["mcpServers"]["remote"]["url"],
            "https://example.test/mcp"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_replays_profile_plugins_and_mcp() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("restore");
        let omp = temp.join("omp");
        let config = temp.join("config");
        let input = temp.join("stack");
        let log = temp.join("omp.log");
        let fake_omp = temp.join("omp-fake");
        fs::create_dir_all(&input).unwrap();
        fs::write(
            &fake_omp,
            "#!/bin/sh\nprintf '%s|%s\\n' \"${OMP_PROFILE:-default}\" \"$*\" >> \"$SYNAPSE_TEST_LOG\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_omp, fs::Permissions::from_mode(0o755)).unwrap();
        let _omp_dir = EnvGuard::set("SYNAPSE_OMP_DIR", &omp);
        let _omp_bin = EnvGuard::set("SYNAPSE_OMP_BIN", &fake_omp);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _log = EnvGuard::set("SYNAPSE_TEST_LOG", &log);

        let manifest = StackManifest {
            version: STACK_VERSION,
            omp_profiles: vec![OmpProfile {
                name: "work".into(),
                plugins: vec![PortablePlugin {
                    name: "@example/plugin".into(),
                    source: PluginSource::Package {
                        spec: "@example/plugin@1.2.3".into(),
                    },
                    enabled: true,
                    enabled_features: None,
                }],
                mcp: Some(json!({
                    "mcpServers": {
                        "remote": {
                            "type": "http",
                            "url": "https://example.test/mcp"
                        }
                    }
                })),
                required_env: Vec::new(),
            }],
            skillshare: None,
        };

        validate_manifest(&manifest).unwrap();
        restore_from(&input, &manifest, false).unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "work|plugin install @example/plugin@1.2.3\n"
        );
        assert_eq!(
            read_json_optional(&omp.join("profiles/work/agent/mcp.json"))
                .unwrap()
                .unwrap()["mcpServers"]["remote"]["url"],
            "https://example.test/mcp"
        );
        assert_eq!(
            read_json_optional(&omp.join("profiles/work/plugins/omp-plugins.lock.json"))
                .unwrap()
                .unwrap()["plugins"]["@example/plugin"]["enabled"],
            true
        );

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn restored_secrets_are_persisted_and_loaded_by_bash() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("secret-restore");
        let home = temp.join("home");
        let config = temp.join("config");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join(".bashrc"), "").unwrap();
        let _home = EnvGuard::set("HOME", &home);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _shell = EnvGuard::set_text("SHELL", "/bin/bash");
        let values = BTreeMap::from([(
            "SYNAPSE_STACK_RESTORED_SECRET".to_string(),
            "quoted ' value".to_string(),
        )]);

        let local = install_secret_environment(&values).unwrap();
        let output = Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-c",
                ". \"$1\"; printf '%s' \"$SYNAPSE_STACK_RESTORED_SECRET\"",
                "bash",
                home.join(".bashrc").to_str().unwrap(),
            ])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .output()
            .unwrap();

        assert_eq!(
            fs::metadata(&local).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(fs::read_to_string(home.join(".bashrc"))
            .unwrap()
            .contains("secrets.env"));
        assert!(output.status.success());
        assert_eq!(output.stdout, b"quoted ' value");

        fs::remove_dir_all(temp).ok();
    }
    #[test]
    fn restore_requires_explicit_code_trust() {
        let error = restore(
            Some(Path::new("/path/that/does/not/exist")),
            None,
            "root",
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn restore_remote_initializes_and_verifies_skillshare() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-restore");
        let config = temp.join("config");
        let input = temp.join("stack");
        let log = temp.join("skillshare.log");
        let fake_skillshare = temp.join("skillshare-fake");
        let fake_git = temp.join("git-fake");
        let remote = "git@github.com:example/ai-stack.git";
        fs::create_dir_all(&input).unwrap();
        fs::write(
            &fake_skillshare,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_TEST_LOG\"\n\
             if [ \"$1\" = init ]; then\n\
               mkdir -p \"$XDG_CONFIG_HOME/skillshare\"\n\
               printf 'git_root: root\\n' > \"$XDG_CONFIG_HOME/skillshare/config.yaml\"\n\
             fi\n",
        )
        .unwrap();
        fs::write(
            &fake_git,
            "#!/bin/sh\n\
             printf 'git %s\\n' \"$*\" >> \"$SYNAPSE_TEST_GIT_LOG\"\n\
             if [ \"$3\" = remote ] && [ \"$4\" = get-url ]; then\n\
               printf '%s\\n' \"$SYNAPSE_TEST_REMOTE\"\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = remote ] && [ \"$4\" = add ]; then\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = for-each-ref ]; then\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = ls-remote ]; then\n\
               printf 'ref: refs/heads/main\\tHEAD\\n0123456789abcdef0123456789abcdef01234567\\tHEAD\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = ls-tree ]; then\n\
               printf '.synapse\\nskills\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = fetch ] || [ \"$3\" = checkout ] || [ \"$3\" = reset ] || [ \"$3\" = branch ]; then\n\
               exit 0\n\
             fi\n\
             exit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_skillshare, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &temp.join("omp"));
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_BIN", &fake_skillshare);
        let _git = EnvGuard::set("SYNAPSE_GIT_BIN", &fake_git);
        let _log = EnvGuard::set("SYNAPSE_TEST_LOG", &log);
        let git_log = temp.join("git.log");
        let _git_log = EnvGuard::set("SYNAPSE_TEST_GIT_LOG", &git_log);
        let _remote = EnvGuard::set("SYNAPSE_TEST_REMOTE", Path::new(remote));
        let manifest = StackManifest {
            version: STACK_VERSION,
            omp_profiles: Vec::new(),
            skillshare: Some(SkillshareSource {
                remote: remote.into(),
                git_root: "root".into(),
            }),
        };
        write_json(&input.join(MANIFEST_FILE), &manifest).unwrap();

        restore(Some(&input), Some(remote), "root", false, false).unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "init --git --git-root root --no-targets --no-copy --no-skill\n"
        );

        restore(Some(&input), None, "root", true, false).unwrap();
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "init --git --git-root root --no-targets --no-copy --no-skill\n\
             init --discover\n\
             sync --all\n"
        );

        // `skillshare init --remote` does not clone; ensure must fetch the
        // remote default branch itself or the stack never arrives.
        let git_log = fs::read_to_string(&git_log).unwrap();
        for expected in [
            "fetch origin",
            "ls-remote --symref origin HEAD",
            "checkout origin/main -- .",
        ] {
            assert!(
                git_log.contains(expected),
                "missing git {expected} in:\n{git_log}"
            );
        }
        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn restore_remote_retries_fetch_after_failed_bootstrap() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-retry");
        let config = temp.join("config");
        let input = temp.join("stack");
        let git_log = temp.join("git.log");
        let state = temp.join("state");
        let fake_skillshare = temp.join("skillshare-fake");
        let fake_git = temp.join("git-fake");
        let remote = "git@github.com:example/ai-stack.git";
        fs::create_dir_all(&input).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("fail-fetch"), "").unwrap();
        fs::write(
            &fake_skillshare,
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"$SYNAPSE_TEST_LOG\"\n\
             if [ \"$1\" = init ]; then\n\
               mkdir -p \"$XDG_CONFIG_HOME/skillshare\"\n\
               printf 'git_root: root\\n' > \"$XDG_CONFIG_HOME/skillshare/config.yaml\"\n\
             fi\n",
        )
        .unwrap();
        // fetch fails while the flag file exists; checkout simulates the
        // remote content landing by materializing stack.json in the repo.
        fs::write(
            &fake_git,
            "#!/bin/sh\n\
             printf 'git %s\\n' \"$*\" >> \"$SYNAPSE_TEST_GIT_LOG\"\n\
             case \"$3\" in\n\
              remote)\n\
                if [ \"$4\" = get-url ]; then\n\
                  printf '%s\\n' \"$SYNAPSE_TEST_REMOTE\"\n\
                  exit 0\n\
                fi\n\
                if [ \"$4\" = add ]; then exit 0; fi\n\
                exit 1;;\n\
              fetch)\n\
                if [ -f \"$SYNAPSE_TEST_STATE/fail-fetch\" ]; then exit 1; fi\n\
                exit 0;;\n\
              ls-remote)\n\
                printf 'ref: refs/heads/main\\tHEAD\\n0123456789abcdef0123456789abcdef01234567\\tHEAD\\n'\n\
                exit 0;;\n\
              ls-tree)\n\
                printf '.synapse\\nskills\\n'\n\
                exit 0;;\n\
               checkout)\n\
                 mkdir -p \"$2/.synapse/stack\"\n\
                 : > \"$2/.synapse/stack/stack.json\"\n\
                 exit 0;;\n\
              merge-base|for-each-ref|rev-list|reset|branch)\n\
                exit 0;;\n\
             esac\n\
             exit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_skillshare, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &temp.join("omp"));
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_BIN", &fake_skillshare);
        let _git = EnvGuard::set("SYNAPSE_GIT_BIN", &fake_git);
        let _log = EnvGuard::set("SYNAPSE_TEST_LOG", &temp.join("skillshare.log"));
        let _git_log = EnvGuard::set("SYNAPSE_TEST_GIT_LOG", &git_log);
        let _state = EnvGuard::set("SYNAPSE_TEST_STATE", &state);
        let _remote = EnvGuard::set("SYNAPSE_TEST_REMOTE", Path::new(remote));
        let manifest = StackManifest {
            version: STACK_VERSION,
            omp_profiles: Vec::new(),
            skillshare: Some(SkillshareSource {
                remote: remote.into(),
                git_root: "root".into(),
            }),
        };
        write_json(&input.join(MANIFEST_FILE), &manifest).unwrap();

        // First attempt: init persists config/origin, fetch fails.
        assert!(restore(Some(&input), Some(remote), "root", false, false).is_err());

        // Retry: the matching repo must fetch the remote default branch and
        // materialize its stack into the worktree instead of returning early
        // with nothing present.
        fs::remove_file(state.join("fail-fetch")).unwrap();
        restore(Some(&input), Some(remote), "root", true, false).unwrap();

        let repo = config.join("skillshare");
        assert!(repo.join(".synapse/stack/stack.json").is_file());
        let git_log = fs::read_to_string(&git_log).unwrap();
        assert!(
            git_log.contains("checkout origin/main -- ."),
            "retry must materialize the remote stack, got:\n{git_log}"
        );
        assert!(
            !git_log.contains("reset --hard")
                && !git_log.contains(" merge ")
                && !git_log.contains(" merge\n"),
            "remote sync must never rewrite history, got:\n{git_log}"
        );
        assert_eq!(
            git_log.matches("fetch origin").count(),
            2,
            "expected one failed and one successful fetch, got:\n{git_log}"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn fetch_skillshare_remote_preserves_local_history() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-preserve");
        let _git_bin = EnvGuard::set_text("SYNAPSE_GIT_BIN", "git");
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };

        // Remote default branch carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        let local = temp.join("local");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::create_dir_all(remote_work.join("agents")).unwrap();
        fs::write(remote_work.join("agents/remote-agent.md"), "remote agent\n").unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Local repo: unrelated "Initial skills" commit containing a real
        // skill file — the case a hard reset would destroy.
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::create_dir_all(local.join("skills/my-skill")).unwrap();
        fs::write(local.join("skills/my-skill/SKILL.md"), "local skill\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        git(&local, &["remote", "add", "origin", remote_str.as_str()]);

        fetch_skillshare_remote(&local).unwrap();

        // Stack materialized; local commit, skill file, and worktree intact.
        assert!(local.join(".synapse/stack/stack.json").is_file());
        assert_eq!(
            git_output(&local, &["rev-list", "--count", "HEAD"]).as_deref(),
            Some("1")
        );
        assert_eq!(
            git_output(&local, &["log", "-1", "--format=%s"]).as_deref(),
            Some("Initial skills")
        );
        assert_eq!(
            fs::read_to_string(local.join("skills/my-skill/SKILL.md")).unwrap(),
            "local skill\n"
        );
        // Whole-tree checkout also brings non-stack source content.
        assert_eq!(
            fs::read_to_string(local.join("agents/remote-agent.md")).unwrap(),
            "remote agent\n"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn fetch_skillshare_remote_refuses_uncommitted_changes() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-dirty");
        let _git_bin = EnvGuard::set_text("SYNAPSE_GIT_BIN", "git");
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };

        // Remote carries the captured stack and an agent file.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        let local = temp.join("local");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::create_dir_all(remote_work.join("agents")).unwrap();
        fs::write(remote_work.join("agents/remote-agent.md"), "remote agent\n").unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Local repo with a committed skill, then an unstaged same-path edit.
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::create_dir_all(local.join("skills/my-skill")).unwrap();
        fs::write(local.join("skills/my-skill/SKILL.md"), "local skill\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        git(&local, &["remote", "add", "origin", remote_str.as_str()]);
        fs::write(local.join("skills/my-skill/SKILL.md"), "local edit\n").unwrap();

        let error = fetch_skillshare_remote(&local).unwrap_err();
        assert!(
            error.to_string().contains("uncommitted"),
            "expected refusal, got: {error}"
        );
        assert_eq!(
            fs::read_to_string(local.join("skills/my-skill/SKILL.md")).unwrap(),
            "local edit\n"
        );
        assert!(!local.join("agents/remote-agent.md").exists());

        // Untracked file at a remote path is protected the same way.
        git(&local, &["checkout", "--", "skills/my-skill/SKILL.md"]);
        fs::create_dir_all(local.join("agents")).unwrap();
        fs::write(local.join("agents/remote-agent.md"), "local agent\n").unwrap();

        let error = fetch_skillshare_remote(&local).unwrap_err();
        assert!(
            error.to_string().contains("uncommitted"),
            "expected refusal, got: {error}"
        );
        assert_eq!(
            fs::read_to_string(local.join("agents/remote-agent.md")).unwrap(),
            "local agent\n"
        );
        assert!(!local.join(".synapse/stack/stack.json").exists());

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn fetch_skillshare_remote_refuses_ignored_collisions() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-ignored");
        let _git_bin = EnvGuard::set_text("SYNAPSE_GIT_BIN", "git");
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };

        // Remote tracks config.yaml (force-added upstream) plus the stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        let local = temp.join("local");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::write(remote_work.join("config.yaml"), "remote: true\n").unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Local repo ignores config.yaml and holds a live local one.
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\n").unwrap();
        fs::write(local.join("config.yaml"), "local: true\n").unwrap();
        fs::create_dir_all(local.join("skills/my-skill")).unwrap();
        fs::write(local.join("skills/my-skill/SKILL.md"), "local skill\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        git(&local, &["remote", "add", "origin", remote_str.as_str()]);

        let error = fetch_skillshare_remote(&local).unwrap_err();
        assert!(
            error.to_string().contains("ignored locally"),
            "expected ignored-collision refusal, got: {error}"
        );
        assert_eq!(
            fs::read_to_string(local.join("config.yaml")).unwrap(),
            "local: true\n"
        );
        assert!(!local.join(".synapse/stack/stack.json").exists());

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_aligns_fresh_branch_with_remote() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-align");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote default branch carries the captured stack and a skill.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::create_dir_all(remote_work.join("skills/remote-skill")).unwrap();
        fs::write(
            remote_work.join("skills/remote-skill/SKILL.md"),
            "remote skill\n",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Fresh bootstrap state: config + repo whose only commit is the
        // "Initial skills" scaffold skillshare init creates.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        // Match the real scaffold: only .gitignore, single root commit.
        // Author is whatever the user's git config says — not skillshare.
        fs::write(local.join(".gitignore"), "config.yaml\n.DS_Store\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        // Production records the scaffold SHA in a ref right after init;
        // mirror that so provenance doesn't fall back to structural checks.
        record_bootstrap(&local);
        // init writes config.yaml after the scaffold commit — untracked.
        fs::write(local.join("config.yaml"), "git_root: root\n").unwrap();

        ensure_skillshare_repository(&remote_str, "root").unwrap();

        // Branch must sit on the remote tip so later capture/push fast-forwards.
        let ancestor = Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["merge-base", "--is-ancestor", "origin/main", "HEAD"])
            .status()
            .unwrap();
        assert!(
            ancestor.success(),
            "origin/main must be an ancestor of HEAD"
        );
        assert_eq!(
            git(&local, &["rev-list", "--count", "HEAD..origin/main"]),
            "0"
        );
        assert_eq!(
            git(&local, &["rev-parse", "--abbrev-ref", "@{u}"]),
            "origin/main"
        );
        assert!(local.join(".synapse/stack/stack.json").is_file());
        assert!(local.join("skills/remote-skill/SKILL.md").is_file());
        // Scaffold files stay staged as additions; nothing remote-side is
        // staged for deletion or modification.
        let staged = git(&local, &["status", "--porcelain"]);
        assert!(
            !staged
                .lines()
                .any(|line| { line.contains(".synapse/") || line.contains("remote-skill") }),
            "remote content must not be staged as a change, got:\n{staged}"
        );

        // A follow-up commit pushes cleanly — the capture round-trip.
        fs::write(local.join("skills/remote-skill/SKILL.md"), "edited\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "local edit"]);
        git(&local, &["push", "origin", "HEAD:main"]);
        git(
            &remote_work,
            &["remote", "add", "origin", remote_str.as_str()],
        );
        git(&remote_work, &["fetch", "origin", "-q"]);
        git(&remote_work, &["reset", "--hard", "origin/main"]);
        assert_eq!(
            fs::read_to_string(remote_work.join("skills/remote-skill/SKILL.md")).unwrap(),
            "edited\n"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_aligns_pre_ref_scaffold() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-pre-ref-align");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Pre-ref scaffold: `skillshare init` pins user.name/email in the
        // repo's local git config; HEAD is the single .gitignore commit;
        // no refs/synapse/bootstrap exists. The fallback must realign.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\n.DS_Store\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        git(&local, &["config", "user.name", "skillshare"]);
        git(&local, &["config", "user.email", "skillshare@local"]);
        fs::write(local.join("config.yaml"), "git_root: root\n").unwrap();

        ensure_skillshare_repository(&remote_str, "root").unwrap();

        let ancestor = Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["merge-base", "--is-ancestor", "origin/main", "HEAD"])
            .status()
            .unwrap();
        assert!(
            ancestor.success(),
            "pre-ref scaffold must realign onto origin/main"
        );
        assert_eq!(
            git(&local, &["rev-parse", "--abbrev-ref", "@{u}"]),
            "origin/main"
        );
        assert!(local.join(".synapse/stack/stack.json").is_file());

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_preserves_unrelated_local_history() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-preserve-ensure");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Existing repo: config present, two unrelated local commits, no
        // origin and no remote-tracking refs — must NOT be realigned.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\n").unwrap();
        fs::create_dir_all(local.join("skills/local-only")).unwrap();
        fs::write(local.join("skills/local-only/SKILL.md"), "local\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "local work one"]);
        fs::write(local.join("skills/local-only/NOTE.md"), "more\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "local work two"]);

        ensure_skillshare_repository(&remote_str, "root").unwrap();

        // Both local commits survive; remote stack materialized; upstream set.
        assert_eq!(
            git(&local, &["rev-list", "--count", "HEAD"]),
            "2",
            "unrelated local history must not be reset"
        );
        assert!(local.join(".synapse/stack/stack.json").is_file());
        assert_eq!(
            git(&local, &["rev-parse", "--abbrev-ref", "@{u}"]),
            "origin/main"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_preserves_single_local_commit() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-single-commit");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Existing repo: one legitimate local commit, no origin — must NOT
        // be mistaken for a skillshare scaffold even though it is single.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\n").unwrap();
        fs::create_dir_all(local.join("skills/mine")).unwrap();
        fs::write(local.join("skills/mine/SKILL.md"), "mine\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "my skill"]);
        // A bootstrap ref recorded by an earlier scaffold, now diverged by
        // the user's commit — provenance says "not scaffold" even though
        // the repo is a single root commit.
        git(&local, &["commit", "--allow-empty", "-qm", "marker"]);
        git(&local, &["update-ref", BOOTSTRAP_REF, "HEAD"]);
        git(&local, &["reset", "--hard", "HEAD~1"]);
        let local_head = git(&local, &["rev-parse", "HEAD"]);

        ensure_skillshare_repository(&remote_str, "root").unwrap();

        assert_eq!(
            git(&local, &["rev-parse", "HEAD"]),
            local_head,
            "single legitimate commit must not be reset onto the remote"
        );
        assert!(local.join(".synapse/stack/stack.json").is_file());

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_preserves_gitignore_only_commit() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-gitignore-only");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote tracks .gitignore with content that differs from local.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::write(remote_work.join(".gitignore"), "remote-only\n").unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // User repo: single root commit whose tree holds only .gitignore —
        // structurally identical to a scaffold. config.yaml must be ignored
        // (as production .gitignore does) or `git add -A` would commit it
        // and the fixture would no longer be .gitignore-only.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\nuser rules\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "my ignore rules"]);
        // Give the repo a bootstrap ref that diverges from HEAD so the
        // structural fallback can't mistake this commit for a scaffold.
        git(&local, &["commit", "--allow-empty", "-qm", "marker"]);
        git(&local, &["update-ref", BOOTSTRAP_REF, "HEAD"]);
        git(&local, &["reset", "--hard", "HEAD~1"]);
        let local_head = git(&local, &["rev-parse", "HEAD"]);

        // Ref mismatch → not a scaffold → no realignment. The committed
        // .gitignore survives in HEAD even though checkout overwrites the
        // worktree copy.
        ensure_skillshare_repository(&remote_str, "root").unwrap();
        assert_eq!(
            git(&local, &["rev-parse", "HEAD"]),
            local_head,
            "user .gitignore-only commit must not be reset onto the remote"
        );
        assert_eq!(
            git(&local, &["show", "HEAD:.gitignore"]),
            "config.yaml\nuser rules",
            "committed .gitignore content must survive"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_preserves_gitignore_only_without_bootstrap_ref() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-gitignore-no-ref");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // Established user history: two commits, HEAD tree holds real work
        // alongside .gitignore. No refs/synapse/bootstrap. The structural
        // fallback must not realign this.
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\nuser rules\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "my ignore rules"]);
        fs::write(local.join("notes.txt"), "user work\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "user work"]);
        let local_head = git(&local, &["rev-parse", "HEAD"]);

        ensure_skillshare_repository(&remote_str, "root").unwrap();
        assert_eq!(
            git(&local, &["rev-parse", "HEAD"]),
            local_head,
            "established history without bootstrap ref must not reset"
        );
        assert_eq!(
            git(&local, &["show", "HEAD:notes.txt"]),
            "user work",
            "user commit content must survive"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn ensure_skillshare_repository_realigns_after_failed_fetch_retry() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("skillshare-fetch-retry");
        let config = temp.join("xdg").join("skillshare");
        let local = config.clone();
        let _git_bin = EnvGuard::set("SYNAPSE_GIT_BIN", Path::new("git"));
        let _config_env = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &config.join("config.yaml"));
        let _author = EnvGuard::set_text("GIT_AUTHOR_NAME", "synapse-test");
        let _aemail = EnvGuard::set_text("GIT_AUTHOR_EMAIL", "test@localhost");
        let _cname = EnvGuard::set_text("GIT_COMMITTER_NAME", "synapse-test");
        let _cemail = EnvGuard::set_text("GIT_COMMITTER_EMAIL", "test@localhost");

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };

        // Remote carries the captured stack.
        let remote_work = temp.join("remote-work");
        let remote = temp.join("remote.git");
        fs::create_dir_all(remote_work.join(".synapse/stack")).unwrap();
        fs::write(
            remote_work.join(".synapse/stack/stack.json"),
            "{\"version\":1}",
        )
        .unwrap();
        fs::create_dir_all(remote_work.join("skills/remote-skill")).unwrap();
        fs::write(
            remote_work.join("skills/remote-skill/SKILL.md"),
            "remote skill\n",
        )
        .unwrap();
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .output()
            .unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&remote_work)
            .output()
            .unwrap();
        git(&remote_work, &["add", "-A"]);
        git(&remote_work, &["commit", "-qm", "stack export"]);
        let remote_str = remote.to_string_lossy().into_owned();
        git(&remote_work, &["push", remote_str.as_str(), "HEAD:main"]);

        // First attempt: origin added but fetch fails (remote unreachable).
        // Simulate by pointing origin at a nonexistent path.
        let bad_remote = temp
            .join("does-not-exist.git")
            .to_string_lossy()
            .into_owned();
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "git_root: root\n").unwrap();
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&local)
            .output()
            .unwrap();
        fs::write(local.join(".gitignore"), "config.yaml\n.DS_Store\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "Initial skills"]);
        // Mirror production: the bootstrap ref is recorded at init time,
        // before the first (failing) fetch.
        record_bootstrap(&local);
        fs::write(local.join("config.yaml"), "git_root: root\n").unwrap();

        // ensure adds origin then fetch fails — origin stays configured.
        git(&local, &["remote", "add", "origin", bad_remote.as_str()]);
        assert!(
            ensure_skillshare_repository(&bad_remote, "root").is_err()
                || !local.join(".synapse/stack/stack.json").exists()
        );

        // Retry with the real remote: origin already matches? No — remote
        // differs, so ensure errors AlreadyExists. Fix origin URL first.
        git(
            &local,
            &["remote", "set-url", "origin", remote_str.as_str()],
        );
        // remote now matches requested; stack.json still missing → fetch+align.
        ensure_skillshare_repository(&remote_str, "root").unwrap();

        // HEAD must be the remote tip so a follow-up commit pushes cleanly.
        let ancestor = Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["merge-base", "--is-ancestor", "origin/main", "HEAD"])
            .status()
            .unwrap();
        assert!(
            ancestor.success(),
            "origin/main must be ancestor after retry"
        );
        assert_eq!(
            git(&local, &["rev-parse", "--abbrev-ref", "@{u}"]),
            "origin/main"
        );
        assert!(local.join(".synapse/stack/stack.json").is_file());

        // Capture round-trip: edit, commit, push fast-forwards.
        fs::write(local.join("skills/remote-skill/SKILL.md"), "edited\n").unwrap();
        git(&local, &["add", "-A"]);
        git(&local, &["commit", "-qm", "local edit"]);
        git(&local, &["push", "origin", "HEAD:main"]);
        git(
            &remote_work,
            &["remote", "add", "origin", remote_str.as_str()],
        );
        git(&remote_work, &["fetch", "origin", "-q"]);
        git(&remote_work, &["reset", "--hard", "origin/main"]);
        assert_eq!(
            fs::read_to_string(remote_work.join("skills/remote-skill/SKILL.md")).unwrap(),
            "edited\n"
        );

        fs::remove_dir_all(temp).ok();
    }
}
