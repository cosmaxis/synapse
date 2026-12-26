use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{omp, secrets};

const STACK_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "stack.json";
const DEFAULT_PROFILE: &str = omp::DEFAULT_PROFILE;

static SIBLING_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default)]
pub struct StackCaptureOptions<'a> {
    pub output: Option<&'a Path>,
    pub with_secrets: bool,
    pub passphrase_stdin: bool,
    pub preview: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct StackRestoreOptions<'a> {
    pub input: Option<&'a Path>,
    pub remote: Option<&'a str>,
    pub git_root: &'a str,
    pub trust: bool,
    pub force: bool,
    pub with_secrets: bool,
    pub passphrase_stdin: bool,
    pub preview: bool,
    pub json: bool,
}

impl Default for StackRestoreOptions<'_> {
    fn default() -> Self {
        Self {
            input: None,
            remote: None,
            git_root: "root",
            trust: false,
            force: false,
            with_secrets: false,
            passphrase_stdin: false,
            preview: false,
            json: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ProfilePreview {
    name: String,
    plugins: Vec<String>,
    mcp_servers: Vec<String>,
    has_settings: bool,
    has_plugin_settings: bool,
    required_env: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct StackCapturePreview {
    mode: &'static str,
    output: Option<PathBuf>,
    with_secrets: bool,
    active_profile: Option<String>,
    profiles: Vec<ProfilePreview>,
    skillshare: Option<SkillshareSource>,
    secret_var_names: Vec<String>,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct StackRestorePreview {
    mode: &'static str,
    input: Option<PathBuf>,
    remote_bootstrap: Option<SkillshareSource>,
    with_secrets: bool,
    secrets_snapshot_present: bool,
    active_profile: Option<String>,
    profiles: Vec<ProfilePreview>,
    skillshare: Option<SkillshareSource>,
    missing_env: Vec<String>,
    warnings: Vec<String>,
    preflight_issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StackManifest {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_profile: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plugin_settings: Option<Value>,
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

pub fn capture_with_options(options: &StackCaptureOptions<'_>) -> io::Result<()> {
    if options.preview {
        let preview = plan_capture_preview(options)?;
        if options.json {
            let encoded = serde_json::to_string_pretty(&preview)
                .map_err(|error| invalid_data(error.to_string()))?;
            println!("{encoded}");
        } else {
            let plugin_count: usize = preview.profiles.iter().map(|p| p.plugins.len()).sum();
            let target = preview
                .output
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unconfigured>".to_string());
            println!(
                "Preview: would capture {} OMP profile(s), {plugin_count} plugin(s) to {target} (no files written)",
                preview.profiles.len()
            );
            if let Some(active) = &preview.active_profile {
                println!("Active profile: {active}");
            }
            if options.with_secrets {
                println!(
                    "Would encrypt {} environment variable(s) into {}",
                    preview.secret_var_names.len(),
                    secrets::STACK_SECRETS_FILE
                );
            }
            for warning in &preview.warnings {
                eprintln!("warning: {warning}");
            }
        }
        return Ok(());
    }

    let passphrase = if options.with_secrets {
        Some(secrets::prompt_new_passphrase(options.passphrase_stdin)?)
    } else {
        None
    };
    capture_inner(options.output, passphrase.as_ref())
}

fn plan_capture_preview(options: &StackCaptureOptions<'_>) -> io::Result<StackCapturePreview> {
    let output = match options.output {
        Some(path) => Some(path.to_path_buf()),
        None => default_stack_dir().ok(),
    };
    let scratch = tempfile::Builder::new()
        .prefix("synapse-stack-preview-")
        .tempdir()?;
    let mut warnings = Vec::new();
    let (manifest, _) = build_capture_in_staging(scratch.path(), false, &mut warnings)?;
    warnings.extend(validate_manifest(&manifest)?);

    let mut secret_vars = BTreeSet::new();
    let profiles: Vec<ProfilePreview> = manifest
        .omp_profiles
        .iter()
        .map(|profile| {
            for var in &profile.required_env {
                secret_vars.insert(var.clone());
            }
            profile_preview(profile)
        })
        .collect();

    Ok(StackCapturePreview {
        mode: "preview",
        output,
        with_secrets: options.with_secrets,
        active_profile: manifest.active_profile,
        profiles,
        skillshare: manifest.skillshare,
        secret_var_names: secret_vars.into_iter().collect(),
        warnings,
    })
}

fn profile_preview(profile: &OmpProfile) -> ProfilePreview {
    let mut mcp_servers: Vec<String> = profile
        .mcp
        .as_ref()
        .and_then(|mcp| mcp.get("mcpServers"))
        .and_then(Value::as_object)
        .map(|servers| servers.keys().cloned().collect())
        .unwrap_or_default();
    mcp_servers.sort();
    ProfilePreview {
        name: profile.name.clone(),
        plugins: profile.plugins.iter().map(|p| p.name.clone()).collect(),
        mcp_servers,
        has_settings: profile.settings.is_some(),
        has_plugin_settings: profile.plugin_settings.is_some(),
        required_env: profile.required_env.clone(),
    }
}

fn capture_inner(
    output: Option<&Path>,
    passphrase: Option<&age::secrecy::SecretString>,
) -> io::Result<()> {
    let output = match output {
        Some(output) => output.to_path_buf(),
        None => default_stack_dir()?,
    };
    let (manifest, secret_count, warnings) = capture_into_inner_with_warnings(&output, passphrase)?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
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

#[cfg(test)]
pub fn restore(
    input: Option<&Path>,
    remote: Option<&str>,
    git_root: &str,
    trust: bool,
    force: bool,
) -> io::Result<()> {
    restore_with_options(&StackRestoreOptions {
        input,
        remote,
        git_root,
        trust,
        force,
        with_secrets: false,
        passphrase_stdin: false,
        preview: false,
        json: false,
    })
}

pub fn restore_with_options(options: &StackRestoreOptions<'_>) -> io::Result<()> {
    if options.preview {
        let preview = plan_restore_preview(options)?;
        if options.json {
            let encoded = serde_json::to_string_pretty(&preview)
                .map_err(|error| invalid_data(error.to_string()))?;
            println!("{encoded}");
        } else if let Some(bootstrap) = &preview.remote_bootstrap {
            println!(
                "Preview: would bootstrap Skillshare remote {} (git_root={}) for review (no files written)",
                bootstrap.remote, bootstrap.git_root
            );
        } else {
            let plugin_count: usize = preview.profiles.iter().map(|p| p.plugins.len()).sum();
            let src = preview
                .input
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<unknown>".to_string());
            println!(
                "Preview: would restore {} OMP profile(s), {plugin_count} plugin(s) from {src} (no files written)",
                preview.profiles.len()
            );
            if let Some(active) = &preview.active_profile {
                println!("Active profile: {active}");
            }
            if options.with_secrets {
                println!(
                    "Encrypted secrets snapshot: {}",
                    if preview.secrets_snapshot_present {
                        "present (would decrypt into local secrets.env)"
                    } else {
                        "missing"
                    }
                );
            }
            for warning in &preview.warnings {
                eprintln!("warning: {warning}");
            }
            for issue in &preview.preflight_issues {
                eprintln!("preflight issue: {issue}");
            }
        }
        return Ok(());
    }

    if let Some(remote) = options.remote {
        let already_initialized = skillshare_repository()?.is_some();
        ensure_skillshare_repository(remote, options.git_root)?;
        if !already_initialized {
            let stack = default_stack_dir()?;
            println!("Cloned Skillshare stack source.");
            println!(
                "Review {} and local-plugins/ before restoring.",
                stack.display()
            );
            println!(
                "Then run: synapse stack restore --trust{}",
                if options.with_secrets {
                    " --with-secrets"
                } else {
                    ""
                }
            );
            return Ok(());
        }
    }
    if !options.trust {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "stack restore installs executable plugins and MCP commands; review the capture and pass --trust",
        ));
    }
    let input = match options.input {
        Some(input) => input.to_path_buf(),
        None => default_stack_dir()?,
    };
    let manifest = read_manifest(&input)?;
    let mut warnings = validate_manifest(&manifest)?;
    // Run ALL preflight checks (Skillshare, OMP/Bun/Git binaries, snapshot
    // integrity, MCP conflict detection, and secret snapshot presence) BEFORE
    // prompting, acquiring locks, or mutating secrets.env / shell rc files.
    let preflight = preflight_restore(&input, &manifest, options.force)?;
    warnings.extend(preflight.warnings.clone());

    let secret_values = if options.with_secrets {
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
            secrets::prompt_passphrase(options.passphrase_stdin)?,
        )?)
    } else {
        None
    };

    for warning in &warnings {
        eprintln!("warning: {warning}");
    }

    let config_dir = crate::state::try_config_dir().map_err(io::Error::other)?;
    let _lock = crate::state::acquire(&config_dir)
        .map_err(|error| io::Error::other(format!("cannot acquire Synapse state lock: {error}")))?;

    // Secrets and shell config land BEFORE the stack is rewritten (and only
    // after all preflight checks have succeeded): if either fails, the stack
    // has not been mutated yet.
    if let Some(values) = &secret_values {
        let local = install_secret_environment(values)?;
        println!(
            "Restored {} encrypted environment value(s) to {}; restart your shell to load them.",
            values.len(),
            local.display()
        );
    }
    restore_from_preflighted(&input, &manifest, options.force, &preflight)?;
    if secret_values.is_none() && input.join(secrets::STACK_SECRETS_FILE).is_file() {
        println!("Encrypted secrets are available; rerun with --with-secrets to restore them.");
    }
    println!("Restored AI stack from {}", input.display());
    Ok(())
}

fn plan_restore_preview(options: &StackRestoreOptions<'_>) -> io::Result<StackRestorePreview> {
    if let Some(remote) = options.remote {
        validate_remote(remote)?;
        if !matches!(options.git_root, "root" | "skills" | "agents" | "extras") {
            return Err(invalid_input("invalid Skillshare git_root"));
        }
        if options.input.is_none() && skillshare_repository()?.is_none() {
            return Ok(StackRestorePreview {
                mode: "preview",
                input: None,
                remote_bootstrap: Some(SkillshareSource {
                    remote: remote.to_string(),
                    git_root: options.git_root.to_string(),
                }),
                with_secrets: options.with_secrets,
                secrets_snapshot_present: false,
                active_profile: None,
                profiles: Vec::new(),
                skillshare: None,
                missing_env: Vec::new(),
                warnings: Vec::new(),
                preflight_issues: Vec::new(),
            });
        }
    }

    let input = match options.input {
        Some(input) => input.to_path_buf(),
        None => default_stack_dir()?,
    };
    let manifest = read_manifest(&input)?;
    let mut warnings = validate_manifest(&manifest)?;
    let mut preflight_issues = Vec::new();
    match preflight_restore(&input, &manifest, options.force) {
        Ok(preflight) => warnings.extend(preflight.warnings),
        Err(error) => preflight_issues.push(error.to_string()),
    }
    let secrets_snapshot_present = input.join(secrets::STACK_SECRETS_FILE).is_file();
    if options.with_secrets && !secrets_snapshot_present {
        preflight_issues.push(format!(
            "encrypted secret snapshot is missing at {}",
            input.join(secrets::STACK_SECRETS_FILE).display()
        ));
    }

    let mut missing_env = BTreeSet::new();
    for profile in &manifest.omp_profiles {
        for name in &profile.required_env {
            if env::var_os(name).is_none_or(|value| value.is_empty()) {
                missing_env.insert(name.clone());
            }
        }
    }

    Ok(StackRestorePreview {
        mode: "preview",
        input: Some(input),
        remote_bootstrap: None,
        with_secrets: options.with_secrets,
        secrets_snapshot_present,
        active_profile: manifest.active_profile,
        profiles: manifest.omp_profiles.iter().map(profile_preview).collect(),
        skillshare: manifest.skillshare,
        missing_env: missing_env.into_iter().collect(),
        warnings,
        preflight_issues,
    })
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
    let warnings = validate_manifest(&manifest)?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }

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
    if let Some(active) = &manifest.active_profile {
        println!("Active profile: {active}");
    }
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

#[cfg(test)]
fn capture_into_inner(
    output: &Path,
    passphrase: Option<&age::secrecy::SecretString>,
) -> io::Result<(StackManifest, usize)> {
    capture_into_inner_with_warnings(output, passphrase)
        .map(|(manifest, count, _)| (manifest, count))
}

fn capture_into_inner_with_warnings(
    output: &Path,
    passphrase: Option<&age::secrecy::SecretString>,
) -> io::Result<(StackManifest, usize, Vec<String>)> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid_input("stack output must have a file name"))?;
    fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(&format!(".{name}.tmp-"))
        .tempdir_in(parent)?;

    let mut warnings = Vec::new();
    let (manifest, secret_values) =
        build_capture_in_staging(staging.path(), passphrase.is_some(), &mut warnings)?;
    write_json(&staging.path().join(MANIFEST_FILE), &manifest)?;
    if let Some(passphrase) = passphrase {
        secrets::write_snapshot(
            &staging.path().join(secrets::STACK_SECRETS_FILE),
            &secret_values,
            passphrase,
        )?;
    } else {
        preserve_secret_snapshot(output, staging.path())?;
    }

    if output.exists() {
        if !output.is_dir() {
            return Err(invalid_input(format!(
                "stack output {} is not a directory",
                output.display()
            )));
        }
        let previous = unique_sibling_path(parent, &format!(".{name}.previous"));
        fs::rename(output, &previous)?;
        let staging_path = staging.keep();
        if let Err(error) = fs::rename(&staging_path, output) {
            let _ = fs::rename(&previous, output);
            let _ = fs::remove_dir_all(&staging_path);
            return Err(error);
        }
        fs::remove_dir_all(previous)?;
    } else {
        let staging_path = staging.keep();
        if let Err(error) = fs::rename(&staging_path, output) {
            let _ = fs::remove_dir_all(&staging_path);
            return Err(error);
        }
    }
    Ok((manifest, secret_values.len(), warnings))
}

fn build_capture_in_staging(
    staging: &Path,
    collect_secrets: bool,
    warnings: &mut Vec<String>,
) -> io::Result<(StackManifest, BTreeMap<String, String>)> {
    let home = crate::state::home_dir().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "cannot resolve OMP data directory")
    })?;
    let omp_root = omp::resolve_omp_root(&home);
    let agent_override = omp::coding_agent_dir_override(&home);
    let active_profile = omp::detect_active_profile(&omp_root);
    let discovered = omp::discover_profiles(&omp_root).map_err(io::Error::other)?;

    let mut omp_profiles = Vec::new();
    let mut secret_values = BTreeMap::new();
    for entry in discovered {
        let agent_dir = profile_agent_dir(&entry.path, entry.is_default, agent_override.as_deref());
        let profile = if collect_secrets {
            capture_profile(
                &entry.name,
                &entry.path,
                &agent_dir,
                staging,
                Some(&mut secret_values),
                warnings,
            )?
        } else {
            capture_profile(
                &entry.name,
                &entry.path,
                &agent_dir,
                staging,
                None,
                warnings,
            )?
        };
        if !profile.plugins.is_empty()
            || profile.mcp.is_some()
            || profile.settings.is_some()
            || profile.plugin_settings.is_some()
        {
            omp_profiles.push(profile);
        }
    }
    let manifest = StackManifest {
        version: STACK_VERSION,
        active_profile,
        omp_profiles,
        skillshare: capture_skillshare()?,
    };
    Ok((manifest, secret_values))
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
    agent_dir: &Path,
    staging: &Path,
    secret_values: Option<&mut BTreeMap<String, String>>,
    warnings: &mut Vec<String>,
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
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let plugin_path_map = disambiguated_path_components(&name_refs);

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
        let plugin_dir_name = plugin_path_map
            .get(&plugin_name)
            .map(String::as_str)
            .unwrap_or(&plugin_name);
        let source = capture_plugin_source_with_component(
            name,
            &plugin_name,
            plugin_dir_name,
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

    let mcp_path = agent_dir.join("mcp.json");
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

    let settings = capture_profile_settings(name, root, agent_dir, warnings)?;

    Ok(OmpProfile {
        name: name.to_string(),
        plugins,
        mcp,
        required_env,
        settings,
        plugin_settings: None,
    })
}

const PROFILE_SETTINGS_FILES: &[&str] = &[
    "agent/config.yml",
    "agent/config.yaml",
    "config.yml",
    "config.yaml",
    "agent/settings.json",
    "settings.json",
];

fn profile_settings_file_path(root: &Path, agent_dir: &Path, rel: &str) -> Option<PathBuf> {
    match rel {
        "agent/config.yml" => Some(agent_dir.join("config.yml")),
        "agent/config.yaml" => Some(agent_dir.join("config.yaml")),
        "config.yml" => Some(root.join("config.yml")),
        "config.yaml" => Some(root.join("config.yaml")),
        "agent/settings.json" => Some(agent_dir.join("settings.json")),
        "settings.json" => Some(root.join("settings.json")),
        _ => None,
    }
}

fn capture_profile_settings(
    profile_name: &str,
    root: &Path,
    agent_dir: &Path,
    warnings: &mut Vec<String>,
) -> io::Result<Option<Value>> {
    let home = crate::state::home_dir();
    let mut captured = Map::new();
    for rel in PROFILE_SETTINGS_FILES {
        let Some(path) = profile_settings_file_path(root, agent_dir, rel) else {
            continue;
        };
        let parsed = if rel.ends_with(".json") {
            read_json_optional(&path)?
        } else {
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|error| {
                        invalid_data(format!(
                            "invalid YAML in profile {profile_name:?} {rel}: {error}"
                        ))
                    })?;
                    if yaml.is_null() {
                        None
                    } else {
                        Some(serde_json::to_value(yaml).map_err(|error| {
                            invalid_data(format!(
                                "cannot convert profile {profile_name:?} {rel} to JSON: {error}"
                            ))
                        })?)
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            }
        };
        let Some(value) = parsed else {
            continue;
        };
        let mut sanitized = match sanitize_non_secret_json(
            &format!("profile {profile_name:?} {rel}"),
            &value,
            warnings,
        ) {
            Some(clean) => clean,
            None => continue,
        };
        if let Some(home) = home
            .as_deref()
            .filter(|p| p.is_absolute() && *p != Path::new("/"))
        {
            omp::rebase_json_value(&mut sanitized, home, Path::new("${HOME}"));
        }
        if !sanitized.as_object().is_some_and(Map::is_empty) {
            captured.insert((*rel).to_string(), sanitized);
        }
    }
    Ok((!captured.is_empty()).then_some(Value::Object(captured)))
}

fn is_secret_setting_key(name: &str) -> bool {
    if sensitive_key(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    let normalized: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "privatekey",
        "credential",
        "authorization",
        "cookie",
        "accesskey",
        "authkey",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn is_safe_placeholder_only(value: &str) -> bool {
    !value.starts_with('!')
        && secret_indirection_references(value, false)
            .ok()
            .flatten()
            .is_some()
}

fn sanitize_non_secret_json(
    context: &str,
    value: &Value,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, child) in map {
                if is_secret_setting_key(key) {
                    if let Some(text) = child.as_str() {
                        if is_safe_placeholder_only(text) {
                            out.insert(key.clone(), Value::String(text.to_string()));
                            continue;
                        }
                    }
                    warnings.push(format!(
                        "omitted secret-like key {key:?} from {context} to keep stack.json secret-free"
                    ));
                    continue;
                }
                if let Some(clean_child) =
                    sanitize_non_secret_json(&format!("{context}.{key}"), child, warnings)
                {
                    if clean_child.as_object().is_some_and(Map::is_empty) {
                        continue;
                    }
                    out.insert(key.clone(), clean_child);
                }
            }
            (!out.is_empty()).then_some(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if let Some(clean_item) =
                    sanitize_non_secret_json(&format!("{context}[{idx}]"), item, warnings)
                {
                    out.push(clean_item);
                }
            }
            Some(Value::Array(out))
        }
        Value::String(text) => {
            if (looks_like_secret_literal(text) || url_has_literal_secret(text))
                && !is_safe_placeholder_only(text)
            {
                warnings.push(format!(
                    "omitted secret-like value from {context} to keep stack.json secret-free"
                ));
                None
            } else {
                Some(Value::String(text.clone()))
            }
        }
        other => Some(other.clone()),
    }
}

fn validate_non_secret_json(context: &str, value: &Value) -> io::Result<()> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if is_secret_setting_key(key) {
                    let ok = child.as_str().is_some_and(is_safe_placeholder_only);
                    if !ok {
                        return Err(invalid_data(format!(
                            "{context} contains secret-like key {key:?} with a non-placeholder value"
                        )));
                    }
                } else {
                    validate_non_secret_json(&format!("{context}.{key}"), child)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_non_secret_json(&format!("{context}[{idx}]"), item)?;
            }
            Ok(())
        }
        Value::String(text) => {
            if (looks_like_secret_literal(text) || url_has_literal_secret(text))
                && !is_safe_placeholder_only(text)
            {
                return Err(invalid_data(format!(
                    "{context} contains a secret-like literal"
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
fn capture_plugin_source(
    profile: &str,
    name: &str,
    dependency: Option<&str>,
    installed_version: Option<&str>,
    plugins_dir: &Path,
    staging: &Path,
) -> io::Result<PluginSource> {
    capture_plugin_source_with_component(
        profile,
        name,
        &path_component(name),
        dependency,
        installed_version,
        plugins_dir,
        staging,
    )
}

fn capture_plugin_source_with_component(
    profile: &str,
    name: &str,
    plugin_dir_component: &str,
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
        .join(plugin_dir_component);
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
    let git = omp::resolve_managed_bin("git")?;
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
pub(crate) fn skillshare_config_location() -> io::Result<Option<(PathBuf, String)>> {
    let home = crate::state::home_dir()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot resolve home directory"))?;
    let Some(cfg) = omp::load_skillshare_config(&home).map_err(invalid_data)? else {
        return Ok(None);
    };
    let Some(repo) = cfg.git_root else {
        return Ok(None);
    };
    let text = fs::read_to_string(&cfg.config_file)?;
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(&text).map_err(|error| invalid_data(error.to_string()))?;
    let git_root = match yaml.get("git_root").filter(|value| !value.is_null()) {
        None => "skills".to_string(),
        Some(value) => value
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| invalid_data("Skillshare git_root must be a string"))?,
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

fn read_manifest(input: &Path) -> io::Result<StackManifest> {
    let path = input.join(MANIFEST_FILE);
    let metadata = fs::metadata(&path)?;
    if metadata.len() > 1024 * 1024 {
        return Err(invalid_data("stack manifest exceeds 1 MiB"));
    }
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|error| invalid_data(error.to_string()))
}

fn validate_manifest(manifest: &StackManifest) -> io::Result<Vec<String>> {
    if manifest.version != STACK_VERSION {
        return Err(invalid_data(format!(
            "unsupported stack version {}; expected {STACK_VERSION}",
            manifest.version
        )));
    }
    if let Some(active) = &manifest.active_profile {
        if !valid_profile_name(active) {
            return Err(invalid_data(format!(
                "invalid active OMP profile {active:?}"
            )));
        }
    }
    let mut warnings = Vec::new();
    // Detect duplicate MCP across profiles (common copy-paste issue in stack.json).
    {
        let mut seen_mcp: BTreeMap<String, String> = BTreeMap::new();
        for profile in &manifest.omp_profiles {
            if let Some(mcp) = &profile.mcp {
                let key = serde_json::to_string(mcp).unwrap_or_default();
                if let Some(prev) = seen_mcp.get(&key) {
                    warnings.push(format!(
                        "profile {:?} has identical MCP configuration to profile {:?}",
                        profile.name, prev
                    ));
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
            // Do NOT rewrite paths against this machine's $HOME when validating
            // a manifest captured on another machine — only validate structure,
            // secret-freeness, and required_env consistency.
            let (portable, required_env) = portable_mcp_core(mcp, None, false)?;
            if &portable != mcp || required_env != profile.required_env {
                return Err(invalid_data(format!(
                    "profile {:?} MCP config is not portable or required_env is stale",
                    profile.name
                )));
            }
        } else if !profile.required_env.is_empty() {
            return Err(invalid_data(format!(
                "profile {:?} has required_env without MCP config",
                profile.name
            )));
        }
        if let Some(settings) = &profile.settings {
            let map = settings.as_object().ok_or_else(|| {
                invalid_data(format!(
                    "profile {:?} settings must be a JSON object",
                    profile.name
                ))
            })?;
            for (rel, content) in map {
                if !PROFILE_SETTINGS_FILES.contains(&rel.as_str()) {
                    return Err(invalid_data(format!(
                        "profile {:?} settings contains unsupported file {rel:?}",
                        profile.name
                    )));
                }
                validate_non_secret_json(
                    &format!("profile {:?} settings.{rel}", profile.name),
                    content,
                )?;
            }
        }
        if let Some(plugin_settings) = &profile.plugin_settings {
            let map = plugin_settings.as_object().ok_or_else(|| {
                invalid_data(format!(
                    "profile {:?} plugin_settings must be a JSON object",
                    profile.name
                ))
            })?;
            for (plugin_name, content) in map {
                validate_plugin_name(plugin_name)?;
                validate_non_secret_json(
                    &format!("profile {:?} plugin_settings.{plugin_name}", profile.name),
                    content,
                )?;
            }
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
    Ok(warnings)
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

struct RestorePreflight {
    omp_bin: Option<PathBuf>,
    bun_bin: Option<PathBuf>,
    skillshare_bin: Option<PathBuf>,
    warnings: Vec<String>,
}

fn preflight_restore(
    input: &Path,
    manifest: &StackManifest,
    force: bool,
) -> io::Result<RestorePreflight> {
    validate_skillshare_preflight(manifest)?;

    let home = crate::state::home_dir().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "cannot resolve OMP data directory")
    })?;
    let omp_root = omp::resolve_omp_root(&home);
    let agent_override = omp::coding_agent_dir_override(&home);

    let needs_omp = manifest
        .omp_profiles
        .iter()
        .any(|profile| !profile.plugins.is_empty());
    let omp_bin = if needs_omp {
        let resolved = omp::resolve_managed_bin("omp").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "OMP binary not found — run `synapse install` to install OMP before `stack restore`",
            )
        })?;
        Some(resolved)
    } else {
        None
    };

    let mut needs_bun = false;
    let canonical_input = fs::canonicalize(input).ok();
    for profile in &manifest.omp_profiles {
        for plugin in &profile.plugins {
            if let PluginSource::Snapshot { path } = &plugin.source {
                let source = fs::canonicalize(input.join(path)).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("plugin snapshot {path:?} is missing or unreadable: {error}"),
                    )
                })?;
                if let Some(root) = &canonical_input {
                    if !source.starts_with(root) {
                        return Err(invalid_data(format!(
                            "plugin snapshot {path:?} escapes the stack directory"
                        )));
                    }
                }
                if snapshot_has_dependencies(&source)? {
                    needs_bun = true;
                }
            }
        }
    }

    let bun_bin = if needs_bun {
        let resolved = omp::resolve_managed_bin("bun").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Bun binary not found — install Bun before restoring local plugins with dependencies",
            )
        })?;
        Some(resolved)
    } else {
        None
    };

    let skillshare_bin = if manifest.skillshare.is_some() {
        let ss = omp::resolve_managed_bin("skillshare").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Skillshare binary not found — run `synapse install` to install Skillshare before `stack restore`",
            )
        })?;
        if omp::resolve_managed_bin("git").is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Git binary not found — install Git before restoring a Skillshare stack",
            ));
        }
        Some(ss)
    } else {
        None
    };

    let mut warnings = Vec::new();
    for profile in &manifest.omp_profiles {
        if let Some(mcp) = &profile.mcp {
            let root = profile_root(&omp_root, &profile.name);
            let is_default = profile.name == DEFAULT_PROFILE;
            let agent_dir = profile_agent_dir(&root, is_default, agent_override.as_deref());
            let mcp_path = agent_dir.join("mcp.json");
            let existing = read_json_optional(&mcp_path)?;
            merge_mcp(existing.as_ref(), mcp, force)?;

            for dep in omp::inspect_mcp_dependencies(&profile.name, mcp) {
                if dep.name.contains("${HOME}") || dep.name == "docker" {
                    continue;
                }
                if !dep.available {
                    warnings.push(format!(
                        "MCP server {:?} command {:?} not found on PATH — install it before using profile {:?}",
                        dep.source, dep.name, profile.name
                    ));
                }
            }
        }
    }

    Ok(RestorePreflight {
        omp_bin,
        bun_bin,
        skillshare_bin,
        warnings,
    })
}

#[cfg(test)]
fn restore_from(input: &Path, manifest: &StackManifest, force: bool) -> io::Result<()> {
    let preflight = preflight_restore(input, manifest, force)?;
    restore_from_preflighted(input, manifest, force, &preflight)
}

fn restore_from_preflighted(
    input: &Path,
    manifest: &StackManifest,
    force: bool,
    preflight: &RestorePreflight,
) -> io::Result<()> {
    let home = crate::state::home_dir().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "cannot resolve OMP data directory")
    })?;
    let omp_root = omp::resolve_omp_root(&home);
    let agent_override = omp::coding_agent_dir_override(&home);

    for profile in &manifest.omp_profiles {
        let root = profile_root(&omp_root, &profile.name);
        let is_default = profile.name == DEFAULT_PROFILE;
        let agent_dir = profile_agent_dir(&root, is_default, agent_override.as_deref());
        let plugins_dir = root.join("plugins");

        if !profile.plugins.is_empty() || profile.plugin_settings.is_some() {
            fs::create_dir_all(&plugins_dir)?;
        }
        let plugin_names: Vec<&str> = profile.plugins.iter().map(|p| p.name.as_str()).collect();
        let plugin_path_map = disambiguated_path_components(&plugin_names);

        for plugin in &profile.plugins {
            if !plugin_is_current(&plugins_dir, plugin)? {
                let omp_bin = preflight.omp_bin.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "OMP binary not found")
                })?;
                let dir_component = plugin_path_map
                    .get(&plugin.name)
                    .map(String::as_str)
                    .unwrap_or(&plugin.name);
                restore_plugin_with_bins(
                    input,
                    &profile.name,
                    plugin,
                    dir_component,
                    omp_bin,
                    preflight.bun_bin.as_deref(),
                )?;
            }
            apply_plugin_state(&plugins_dir, plugin)?;
        }
        if let Some(plugin_settings) = &profile.plugin_settings {
            apply_plugin_settings(&plugins_dir, plugin_settings)?;
        }
        if let Some(settings) = &profile.settings {
            restore_profile_settings(&root, &agent_dir, &home, settings)?;
        }
        if let Some(mcp) = &profile.mcp {
            restore_mcp(&agent_dir.join("mcp.json"), mcp, force)?;
        }
    }
    if let Some(active) = &manifest.active_profile {
        write_text_atomic(&omp_root.join("active-profile"), &format!("{active}\n"))?;
    }
    if let Some(skillshare) = &manifest.skillshare {
        let skillshare_bin = preflight
            .skillshare_bin
            .clone()
            .or_else(|| omp::resolve_managed_bin("skillshare"))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "Skillshare binary not found")
            })?;
        restore_skillshare(skillshare, &skillshare_bin)?;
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

#[cfg(test)]
fn restore_plugin(input: &Path, profile: &str, plugin: &PortablePlugin) -> io::Result<()> {
    let omp_bin = omp::resolve_managed_bin("omp")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "OMP binary not found"))?;
    let bun_bin = omp::resolve_managed_bin("bun");
    restore_plugin_with_bins(
        input,
        profile,
        plugin,
        &path_component(&plugin.name),
        &omp_bin,
        bun_bin.as_deref(),
    )
}

fn restore_plugin_with_bins(
    input: &Path,
    profile: &str,
    plugin: &PortablePlugin,
    plugin_dir_component: &str,
    omp_bin: &Path,
    bun_bin: Option<&Path>,
) -> io::Result<()> {
    let mut command = omp_command(omp_bin, profile);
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
            let destination = crate::state::try_config_dir()
                .map_err(io::Error::other)?
                .join("restored-plugins")
                .join(path_component(profile))
                .join(plugin_dir_component);
            replace_tree(&source, &destination)?;
            install_local_dependencies(&destination, profile, bun_bin)?;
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

fn install_local_dependencies(
    path: &Path,
    profile: &str,
    bun_bin: Option<&Path>,
) -> io::Result<()> {
    if !snapshot_has_dependencies(path)? {
        return Ok(());
    }
    let bun = bun_bin
        .map(PathBuf::from)
        .or_else(|| omp::resolve_managed_bin("bun"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Bun binary not found"))?;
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

fn apply_plugin_settings(plugins_dir: &Path, plugin_settings: &Value) -> io::Result<()> {
    let Some(incoming) = plugin_settings.as_object() else {
        return Ok(());
    };
    let path = plugins_dir.join("omp-plugins.lock.json");
    let mut lock = read_json_optional(&path)?.unwrap_or_else(|| {
        serde_json::json!({
            "plugins": {},
            "settings": {}
        })
    });
    let home = crate::state::home_dir();
    let settings = lock
        .as_object_mut()
        .ok_or_else(|| invalid_data("OMP plugin lock must be an object"))?
        .entry("settings")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| invalid_data("OMP plugin lock settings must be an object"))?;
    for (plugin_name, val) in incoming {
        let mut restored = val.clone();
        if let Some(home) = home.as_deref().filter(|p| p.is_absolute()) {
            omp::rebase_json_value(&mut restored, Path::new("${HOME}"), home);
        }
        match (
            settings.get_mut(plugin_name).and_then(Value::as_object_mut),
            restored.as_object(),
        ) {
            (Some(existing_obj), Some(new_obj)) => {
                for (k, v) in new_obj {
                    existing_obj.insert(k.clone(), v.clone());
                }
            }
            _ => {
                settings.insert(plugin_name.clone(), restored);
            }
        }
    }
    write_json_value(&path, &lock)
}

fn merge_json_values(existing: &mut Value, incoming: Value) {
    match (existing, incoming) {
        (Value::Object(existing_map), Value::Object(incoming_map)) => {
            for (k, v) in incoming_map {
                match existing_map.get_mut(&k) {
                    Some(slot) if slot.is_object() && v.is_object() => {
                        merge_json_values(slot, v);
                    }
                    _ => {
                        existing_map.insert(k, v);
                    }
                }
            }
        }
        (slot, incoming) => {
            *slot = incoming;
        }
    }
}

fn read_yaml_optional(path: &Path) -> io::Result<Option<Value>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let parsed: Value =
                serde_yaml::from_str(&text).map_err(|error| invalid_data(error.to_string()))?;
            Ok(Some(parsed))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn restore_profile_settings(
    root: &Path,
    agent_dir: &Path,
    home: &Path,
    settings: &Value,
) -> io::Result<()> {
    let Some(files) = settings.as_object() else {
        return Ok(());
    };
    for (rel, val) in files {
        let Some(dest) = profile_settings_file_path(root, agent_dir, rel) else {
            return Err(invalid_data(format!(
                "unsupported profile settings file {rel:?}"
            )));
        };
        let mut restored = val.clone();
        if home.is_absolute() {
            omp::rebase_json_value(&mut restored, Path::new("${HOME}"), home);
        }
        if rel.ends_with(".json") {
            let final_val = match read_json_optional(&dest)? {
                Some(mut existing) => {
                    merge_json_values(&mut existing, restored);
                    existing
                }
                None => restored,
            };
            write_json_value(&dest, &final_val)?;
        } else {
            let final_val = match read_yaml_optional(&dest)? {
                Some(mut existing) => {
                    merge_json_values(&mut existing, restored);
                    existing
                }
                None => restored,
            };
            let yaml = serde_yaml::to_string(&final_val)
                .map_err(|error| invalid_data(error.to_string()))?;
            write_text_atomic(&dest, &yaml)?;
        }
    }
    Ok(())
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
                fs::copy(path, &backup)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))?;
                }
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

fn restore_skillshare(source: &SkillshareSource, binary: &Path) -> io::Result<()> {
    ensure_skillshare_repository(&source.remote, &source.git_root)?;
    // Targets are wired only here, after --trust: the pre-trust bootstrap
    // runs `skillshare init --no-targets` so remote skills cannot sync into
    // AI tools before review. Discover this machine's tools, then sync.
    let status = Command::new(binary)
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

    let binary = omp::resolve_managed_bin("skillshare").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Skillshare binary not found — run `synapse install` to install Skillshare",
        )
    })?;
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
    // Fail closed if `git status` itself errors instead of treating errors as clean.
    let dirty = git_output(repo, &["status", "--porcelain"]).ok_or_else(|| {
        io::Error::other(format!(
            "failed to check git status in Skillshare repository {}; refusing to overwrite local files",
            repo.display()
        ))
    })?;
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
    let git = omp::resolve_managed_bin("git")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "git binary not found"))?;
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

fn omp_command(omp_bin: &Path, profile: &str) -> Command {
    let mut command = Command::new(omp_bin);
    if profile == DEFAULT_PROFILE {
        command.env_remove("OMP_PROFILE").env_remove("PI_PROFILE");
    } else {
        command.env("OMP_PROFILE", profile);
    }
    command
}

fn profile_root(omp_root: &Path, profile: &str) -> PathBuf {
    if profile == DEFAULT_PROFILE {
        omp_root.to_path_buf()
    } else {
        omp_root.join("profiles").join(profile)
    }
}

fn profile_agent_dir(root: &Path, is_default: bool, agent_override: Option<&Path>) -> PathBuf {
    if is_default {
        if let Some(override_dir) = agent_override {
            return override_dir.to_path_buf();
        }
    }
    root.join("agent")
}

fn unique_sibling_path(parent: &Path, prefix: &str) -> PathBuf {
    let pid = std::process::id();
    loop {
        let seq = SIBLING_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{prefix}-{pid}-{seq}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
}

fn replace_tree(source: &Path, destination: &Path) -> io::Result<()> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| invalid_input("restored plugin destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let base = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("plugin");
    let staging = tempfile::Builder::new()
        .prefix(&format!(".{base}.tmp-"))
        .tempdir_in(parent)?;
    copy_tree(source, staging.path(), source)?;

    if fs::symlink_metadata(destination).is_ok() {
        let backup = unique_sibling_path(parent, &format!(".{base}.prev"));
        fs::rename(destination, &backup)?;
        let staging_path = staging.keep();
        if let Err(error) = fs::rename(&staging_path, destination) {
            let _ = fs::rename(&backup, destination);
            let _ = fs::remove_dir_all(&staging_path);
            return Err(error);
        }
        if fs::symlink_metadata(&backup)
            .map(|meta| meta.is_dir())
            .unwrap_or(false)
        {
            fs::remove_dir_all(&backup)?;
        } else {
            fs::remove_file(&backup)?;
        }
    } else {
        let staging_path = staging.keep();
        if let Err(error) = fs::rename(&staging_path, destination) {
            let _ = fs::remove_dir_all(&staging_path);
            return Err(error);
        }
    }
    Ok(())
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
    let bytes =
        serde_json::to_vec_pretty(&json).map_err(|error| invalid_data(error.to_string()))?;
    let mut payload = Vec::with_capacity(bytes.len() + 1);
    payload.extend_from_slice(&bytes);
    payload.push(b'\n');
    write_bytes_atomic_with_mode(path, &payload, 0o644)
}

fn write_json_value(path: &Path, value: &Value) -> io::Result<()> {
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|error| invalid_data(error.to_string()))?;
    let mut payload = Vec::with_capacity(bytes.len() + 1);
    payload.extend_from_slice(&bytes);
    payload.push(b'\n');
    write_bytes_atomic(path, &payload)
}

fn write_text_atomic(path: &Path, text: &str) -> io::Result<()> {
    write_bytes_atomic(path, text.as_bytes())
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o600)
            .unwrap_or(0o600)
    };
    #[cfg(not(unix))]
    let mode = 0o600;
    write_bytes_atomic_with_mode(path, bytes, mode)
}

fn write_bytes_atomic_with_mode(path: &Path, bytes: &[u8], _mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| invalid_input("destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(_mode))?;
    }
    tmp.persist(path).map_err(|error| error.error)?;
    Ok(())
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
    if let Some((scheme, remainder)) = remote.split_once("://") {
        let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
        if let Some((userinfo, host)) = authority.rsplit_once('@') {
            let ssh_scheme =
                scheme.eq_ignore_ascii_case("ssh") || scheme.eq_ignore_ascii_case("git+ssh");
            if !ssh_scheme
                || userinfo.is_empty()
                || userinfo.contains(':')
                || userinfo.contains('@')
                || host.is_empty()
            {
                return Err(invalid_data(
                    "Git remote contains embedded credentials; use SSH or a credential helper",
                ));
            }
        }
    } else {
        let authority = remote.split('/').next().unwrap_or(remote);
        if let Some((userinfo, _)) = authority.split_once('@') {
            if userinfo.contains(':') {
                return Err(invalid_data(
                    "Git remote contains embedded credentials; use SSH or a credential helper",
                ));
            }
        }
    }
    Ok(())
}

fn valid_revision(revision: &str) -> bool {
    matches!(revision.len(), 40 | 64) && revision.chars().all(|c| c.is_ascii_hexdigit())
}

fn short_stable_hash(value: &str) -> String {
    // 64-bit FNV-1a folded to 32-bit hex for deterministic cross-platform disambiguation.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let folded = (hash ^ (hash >> 32)) as u32;
    format!("{folded:08x}")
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

fn disambiguated_path_components(names: &[&str]) -> BTreeMap<String, String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for &name in names {
        *counts.entry(path_component(name)).or_insert(0) += 1;
    }
    let mut out = BTreeMap::new();
    for &name in names {
        let base = path_component(name);
        let final_name = if counts.get(&base).copied().unwrap_or(0) > 1 {
            format!("{base}-{}", short_stable_hash(name))
        } else {
            base
        };
        out.insert(name.to_string(), final_name);
    }
    out
}

fn disambiguated_env_components(names: &[&str]) -> BTreeMap<String, String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for &name in names {
        *counts.entry(env_component(name)).or_insert(0) += 1;
    }
    let mut out = BTreeMap::new();
    for &name in names {
        let base = env_component(name);
        let final_name = if counts.get(&base).copied().unwrap_or(0) > 1 {
            format!("{base}_{}", short_stable_hash(name).to_ascii_uppercase())
        } else {
            base
        };
        out.insert(name.to_string(), final_name);
    }
    out
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn portable_mcp(input: &Value) -> io::Result<(Value, Vec<String>)> {
    portable_mcp_core(input, None, true)
}

fn portable_mcp_with_secrets(
    input: &Value,
    secret_values: &mut BTreeMap<String, String>,
) -> io::Result<(Value, Vec<String>)> {
    portable_mcp_core(input, Some(secret_values), true)
}

fn portable_mcp_core(
    input: &Value,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
    rewrite_home: bool,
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

        let server_names: Vec<String> = servers.keys().cloned().collect();
        let server_name_refs: Vec<&str> = server_names.iter().map(String::as_str).collect();
        let server_env_tags = disambiguated_env_components(&server_name_refs);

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

            let server_tag = server_env_tags
                .get(server_name)
                .map(String::as_str)
                .unwrap_or_else(|| server_name.as_str());

            if let Some(env) = server.get_mut("env") {
                sanitize_env(
                    server_name,
                    server_tag,
                    env,
                    &mut required_env,
                    secret_values.as_deref_mut(),
                )?;
            }
            if let Some(headers) = server.get_mut("headers") {
                sanitize_headers(
                    server_name,
                    server_tag,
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
                        server_tag,
                        &[field.to_string()],
                        value,
                        &mut required_env,
                        secret_values.as_deref_mut(),
                    )?;
                }
            }
            reject_unhandled_secrets(server_name, server_tag, server)?;
            collect_environment_references(
                &Value::Object(server.clone()),
                &mut required_env,
                secret_values.as_deref_mut(),
            )?;
        }
    }

    if rewrite_home {
        if let Some(home) =
            crate::state::home_dir().filter(|path| path.is_absolute() && *path != Path::new("/"))
        {
            omp::rebase_json_value(&mut portable, &home, Path::new("${HOME}"));
        }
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
            if text.starts_with('!') {
                if let Ok(argv) = parse_secret_command(text) {
                    if argv[0] == "printenv" {
                        record_environment_value(
                            &argv[1],
                            required_env,
                            secret_values.as_deref_mut(),
                        )?;
                    }
                }
            } else if let Some(references) = indirection_references(text)? {
                for name in references {
                    record_environment_value(&name, required_env, secret_values.as_deref_mut())?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn capture_mcp_environment(
    root: &Path,
    agent_override: Option<&Path>,
) -> io::Result<BTreeMap<String, String>> {
    let discovered = omp::discover_profiles(root).map_err(io::Error::other)?;
    let mut agent_dirs: Vec<PathBuf> = discovered
        .into_iter()
        .map(|entry| entry.path.join("agent"))
        .collect();
    if let Some(agent) = agent_override {
        let override_buf = agent.to_path_buf();
        if !agent_dirs.contains(&override_buf) {
            agent_dirs.push(override_buf);
        }
    }

    let mut required = BTreeSet::new();
    let mut values = BTreeMap::new();
    for agent_dir in agent_dirs {
        let Some(mcp) = read_json_optional(&agent_dir.join("mcp.json"))? else {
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
                if let Some(env_map) = server.get("env").and_then(Value::as_object) {
                    for (env_key, env_val) in env_map {
                        let Some(text) = env_val.as_str() else {
                            continue;
                        };
                        if text.starts_with('!') || text.contains("${") || !valid_env_name(text) {
                            continue;
                        }
                        if text == env_key || text.starts_with("SYNAPSE_MCP_") {
                            record_environment_value(text, &mut required, Some(&mut values))?;
                        } else if text != "HOME" {
                            if let Ok(resolved) = env::var(text) {
                                required.insert(text.to_string());
                                record_secret_value(&mut values, text, resolved)?;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(values)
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

fn tokenize_command(command: &str) -> io::Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(inner);
                }
                if !closed {
                    return Err(invalid_data(
                        "MCP secret command has an unterminated single quote",
                    ));
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let Some(escaped) = chars.next() else {
                                return Err(invalid_data(
                                    "MCP secret command has a trailing backslash",
                                ));
                            };
                            match escaped {
                                '"' | '\\' => current.push(escaped),
                                other => {
                                    current.push('\\');
                                    current.push(other);
                                }
                            }
                        }
                        other => current.push(other),
                    }
                }
                if !closed {
                    return Err(invalid_data(
                        "MCP secret command has an unterminated double quote",
                    ));
                }
            }
            '\\' => {
                return Err(invalid_data(
                    "MCP secret command contains unsupported backslash escaping",
                ));
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn parse_secret_command(value: &str) -> io::Result<Vec<String>> {
    if looks_like_secret_literal(value) {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    let Some(rest) = value.strip_prefix('!') else {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    };
    let command = rest.trim();
    if command.is_empty() {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    if command.contains([
        '\0', '\n', '\r', ';', '|', '&', '>', '<', '`', '*', '?', '~',
    ]) || command.contains("$(")
    {
        return Err(invalid_data(
            "MCP secret command contains forbidden shell metacharacters",
        ));
    }
    let argv = tokenize_command(command)?;
    if argv.is_empty() {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    // Reject `${` everywhere except an exact `${HOME}` prefix in `cat <path>`,
    // which `portable_mcp` emits when making local token file paths portable.
    let is_cat = argv[0] == "cat";
    for (index, arg) in argv.iter().enumerate() {
        if arg.contains("${") {
            let allowed_home_cat = is_cat
                && index == 1
                && (arg == "${HOME}"
                    || (arg.starts_with("${HOME}/") && !arg["${HOME}/".len()..].contains("${")));
            if !allowed_home_cat {
                return Err(invalid_data(
                    "MCP secret command contains forbidden shell expansion",
                ));
            }
        }
    }
    let allowed = match argv[0].as_str() {
        "printenv" => argv.len() == 2 && valid_env_name(&argv[1]),
        "gh" => argv.len() >= 3 && argv[1] == "auth" && argv[2] == "token",
        "security" => argv.len() >= 3 && argv[1] == "find-generic-password",
        "pass" => argv.len() >= 3 && argv[1] == "show",
        "op" => argv.len() >= 3 && argv[1] == "read",
        "aws" => argv.len() >= 3 && argv[1] == "secretsmanager",
        "cat" => argv.len() == 2 && !argv[1].is_empty() && !argv[1].starts_with('-'),
        _ => false,
    };
    if !allowed {
        return Err(invalid_data(
            "MCP secret command is not a recognized credential resolver",
        ));
    }
    Ok(argv)
}

fn resolve_secret_command(value: &str) -> io::Result<String> {
    let mut argv = parse_secret_command(value)?;
    if argv[0] == "printenv" {
        let var_name = &argv[1];
        let resolved = env::var(var_name).map_err(|_| {
            invalid_data(format!(
                "MCP secret command failed: environment variable {var_name:?} is not set"
            ))
        })?;
        return Ok(resolved.trim_end_matches(['\r', '\n']).to_string());
    }
    if argv[0] == "cat" && (argv[1] == "${HOME}" || argv[1].starts_with("${HOME}/")) {
        let home = crate::state::home_dir().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "cannot resolve home directory")
        })?;
        let suffix = argv[1].strip_prefix("${HOME}").unwrap_or_default();
        argv[1] = format!("{}{suffix}", home.to_string_lossy());
    }
    // OMP resolves these with a bounded wait; mirror that so a resolver that
    // blocks (e.g. `cat` on a FIFO) cannot hang capture forever.
    const RESOLVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    const MAX_RESOLVER_OUTPUT: u64 = 1024 * 1024;
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), "failed to resolve MCP secret command"))?;
    // Drain stdout on a thread so a large-but-finite output cannot deadlock on
    // a full pipe; read up to MAX_RESOLVER_OUTPUT + 1 bytes so oversized output
    // is detected and rejected explicitly instead of silently truncated.
    let mut stdout = child.stdout.take().expect("stdout was piped");
    let reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        {
            let mut limited = std::io::Read::take(&mut stdout, MAX_RESOLVER_OUTPUT + 1);
            std::io::Read::read_to_end(&mut limited, &mut buf)?;
        }
        drop(stdout);
        Ok(buf)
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
    let status = status?;
    let buf = reader
        .join()
        .map_err(|_| io::Error::other("MCP secret command reader failed"))??;
    if buf.len() as u64 > MAX_RESOLVER_OUTPUT {
        return Err(invalid_data(format!(
            "MCP secret command output exceeds maximum size of {MAX_RESOLVER_OUTPUT} bytes"
        )));
    }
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
    server_env_tag: &str,
    value: &mut Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let env = value
        .as_object_mut()
        .ok_or_else(|| invalid_data(format!("MCP server {server_name:?} env must be an object")))?;

    let env_keys: Vec<String> = env.keys().cloned().collect();
    let env_key_refs: Vec<&str> = env_keys.iter().map(String::as_str).collect();
    let key_tags = disambiguated_env_components(&env_key_refs);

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
        let key_tag = key_tags
            .get(name)
            .map(String::as_str)
            .unwrap_or_else(|| name.as_str());
        let namespaced = generated_variable_from_tags(server_env_tag, "ENV", key_tag);
        if current.starts_with('!') && secret_values.is_some() {
            // Resolved command output is a server-scoped secret: namespace it
            // like headers/auth so it cannot collide with a real env var of
            // the same name on another server or in the user's shell.
            let resolved = resolve_secret_command(&current)?;
            record_secret_value(secret_values.as_deref_mut().unwrap(), &namespaced, resolved)?;
            *value = Value::String(namespaced.clone());
            required_env.insert(namespaced);
            continue;
        }
        if let Some(references) = secret_indirection_references(&current, false)? {
            for ref_name in references {
                record_environment_value(&ref_name, required_env, secret_values.as_deref_mut())?;
            }
            continue;
        }
        // Already-portable manifests carry our own generated name back as the
        // value. Treat it as an env reference so validation and recapture stay
        // idempotent instead of storing the variable name as the secret.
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
            record_secret_value(secret_values, &namespaced, current)?;
            *value = Value::String(namespaced.clone());
            required_env.insert(namespaced);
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
    server_env_tag: &str,
    value: &mut Value,
    required_env: &mut BTreeSet<String>,
    mut secret_values: Option<&mut BTreeMap<String, String>>,
) -> io::Result<()> {
    let headers = value.as_object_mut().ok_or_else(|| {
        invalid_data(format!(
            "MCP server {server_name:?} headers must be an object"
        ))
    })?;

    let header_keys: Vec<String> = headers.keys().cloned().collect();
    let header_key_refs: Vec<&str> = header_keys.iter().map(String::as_str).collect();
    let key_tags = disambiguated_env_components(&header_key_refs);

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
        let key_tag = key_tags
            .get(name)
            .map(String::as_str)
            .unwrap_or_else(|| name.as_str());
        let variable = generated_variable_from_tags(server_env_tag, "HEADERS", key_tag);
        if current.starts_with('!') && secret_values.is_some() {
            let resolved = resolve_secret_command(&current)?;
            record_secret_value(secret_values.as_deref_mut().unwrap(), &variable, resolved)?;
            *value = Value::String(format!("${{{variable}}}"));
            required_env.insert(variable);
            continue;
        }
        if let Some(references) = secret_indirection_references(&current, authorization)? {
            for ref_name in references {
                record_environment_value(&ref_name, required_env, secret_values.as_deref_mut())?;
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
    server_env_tag: &str,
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

    let field_tag = env_component(field);
    let field_keys: Vec<String> = object.keys().cloned().collect();
    let field_key_refs: Vec<&str> = field_keys.iter().map(String::as_str).collect();
    let key_tags = disambiguated_env_components(&field_key_refs);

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
            let key_tag = key_tags
                .get(name)
                .map(String::as_str)
                .unwrap_or_else(|| name.as_str());
            let variable = generated_variable_from_tags(server_env_tag, &field_tag, key_tag);
            if current.starts_with('!') && secret_values.is_some() {
                let resolved = resolve_secret_command(&current)?;
                record_secret_value(secret_values.as_deref_mut().unwrap(), &variable, resolved)?;
                *child = Value::String(format!("${{{variable}}}"));
                required_env.insert(variable);
            } else if let Some(references) = secret_indirection_references(&current, false)? {
                for ref_name in references {
                    record_environment_value(
                        &ref_name,
                        required_env,
                        secret_values.as_deref_mut(),
                    )?;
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
        let argv = parse_secret_command(value)?;
        if argv[0] == "printenv" {
            return Ok(Some(vec![argv[1].clone()]));
        }
        return Ok(Some(Vec::new()));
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

fn reject_unhandled_secrets(
    server_name: &str,
    server_env_tag: &str,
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
    reject_secret_value(
        server_name,
        server_env_tag,
        &mut Vec::new(),
        &Value::Object(server.clone()),
    )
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

fn reject_secret_value(
    server_name: &str,
    server_env_tag: &str,
    path: &mut Vec<String>,
    value: &Value,
) -> io::Result<()> {
    match value {
        Value::Object(object) => {
            let parent_is_env = path.last().map(String::as_str) == Some("env");
            let env_key_tags = if parent_is_env {
                let keys: Vec<String> = object.keys().cloned().collect();
                let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
                Some(disambiguated_env_components(&key_refs))
            } else {
                None
            };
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
                    let expected_generated = env_key_tags
                        .as_ref()
                        .and_then(|tags| tags.get(name))
                        .map(|tag| generated_variable_from_tags(server_env_tag, "ENV", tag))
                        .unwrap_or_else(|| {
                            generated_variable_from_tags(
                                server_env_tag,
                                "ENV",
                                &env_component(name),
                            )
                        });
                    // Env values may reference the real variable (self-name)
                    // or the server-scoped generated name secrets capture
                    // writes; anything else literal is rejected.
                    let env_reference = parent == "env"
                        && valid_env_name(text)
                        && (text == name || text == expected_generated);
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
                    reject_secret_value(server_name, server_env_tag, path, child)?;
                }
                path.pop();
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                path.push(index.to_string());
                reject_secret_value(server_name, server_env_tag, path, child)?;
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

fn secret_query_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let normalized: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        lower.as_str(),
        "key"
            | "api_key"
            | "apikey"
            | "api-key"
            | "token"
            | "access_token"
            | "access-token"
            | "refresh_token"
            | "refresh-token"
            | "auth"
            | "secret"
            | "client_secret"
            | "client-secret"
            | "password"
            | "passwd"
            | "sig"
            | "signature"
            | "credential"
            | "bearer"
    ) || matches!(
        normalized.as_str(),
        "key"
            | "apikey"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "auth"
            | "secret"
            | "clientsecret"
            | "password"
            | "passwd"
            | "sig"
            | "signature"
            | "credential"
            | "bearer"
    ) || sensitive_key(name)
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
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        if val.is_empty() || is_safe_placeholder_only(val) {
            return false;
        }
        secret_query_param(key) || looks_like_secret_literal(val)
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

fn generated_variable_from_tags(server_tag: &str, section_tag: &str, key_tag: &str) -> String {
    format!("SYNAPSE_MCP_{server_tag}_{section_tag}_{key_tag}")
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

        fn remove(name: &'static str) -> Self {
            let previous = env::var_os(name);
            env::remove_var(name);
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
            active_profile: None,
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
                settings: None,
                plugin_settings: None,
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
             if [ \"$3\" = status ] || [ \"$3\" = fetch ] || [ \"$3\" = checkout ] || [ \"$3\" = reset ] || [ \"$3\" = branch ]; then\n\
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
            active_profile: None,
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
              status|merge-base|for-each-ref|rev-list|reset|branch)\n\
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
            active_profile: None,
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

    #[test]
    fn validate_remote_allows_ssh_username_and_rejects_embedded_credentials() {
        for valid in [
            "ssh://git@github.com/org/repo.git",
            "git+ssh://git@github.com:22/org/repo.git",
            "git@github.com:org/repo.git",
            "https://github.com/org/repo.git",
            "http://example.com/org/repo.git",
        ] {
            assert!(
                validate_remote(valid).is_ok(),
                "expected valid remote: {valid}"
            );
        }

        for invalid in [
            "https://user:pass@github.com/org/repo.git",
            "https://user@github.com/org/repo.git",
            "http://user@example.com/org/repo.git",
            "ssh://user:pass@github.com/org/repo.git",
            "git+ssh://user:pass@github.com/org/repo.git",
            "ssh://@github.com/org/repo.git",
            "user:pass@github.com:org/repo.git",
        ] {
            assert!(
                validate_remote(invalid).is_err(),
                "expected invalid remote: {invalid}"
            );
        }
    }

    #[test]
    fn resolve_secret_command_handles_printenv_natively_rejects_injection_and_oversized_output() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("secret-cmd");
        let empty_path = temp.join("empty-bin");
        fs::create_dir_all(&empty_path).unwrap();

        // Native printenv works even with an empty PATH (proving no subprocess is spawned).
        {
            let _path = EnvGuard::set("PATH", &empty_path);
            let _var = EnvGuard::set_text("SYNAPSE_NATIVE_PRINTENV_TEST", "native-value\n");
            assert_eq!(
                resolve_secret_command("!printenv SYNAPSE_NATIVE_PRINTENV_TEST").unwrap(),
                "native-value"
            );
            assert!(resolve_secret_command("!printenv SYNAPSE_DEFINITELY_UNSET_VAR").is_err());
        }

        // Shell metacharacters, injection, and non-allowlisted commands are rejected.
        for bad in [
            "!printenv FOO; id",
            "!printenv FOO | cat",
            "!printenv FOO && echo hi",
            "!printenv $(whoami)",
            "!printenv `whoami`",
            "!printenv ${FOO}",
            "!cat /etc/hosts > /tmp/out",
            "!cat /tmp/file*",
            "!cat /tmp/file?",
            "!cat ~/secret",
            "!cat ${OTHER}/token",
            "!echo ordinary-secret",
            "!printenv FOO\necho bar",
            "!cat -n /etc/hosts",
        ] {
            assert!(
                resolve_secret_command(bad).is_err(),
                "expected secret command rejection for: {bad:?}"
            );
        }

        // Oversized output (> 1 MiB) fails explicitly instead of silently truncating.
        let big_file = temp.join("oversized.txt");
        fs::write(&big_file, vec![b'a'; 1024 * 1024 + 1]).unwrap();
        let err = resolve_secret_command(&format!("!cat {}", big_file.display())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("exceeds maximum size"),
            "expected explicit size error, got: {err}"
        );

        // Quoted path with spaces works without sh -c.
        let spaced = temp.join("with spaces.txt");
        fs::write(&spaced, "spaced-secret\n").unwrap();
        assert_eq!(
            resolve_secret_command(&format!("!cat '{}'", spaced.display())).unwrap(),
            "spaced-secret"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn validate_manifest_succeeds_across_different_home_directories() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("cross-home");
        let home_a = temp.join("home-alice");
        let home_b = temp.join("home-bob");
        fs::create_dir_all(&home_a).unwrap();
        fs::create_dir_all(&home_b).unwrap();

        // Capture on Machine A: a path under home_b is NOT Machine A's home so
        // it stays literal, while Machine A's colon-delimited home paths rewrite to ${HOME}.
        let (portable, required_env) = {
            let _home = EnvGuard::set("HOME", &home_a);
            let input = json!({
                "mcpServers": {
                    "tool": {
                        "command": "node",
                        "args": [
                            home_b.join("shared/server.js").to_string_lossy(),
                            format!("{}:{}/bin", home_a.display(), home_a.display())
                        ]
                    }
                }
            });
            portable_mcp(&input).unwrap()
        };

        assert_eq!(
            portable["mcpServers"]["tool"]["args"][0],
            home_b.join("shared/server.js").to_string_lossy().as_ref()
        );
        assert_eq!(
            portable["mcpServers"]["tool"]["args"][1],
            "${HOME}:${HOME}/bin"
        );

        let manifest = StackManifest {
            version: STACK_VERSION,
            active_profile: None,
            omp_profiles: vec![OmpProfile {
                name: DEFAULT_PROFILE.into(),
                plugins: Vec::new(),
                mcp: Some(portable),
                required_env,
                settings: None,
                plugin_settings: None,
            }],
            skillshare: None,
        };

        // Validating on Machine B (where HOME == home_b) must NOT falsely fail.
        {
            let _home = EnvGuard::set("HOME", &home_b);
            let warnings = validate_manifest(&manifest).unwrap();
            assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        }

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn url_has_literal_secret_allows_benign_query_params_and_rejects_secret_params() {
        assert!(!url_has_literal_secret(
            "https://example.test/mcp?version=2&transport=sse"
        ));
        assert!(!url_has_literal_secret(
            "https://example.test/mcp?api_key=${MY_API_KEY}&version=2"
        ));
        assert!(url_has_literal_secret(
            "https://example.test/mcp?api_key=real_secret_value_12345678"
        ));
        assert!(url_has_literal_secret(
            "https://example.test/mcp?version=2&token=secret-token"
        ));
        assert!(url_has_literal_secret(
            "https://example.test/mcp?mode=ghp_1234567890abcdef"
        ));
        assert!(url_has_literal_secret("https://user:pass@example.test/mcp"));

        // Benign query params also pass full portable_mcp validation.
        let input = json!({
            "mcpServers": {
                "sse": {
                    "type": "sse",
                    "url": "https://example.test/mcp?version=2&transport=sse"
                }
            }
        });
        assert!(portable_mcp(&input).is_ok());
    }

    #[test]
    fn capture_mcp_environment_collects_all_reference_forms() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("capture-mcp-env-all");
        let agent = temp.join("agent");
        fs::create_dir_all(&agent).unwrap();
        fs::write(
            agent.join("mcp.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "svc": {
                        "command": "docker",
                        "args": ["run", "-e", "SYNAPSE_CAP_ARG_VAR", "img"],
                        "env": {
                            "FROM_BRACE": "${SYNAPSE_CAP_BRACE_VAR}",
                            "FROM_PRINTENV": "!printenv SYNAPSE_CAP_PRINTENV_VAR",
                            "SYNAPSE_CAP_BARE_VAR": "SYNAPSE_CAP_BARE_VAR",
                            "SCOPED": "SYNAPSE_MCP_SVC_ENV_SCOPED",
                            "NODE_ENV": "production"
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let _a = EnvGuard::set_text("SYNAPSE_CAP_ARG_VAR", "arg-val");
        let _b = EnvGuard::set_text("SYNAPSE_CAP_BRACE_VAR", "brace-val");
        let _c = EnvGuard::set_text("SYNAPSE_CAP_PRINTENV_VAR", "printenv-val");
        let _d = EnvGuard::set_text("SYNAPSE_CAP_BARE_VAR", "bare-val");
        let _e = EnvGuard::set_text("SYNAPSE_MCP_SVC_ENV_SCOPED", "scoped-val");

        let values = capture_mcp_environment(&temp, None).unwrap();
        assert_eq!(
            values.get("SYNAPSE_CAP_ARG_VAR").map(String::as_str),
            Some("arg-val")
        );
        assert_eq!(
            values.get("SYNAPSE_CAP_BRACE_VAR").map(String::as_str),
            Some("brace-val")
        );
        assert_eq!(
            values.get("SYNAPSE_CAP_PRINTENV_VAR").map(String::as_str),
            Some("printenv-val")
        );
        assert_eq!(
            values.get("SYNAPSE_CAP_BARE_VAR").map(String::as_str),
            Some("bare-val")
        );
        assert_eq!(
            values.get("SYNAPSE_MCP_SVC_ENV_SCOPED").map(String::as_str),
            Some("scoped-val")
        );
        assert!(!values.contains_key("NODE_ENV"));
        assert!(!values.contains_key("production"));

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn restore_preflight_fails_before_writing_secrets_when_omp_binary_missing() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("preflight-missing-omp");
        let home = temp.join("home");
        let config = temp.join("config");
        let omp_dir = home.join(".omp");
        let empty_path = temp.join("empty-bin");
        let input = temp.join("stack");
        // Crucially, ~/.omp EXISTS on disk — preflight must still fail when
        // the `omp` binary itself is missing.
        fs::create_dir_all(&omp_dir).unwrap();
        fs::create_dir_all(&empty_path).unwrap();
        fs::create_dir_all(&input).unwrap();
        fs::write(home.join(".bashrc"), "# original\n").unwrap();

        let manifest = StackManifest {
            version: STACK_VERSION,
            active_profile: None,
            omp_profiles: vec![OmpProfile {
                name: DEFAULT_PROFILE.into(),
                plugins: vec![PortablePlugin {
                    name: "@example/plugin".into(),
                    source: PluginSource::Package {
                        spec: "@example/plugin@1.0.0".into(),
                    },
                    enabled: true,
                    enabled_features: None,
                }],
                mcp: None,
                required_env: Vec::new(),
                settings: None,
                plugin_settings: None,
            }],
            skillshare: None,
        };
        write_json(&input.join(MANIFEST_FILE), &manifest).unwrap();
        let passphrase = age::secrecy::SecretString::from("test-pass".to_string());
        secrets::write_snapshot(
            &input.join(secrets::STACK_SECRETS_FILE),
            &BTreeMap::from([("TOKEN".to_string(), "secret-val".to_string())]),
            &passphrase,
        )
        .unwrap();

        let _home = EnvGuard::set("HOME", &home);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _path = EnvGuard::set("PATH", &empty_path);
        let _omp_dir = EnvGuard::set("SYNAPSE_OMP_DIR", &omp_dir);
        let _pi_dir = EnvGuard::remove("PI_CONFIG_DIR");
        let _omp_bin = EnvGuard::remove("SYNAPSE_OMP_BIN");
        let _profile = EnvGuard::remove("SYNAPSE_PROFILE");
        let _shell = EnvGuard::set_text("SHELL", "/bin/bash");

        let err = restore_with_options(&StackRestoreOptions {
            input: Some(&input),
            trust: true,
            with_secrets: true,
            ..StackRestoreOptions::default()
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains("OMP binary not found"),
            "unexpected error: {err}"
        );
        // Neither secrets.env nor .bashrc may be touched on preflight failure.
        assert!(!config.join("synapse/secrets.env").exists());
        assert_eq!(
            fs::read_to_string(home.join(".bashrc")).unwrap(),
            "# original\n"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn capture_and_restore_preserve_symlinked_and_settings_only_profiles_and_active_profile() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("symlink-settings-profile");
        let source_omp = temp.join("source-omp");
        let target_omp = temp.join("target-omp");
        let external_profile = temp.join("external-linked-profile");
        let output = temp.join("stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");

        // Symlinked settings-only profile (no plugins, no mcp.json).
        fs::create_dir_all(external_profile.join("agent")).unwrap();
        fs::write(
            external_profile.join("agent/config.yml"),
            "model: claude-sonnet-4-5\ntheme: dark\napi_token: should-be-stripped\n",
        )
        .unwrap();
        fs::create_dir_all(source_omp.join("profiles")).unwrap();
        symlink(&external_profile, source_omp.join("profiles/linked")).unwrap();
        fs::write(source_omp.join("active-profile"), "linked\n").unwrap();

        // Default profile with safe plugin setting alongside a secret plugin setting.
        fs::create_dir_all(source_omp.join("plugins")).unwrap();
        fs::write(
            source_omp.join("plugins/omp-plugins.lock.json"),
            serde_json::to_vec(&json!({
                "plugins": {},
                "settings": {
                    "my-plugin": {
                        "mode": "compact",
                        "api_token": "secret-should-not-leak"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let _pi_dir = EnvGuard::remove("PI_CONFIG_DIR");
        let _agent_dir = EnvGuard::remove("PI_CODING_AGENT_DIR");
        let _omp_prof = EnvGuard::remove("OMP_PROFILE");
        let _pi_prof = EnvGuard::remove("PI_PROFILE");
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);

        let manifest = {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &source_omp);
            capture_into(&output).unwrap()
        };

        // stack.json must be non-secret mode 0644 and must not contain stripped secrets.
        let manifest_path = output.join(MANIFEST_FILE);
        assert_eq!(
            fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let raw_manifest = fs::read_to_string(&manifest_path).unwrap();
        assert!(!raw_manifest.contains("should-be-stripped"));
        assert!(!raw_manifest.contains("secret-should-not-leak"));
        assert!(!raw_manifest.contains("plugin_settings"));
        assert!(!raw_manifest.contains("compact"));

        assert_eq!(manifest.active_profile.as_deref(), Some("linked"));
        let linked = manifest
            .omp_profiles
            .iter()
            .find(|p| p.name == "linked")
            .expect("symlinked settings-only profile must be preserved");
        assert_eq!(
            linked.settings.as_ref().unwrap()["agent/config.yml"]["model"],
            "claude-sonnet-4-5"
        );
        assert!(manifest
            .omp_profiles
            .iter()
            .all(|p| p.plugin_settings.is_none()));

        validate_manifest(&manifest).unwrap();

        // Pre-populate a local-only secret field in target_omp to verify restore merges
        // portable settings instead of deleting local credentials.
        fs::create_dir_all(target_omp.join("profiles/linked/agent")).unwrap();
        fs::write(
            target_omp.join("profiles/linked/agent/config.yml"),
            "api_token: keep-my-local-token\ntheme: light\n",
        )
        .unwrap();

        // Restore into target OMP dir.
        {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &target_omp);
            restore_from(&output, &manifest, false).unwrap();
        }
        assert_eq!(
            fs::read_to_string(target_omp.join("active-profile"))
                .unwrap()
                .trim(),
            "linked"
        );
        let restored_cfg =
            fs::read_to_string(target_omp.join("profiles/linked/agent/config.yml")).unwrap();
        assert!(restored_cfg.contains("claude-sonnet-4-5"));
        assert!(restored_cfg.contains("theme: dark"));
        assert!(
            restored_cfg.contains("keep-my-local-token"),
            "local-only profile credential field must be preserved across restore: {restored_cfg}"
        );
        assert!(
            !target_omp.join("plugins/omp-plugins.lock.json").exists(),
            "plugin settings must remain excluded from Git-tracked stack capture"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn capture_and_restore_preview_make_no_writes_and_print_no_secrets() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("preview-mode");
        let source_omp = temp.join("source-omp");
        let target_omp = temp.join("target-omp");
        let config = temp.join("config");
        let preview_output = temp.join("never-created-stack");
        let real_stack = temp.join("real-stack");
        let missing_skillshare = temp.join("missing-skillshare.yaml");

        const SECRET: &str = "super-secret-preview-token-value";
        fs::create_dir_all(source_omp.join("agent")).unwrap();
        fs::write(
            source_omp.join("agent/mcp.json"),
            serde_json::to_vec(&json!({
                "mcpServers": {
                    "demo": {
                        "type": "http",
                        "url": "https://example.test/mcp",
                        "headers": {
                            "Authorization": format!("Bearer {SECRET}")
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let _pi_dir = EnvGuard::remove("PI_CONFIG_DIR");
        let _agent_dir = EnvGuard::remove("PI_CODING_AGENT_DIR");
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config);
        let _skillshare = EnvGuard::set("SYNAPSE_SKILLSHARE_CONFIG", &missing_skillshare);

        // Capture preview must not write preview_output and must not leak SECRET.
        {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &source_omp);
            let opts = StackCaptureOptions {
                output: Some(&preview_output),
                with_secrets: true,
                passphrase_stdin: false,
                preview: true,
                json: true,
            };
            let preview = plan_capture_preview(&opts).unwrap();
            let encoded = serde_json::to_string(&preview).unwrap();
            assert!(!encoded.contains(SECRET));
            assert_eq!(preview.profiles.len(), 1);
            assert_eq!(preview.profiles[0].mcp_servers, vec!["demo"]);
            capture_with_options(&opts).unwrap();
            assert!(!preview_output.exists());
        }

        // Capture a real stack with secrets to test restore preview.
        {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &source_omp);
            let passphrase = age::secrecy::SecretString::from("preview-pass".to_string());
            capture_into_inner(&real_stack, Some(&passphrase)).unwrap();
        }

        // Restore preview works without --trust, writes nothing, and leaks no secrets.
        {
            let _omp = EnvGuard::set("SYNAPSE_OMP_DIR", &target_omp);
            let opts = StackRestoreOptions {
                input: Some(&real_stack),
                trust: false,
                with_secrets: true,
                preview: true,
                json: true,
                ..StackRestoreOptions::default()
            };
            let preview = plan_restore_preview(&opts).unwrap();
            let encoded = serde_json::to_string(&preview).unwrap();
            assert!(!encoded.contains(SECRET));
            assert!(preview.secrets_snapshot_present);
            assert_eq!(preview.profiles.len(), 1);
            restore_with_options(&opts).unwrap();
            assert!(!target_omp.exists());
            assert!(!config.join("synapse/secrets.env").exists());
        }

        fs::remove_dir_all(temp).ok();
    }

    #[test]
    fn collision_disambiguation_for_servers_and_local_plugins() {
        // Colliding server names `my-server` and `my_server` must get distinct env vars.
        let input = json!({
            "mcpServers": {
                "my-server": {
                    "type": "http",
                    "url": "https://a.example.test/mcp",
                    "headers": { "Authorization": "Bearer token-a" }
                },
                "my_server": {
                    "type": "http",
                    "url": "https://b.example.test/mcp",
                    "headers": { "Authorization": "Bearer token-b" }
                }
            }
        });
        let mut secrets_map = BTreeMap::new();
        let (portable, required_env) = portable_mcp_with_secrets(&input, &mut secrets_map).unwrap();
        let auth_a = portable["mcpServers"]["my-server"]["headers"]["Authorization"]
            .as_str()
            .unwrap();
        let auth_b = portable["mcpServers"]["my_server"]["headers"]["Authorization"]
            .as_str()
            .unwrap();
        assert_ne!(auth_a, auth_b);
        assert_eq!(secrets_map.len(), 2);
        assert_eq!(required_env.len(), 2);

        // Must also pass validate_manifest idempotently.
        let manifest = StackManifest {
            version: STACK_VERSION,
            active_profile: None,
            omp_profiles: vec![OmpProfile {
                name: DEFAULT_PROFILE.into(),
                plugins: Vec::new(),
                mcp: Some(portable),
                required_env,
                settings: None,
                plugin_settings: None,
            }],
            skillshare: None,
        };
        validate_manifest(&manifest).unwrap();

        // Colliding local plugin names `@scope/pkg` and `_scope_pkg` must get distinct paths.
        let paths = disambiguated_path_components(&["@scope/pkg", "_scope_pkg", "plain"]);
        assert_ne!(paths["@scope/pkg"], paths["_scope_pkg"]);
        assert_eq!(paths["plain"], "plain");
    }

    #[cfg(unix)]
    #[test]
    fn fetch_skillshare_remote_fails_closed_when_git_status_fails() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tmpdir("git-status-fail-closed");
        let repo = temp.join("repo");
        let git_log = temp.join("git.log");
        let fake_git = temp.join("git-fake");
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            &fake_git,
            "#!/bin/sh\n\
             printf 'git %s\\n' \"$*\" >> \"$SYNAPSE_TEST_GIT_LOG\"\n\
             case \"$3\" in\n\
              fetch) exit 0;;\n\
              ls-remote)\n\
                printf 'ref: refs/heads/main\\tHEAD\\n0123456789abcdef0123456789abcdef01234567\\tHEAD\\n'\n\
                exit 0;;\n\
              ls-tree)\n\
                printf '.synapse/stack/stack.json\\n'\n\
                exit 0;;\n\
              status)\n\
                exit 1;;\n\
             esac\n\
             exit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
        let _git = EnvGuard::set("SYNAPSE_GIT_BIN", &fake_git);
        let _log = EnvGuard::set("SYNAPSE_TEST_GIT_LOG", &git_log);

        let err = fetch_skillshare_remote(&repo).unwrap_err();
        assert!(
            err.to_string().contains("failed to check git status"),
            "expected fail-closed git status error, got: {err}"
        );
        let logged = fs::read_to_string(&git_log).unwrap();
        assert!(
            !logged.contains("checkout"),
            "checkout must not run when git status fails:\n{logged}"
        );

        fs::remove_dir_all(temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn restore_profile_settings_and_mcp_preserve_private_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tmpdir("private-config-perms");
        let home = temp.join("home");
        let omp = home.join(".omp");
        let agent = omp.join("agent");
        fs::create_dir_all(&agent).unwrap();

        let settings_path = omp.join("settings.json");
        fs::write(&settings_path, r#"{"api_token":"local-secret"}"#).unwrap();
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600)).unwrap();

        let yaml_path = omp.join("config.yml");
        fs::write(&yaml_path, "api_token: yaml-secret\n").unwrap();
        fs::set_permissions(&yaml_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mcp_path = agent.join("mcp.json");
        fs::write(
            &mcp_path,
            r#"{"mcpServers":{"retained":{"command":"node","env":{"TOKEN":"raw-secret"}}}}"#,
        )
        .unwrap();
        fs::set_permissions(&mcp_path, fs::Permissions::from_mode(0o600)).unwrap();

        let incoming_settings = serde_json::json!({
            "settings.json": { "theme": "nord" },
            "config.yml": { "editor": "nvim" }
        });
        restore_profile_settings(&omp, &agent, &home, &incoming_settings).unwrap();
        assert_eq!(
            fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&yaml_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let portable_mcp = serde_json::json!({
            "mcpServers": {
                "new_srv": { "command": "npx", "args": ["srv"] }
            }
        });
        restore_mcp(&mcp_path, &portable_mcp, false).unwrap();
        assert_eq!(
            fs::metadata(&mcp_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let backup_path = agent.join("mcp.json.synapse-backup");
        assert_eq!(
            fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::remove_dir_all(temp).ok();
    }
}
