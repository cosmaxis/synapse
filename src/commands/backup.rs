//! Encrypted, streaming backups of the local OMP environment.
//!
//! Supports selective category/preset backups (`v2`, default `essentials`),
//! pre-capture and pre-restore previews (human-readable text and `--json`),
//! clean-machine cross-home restoration with path rebasing, and full backward
//! compatibility with legacy `v1` full-home archives.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::env;
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{omp, secrets, state};

use super::stack;

const MAGIC_V1: &[u8] = b"synapse-omp-backup-v1\n";
const MAGIC_V2: &[u8] = b"synapse-omp-backup-v2\n";
const MAX_MANIFEST_V1: usize = 1024 * 1024;
const MAX_MANIFEST_V2: usize = 8 * 1024 * 1024;
const MAX_PREVIEW_SCAN_BYTES: u64 = 512 * 1024;
const DEFAULT_SCRYPT_WORK_FACTOR: u8 = secrets::DEFAULT_SCRYPT_WORK_FACTOR;
const MAX_SCRYPT_WORK_FACTOR: u8 = secrets::MAX_SCRYPT_WORK_FACTOR;

const SCOPE_EXPLANATION: &str = "Essentials backs up your portable OMP setup (profiles, settings, \
MCP definitions, skills/agents, plugin configs, and portable tool config) while excluding \
conversations/blobs, memories, browser profiles, caches, OS/CLI credentials, and MCP secrets \
unless opted in. Optional categories add local history, memories, browser state, caches, or \
credentials. Neither selection is a whole-machine backup or a full OS Keychain migration.";

const RESTORE_SCOPE_NOTICE: &str = "This restores the selected OMP setup, not the entire machine \
or every OS Keychain. Existing Synapse package state (state.json) is preserved.";

// ── Public Category, Preset, and Option Types ────────────────────────────────

/// High-level backup scope preset.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum BackupPreset {
    /// Portable OMP setup: profiles, MCP definitions, skills/agents, plugins, and tool config.
    #[default]
    Essentials,
    /// Essentials plus conversations/blobs, memories, browser profiles, caches, and credentials.
    Full,
}

impl BackupPreset {
    #[allow(dead_code)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Essentials => "essentials",
            Self::Full => "full",
        }
    }

    pub fn categories(&self) -> BTreeSet<BackupCategory> {
        match self {
            Self::Essentials => BackupCategory::essentials().iter().copied().collect(),
            Self::Full => BackupCategory::all().iter().copied().collect(),
        }
    }
}

impl fmt::Display for BackupPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "essentials" => Ok(Self::Essentials),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "unknown backup preset {other:?}; expected 'essentials' or 'full'"
            )),
        }
    }
}

/// Selectable backup/restore data category.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum BackupCategory {
    OmpProfiles,
    Mcp,
    SkillsAgents,
    Plugins,
    ToolConfig,
    Conversations,
    Memories,
    Browser,
    Caches,
    Credentials,
}

impl BackupCategory {
    const ALL: &'static [Self] = &[
        Self::OmpProfiles,
        Self::Mcp,
        Self::SkillsAgents,
        Self::Plugins,
        Self::ToolConfig,
        Self::Conversations,
        Self::Memories,
        Self::Browser,
        Self::Caches,
        Self::Credentials,
    ];

    const ESSENTIALS: &'static [Self] = &[
        Self::OmpProfiles,
        Self::Mcp,
        Self::SkillsAgents,
        Self::Plugins,
        Self::ToolConfig,
    ];

    #[allow(dead_code)]
    pub const fn all() -> &'static [Self] {
        Self::ALL
    }

    #[allow(dead_code)]
    pub const fn essentials() -> &'static [Self] {
        Self::ESSENTIALS
    }

    #[allow(dead_code)]
    pub const fn is_essential(&self) -> bool {
        matches!(
            self,
            Self::OmpProfiles | Self::Mcp | Self::SkillsAgents | Self::Plugins | Self::ToolConfig
        )
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OmpProfiles => "omp-profiles",
            Self::Mcp => "mcp",
            Self::SkillsAgents => "skills-agents",
            Self::Plugins => "plugins",
            Self::ToolConfig => "tool-config",
            Self::Conversations => "conversations",
            Self::Memories => "memories",
            Self::Browser => "browser",
            Self::Caches => "caches",
            Self::Credentials => "credentials",
        }
    }

    pub const fn description(&self) -> &'static str {
        match self {
            Self::OmpProfiles => {
                "OMP profiles, profile settings, and active-profile choice"
            }
            Self::Mcp => {
                "MCP server definitions and enablement (secret-free references unless --with-secrets)"
            }
            Self::SkillsAgents => {
                "Skillshare config, skills, agents, extras, and local OMP skills/agents"
            }
            Self::Plugins => {
                "Plugin lockfiles, plugin settings, pinned sources/versions, and local plugins"
            }
            Self::ToolConfig => {
                "Portable Synapse/tool configuration and recorded tool version manifest"
            }
            Self::Conversations => {
                "Conversation/session history together with linked blobs and attachments"
            }
            Self::Memories => "Local memory stores and knowledge databases",
            Self::Browser => "OMP browser profile data (excluding ephemeral singleton locks)",
            Self::Caches => "Caches, downloads, logs, and node_modules cache directories",
            Self::Credentials => {
                "OS/CLI credentials, shell rc files, .env files, and macOS Keychains"
            }
        }
    }
}

impl fmt::Display for BackupCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupCategory {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "omp-profiles" => Ok(Self::OmpProfiles),
            "mcp" => Ok(Self::Mcp),
            "skills-agents" => Ok(Self::SkillsAgents),
            "plugins" => Ok(Self::Plugins),
            "tool-config" => Ok(Self::ToolConfig),
            "conversations" => Ok(Self::Conversations),
            "memories" => Ok(Self::Memories),
            "browser" => Ok(Self::Browser),
            "caches" => Ok(Self::Caches),
            "credentials" => Ok(Self::Credentials),
            other => Err(format!(
                "unknown backup category {other:?}; valid categories: {}",
                Self::ALL
                    .iter()
                    .map(Self::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

/// Options controlling `synapse backup capture` and `plan_capture`.
#[derive(Debug, Clone, Default)]
pub struct CaptureOptions {
    pub output: Option<PathBuf>,
    pub preset: BackupPreset,
    pub include_categories: Vec<BackupCategory>,
    pub exclude_categories: Vec<BackupCategory>,
    pub only_categories: Option<Vec<BackupCategory>>,
    pub profiles: Vec<String>,
    pub with_secrets: bool,
    pub without_secrets: bool,
    pub include_paths: Vec<PathBuf>,
    pub preview: bool,
    pub json: bool,
    pub interactive: bool,
    pub confirm_stopped: bool,
    pub passphrase_stdin: bool,
}

impl CaptureOptions {
    fn effective_with_secrets(&self, selected: &BTreeSet<BackupCategory>) -> bool {
        if self.without_secrets {
            return false;
        }
        if self.with_secrets {
            return true;
        }
        self.preset == BackupPreset::Full
            && self.only_categories.is_none()
            && selected.contains(&BackupCategory::Credentials)
    }
}

/// Options controlling `synapse backup verify`.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub passphrase_stdin: bool,
    pub allow_high_memory: bool,
    pub json: bool,
}

/// Options controlling `synapse backup restore` and `plan_restore`.
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    pub preset: Option<BackupPreset>,
    pub include_categories: Vec<BackupCategory>,
    pub exclude_categories: Vec<BackupCategory>,
    pub only_categories: Option<Vec<BackupCategory>>,
    pub profiles: Vec<String>,
    pub with_secrets: bool,
    pub preview: bool,
    pub json: bool,
    pub interactive: bool,
    pub trust: bool,
    pub force: bool,
    pub confirm_stopped: bool,
    pub restore_keychain: bool,
    pub passphrase_stdin: bool,
    pub allow_high_memory: bool,
}

impl RestoreOptions {
    fn has_category_filter(&self) -> bool {
        self.preset.is_some()
            || self.only_categories.is_some()
            || !self.include_categories.is_empty()
            || !self.exclude_categories.is_empty()
    }
}

// ── Manifest & Plan Schemas ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestV1 {
    version: u32,
    home: PathBuf,
    omp: PathBuf,
    config: PathBuf,
    roots: Vec<PathBuf>,
    environment: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorySummary {
    pub file_count: usize,
    pub estimated_uncompressed_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedPluginRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub has_settings: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedProfile {
    pub name: String,
    pub relative_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_relative_path: Option<PathBuf>,
    pub has_settings: bool,
    pub has_mcp: bool,
    pub has_plugins: bool,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub plugins: Vec<CapturedPluginRef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVersions {
    pub synapse: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub herdr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skillshare: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedEntry {
    pub relative: PathBuf,
    pub category: BackupCategory,
    pub size: u64,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReauthItem {
    pub kind: String,
    pub name: String,
    pub source: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExternalDepSummary {
    pub name: String,
    pub kind: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NonMigratableNotice {
    pub source_file: PathBuf,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestV2 {
    version: u32,
    preset: BackupPreset,
    selected_categories: BTreeSet<BackupCategory>,
    excluded_categories: BTreeSet<BackupCategory>,
    category_summaries: BTreeMap<BackupCategory, CategorySummary>,
    home: PathBuf,
    omp: PathBuf,
    config: PathBuf,
    profiles: Vec<CapturedProfile>,
    active_profile: Option<String>,
    versions: ToolVersions,
    roots: Vec<PathBuf>,
    entries: Vec<CapturedEntry>,
    mcp_secrets: BTreeMap<String, String>,
    reauth_items: Vec<ReauthItem>,
    external_dependencies: Vec<ExternalDepSummary>,
    layout_metadata: BTreeMap<String, String>,
    non_migratable_paths: Vec<NonMigratableNotice>,
    includes_keychain: bool,
    custom_includes: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    layout_link_targets: BTreeMap<PathBuf, PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    mcp_secret_sources: BTreeMap<String, BTreeSet<PathBuf>>,
}

enum ParsedManifest {
    V1(ManifestV1),
    V2(Box<ManifestV2>),
}

/// Per-category entry in a pre-capture preview plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryPlanItem {
    pub category: BackupCategory,
    pub description: String,
    pub file_count: usize,
    pub estimated_uncompressed_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_notes: Vec<String>,
}

/// Excluded category summary in a pre-capture preview plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExcludedCategoryItem {
    pub category: BackupCategory,
    pub description: String,
    pub skipped_file_count: usize,
    pub skipped_estimated_bytes: u64,
}

/// Pure, side-effect-free pre-capture plan (never contains secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturePlan {
    pub preset: BackupPreset,
    pub is_custom_selection: bool,
    pub destination: PathBuf,
    pub selected_categories: Vec<CategoryPlanItem>,
    pub excluded_categories: Vec<ExcludedCategoryItem>,
    pub total_file_count: usize,
    pub total_estimated_uncompressed_bytes: u64,
    pub size_note: String,
    pub profiles: Vec<String>,
    pub active_profile: Option<String>,
    pub with_secrets: bool,
    pub secret_names_selected: Vec<String>,
    pub reauth_items_if_omitted: Vec<ReauthItem>,
    pub sensitive_warnings: Vec<String>,
    pub omitted_runtime_sockets: usize,
    pub scope_explanation: String,
}

/// Live availability status of an external dependency during restore preview/apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreDependencyStatus {
    pub name: String,
    pub kind: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_version: Option<String>,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<PathBuf>,
    pub install_hint: String,
}

/// Pure, side-effect-free pre-restore plan (never contains secret values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlan {
    pub archive_format: String,
    pub original_home: PathBuf,
    pub target_home: PathBuf,
    pub needs_home_rebase: bool,
    pub available_categories: Vec<BackupCategory>,
    pub selected_categories: Vec<BackupCategory>,
    pub excluded_categories: Vec<BackupCategory>,
    pub unknown_entries: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_warning: Option<String>,
    pub paths_to_replace: Vec<PathBuf>,
    pub paths_to_create: Vec<PathBuf>,
    pub paths_preserved: Vec<String>,
    pub external_dependencies: Vec<RestoreDependencyStatus>,
    pub non_migratable_paths: Vec<NonMigratableNotice>,
    pub reauth_items: Vec<ReauthItem>,
    pub secrets_available_count: usize,
    pub secret_names_available: Vec<String>,
    pub will_restore_secrets: bool,
    pub profiles: Vec<String>,
    pub active_profile: Option<String>,
    pub includes_keychain: bool,
    pub will_restore_keychain: bool,
    pub scope_notice: String,
}

#[derive(Serialize)]
struct VerifySummaryJson {
    input: PathBuf,
    archive_format: String,
    original_home: PathBuf,
    preset: Option<BackupPreset>,
    categories: Vec<BackupCategory>,
    entry_count: usize,
    profiles: Vec<String>,
    active_profile: Option<String>,
    secrets_count: usize,
}

struct SourceRecord {
    relative: PathBuf,
    metadata: fs::Metadata,
}

struct PlannedFile {
    relative: PathBuf,
    category: BackupCategory,
    metadata: fs::Metadata,
    override_bytes: Option<Vec<u8>>,
    is_symlink: bool,
}

struct DeferredLayoutLink {
    link_rel: PathBuf,
    target_rel: PathBuf,
    metadata: fs::Metadata,
    profile: Option<String>,
}

struct OmpWalkItem {
    path: PathBuf,
    logical_under_omp: Option<PathBuf>,
}

struct ExtraWalkItem {
    path: PathBuf,
    logical_sub: Option<PathBuf>,
}

struct BuiltCapture {
    plan: CapturePlan,
    manifest: ManifestV2,
    files: Vec<PlannedFile>,
}

// ── Public Entry Points ──────────────────────────────────────────────────────

/// Capture an encrypted v2 backup (or preview it with `--preview` / `--json`).
pub fn capture_with_options(output: Option<&Path>, options: &CaptureOptions) -> io::Result<()> {
    let mut effective_options = options.clone();
    if let Some(path) = output {
        effective_options.output = Some(path.to_path_buf());
    }

    if effective_options.preview {
        let plan = plan_capture(&effective_options)?;
        if effective_options.json {
            let encoded = serde_json::to_string_pretty(&plan).map_err(invalid)?;
            println!("{encoded}");
        } else {
            print!("{}", format_capture_plan(&plan));
        }
        return Ok(());
    }

    if effective_options.interactive {
        ensure_interactive_tty()?;
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        effective_options =
            run_interactive_capture_selection(&effective_options, &mut reader, &mut writer)?;
    }

    let destination = effective_options
        .output
        .clone()
        .ok_or_else(|| invalid("--output <FILE> is required unless --preview is specified"))?;
    require_stopped(effective_options.confirm_stopped)?;
    let built = build_capture_for_env(&effective_options)?;
    let passphrase = secrets::prompt_new_passphrase(effective_options.passphrase_stdin)?;
    capture_v2_to(&destination, &built, passphrase)?;

    if effective_options.json {
        let encoded = serde_json::to_string_pretty(&built.plan).map_err(invalid)?;
        println!("{encoded}");
    } else {
        println!(
            "Encrypted OMP backup (v2) saved to {}",
            destination.display()
        );
        println!(
            "Preset: {} | Categories: {} | Files: {} | Estimated uncompressed source: {}",
            built.plan.preset,
            built
                .plan
                .selected_categories
                .iter()
                .map(|c| c.category.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            built.plan.total_file_count,
            format_bytes(built.plan.total_estimated_uncompressed_bytes)
        );
        if !built.plan.secret_names_selected.is_empty() {
            println!(
                "Encrypted MCP secrets included ({}): {}",
                built.plan.secret_names_selected.len(),
                built.plan.secret_names_selected.join(", ")
            );
        } else if !built.plan.reauth_items_if_omitted.is_empty() {
            println!(
                "Note: {} credential/session item(s) omitted; pass --with-secrets to include MCP credentials or re-authenticate after restore.",
                built.plan.reauth_items_if_omitted.len()
            );
        }
        println!(
            "Keep the passphrase separately and run `synapse backup verify` before resetting."
        );
    }
    Ok(())
}

/// Verify an encrypted v1 or v2 backup archive end-to-end without restoring it.
pub fn verify_with_options(input: &Path, options: &VerifyOptions) -> io::Result<()> {
    let passphrase = secrets::prompt_passphrase(options.passphrase_stdin)?;
    let parsed = verify_any_file(File::open(input)?, passphrase, options.allow_high_memory)?;
    match parsed {
        ParsedManifest::V1(manifest) => {
            if options.json {
                let summary = VerifySummaryJson {
                    input: input.to_path_buf(),
                    archive_format: "v1-legacy-full".to_string(),
                    original_home: manifest.home,
                    preset: Some(BackupPreset::Full),
                    categories: Vec::new(),
                    entry_count: manifest.roots.len(),
                    profiles: Vec::new(),
                    active_profile: None,
                    secrets_count: count_v1_secret_vars(&manifest.environment),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(invalid)?
                );
            } else {
                println!("Backup verified: {}", input.display());
                println!("Archive format: v1-legacy-full");
                println!("Original home: {}", manifest.home.display());
                println!("Captured paths: {}", manifest.roots.len());
            }
        }
        ParsedManifest::V2(manifest) => {
            let categories: Vec<BackupCategory> =
                manifest.selected_categories.iter().copied().collect();
            let profiles: Vec<String> = manifest.profiles.iter().map(|p| p.name.clone()).collect();
            if options.json {
                let summary = VerifySummaryJson {
                    input: input.to_path_buf(),
                    archive_format: "v2".to_string(),
                    original_home: manifest.home,
                    preset: Some(manifest.preset),
                    categories,
                    entry_count: manifest.entries.len(),
                    profiles,
                    active_profile: manifest.active_profile,
                    secrets_count: manifest.mcp_secrets.len(),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(invalid)?
                );
            } else {
                println!("Backup verified: {}", input.display());
                println!("Archive format: v2 (preset: {})", manifest.preset);
                println!("Original home: {}", manifest.home.display());
                println!(
                    "Categories: {}",
                    categories
                        .iter()
                        .map(BackupCategory::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("Captured entries: {}", manifest.entries.len());
                if !profiles.is_empty() {
                    println!("Profiles: {}", profiles.join(", "));
                }
                if let Some(active) = &manifest.active_profile {
                    println!("Active profile: {active}");
                }
            }
        }
    }
    Ok(())
}

/// Restore a v2 or legacy v1 backup archive (or preview it with `--preview` / `--json`).
pub fn restore_with_options(input: &Path, options: &RestoreOptions) -> io::Result<()> {
    if options.preview {
        let plan = plan_restore(input, options, None)?;
        if options.json {
            let encoded = serde_json::to_string_pretty(&plan).map_err(invalid)?;
            println!("{encoded}");
        } else {
            print!("{}", format_restore_plan(&plan));
        }
        return Ok(());
    }

    let mut effective_options = options.clone();
    let passphrase = if effective_options.interactive {
        ensure_interactive_tty()?;
        let pass = secrets::prompt_passphrase(effective_options.passphrase_stdin)?;
        let initial_plan = plan_restore(input, &effective_options, Some(pass.clone()))?;
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        effective_options = run_interactive_restore_selection(
            &effective_options,
            &initial_plan,
            &mut reader,
            &mut writer,
        )?;
        pass
    } else {
        require_stopped(effective_options.confirm_stopped)?;
        if !effective_options.trust {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "backup contains executable configuration; review its source and pass --trust",
            ));
        }
        secrets::prompt_passphrase(effective_options.passphrase_stdin)?
    };

    require_stopped(effective_options.confirm_stopped)?;
    if !effective_options.trust {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backup contains executable configuration; review its source and pass --trust",
        ));
    }

    let target_home = home()?;
    let target_config = resolve_target_synapse_config_dir(&target_home);
    let report = restore_any_from(
        input,
        &target_home,
        &target_config,
        passphrase,
        &effective_options,
    )?;

    if effective_options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(invalid)?
        );
    } else {
        print!("{}", format_restore_outcome(&report));
    }
    Ok(())
}

/// Pure, side-effect-free pre-capture plan: no passphrase prompt, no writes, no source mutations,
/// and never includes secret values.
pub fn plan_capture(options: &CaptureOptions) -> io::Result<CapturePlan> {
    let built = build_capture_for_env(options)?;
    Ok(built.plan)
}

/// Pure, side-effect-free pre-restore plan: reads and verifies archive metadata without mutating
/// target `$HOME` and never includes secret values.
pub fn plan_restore(
    input: &Path,
    options: &RestoreOptions,
    passphrase: Option<SecretString>,
) -> io::Result<RestorePlan> {
    let passphrase = match passphrase {
        Some(pass) => pass,
        None => secrets::prompt_passphrase(options.passphrase_stdin)?,
    };
    let target_home = home()?;
    let target_config = resolve_target_synapse_config_dir(&target_home);
    plan_restore_for_home(input, &target_home, &target_config, options, passphrase)
}

// ── Category Resolution & Interactive Helpers ────────────────────────────────

fn resolve_capture_categories(
    options: &CaptureOptions,
) -> io::Result<(BTreeSet<BackupCategory>, bool)> {
    let mut selected = match &options.only_categories {
        Some(only) => {
            if only.is_empty() {
                return Err(invalid(
                    "no backup categories selected; specify at least one category",
                ));
            }
            only.iter().copied().collect::<BTreeSet<_>>()
        }
        None => options.preset.categories(),
    };
    for &cat in &options.include_categories {
        selected.insert(cat);
    }
    for &cat in &options.exclude_categories {
        selected.remove(&cat);
    }
    if selected.is_empty() {
        return Err(invalid(
            "no backup categories selected after applying exclusions; select at least one category",
        ));
    }
    let is_custom = options.only_categories.is_some()
        || !options.include_categories.is_empty()
        || !options.exclude_categories.is_empty()
        || !options.profiles.is_empty()
        || !options.include_paths.is_empty()
        || options.with_secrets
        || options.without_secrets;
    Ok((selected, is_custom))
}

fn resolve_restore_categories(
    available: &BTreeSet<BackupCategory>,
    options: &RestoreOptions,
) -> io::Result<BTreeSet<BackupCategory>> {
    let available_list = available
        .iter()
        .map(BackupCategory::as_str)
        .collect::<Vec<_>>()
        .join(", ");

    if let Some(only) = &options.only_categories {
        if only.is_empty() {
            return Err(invalid(format!(
                "no restore categories selected; available categories: {available_list}"
            )));
        }
        for cat in only {
            if !available.contains(cat) {
                return Err(invalid(format!(
                    "category '{}' is not present in this backup; available categories: {available_list}",
                    cat.as_str()
                )));
            }
        }
    }
    for cat in &options.include_categories {
        if !available.contains(cat) {
            return Err(invalid(format!(
                "category '{}' is not present in this backup; available categories: {available_list}",
                cat.as_str()
            )));
        }
    }

    let mut selected = match &options.only_categories {
        Some(only) => only.iter().copied().collect::<BTreeSet<_>>(),
        None => match options.preset {
            Some(preset) => preset
                .categories()
                .into_iter()
                .filter(|c| available.contains(c))
                .collect(),
            None => available.clone(),
        },
    };
    for &cat in &options.include_categories {
        selected.insert(cat);
    }
    for &cat in &options.exclude_categories {
        selected.remove(&cat);
    }
    if selected.is_empty() {
        return Err(invalid(format!(
            "no restore categories selected; available categories: {available_list}"
        )));
    }
    Ok(selected)
}

fn ensure_interactive_tty() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--interactive requires an interactive terminal (TTY); use non-interactive flags (--preset, --include-category, --exclude-category, --with-secrets)",
        ));
    }
    Ok(())
}

fn run_interactive_capture_selection(
    initial: &CaptureOptions,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> io::Result<CaptureOptions> {
    let (mut selected, _) = resolve_capture_categories(initial)?;
    let mut with_secrets = initial.effective_with_secrets(&selected);
    let all = BackupCategory::all();

    loop {
        writeln!(writer, "\nSelect categories to include in backup:")?;
        for (idx, cat) in all.iter().enumerate() {
            let mark = if selected.contains(cat) { "x" } else { " " };
            let tag = if cat.is_essential() {
                "essential"
            } else {
                "optional"
            };
            writeln!(
                writer,
                "  {:>2}. [{}] {:<15} ({}) - {}",
                idx + 1,
                mark,
                cat.as_str(),
                tag,
                cat.description()
            )?;
        }
        writeln!(
            writer,
            "   s. [{}] Include encrypted MCP credentials (--with-secrets)",
            if with_secrets { "x" } else { " " }
        )?;
        write!(
            writer,
            "Toggle numbers/s, press Enter to review plan, or 'q' to cancel: "
        )?;
        writer.flush()?;

        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interactive backup cancelled",
            ));
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("q") {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interactive backup cancelled",
            ));
        }
        if trimmed.is_empty() {
            break;
        }
        for token in trimmed.split(|c: char| c.is_whitespace() || c == ',') {
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("s") {
                with_secrets = !with_secrets;
                continue;
            }
            if let Ok(num) = token.parse::<usize>() {
                if (1..=all.len()).contains(&num) {
                    let cat = all[num - 1];
                    if !selected.remove(&cat) {
                        selected.insert(cat);
                    }
                    continue;
                }
            }
            writeln!(writer, "Unrecognized selection {token:?}; ignored.")?;
        }
    }

    if selected.is_empty() {
        return Err(invalid("no backup categories selected"));
    }

    let mut next = initial.clone();
    next.only_categories = Some(selected.into_iter().collect());
    next.include_categories.clear();
    next.exclude_categories.clear();
    next.with_secrets = with_secrets;
    next.without_secrets = !with_secrets;
    next.interactive = false;

    let plan = plan_capture(&next)?;
    write!(writer, "\n{}", format_capture_plan(&plan))?;
    write!(writer, "\nProceed with capture? [y/N]: ")?;
    writer.flush()?;
    let mut confirm = String::new();
    reader.read_line(&mut confirm)?;
    if !matches!(confirm.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "interactive backup cancelled",
        ));
    }
    Ok(next)
}

fn run_interactive_restore_selection(
    initial: &RestoreOptions,
    initial_plan: &RestorePlan,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> io::Result<RestoreOptions> {
    if initial_plan.archive_format != "v2" {
        write!(writer, "\n{}", format_restore_plan(initial_plan))?;
        write!(writer, "\nProceed with legacy v1 full restore? [y/N]: ")?;
        writer.flush()?;
        let mut confirm = String::new();
        reader.read_line(&mut confirm)?;
        if !matches!(confirm.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interactive restore cancelled",
            ));
        }
        let mut next = initial.clone();
        next.interactive = false;
        return Ok(next);
    }

    let available = &initial_plan.available_categories;
    let mut selected: BTreeSet<BackupCategory> =
        initial_plan.selected_categories.iter().copied().collect();
    let mut with_secrets = initial.with_secrets;

    loop {
        writeln!(writer, "\nSelect categories to restore from backup:")?;
        for (idx, cat) in available.iter().enumerate() {
            let mark = if selected.contains(cat) { "x" } else { " " };
            writeln!(
                writer,
                "  {:>2}. [{}] {:<15} - {}",
                idx + 1,
                mark,
                cat.as_str(),
                cat.description()
            )?;
        }
        if initial_plan.secrets_available_count > 0 {
            writeln!(
                writer,
                "   s. [{}] Restore {} encrypted MCP secret(s) into local secrets.env",
                if with_secrets { "x" } else { " " },
                initial_plan.secrets_available_count
            )?;
        }
        write!(
            writer,
            "Toggle numbers/s, press Enter to confirm, or 'q' to cancel: "
        )?;
        writer.flush()?;

        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interactive restore cancelled",
            ));
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("q") {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interactive restore cancelled",
            ));
        }
        if trimmed.is_empty() {
            break;
        }
        for token in trimmed.split(|c: char| c.is_whitespace() || c == ',') {
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("s") && initial_plan.secrets_available_count > 0 {
                with_secrets = !with_secrets;
                continue;
            }
            if let Ok(num) = token.parse::<usize>() {
                if (1..=available.len()).contains(&num) {
                    let cat = available[num - 1];
                    if !selected.remove(&cat) {
                        selected.insert(cat);
                    }
                    continue;
                }
            }
            writeln!(writer, "Unrecognized selection {token:?}; ignored.")?;
        }
    }

    if selected.is_empty() {
        return Err(invalid("no restore categories selected"));
    }

    write!(writer, "\nProceed with restore? [y/N]: ")?;
    writer.flush()?;
    let mut confirm = String::new();
    reader.read_line(&mut confirm)?;
    if !matches!(confirm.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "interactive restore cancelled",
        ));
    }

    let mut next = initial.clone();
    next.only_categories = Some(selected.into_iter().collect());
    next.include_categories.clear();
    next.exclude_categories.clear();
    next.with_secrets = with_secrets;
    next.interactive = false;
    Ok(next)
}

// ── V2 Capture Discovery, Classification & Planning ──────────────────────────

fn build_capture_for_env(options: &CaptureOptions) -> io::Result<BuiltCapture> {
    let home = home()?;
    let layout = layout_environment()?;
    let config = state::try_config_dir()
        .map_err(invalid)?
        .canonicalize()
        .unwrap_or_else(|_| state::config_dir());
    build_capture_for_home(&home, &config, &layout, options)
}

fn build_capture_for_home(
    home: &Path,
    synapse_config_dir: &Path,
    layout: &BTreeMap<String, String>,
    options: &CaptureOptions,
) -> io::Result<BuiltCapture> {
    let (selected_categories, is_custom_selection) = resolve_capture_categories(options)?;
    let excluded_categories: BTreeSet<BackupCategory> = BackupCategory::all()
        .iter()
        .copied()
        .filter(|cat| !selected_categories.contains(cat))
        .collect();
    let with_secrets = options.effective_with_secrets(&selected_categories);

    let (omp_dir, extra_omp_roots, agent_override) = omp_locations(home, layout)?;
    reject_dotenv_layout_overrides(home, &omp_dir, agent_override.as_deref())?;

    let omp_rel = relative_to_home(home, &omp_dir)?;
    let config_rel = relative_to_home(home, synapse_config_dir)
        .unwrap_or_else(|_| PathBuf::from(".config/synapse"));
    let config_parent = synapse_config_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".config"));

    let needs_omp = selected_categories.iter().any(|c| {
        matches!(
            c,
            BackupCategory::OmpProfiles
                | BackupCategory::Mcp
                | BackupCategory::Plugins
                | BackupCategory::Conversations
                | BackupCategory::Memories
                | BackupCategory::Browser
        )
    });
    if needs_omp && !path_exists(&omp_dir)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("OMP directory not found: {}", omp_dir.display()),
        ));
    }

    // Discover profiles & validate optional profile filter.
    let discovered_profiles = if path_exists(&omp_dir)? {
        omp::discover_profiles(&omp_dir).map_err(invalid)?
    } else {
        Vec::new()
    };
    let available_profile_names: BTreeSet<String> =
        discovered_profiles.iter().map(|p| p.name.clone()).collect();
    let selected_profile_filter: Option<BTreeSet<String>> = if options.profiles.is_empty() {
        None
    } else {
        let mut filter = BTreeSet::new();
        for name in &options.profiles {
            if !available_profile_names.contains(name) {
                return Err(invalid(format!(
                    "profile {name:?} not found; available profiles: {}",
                    available_profile_names
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            filter.insert(name.clone());
        }
        Some(filter)
    };
    let selected_profiles: Vec<&omp::OmpProfileDir> = discovered_profiles
        .iter()
        .filter(|p| {
            selected_profile_filter
                .as_ref()
                .is_none_or(|set| set.contains(&p.name))
        })
        .collect();
    let active_profile = if path_exists(&omp_dir)? {
        omp::detect_active_profile(&omp_dir)
    } else {
        None
    };

    // Collect candidate files across ALL categories so preview accurately reports both
    // included AND skipped/excluded categories.
    let mut visited_paths: BTreeMap<PathBuf, Option<(BackupCategory, u64)>> = BTreeMap::new();
    let mut planned_files: Vec<PlannedFile> = Vec::new();
    let mut skipped_counts: BTreeMap<BackupCategory, (usize, u64)> = BTreeMap::new();
    let mut omitted_runtime_sockets = 0usize;
    let mut non_migratable_set: BTreeSet<NonMigratableNotice> = BTreeSet::new();
    let mut reauth_set: BTreeSet<ReauthItem> = BTreeSet::new();
    let mut external_deps_set: BTreeSet<ExternalDepSummary> = BTreeSet::new();
    let mut mcp_secrets: BTreeMap<String, String> = BTreeMap::new();
    let mut mcp_secret_sources: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    let mut secret_names_selected: BTreeSet<String> = BTreeSet::new();
    let mut sensitive_warnings: Vec<String> = Vec::new();
    let mut includes_keychain = false;
    let mut custom_includes: Vec<PathBuf> = Vec::new();
    let mut layout_link_targets: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut deferred_layout_links: Vec<DeferredLayoutLink> = Vec::new();

    // Load tool versions from Synapse state.json (read-only).
    let tool_versions = read_tool_versions(synapse_config_dir);
    if selected_categories.iter().any(|c| {
        matches!(
            c,
            BackupCategory::OmpProfiles | BackupCategory::Mcp | BackupCategory::Plugins
        )
    }) {
        external_deps_set.insert(ExternalDepSummary {
            name: "omp".to_string(),
            kind: "managed-tool".to_string(),
            source: "synapse-profile".to_string(),
            required_version: tool_versions.omp.clone(),
        });
    }
    if selected_categories.contains(&BackupCategory::SkillsAgents) {
        external_deps_set.insert(ExternalDepSummary {
            name: "skillshare".to_string(),
            kind: "managed-tool".to_string(),
            source: "synapse-profile".to_string(),
            required_version: tool_versions.skillshare.clone(),
        });
    }

    // Track MCP inspection results per relative path so we can sanitize literal secrets
    // in the archive without touching source files on disk.
    let mut mcp_overrides: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    let mut captured_profiles: Vec<CapturedProfile> = Vec::new();
    let mut unmanaged_plugins_by_profile: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for profile in &selected_profiles {
        let profile_rel = relative_to_home(home, &profile.path).unwrap_or_else(|_| {
            if profile.is_default {
                omp_rel.clone()
            } else {
                omp_rel.join("profiles").join(&profile.name)
            }
        });
        let info = inspect_profile(
            home,
            profile,
            &profile_rel,
            &selected_categories,
            with_secrets,
            &mut mcp_secrets,
            &mut mcp_secret_sources,
            &mut secret_names_selected,
            &mut mcp_overrides,
            &mut reauth_set,
            &mut external_deps_set,
            &mut non_migratable_set,
        )?;
        let unmanaged = discover_unmanaged_plugin_names(&profile.path);
        if !unmanaged.is_empty() {
            unmanaged_plugins_by_profile.insert(profile.name.clone(), unmanaged);
        }
        captured_profiles.push(info);
    }

    // Also inspect agent override if PI_CODING_AGENT_DIR is set.
    if let Some(agent_dir) = &agent_override {
        if agent_dir.is_dir() {
            let mcp_path = agent_dir.join("mcp.json");
            if mcp_path.is_file() {
                if let Ok(rel) = relative_to_home(home, &mcp_path) {
                    inspect_single_mcp_file(
                        &mcp_path,
                        &rel,
                        "agent-override",
                        home,
                        selected_categories.contains(&BackupCategory::Mcp),
                        with_secrets,
                        &mut mcp_secrets,
                        &mut mcp_secret_sources,
                        &mut secret_names_selected,
                        &mut mcp_overrides,
                        &mut reauth_set,
                        &mut external_deps_set,
                        &mut non_migratable_set,
                    )?;
                }
            }
        }
    }

    // Walk OMP root (handling profiles, symlinks, ephemeral sockets, categories).
    let mut extra_symlink_targets: Vec<(PathBuf, Option<BackupCategory>)> = Vec::new();
    if path_exists(&omp_dir)? {
        walk_omp_tree(
            home,
            &omp_dir,
            &omp_rel,
            selected_profile_filter.as_ref(),
            &selected_categories,
            &mcp_overrides,
            &unmanaged_plugins_by_profile,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut extra_symlink_targets,
            &mut layout_link_targets,
            &mut deferred_layout_links,
        )?;
    }

    // Walk extra OMP roots (XDG_DATA_HOME/omp, XDG_STATE_HOME/omp, XDG_CACHE_HOME/omp,
    // PI_CODING_AGENT_DIR, SYNAPSE_OMP_DIR).
    for extra_root in &extra_omp_roots {
        if !path_exists(extra_root)? {
            continue;
        }
        let default_cat = if layout
            .get("XDG_CACHE_HOME")
            .is_some_and(|c| extra_root.starts_with(Path::new(c)))
        {
            Some(BackupCategory::Caches)
        } else {
            None
        };
        walk_extra_omp_root(
            home,
            extra_root,
            &omp_rel,
            default_cat,
            &selected_categories,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut extra_symlink_targets,
            &mut layout_link_targets,
            &mut deferred_layout_links,
        )?;
    }

    // Discover Skillshare configuration & sources BEFORE walking `skillshare_dir` so that
    // `sources.mcp` (even when nested inside `~/.config/skillshare/`) is classified as `Mcp`
    // rather than unconditionally captured under `SkillsAgents`.
    let skillshare_cfg_path = env::var_os("SYNAPSE_SKILLSHARE_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| config_parent.join("skillshare/config.yaml"));
    let skillshare_dir = skillshare_cfg_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| config_parent.join("skillshare"));
    let skillshare_needed = selected_categories.contains(&BackupCategory::SkillsAgents)
        || selected_categories.contains(&BackupCategory::Mcp);
    let ss_cfg_opt = match omp::load_skillshare_config_from(&skillshare_cfg_path, home) {
        Ok(cfg) => cfg,
        Err(err) if skillshare_needed => return Err(invalid(err)),
        Err(_) => None,
    };
    let mut ss_paths: Vec<(PathBuf, BackupCategory)> = Vec::new();
    if let Some(ss_cfg) = ss_cfg_opt {
        if let Some(p) = &ss_cfg.mcp_source {
            ss_paths.push((p.clone(), BackupCategory::Mcp));
        }
        if let Some(p) = &ss_cfg.skills_source {
            ss_paths.push((p.clone(), BackupCategory::SkillsAgents));
        }
        if let Some(p) = &ss_cfg.agents_source {
            ss_paths.push((p.clone(), BackupCategory::SkillsAgents));
        }
        if let Some(p) = &ss_cfg.extras_source {
            ss_paths.push((p.clone(), BackupCategory::SkillsAgents));
        }
        if let Some(p) = &ss_cfg.git_root {
            ss_paths.push((p.clone(), BackupCategory::SkillsAgents));
        }
        // Also capture any individual extra sources from config.yaml.
        let extra_list = match skillshare_sources(&skillshare_cfg_path, home) {
            Ok(list) => list,
            Err(err) if skillshare_needed => return Err(err),
            Err(_) => Vec::new(),
        };
        for p in extra_list {
            if !ss_paths.iter().any(|(existing, _)| existing == &p) {
                ss_paths.push((p, BackupCategory::SkillsAgents));
            }
        }
    }
    for (src, cat) in &ss_paths {
        if *cat != BackupCategory::Mcp || !path_exists(src)? {
            continue;
        }
        if relative_to_home(home, src).is_err() {
            non_migratable_set.insert(NonMigratableNotice {
                source_file: relative_to_home(home, &skillshare_cfg_path)
                    .unwrap_or_else(|_| skillshare_cfg_path.clone()),
                path: src.display().to_string(),
                reason: "Skillshare source path is outside HOME and cannot be captured".to_string(),
            });
            continue;
        }
        walk_categorized_tree(
            home,
            src,
            &omp_rel,
            *cat,
            &selected_categories,
            false,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }
    if path_exists(&skillshare_dir)? {
        walk_categorized_tree(
            home,
            &skillshare_dir,
            &omp_rel,
            BackupCategory::SkillsAgents,
            &selected_categories,
            false,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }
    for (src, cat) in ss_paths {
        if cat == BackupCategory::Mcp || !path_exists(&src)? {
            continue;
        }
        if relative_to_home(home, &src).is_err() {
            non_migratable_set.insert(NonMigratableNotice {
                source_file: relative_to_home(home, &skillshare_cfg_path)
                    .unwrap_or_else(|_| skillshare_cfg_path.clone()),
                path: src.display().to_string(),
                reason: "Skillshare source path is outside HOME and cannot be captured".to_string(),
            });
            continue;
        }
        walk_categorized_tree(
            home,
            &src,
            &omp_rel,
            cat,
            &selected_categories,
            false,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }

    // Walk portable Synapse tool config (ToolConfig) — NEVER state.json, .lock, logs, or secrets.env!
    let mut synapse_config_dirs = vec![synapse_config_dir.to_path_buf()];
    let default_synapse_dir = home.join(".config/synapse");
    if default_synapse_dir != synapse_config_dir {
        synapse_config_dirs.push(default_synapse_dir);
    }
    for dir in synapse_config_dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_portable_synapse_config_file(name_str) {
                continue;
            }
            walk_categorized_tree(
                home,
                &path,
                &omp_rel,
                BackupCategory::ToolConfig,
                &selected_categories,
                false,
                &mcp_overrides,
                &mut visited_paths,
                &mut planned_files,
                &mut skipped_counts,
                &mut omitted_runtime_sockets,
                &mut non_migratable_set,
                &mut reauth_set,
                &mut layout_link_targets,
            )?;
        }
    }

    // Walk Credentials category paths (for accurate preview counts when excluded, and capture when included).
    let credential_candidates = [
        (home.join(".ssh"), "SSH keys and config"),
        (config_parent.join("gh"), "GitHub CLI auth"),
        (config_parent.join("git"), "Git configuration"),
        (home.join(".gitconfig"), "Git configuration"),
        (home.join(".env"), "Home .env file"),
        (home.join(".zshenv"), "Zsh environment"),
        (home.join(".zprofile"), "Zsh profile"),
        (home.join(".zshrc"), "Zsh rc"),
        (home.join(".bash_profile"), "Bash profile"),
        (home.join(".bashrc"), "Bash rc"),
        (home.join(".profile"), "Shell profile"),
        (home.join(".config/fish"), "Fish shell config"),
    ];
    for (cand, label) in &credential_candidates {
        if !path_exists(cand)? {
            continue;
        }
        // Check for hardware-bound SSH keys to report in reauth_items.
        if cand == &home.join(".ssh") && cand.is_dir() {
            if let Ok(entries) = fs::read_dir(cand) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    if let Some(s) = fname.to_str() {
                        if s.contains("_sk") && !s.ends_with(".pub") {
                            reauth_set.insert(ReauthItem {
                                kind: "hardware-key".to_string(),
                                name: s.to_string(),
                                source: format!(".ssh/{s}"),
                                reason: "Hardware-bound FIDO2/SK SSH key requires physical security key or re-enrollment on the new machine".to_string(),
                            });
                        }
                    }
                }
            }
        }
        if !selected_categories.contains(&BackupCategory::Credentials)
            && matches!(
                *label,
                "SSH keys and config" | "GitHub CLI auth" | "Home .env file"
            )
        {
            let rel = relative_to_home(home, cand).unwrap_or_else(|_| cand.clone());
            reauth_set.insert(ReauthItem {
                kind: "cli-credential".to_string(),
                name: label.to_string(),
                source: rel.display().to_string(),
                reason: "Excluded by default in essentials backup; re-authenticate CLI tools on the new machine or opt into 'credentials'".to_string(),
            });
        }
        walk_categorized_tree(
            home,
            cand,
            &omp_rel,
            BackupCategory::Credentials,
            &selected_categories,
            false,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }

    // macOS Keychains (detected whenever Library/Keychains exists under HOME).
    let keychain_dir = home.join("Library/Keychains");
    if path_exists(&keychain_dir)? {
        if selected_categories.contains(&BackupCategory::Credentials) {
            includes_keychain = true;
            sensitive_warnings.push(
                "Library/Keychains is included under 'credentials'; Keychains are skipped on restore unless --restore-keychain is passed and are not a full OS migration."
                    .to_string(),
            );
        } else {
            reauth_set.insert(ReauthItem {
                kind: "os-keychain".to_string(),
                name: "OS Keychain".to_string(),
                source: "Library/Keychains".to_string(),
                reason: "OS Keychain items are excluded from essentials backups; sign in again on the new machine".to_string(),
            });
        }
        walk_categorized_tree(
            home,
            &keychain_dir,
            &omp_rel,
            BackupCategory::Credentials,
            &selected_categories,
            false,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }

    // Follow any intra-home symlink targets discovered inside selected categories
    // (for example, a symlinked profile dir or `.omp/skills -> ~/.config/skillshare/skills`).
    let mut seen_extra_targets: BTreeSet<(PathBuf, Option<BackupCategory>)> = BTreeSet::new();
    while !extra_symlink_targets.is_empty() {
        let batch = std::mem::take(&mut extra_symlink_targets);
        for (target_path, maybe_cat) in batch {
            if !seen_extra_targets.insert((target_path.clone(), maybe_cat)) {
                continue;
            }
            if path_exists(&target_path)? && relative_to_home(home, &target_path).is_ok() {
                match maybe_cat {
                    Some(cat) => walk_categorized_tree(
                        home,
                        &target_path,
                        &omp_rel,
                        cat,
                        &selected_categories,
                        false,
                        &mcp_overrides,
                        &mut visited_paths,
                        &mut planned_files,
                        &mut skipped_counts,
                        &mut omitted_runtime_sockets,
                        &mut non_migratable_set,
                        &mut reauth_set,
                        &mut layout_link_targets,
                    )?,
                    None => walk_extra_omp_root(
                        home,
                        &target_path,
                        &omp_rel,
                        None,
                        &selected_categories,
                        &mcp_overrides,
                        &mut visited_paths,
                        &mut planned_files,
                        &mut skipped_counts,
                        &mut omitted_runtime_sockets,
                        &mut non_migratable_set,
                        &mut reauth_set,
                        &mut extra_symlink_targets,
                        &mut layout_link_targets,
                        &mut deferred_layout_links,
                    )?,
                }
            }
        }
    }

    // Process explicit `--include` paths (always included regardless of category filter).
    for raw_inc in &options.include_paths {
        let abs = if raw_inc.is_absolute() {
            raw_inc.clone()
        } else {
            home.join(raw_inc)
        };
        let rel = relative_to_home(home, &abs)?;
        if !path_exists(&home.join(&rel))? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("--include path not found: {}", abs.display()),
            ));
        }
        custom_includes.push(rel.clone());
        let cat = classify_home_path(&rel, &omp_rel).unwrap_or(BackupCategory::ToolConfig);
        if cat == BackupCategory::Credentials || rel.starts_with("Library/Keychains") {
            sensitive_warnings.push(format!(
                "Custom --include path {} contains sensitive credentials or keychain data.",
                rel.display()
            ));
            if rel.starts_with("Library/Keychains") {
                includes_keychain = true;
            }
        }
        walk_categorized_tree(
            home,
            &home.join(&rel),
            &omp_rel,
            cat,
            &selected_categories,
            true,
            &mcp_overrides,
            &mut visited_paths,
            &mut planned_files,
            &mut skipped_counts,
            &mut omitted_runtime_sockets,
            &mut non_migratable_set,
            &mut reauth_set,
            &mut layout_link_targets,
        )?;
    }

    // Promote any structural layout directory symlinks (such as `~/.omp -> ~/dotfiles/omp`,
    // `.omp/profiles/work -> ~/work-omp`, or `.omp/agent -> ~/agent-state`) whose targets
    // contain selected entries, even when `omp-profiles` was excluded from capture.
    loop {
        let mut promoted = false;
        for link in &deferred_layout_links {
            if matches!(visited_paths.get(&link.link_rel), Some(None)) {
                continue;
            }
            if let (Some(filter), Some(pname)) = (&selected_profile_filter, &link.profile) {
                if !filter.contains(pname) {
                    continue;
                }
            }
            let Some(descendant_cat) = planned_files.iter().find_map(|p| {
                (p.relative == link.target_rel || p.relative.starts_with(&link.target_rel))
                    .then_some(p.category)
            }) else {
                continue;
            };
            let cat = if selected_categories.contains(&BackupCategory::OmpProfiles) {
                BackupCategory::OmpProfiles
            } else {
                descendant_cat
            };
            record_candidate_file(
                link.link_rel.clone(),
                cat,
                link.metadata.clone(),
                true,
                None,
                true,
                true,
                &mut visited_paths,
                &mut planned_files,
                &mut skipped_counts,
            );
            promoted = true;
        }
        if !promoted {
            break;
        }
    }

    // Sort planned files deterministically by relative path.
    planned_files.sort_by(|a, b| a.relative.cmp(&b.relative));

    // Scan selected text config files for host-specific non-migratable paths.
    for file in &planned_files {
        if file.is_symlink || !is_rebasable_text_config(&file.relative) {
            continue;
        }
        if file.metadata.len() > MAX_PREVIEW_SCAN_BYTES {
            continue;
        }
        let text = if let Some(bytes) = &file.override_bytes {
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            match fs::read_to_string(home.join(&file.relative)) {
                Ok(t) => t,
                Err(_) => continue,
            }
        };
        for finding in omp::scan_non_migratable_paths(&file.relative, &text, home, home) {
            non_migratable_set.insert(NonMigratableNotice {
                source_file: finding.source_file,
                path: finding.referenced_path,
                reason: finding.reason,
            });
        }
    }

    // Sensitive data warnings.
    if with_secrets && !secret_names_selected.is_empty() {
        sensitive_warnings.push(format!(
            "--with-secrets enabled: {} MCP credential value(s) will be encrypted inside the archive (names: {}).",
            secret_names_selected.len(),
            secret_names_selected.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if selected_categories.contains(&BackupCategory::Credentials) {
        sensitive_warnings.push(
            "Category 'credentials' is selected: private keys, CLI tokens, .env files, and shell configs will be encrypted inside the archive."
                .to_string(),
        );
    }
    if selected_categories.contains(&BackupCategory::Browser) {
        sensitive_warnings.push(
            "Category 'browser' is selected: browser profile cookies/session tokens may be included."
                .to_string(),
        );
    }
    if selected_categories.contains(&BackupCategory::Conversations) {
        sensitive_warnings.push(
            "Category 'conversations' is selected: chat transcripts and attached blobs may contain sensitive prompts or outputs."
                .to_string(),
        );
    }

    // Build category summaries & dependency notes.
    let mut category_summaries: BTreeMap<BackupCategory, CategorySummary> = BTreeMap::new();
    for &cat in &selected_categories {
        let mut dependency_notes = Vec::new();
        match cat {
            BackupCategory::Conversations => {
                dependency_notes
                    .push("conversations includes linked blobs and attachments".to_string());
            }
            BackupCategory::Mcp => {
                if !selected_categories.contains(&BackupCategory::OmpProfiles) {
                    dependency_notes.push(
                        "mcp preserves profile directory paths for each selected profile's mcp.json"
                            .to_string(),
                    );
                }
            }
            BackupCategory::Plugins => {
                dependency_notes.push(
                    "plugins preserves plugin settings alongside pinned sources and versions"
                        .to_string(),
                );
            }
            BackupCategory::ToolConfig => {
                dependency_notes.push(
                    "tool-config excludes machine-specific state.json Nix store paths and records portable versions instead"
                        .to_string(),
                );
            }
            _ => {}
        }
        category_summaries.insert(
            cat,
            CategorySummary {
                file_count: 0,
                estimated_uncompressed_bytes: 0,
                dependency_notes,
            },
        );
    }

    let mut total_file_count = 0usize;
    let mut total_estimated_uncompressed_bytes = 0u64;
    let mut entries: Vec<CapturedEntry> = Vec::with_capacity(planned_files.len());
    let mut top_roots: Vec<PathBuf> = Vec::new();

    for file in &planned_files {
        let size = file.override_bytes.as_ref().map_or(
            if file.is_symlink {
                0
            } else {
                file.metadata.len()
            },
            |b| b.len() as u64,
        );
        total_file_count += 1;
        total_estimated_uncompressed_bytes =
            total_estimated_uncompressed_bytes.saturating_add(size);

        let summary = category_summaries
            .entry(file.category)
            .or_insert_with(|| CategorySummary {
                file_count: 0,
                estimated_uncompressed_bytes: 0,
                dependency_notes: Vec::new(),
            });
        summary.file_count += 1;
        summary.estimated_uncompressed_bytes =
            summary.estimated_uncompressed_bytes.saturating_add(size);

        entries.push(CapturedEntry {
            relative: file.relative.clone(),
            category: file.category,
            size,
            is_symlink: file.is_symlink,
        });

        if let Some(first) = file.relative.components().next() {
            let root = PathBuf::from(first.as_os_str());
            if !top_roots.contains(&root) {
                top_roots.push(root);
            }
        }
    }
    top_roots.sort();

    let selected_plan_items: Vec<CategoryPlanItem> = selected_categories
        .iter()
        .map(|&cat| {
            let summary = category_summaries.get(&cat);
            CategoryPlanItem {
                category: cat,
                description: cat.description().to_string(),
                file_count: summary.map_or(0, |s| s.file_count),
                estimated_uncompressed_bytes: summary.map_or(0, |s| s.estimated_uncompressed_bytes),
                dependency_notes: summary
                    .map(|s| s.dependency_notes.clone())
                    .unwrap_or_default(),
            }
        })
        .collect();

    let excluded_plan_items: Vec<ExcludedCategoryItem> = excluded_categories
        .iter()
        .map(|&cat| {
            let (count, bytes) = skipped_counts.get(&cat).copied().unwrap_or((0, 0));
            ExcludedCategoryItem {
                category: cat,
                description: cat.description().to_string(),
                skipped_file_count: count,
                skipped_estimated_bytes: bytes,
            }
        })
        .collect();

    let reauth_items: Vec<ReauthItem> = reauth_set.into_iter().collect();
    let external_dependencies: Vec<ExternalDepSummary> = external_deps_set.into_iter().collect();
    let non_migratable_paths: Vec<NonMigratableNotice> = non_migratable_set.into_iter().collect();
    let profile_names: Vec<String> = captured_profiles.iter().map(|p| p.name.clone()).collect();

    let plan = CapturePlan {
        preset: options.preset,
        is_custom_selection,
        destination: options
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from("<unspecified>")),
        selected_categories: selected_plan_items,
        excluded_categories: excluded_plan_items,
        total_file_count,
        total_estimated_uncompressed_bytes,
        size_note: "Estimated uncompressed source size only; not the final encrypted archive size."
            .to_string(),
        profiles: profile_names,
        active_profile: active_profile.clone(),
        with_secrets,
        secret_names_selected: secret_names_selected.into_iter().collect(),
        reauth_items_if_omitted: reauth_items.clone(),
        sensitive_warnings,
        omitted_runtime_sockets,
        scope_explanation: SCOPE_EXPLANATION.to_string(),
    };

    let included_entry_paths: BTreeSet<PathBuf> =
        entries.iter().map(|e| e.relative.clone()).collect();
    layout_link_targets.retain(|link, _| included_entry_paths.contains(link));
    mcp_secret_sources
        .values_mut()
        .for_each(|srcs| srcs.retain(|p| included_entry_paths.contains(p)));
    mcp_secret_sources.retain(|_, srcs| !srcs.is_empty());

    let manifest = ManifestV2 {
        version: 2,
        preset: options.preset,
        selected_categories,
        excluded_categories,
        category_summaries,
        home: home.to_path_buf(),
        omp: omp_rel,
        config: config_rel,
        profiles: captured_profiles,
        active_profile,
        versions: tool_versions,
        roots: top_roots,
        entries,
        mcp_secrets,
        reauth_items,
        external_dependencies,
        layout_metadata: layout.clone(),
        non_migratable_paths,
        includes_keychain,
        custom_includes,
        layout_link_targets,
        mcp_secret_sources,
    };

    validate_manifest_v2(&manifest)?;

    Ok(BuiltCapture {
        plan,
        manifest,
        files: planned_files,
    })
}

fn read_tool_versions(config_dir: &Path) -> ToolVersions {
    let mut versions = ToolVersions {
        synapse: env!("CARGO_PKG_VERSION").to_string(),
        ..ToolVersions::default()
    };
    if let Ok(st) = state::read(config_dir) {
        versions.omp = st.packages.get("omp").map(|p| p.version.clone());
        versions.herdr = st.packages.get("herdr").map(|p| p.version.clone());
        versions.skillshare = st.packages.get("skillshare").map(|p| p.version.clone());
    }
    versions
}

#[allow(clippy::too_many_arguments)]
fn inspect_profile(
    home: &Path,
    profile: &omp::OmpProfileDir,
    profile_rel: &Path,
    selected_categories: &BTreeSet<BackupCategory>,
    with_secrets: bool,
    mcp_secrets: &mut BTreeMap<String, String>,
    mcp_secret_sources: &mut BTreeMap<String, BTreeSet<PathBuf>>,
    secret_names_selected: &mut BTreeSet<String>,
    mcp_overrides: &mut BTreeMap<PathBuf, Vec<u8>>,
    reauth_set: &mut BTreeSet<ReauthItem>,
    external_deps_set: &mut BTreeSet<ExternalDepSummary>,
    non_migratable_set: &mut BTreeSet<NonMigratableNotice>,
) -> io::Result<CapturedProfile> {
    let has_settings = [
        "config.yml",
        "config.yaml",
        "config.json",
        "settings.json",
        "agent/config.yml",
        "agent/config.yaml",
        "agent/config.json",
        "agent/settings.json",
    ]
    .iter()
    .any(|rel| profile.path.join(rel).is_file());

    let mut has_mcp = false;
    let mut mcp_servers = BTreeSet::new();
    for mcp_sub in ["agent/mcp.json", "mcp.json"] {
        let mcp_path = profile.path.join(mcp_sub);
        if mcp_path.is_file() {
            has_mcp = true;
            let rel = profile_rel.join(mcp_sub);
            let servers = inspect_single_mcp_file(
                &mcp_path,
                &rel,
                &profile.name,
                home,
                selected_categories.contains(&BackupCategory::Mcp),
                with_secrets,
                mcp_secrets,
                mcp_secret_sources,
                secret_names_selected,
                mcp_overrides,
                reauth_set,
                external_deps_set,
                non_migratable_set,
            )?;
            mcp_servers.extend(servers);
        }
    }

    let mut has_plugins = false;
    let mut plugins = Vec::new();
    for lock_sub in [
        "omp-plugins.lock.json",
        "agent/omp-plugins.lock.json",
        "plugins.json",
        "agent/plugins.json",
    ] {
        let lock_path = profile.path.join(lock_sub);
        if lock_path.is_file() {
            has_plugins = true;
            let found = inspect_plugin_lockfile(
                &lock_path,
                &profile.name,
                selected_categories.contains(&BackupCategory::Plugins),
                external_deps_set,
            );
            plugins.extend(found);
        }
    }
    if profile.path.join("plugins").is_dir() || profile.path.join("agent/plugins").is_dir() {
        has_plugins = true;
    }
    plugins.sort_by(|a, b| a.name.cmp(&b.name));
    plugins.dedup_by(|a, b| a.name == b.name);

    let target_relative_path = profile
        .path
        .canonicalize()
        .ok()
        .and_then(|c| c.strip_prefix(home).ok().map(Path::to_path_buf))
        .filter(|t| t != profile_rel);

    Ok(CapturedProfile {
        name: profile.name.clone(),
        relative_path: profile_rel.to_path_buf(),
        target_relative_path,
        has_settings,
        has_mcp,
        has_plugins,
        mcp_servers: mcp_servers.into_iter().collect(),
        plugins,
    })
}

#[allow(clippy::too_many_arguments)]
fn inspect_single_mcp_file(
    mcp_path: &Path,
    rel: &Path,
    profile_name: &str,
    home: &Path,
    mcp_selected: bool,
    with_secrets: bool,
    mcp_secrets: &mut BTreeMap<String, String>,
    mcp_secret_sources: &mut BTreeMap<String, BTreeSet<PathBuf>>,
    secret_names_selected: &mut BTreeSet<String>,
    mcp_overrides: &mut BTreeMap<PathBuf, Vec<u8>>,
    reauth_set: &mut BTreeSet<ReauthItem>,
    external_deps_set: &mut BTreeSet<ExternalDepSummary>,
    non_migratable_set: &mut BTreeSet<NonMigratableNotice>,
) -> io::Result<Vec<String>> {
    let text = fs::read_to_string(mcp_path)?;
    let Ok(mut doc) = serde_json::from_str::<Value>(&text) else {
        return Ok(Vec::new());
    };

    let mut servers_list = Vec::new();
    if let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) {
        for name in servers.keys() {
            servers_list.push(name.clone());
        }
        servers_list.sort();
    }

    if mcp_selected {
        for (server_name, cmd) in omp::extract_mcp_commands(&doc) {
            external_deps_set.insert(ExternalDepSummary {
                name: cmd,
                kind: "mcp-command".to_string(),
                source: format!("{profile_name}:{server_name}"),
                required_version: None,
            });
        }
        for finding in omp::scan_non_migratable_paths(rel, &text, home, home) {
            non_migratable_set.insert(NonMigratableNotice {
                source_file: finding.source_file,
                path: finding.referenced_path,
                reason: finding.reason,
            });
        }
    }

    // Collect referenced env variables AND externalize any literal secrets in mcp.json.
    let mut referenced_vars: BTreeSet<String> = BTreeSet::new();
    collect_mcp_env_refs(&doc, &mut referenced_vars);
    collect_bare_mcp_env_refs(&doc, &mut referenced_vars);

    let resolved_rel = relative_to_home(home, mcp_path).ok().filter(|p| p != rel);

    let mut literal_secrets: BTreeMap<String, String> = BTreeMap::new();
    let sanitized = externalize_literal_mcp_secrets(profile_name, &mut doc, &mut literal_secrets);
    if sanitized && mcp_selected {
        let encoded = serde_json::to_vec_pretty(&doc).map_err(invalid)?;
        mcp_overrides.insert(rel.to_path_buf(), encoded.clone());
        if let Some(resolved_rel) = &resolved_rel {
            mcp_overrides.insert(resolved_rel.clone(), encoded);
        }
    }

    if mcp_selected {
        let mut all_secret_vars: BTreeSet<String> = referenced_vars;
        all_secret_vars.extend(literal_secrets.keys().cloned());

        for var in all_secret_vars {
            if !secrets::valid_env_name(&var) {
                continue;
            }
            let resolved = literal_secrets
                .get(&var)
                .cloned()
                .or_else(|| env::var(&var).ok().filter(|v| !v.is_empty()));

            if with_secrets {
                if let Some(value) = resolved {
                    if value.contains('\0') {
                        return Err(invalid(format!(
                            "MCP secret environment variable {var:?} contains a NUL byte"
                        )));
                    }
                    if let Some(existing) = mcp_secrets.get(&var) {
                        if existing != &value {
                            return Err(invalid(format!(
                                "conflicting values for MCP secret {var:?} across profiles or servers"
                            )));
                        }
                    } else {
                        mcp_secrets.insert(var.clone(), value);
                    }
                    let sources = mcp_secret_sources.entry(var.clone()).or_default();
                    sources.insert(rel.to_path_buf());
                    if let Some(resolved_rel) = &resolved_rel {
                        sources.insert(resolved_rel.clone());
                    }
                    secret_names_selected.insert(var);
                } else {
                    reauth_set.insert(ReauthItem {
                        kind: "mcp-credential".to_string(),
                        name: var,
                        source: rel.display().to_string(),
                        reason: "Referenced MCP credential was not set in environment during capture; export it on the target machine".to_string(),
                    });
                }
            } else {
                reauth_set.insert(ReauthItem {
                    kind: "mcp-credential".to_string(),
                    name: var,
                    source: rel.display().to_string(),
                    reason: "MCP credential excluded by default (secret-free backup); set on target machine or re-capture with --with-secrets".to_string(),
                });
            }
        }
    }

    Ok(servers_list)
}

fn is_non_secret_builtin_env(name: &str) -> bool {
    matches!(
        name,
        "HOME"
            | "USER"
            | "LOGNAME"
            | "PATH"
            | "PWD"
            | "SHELL"
            | "TMPDIR"
            | "TERM"
            | "LANG"
            | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_STATE_HOME"
            | "PI_CONFIG_DIR"
            | "PI_CODING_AGENT_DIR"
            | "OMP_PROFILE"
            | "PI_PROFILE"
    )
}

fn collect_mcp_env_refs(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for v in map.values() {
                collect_mcp_env_refs(v, out);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_mcp_env_refs(v, out);
            }
        }
        Value::String(text) => {
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'$' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                        if let Some(end) = text[i + 2..].find('}') {
                            let inner = &text[i + 2..i + 2 + end];
                            let name = inner
                                .split_once(":-")
                                .or_else(|| inner.split_once('-'))
                                .map_or(inner, |(n, _)| n);
                            if secrets::valid_env_name(name) && !is_non_secret_builtin_env(name) {
                                out.insert(name.to_string());
                            }
                            i += 3 + end;
                            continue;
                        }
                    } else {
                        let start = i + 1;
                        let mut end = start;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        if end > start {
                            let name = &text[start..end];
                            if secrets::valid_env_name(name) && !is_non_secret_builtin_env(name) {
                                out.insert(name.to_string());
                            }
                            i = end;
                            continue;
                        }
                    }
                }
                i += 1;
            }
        }
        _ => {}
    }
}

fn is_bare_env_map_ref(key: &str, text: &str) -> bool {
    let trimmed = text.trim();
    !is_non_secret_builtin_env(trimmed)
        && secrets::valid_env_name(trimmed)
        && (trimmed == key || trimmed.starts_with("SYNAPSE_MCP_"))
}

fn collect_bare_mcp_env_refs(doc: &Value, out: &mut BTreeSet<String>) {
    let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) else {
        return;
    };
    for server_val in servers.values() {
        let Some(server) = server_val.as_object() else {
            continue;
        };
        if let Some(env_map) = server.get("env").and_then(Value::as_object) {
            for (key, val) in env_map {
                if let Some(text) = val.as_str() {
                    if is_bare_env_map_ref(key, text) {
                        out.insert(text.trim().to_string());
                    }
                }
            }
        }
        if let Some(headers) = server.get("headers").and_then(Value::as_object) {
            for val in headers.values() {
                if let Some(text) = val.as_str() {
                    let trimmed = text.trim();
                    let token = trimmed.strip_prefix("Bearer ").unwrap_or(trimmed).trim();
                    if token.starts_with("SYNAPSE_MCP_") && secrets::valid_env_name(token) {
                        out.insert(token.to_string());
                    }
                }
            }
        }
        for container in ["auth", "oauth"] {
            if let Some(obj) = server.get(container).and_then(Value::as_object) {
                for val in obj.values() {
                    if let Some(text) = val.as_str() {
                        let trimmed = text.trim();
                        if trimmed.starts_with("SYNAPSE_MCP_") && secrets::valid_env_name(trimmed) {
                            out.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
}

fn is_sensitive_auth_field(name: &str) -> bool {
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

fn sanitize_env_segment(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "MCP".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_namespaced_secret_var(
    profile_name: &str,
    server_name: &str,
    field_kind: &str,
    key: &str,
    extracted: &BTreeMap<String, String>,
) -> String {
    let base = format!(
        "SYNAPSE_MCP_{}_{}_{}_{}",
        sanitize_env_segment(profile_name),
        sanitize_env_segment(server_name),
        sanitize_env_segment(field_kind),
        sanitize_env_segment(key)
    );
    if !extracted.contains_key(&base) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if !extracted.contains_key(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

fn is_braced_env_ref(segment: &str) -> bool {
    let mut rest = segment;
    while let Some(pos) = rest.find("${") {
        let after = &rest[pos + 2..];
        let Some(end) = after.find('}') else {
            return false;
        };
        let inner = &after[..end];
        let name = inner
            .split_once(":-")
            .or_else(|| inner.split_once('-'))
            .map_or(inner, |(n, _)| n);
        if secrets::valid_env_name(name) {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn is_supported_env_reference(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.starts_with('!') || is_braced_env_ref(trimmed) {
        return true;
    }
    let token = trimmed.strip_prefix("Bearer ").unwrap_or(trimmed).trim();
    if let Some(name) = token.strip_prefix('$') {
        return secrets::valid_env_name(name);
    }
    token.starts_with("SYNAPSE_MCP_") && secrets::valid_env_name(token)
}

fn externalize_literal_mcp_secrets(
    profile_name: &str,
    doc: &mut Value,
    extracted: &mut BTreeMap<String, String>,
) -> bool {
    let mut changed = false;
    let Some(servers) = doc.get_mut("mcpServers").and_then(Value::as_object_mut) else {
        return false;
    };
    for (server_name, server_val) in servers.iter_mut() {
        let Some(server) = server_val.as_object_mut() else {
            continue;
        };
        if let Some(env_map) = server.get_mut("env").and_then(Value::as_object_mut) {
            for (key, val) in env_map.iter_mut() {
                let Some(text) = val.as_str() else {
                    continue;
                };
                if text.is_empty()
                    || is_supported_env_reference(text)
                    || is_bare_env_map_ref(key, text)
                    || (text == key && is_non_secret_builtin_env(text))
                {
                    continue;
                }
                let env_name =
                    unique_namespaced_secret_var(profile_name, server_name, "ENV", key, extracted);
                extracted.insert(env_name.clone(), text.to_string());
                *val = Value::String(format!("${{{env_name}}}"));
                changed = true;
            }
        }
        if let Some(headers) = server.get_mut("headers").and_then(Value::as_object_mut) {
            for (header, val) in headers.iter_mut() {
                let Some(text) = val.as_str() else {
                    continue;
                };
                if text.is_empty() || is_supported_env_reference(text) {
                    continue;
                }
                let env_name = unique_namespaced_secret_var(
                    profile_name,
                    server_name,
                    "HDR",
                    header,
                    extracted,
                );
                if let Some(token) = text.strip_prefix("Bearer ") {
                    if !token.is_empty() && !is_supported_env_reference(token) {
                        extracted.insert(env_name.clone(), token.to_string());
                        *val = Value::String(format!("Bearer ${{{env_name}}}"));
                        changed = true;
                        continue;
                    }
                }
                extracted.insert(env_name.clone(), text.to_string());
                *val = Value::String(format!("${{{env_name}}}"));
                changed = true;
            }
        }
        for container in ["auth", "oauth"] {
            let field_kind = if container == "auth" { "AUTH" } else { "OAUTH" };
            let Some(obj) = server.get_mut(container).and_then(Value::as_object_mut) else {
                continue;
            };
            for (field_name, val) in obj.iter_mut() {
                if !is_sensitive_auth_field(field_name) {
                    continue;
                }
                let Some(text) = val.as_str() else {
                    continue;
                };
                if text.is_empty() || is_supported_env_reference(text) {
                    continue;
                }
                let env_name = unique_namespaced_secret_var(
                    profile_name,
                    server_name,
                    field_kind,
                    field_name,
                    extracted,
                );
                extracted.insert(env_name.clone(), text.to_string());
                *val = Value::String(format!("${{{env_name}}}"));
                changed = true;
            }
        }
    }
    changed
}

fn inspect_plugin_lockfile(
    path: &Path,
    profile_name: &str,
    plugins_selected: bool,
    external_deps_set: &mut BTreeSet<ExternalDepSummary>,
) -> Vec<CapturedPluginRef> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    let mut refs = Vec::new();
    if let Some(map) = doc.get("plugins").and_then(Value::as_object) {
        for (name, val) in map {
            let version = val
                .get("version")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let source = val
                .get("source")
                .or_else(|| val.get("spec"))
                .or_else(|| val.get("origin"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let has_settings = val
                .get("settings")
                .is_some_and(|s| s.as_object().is_some_and(|o| !o.is_empty()));
            if plugins_selected {
                if let Some(src) = &source {
                    external_deps_set.insert(ExternalDepSummary {
                        name: name.clone(),
                        kind: "omp-plugin".to_string(),
                        source: format!("{profile_name}:{src}"),
                        required_version: version.clone(),
                    });
                }
            }
            refs.push(CapturedPluginRef {
                name: name.clone(),
                version,
                source,
                has_settings,
            });
        }
    }
    refs
}

fn is_portable_synapse_config_file(name: &str) -> bool {
    if matches!(
        name,
        "state.json" | ".lock" | "install.log" | "auto-update.log" | "secrets.env" | "secrets.fish"
    ) || name.starts_with(".state.json.tmp")
        || name.starts_with('.')
    {
        return false;
    }
    matches!(
        Path::new(name).extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml" | "toml" | "json")
    )
}

fn is_rebasable_text_config(rel: &Path) -> bool {
    matches!(
        rel.extension().and_then(|e| e.to_str()),
        Some("json" | "yml" | "yaml" | "toml")
    )
}

fn is_registry_plugin_spec(spec: &str) -> bool {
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
    ]
    .iter()
    .any(|prefix| spec.starts_with(prefix))
        && !spec.starts_with('/')
        && !spec.starts_with("./")
        && !spec.starts_with("../")
        && !spec.starts_with("~/")
}

fn discover_unmanaged_plugin_names(profile_dir: &Path) -> BTreeSet<String> {
    let plugins_dir = profile_dir.join("plugins");
    let lock_plugins: BTreeSet<String> =
        fs::read_to_string(plugins_dir.join("omp-plugins.lock.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| {
                v.get("plugins")
                    .and_then(Value::as_object)
                    .map(|plugins| plugins.keys().cloned().collect())
            })
            .unwrap_or_default();
    let pkg_deps: BTreeMap<String, String> = fs::read_to_string(plugins_dir.join("package.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("dependencies")
                .and_then(Value::as_object)
                .map(|deps| {
                    deps.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
        })
        .unwrap_or_default();

    let mut names: BTreeSet<String> = lock_plugins;
    names.extend(pkg_deps.keys().cloned());

    let mut unmanaged = BTreeSet::new();
    for name in names {
        let is_managed_registry = pkg_deps
            .get(&name)
            .is_some_and(|spec| is_registry_plugin_spec(spec));
        let is_pinned_git = pkg_deps.get(&name).is_some_and(|spec| {
            spec.rsplit_once('#').is_some_and(|(_, rev)| {
                !rev.is_empty() && !spec.starts_with("file:") && !spec.starts_with("link:")
            })
        });
        if !is_managed_registry && !is_pinned_git {
            unmanaged.insert(name);
        }
    }
    unmanaged
}

fn is_omp_credential_filename(file_name: &str) -> bool {
    matches!(
        file_name,
        ".env" | "auth.json" | "oauth.json" | "tokens.json" | "credentials.json"
    ) || file_name.starts_with("oauth-")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
}

fn classify_omp_subpath(subpath: &Path) -> BackupCategory {
    classify_omp_subpath_with_plugins(subpath, &BTreeSet::new())
}

fn classify_omp_subpath_with_plugins(
    subpath: &Path,
    unmanaged_plugins: &BTreeSet<String>,
) -> BackupCategory {
    let file_name = subpath
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if !unmanaged_plugins.is_empty() {
        let raw_parts: Vec<&str> = subpath
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .collect();
        if raw_parts.len() >= 3 && raw_parts[0] == "plugins" && raw_parts[1] == "node_modules" {
            let (pkg_name, inner_start) = if raw_parts[2].starts_with('@') && raw_parts.len() >= 4 {
                (format!("{}/{}", raw_parts[2], raw_parts[3]), 4)
            } else {
                (raw_parts[2].to_string(), 3)
            };
            if unmanaged_plugins.contains(&pkg_name) {
                let inner_parts = &raw_parts[inner_start..];
                if inner_parts.iter().any(|p| {
                    matches!(
                        p.to_ascii_lowercase().as_str(),
                        "node_modules"
                            | ".git"
                            | ".cache"
                            | "cache"
                            | "caches"
                            | "downloads"
                            | "tmp"
                            | "logs"
                            | "__pycache__"
                            | "target"
                            | ".npm"
                            | ".pnpm-store"
                            | ".turbo"
                            | ".pytest_cache"
                    )
                }) {
                    return BackupCategory::Caches;
                }
                if is_omp_credential_filename(&file_name) {
                    return BackupCategory::Credentials;
                }
                return BackupCategory::Plugins;
            }
        }
    }

    let components: Vec<String> = subpath
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();

    // Browser profiles & headless browser dirs.
    if components.iter().any(|c| {
        matches!(
            c.as_str(),
            "browser-profiles" | "omp.browser.headless.profile" | "playwright" | "chromium"
        )
    }) {
        return BackupCategory::Browser;
    }

    // Caches, downloads, logs, tmp, node_modules, and remaining runtime dirs under `run/`.
    if components.iter().any(|c| {
        matches!(
            c.as_str(),
            "cache" | "caches" | "downloads" | "tmp" | "logs" | "node_modules" | "__pycache__"
        )
    }) || components.first().map(String::as_str) == Some("run")
    {
        return BackupCategory::Caches;
    }

    // Conversations & coupled blobs/attachments as a single dependency unit.
    if components.iter().any(|c| {
        matches!(
            c.as_str(),
            "sessions"
                | "conversations"
                | "history"
                | "chats"
                | "transcripts"
                | "blobs"
                | "attachments"
                | "media"
                | "artifacts"
        )
    }) || file_name.ends_with(".jsonl")
        || file_name.starts_with("session.db")
        || file_name.starts_with("sessions.db")
        || file_name == "history"
    {
        return BackupCategory::Conversations;
    }

    // Memories.
    if components
        .iter()
        .any(|c| matches!(c.as_str(), "banks" | "memories" | "memory" | "knowledge"))
        || file_name.starts_with("memory.db")
        || file_name.starts_with("mnemopi.db")
    {
        return BackupCategory::Memories;
    }

    // Credentials / OAuth / .env inside OMP.
    if is_omp_credential_filename(&file_name) {
        return BackupCategory::Credentials;
    }

    // MCP definitions.
    if matches!(file_name.as_str(), "mcp.json" | "mcp.yaml" | "mcp.yml")
        || components.iter().any(|c| c == "mcp")
    {
        return BackupCategory::Mcp;
    }

    // Plugins (excluding caches/node_modules already matched above).
    if matches!(
        file_name.as_str(),
        "omp-plugins.lock.json"
            | "plugins.json"
            | "plugins.lock.json"
            | "plugins.yaml"
            | "plugins.yml"
    ) || components
        .iter()
        .any(|c| matches!(c.as_str(), "plugins" | "extensions"))
    {
        return BackupCategory::Plugins;
    }

    // Local skills & agents under OMP.
    if components
        .iter()
        .any(|c| matches!(c.as_str(), "skills" | "agents"))
    {
        return BackupCategory::SkillsAgents;
    }

    BackupCategory::OmpProfiles
}

fn classify_home_path(rel_to_home: &Path, omp_rel: &Path) -> Option<BackupCategory> {
    if let Ok(under_omp) = rel_to_home.strip_prefix(omp_rel) {
        if let Ok(after_profiles) = under_omp.strip_prefix("profiles") {
            let mut comps = after_profiles.components();
            if matches!(comps.next(), Some(Component::Normal(_))) {
                let sub = comps.as_path();
                if !sub.as_os_str().is_empty() {
                    return Some(classify_omp_subpath(sub));
                }
            }
        }
        return Some(classify_omp_subpath(under_omp));
    }
    if rel_to_home.starts_with(".config/skillshare") {
        return Some(BackupCategory::SkillsAgents);
    }
    if rel_to_home.starts_with(".config/synapse") {
        return Some(BackupCategory::ToolConfig);
    }
    if rel_to_home.starts_with(".ssh")
        || rel_to_home.starts_with(".config/gh")
        || rel_to_home.starts_with(".config/git")
        || rel_to_home.starts_with(".config/fish")
        || rel_to_home.starts_with("Library/Keychains")
        || matches!(
            rel_to_home.to_str(),
            Some(
                ".gitconfig"
                    | ".env"
                    | ".zshenv"
                    | ".zprofile"
                    | ".zshrc"
                    | ".bash_profile"
                    | ".bashrc"
                    | ".profile"
            )
        )
    {
        return Some(BackupCategory::Credentials);
    }
    None
}

fn is_oauth_like_file(rel: &Path) -> bool {
    let fname = rel
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        fname.as_str(),
        "auth.json" | "oauth.json" | "tokens.json" | "credentials.json"
    ) || fname.starts_with("oauth-")
}

#[allow(clippy::too_many_arguments)]
fn walk_omp_tree(
    home: &Path,
    omp_dir: &Path,
    omp_rel: &Path,
    profile_filter: Option<&BTreeSet<String>>,
    selected_categories: &BTreeSet<BackupCategory>,
    mcp_overrides: &BTreeMap<PathBuf, Vec<u8>>,
    unmanaged_plugins: &BTreeMap<String, BTreeSet<String>>,
    visited: &mut BTreeMap<PathBuf, Option<(BackupCategory, u64)>>,
    planned: &mut Vec<PlannedFile>,
    skipped_counts: &mut BTreeMap<BackupCategory, (usize, u64)>,
    omitted_runtime_sockets: &mut usize,
    non_migratable: &mut BTreeSet<NonMigratableNotice>,
    reauth: &mut BTreeSet<ReauthItem>,
    extra_symlink_targets: &mut Vec<(PathBuf, Option<BackupCategory>)>,
    layout_link_targets: &mut BTreeMap<PathBuf, PathBuf>,
    deferred_layout_links: &mut Vec<DeferredLayoutLink>,
) -> io::Result<()> {
    let mut pending = vec![OmpWalkItem {
        path: omp_dir.to_path_buf(),
        logical_under_omp: None,
    }];
    let mut visited_root_target = false;
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some(item) = pending.pop() {
        let path = item.path;
        let logical_under_omp = item.logical_under_omp;
        let rel = match path.strip_prefix(home) {
            Ok(r) => clean_relative_path(r)?,
            Err(_) => continue,
        };
        if logical_under_omp.is_none() && (path == omp_dir || rel == omp_rel) {
            let root_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            if root_meta.file_type().is_symlink() {
                let include_root = selected_categories.contains(&BackupCategory::OmpProfiles);
                if !visited_root_target {
                    visited_root_target = true;
                    if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        BackupCategory::OmpProfiles,
                        include_root,
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        Some(deferred_layout_links),
                        None,
                    )? {
                        let target_in_home = relative_to_home(home, &canonical_target)
                            .map(|r| home.join(r))
                            .unwrap_or(canonical_target);
                        if target_in_home != path {
                            pending.push(OmpWalkItem {
                                path: target_in_home,
                                logical_under_omp: None,
                            });
                        }
                    }
                }
                record_candidate_file(
                    rel,
                    BackupCategory::OmpProfiles,
                    root_meta,
                    true,
                    None,
                    include_root,
                    false,
                    visited,
                    planned,
                    skipped_counts,
                );
                continue;
            }
            let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if visited_dirs.insert(dir_key) {
                for entry in fs::read_dir(&path)? {
                    pending.push(OmpWalkItem {
                        path: entry?.path(),
                        logical_under_omp: None,
                    });
                }
            }
            continue;
        }
        let under_omp = logical_under_omp
            .as_deref()
            .unwrap_or_else(|| rel.strip_prefix(omp_rel).unwrap_or(&rel));
        if omp::is_ephemeral_runtime_path(&rel, omp_rel)
            || omp::is_ephemeral_runtime_path(under_omp, Path::new(""))
        {
            *omitted_runtime_sockets += 1;
            continue;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let ftype = metadata.file_type();
        if ftype.is_socket() {
            if is_omp_runtime_socket(&path, &[omp_dir.to_path_buf()]) {
                *omitted_runtime_sockets += 1;
                continue;
            }
            return Err(invalid(format!(
                "cannot back up socket {}; stop applications using this data",
                path.display()
            )));
        }

        // Determine which profile this path belongs to, and strip `profiles/<name>/` for classification.
        let (profile_name, classify_sub) = if let Ok(after_profiles) =
            under_omp.strip_prefix("profiles")
        {
            let mut comps = after_profiles.components();
            match comps.next() {
                Some(Component::Normal(p)) => {
                    let pname = p.to_string_lossy().into_owned();
                    let rest = comps.as_path();
                    (Some(pname), rest)
                }
                _ => {
                    if ftype.is_dir() {
                        let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                        if visited_dirs.insert(dir_key) {
                            for entry in fs::read_dir(&path)? {
                                let entry = entry?;
                                pending.push(OmpWalkItem {
                                    path: entry.path(),
                                    logical_under_omp: logical_under_omp
                                        .as_ref()
                                        .map(|base| base.join(entry.file_name())),
                                });
                            }
                        }
                    } else if ftype.is_symlink() {
                        let include_profiles =
                            selected_categories.contains(&BackupCategory::OmpProfiles);
                        if let Ok(target) = resolve_link_target(&path) {
                            if !target.starts_with(home) {
                                if include_profiles {
                                    non_migratable.insert(NonMigratableNotice {
                                        source_file: rel.clone(),
                                        path: target.display().to_string(),
                                        reason: "symlinked profiles directory points outside HOME"
                                            .to_string(),
                                    });
                                }
                            } else if target.is_dir() {
                                if target.starts_with(home.join("Library/Keychains")) {
                                    if include_profiles {
                                        return Err(invalid(format!(
                                                "link {} depends on Keychain files that are skipped by default",
                                                path.display()
                                            )));
                                    }
                                } else if let Some(canonical_target) =
                                    collect_intra_home_link_chain(
                                        &path,
                                        home,
                                        BackupCategory::OmpProfiles,
                                        include_profiles,
                                        visited,
                                        planned,
                                        skipped_counts,
                                        layout_link_targets,
                                        Some(deferred_layout_links),
                                        None,
                                    )?
                                {
                                    let target_in_home = relative_to_home(home, &canonical_target)
                                        .map(|r| home.join(r))
                                        .unwrap_or(canonical_target);
                                    pending.push(OmpWalkItem {
                                        path: target_in_home,
                                        logical_under_omp: Some(under_omp.to_path_buf()),
                                    });
                                }
                            }
                        }
                        record_candidate_file(
                            rel,
                            BackupCategory::OmpProfiles,
                            metadata,
                            true,
                            None,
                            include_profiles,
                            false,
                            visited,
                            planned,
                            skipped_counts,
                        );
                    }
                    continue;
                }
            }
        } else {
            (Some(omp::DEFAULT_PROFILE.to_string()), under_omp)
        };

        if let (Some(filter), Some(pname)) = (profile_filter, &profile_name) {
            if !filter.contains(pname) {
                continue;
            }
        }

        // If `path` is the profile directory itself (`profiles/<name>`), recurse if dir or follow symlink.
        if classify_sub.as_os_str().is_empty() {
            if ftype.is_dir() {
                let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if visited_dirs.insert(dir_key) {
                    for entry in fs::read_dir(&path)? {
                        let entry = entry?;
                        pending.push(OmpWalkItem {
                            path: entry.path(),
                            logical_under_omp: logical_under_omp
                                .as_ref()
                                .map(|base| base.join(entry.file_name())),
                        });
                    }
                }
                continue;
            } else if ftype.is_symlink() {
                // Symlinked profile directory: record link (and any intermediate links inside HOME)
                // under OmpProfiles, then classify its canonical target contents individually.
                let include_profile = selected_categories.contains(&BackupCategory::OmpProfiles);
                let scheduled = collect_intra_home_link_chain(
                    &path,
                    home,
                    BackupCategory::OmpProfiles,
                    include_profile,
                    visited,
                    planned,
                    skipped_counts,
                    layout_link_targets,
                    Some(deferred_layout_links),
                    profile_name.as_deref(),
                )?;
                match scheduled {
                    Some(target) => {
                        if target.starts_with(home.join("Library/Keychains")) && include_profile {
                            return Err(invalid(format!(
                                "link {} depends on Keychain files that are skipped by default",
                                path.display()
                            )));
                        }
                        extra_symlink_targets.push((target, None));
                    }
                    None => {
                        if let Ok(target) = resolve_link_target(&path) {
                            if !target.starts_with(home) {
                                non_migratable.insert(NonMigratableNotice {
                                    source_file: rel.clone(),
                                    path: target.display().to_string(),
                                    reason: "symlinked profile points outside HOME".to_string(),
                                });
                            }
                        }
                    }
                }
                record_candidate_file(
                    rel,
                    BackupCategory::OmpProfiles,
                    metadata,
                    true,
                    None,
                    include_profile,
                    false,
                    visited,
                    planned,
                    skipped_counts,
                );
                continue;
            }
        }

        // Skip `.git` directories inside local plugin dirs when Caches is excluded.
        if ftype.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(".git")
                && !selected_categories.contains(&BackupCategory::Caches)
            {
                let (count, bytes) = count_dir_files(&path);
                let entry = skipped_counts.entry(BackupCategory::Caches).or_default();
                entry.0 += count;
                entry.1 = entry.1.saturating_add(bytes);
                continue;
            }
            let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if visited_dirs.insert(dir_key) {
                for entry in fs::read_dir(&path)? {
                    let entry = entry?;
                    pending.push(OmpWalkItem {
                        path: entry.path(),
                        logical_under_omp: logical_under_omp
                            .as_ref()
                            .map(|base| base.join(entry.file_name())),
                    });
                }
            }
            continue;
        }

        let unmanaged_for_profile = profile_name
            .as_deref()
            .and_then(|pname| unmanaged_plugins.get(pname));
        let category = match unmanaged_for_profile {
            Some(set) => classify_omp_subpath_with_plugins(classify_sub, set),
            None => classify_omp_subpath(classify_sub),
        };
        if ftype.is_symlink() {
            if let Ok(target) = resolve_link_target(&path) {
                if is_browser_singleton(&path, omp_dir, &target) {
                    *omitted_runtime_sockets += 1;
                    continue;
                }
                if !target.starts_with(home) {
                    if selected_categories.contains(&category) {
                        non_migratable.insert(NonMigratableNotice {
                            source_file: rel.clone(),
                            path: target.display().to_string(),
                            reason:
                                "symlink target is outside HOME and may not exist on target machine"
                                    .to_string(),
                        });
                    }
                } else if target.is_dir() {
                    if target.starts_with(home.join("Library/Keychains")) {
                        if selected_categories.contains(&category) {
                            return Err(invalid(format!(
                                "link {} depends on Keychain files that are skipped by default",
                                path.display()
                            )));
                        }
                    } else if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        category,
                        selected_categories.contains(&category),
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        Some(deferred_layout_links),
                        profile_name.as_deref(),
                    )? {
                        let target_in_home = relative_to_home(home, &canonical_target)
                            .map(|r| home.join(r))
                            .unwrap_or(canonical_target);
                        pending.push(OmpWalkItem {
                            path: target_in_home,
                            logical_under_omp: Some(under_omp.to_path_buf()),
                        });
                    }
                } else if selected_categories.contains(&category) {
                    if target.starts_with(home.join("Library/Keychains")) {
                        return Err(invalid(format!(
                            "link {} depends on Keychain files that are skipped by default",
                            path.display()
                        )));
                    }
                    if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        category,
                        true,
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        None,
                        None,
                    )? {
                        extra_symlink_targets.push((canonical_target, Some(category)));
                    }
                }
            }
        } else if !ftype.is_file() {
            return Err(invalid(format!(
                "cannot back up special file {}; stop applications using this data",
                path.display()
            )));
        }

        if is_oauth_like_file(&rel) {
            reauth.insert(ReauthItem {
                kind: "oauth-session".to_string(),
                name: rel
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "oauth".to_string()),
                source: rel.display().to_string(),
                reason: "Provider OAuth/session tokens may be machine-bound or excluded; sign in again on the target machine".to_string(),
            });
        }

        let override_bytes = if ftype.is_symlink() {
            None
        } else {
            mcp_overrides
                .get(path.strip_prefix(home).unwrap_or(&path))
                .cloned()
        };
        record_candidate_file(
            rel,
            category,
            metadata,
            ftype.is_symlink(),
            override_bytes,
            selected_categories.contains(&category),
            false,
            visited,
            planned,
            skipped_counts,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_extra_omp_root(
    home: &Path,
    root: &Path,
    omp_rel: &Path,
    forced_category: Option<BackupCategory>,
    selected_categories: &BTreeSet<BackupCategory>,
    mcp_overrides: &BTreeMap<PathBuf, Vec<u8>>,
    visited: &mut BTreeMap<PathBuf, Option<(BackupCategory, u64)>>,
    planned: &mut Vec<PlannedFile>,
    skipped_counts: &mut BTreeMap<BackupCategory, (usize, u64)>,
    omitted_runtime_sockets: &mut usize,
    non_migratable: &mut BTreeSet<NonMigratableNotice>,
    reauth: &mut BTreeSet<ReauthItem>,
    extra_symlink_targets: &mut Vec<(PathBuf, Option<BackupCategory>)>,
    layout_link_targets: &mut BTreeMap<PathBuf, PathBuf>,
    deferred_layout_links: &mut Vec<DeferredLayoutLink>,
) -> io::Result<()> {
    let unmanaged_plugins = discover_unmanaged_plugin_names(root);
    let mut pending = vec![ExtraWalkItem {
        path: root.to_path_buf(),
        logical_sub: None,
    }];
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some(item) = pending.pop() {
        let path = item.path;
        let logical_sub = item.logical_sub;
        let rel = match path.strip_prefix(home) {
            Ok(r) => match clean_relative_path(r) {
                Ok(c) => c,
                Err(_) => continue,
            },
            Err(_) => match relative_to_home(home, &path) {
                Ok(c) => c,
                Err(_) => continue,
            },
        };
        let sub = logical_sub
            .as_deref()
            .unwrap_or_else(|| path.strip_prefix(root).unwrap_or(Path::new("")));
        if omp::is_ephemeral_runtime_path(&rel, omp_rel)
            || omp::is_ephemeral_runtime_path(sub, Path::new(""))
        {
            *omitted_runtime_sockets += 1;
            continue;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let ftype = metadata.file_type();
        if ftype.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(".git")
                && !selected_categories.contains(&BackupCategory::Caches)
            {
                let (count, bytes) = count_dir_files(&path);
                let entry = skipped_counts.entry(BackupCategory::Caches).or_default();
                entry.0 += count;
                entry.1 = entry.1.saturating_add(bytes);
                continue;
            }
            let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if visited_dirs.insert(dir_key) {
                for entry in fs::read_dir(&path)? {
                    let entry = entry?;
                    pending.push(ExtraWalkItem {
                        path: entry.path(),
                        logical_sub: logical_sub
                            .as_ref()
                            .map(|base| base.join(entry.file_name())),
                    });
                }
            }
            continue;
        }
        if ftype.is_socket() {
            if is_omp_runtime_socket(&path, &[root.to_path_buf()]) {
                *omitted_runtime_sockets += 1;
                continue;
            }
            return Err(invalid(format!(
                "cannot back up socket {}; stop applications using this data",
                path.display()
            )));
        }
        let category = forced_category
            .unwrap_or_else(|| classify_omp_subpath_with_plugins(sub, &unmanaged_plugins));
        if ftype.is_symlink() {
            if let Ok(target) = resolve_link_target(&path) {
                if is_browser_singleton(&path, root, &target) {
                    *omitted_runtime_sockets += 1;
                    continue;
                }
                if !target.starts_with(home) {
                    if selected_categories.contains(&category) {
                        non_migratable.insert(NonMigratableNotice {
                            source_file: rel.clone(),
                            path: target.display().to_string(),
                            reason: "symlink target is outside HOME".to_string(),
                        });
                    }
                } else if target.is_dir() && forced_category.is_none() {
                    if target.starts_with(home.join("Library/Keychains")) {
                        if selected_categories.contains(&category) {
                            return Err(invalid(format!(
                                "link {} depends on Keychain files that are skipped by default",
                                path.display()
                            )));
                        }
                    } else if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        category,
                        selected_categories.contains(&category),
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        Some(deferred_layout_links),
                        None,
                    )? {
                        let target_in_home = relative_to_home(home, &canonical_target)
                            .map(|r| home.join(r))
                            .unwrap_or(canonical_target);
                        let next_sub = if path == root {
                            Some(PathBuf::new())
                        } else {
                            Some(sub.to_path_buf())
                        };
                        pending.push(ExtraWalkItem {
                            path: target_in_home,
                            logical_sub: next_sub,
                        });
                    }
                } else if selected_categories.contains(&category) {
                    if target.starts_with(home.join("Library/Keychains")) {
                        return Err(invalid(format!(
                            "link {} depends on Keychain files that are skipped by default",
                            path.display()
                        )));
                    }
                    if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        category,
                        true,
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        target.is_dir().then_some(deferred_layout_links),
                        None,
                    )? {
                        let scheduled_cat = if path == root {
                            forced_category
                        } else {
                            Some(category)
                        };
                        extra_symlink_targets.push((canonical_target, scheduled_cat));
                    }
                }
            }
        } else if !ftype.is_file() {
            return Err(invalid(format!(
                "cannot back up special file {}",
                path.display()
            )));
        }
        if is_oauth_like_file(&rel) {
            reauth.insert(ReauthItem {
                kind: "oauth-session".to_string(),
                name: rel
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "oauth".to_string()),
                source: rel.display().to_string(),
                reason: "Provider OAuth/session token may require signing in again".to_string(),
            });
        }
        let override_bytes = if ftype.is_symlink() {
            None
        } else {
            mcp_overrides.get(&rel).cloned()
        };
        record_candidate_file(
            rel,
            category,
            metadata,
            ftype.is_symlink(),
            override_bytes,
            selected_categories.contains(&category),
            false,
            visited,
            planned,
            skipped_counts,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_categorized_tree(
    home: &Path,
    root: &Path,
    omp_rel: &Path,
    category: BackupCategory,
    selected_categories: &BTreeSet<BackupCategory>,
    force_include: bool,
    mcp_overrides: &BTreeMap<PathBuf, Vec<u8>>,
    visited: &mut BTreeMap<PathBuf, Option<(BackupCategory, u64)>>,
    planned: &mut Vec<PlannedFile>,
    skipped_counts: &mut BTreeMap<BackupCategory, (usize, u64)>,
    omitted_runtime_sockets: &mut usize,
    non_migratable: &mut BTreeSet<NonMigratableNotice>,
    _reauth: &mut BTreeSet<ReauthItem>,
    layout_link_targets: &mut BTreeMap<PathBuf, PathBuf>,
) -> io::Result<()> {
    let include = force_include || selected_categories.contains(&category);
    let mut pending = vec![root.to_path_buf()];
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_targets: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some(path) = pending.pop() {
        let rel = match path.strip_prefix(home) {
            Ok(r) => match clean_relative_path(r) {
                Ok(c) => c,
                Err(_) => continue,
            },
            Err(_) => match relative_to_home(home, &path) {
                Ok(c) => c,
                Err(_) => continue,
            },
        };
        if omp::is_ephemeral_runtime_path(&rel, omp_rel) || is_ssh_agent_socket(&path, home) {
            *omitted_runtime_sockets += 1;
            continue;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let ftype = metadata.file_type();
        if ftype.is_dir() {
            let dir_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if visited_dirs.insert(dir_key) {
                for entry in fs::read_dir(&path)? {
                    pending.push(entry?.path());
                }
            }
            continue;
        }
        if ftype.is_socket() {
            if is_ssh_agent_socket(&path, home) {
                *omitted_runtime_sockets += 1;
                continue;
            }
            if include {
                return Err(invalid(format!(
                    "cannot back up socket {}; stop applications using this data",
                    path.display()
                )));
            }
            continue;
        }
        if ftype.is_symlink() {
            if let Ok(target) = resolve_link_target(&path) {
                if !target.starts_with(home) {
                    if include {
                        non_migratable.insert(NonMigratableNotice {
                            source_file: rel.clone(),
                            path: target.display().to_string(),
                            reason: "symlink target is outside HOME".to_string(),
                        });
                    }
                } else if include {
                    if !force_include
                        && !rel.starts_with("Library/Keychains")
                        && target.starts_with(home.join("Library/Keychains"))
                    {
                        return Err(invalid(format!(
                            "link {} depends on Keychain files that are skipped by default",
                            path.display()
                        )));
                    }
                    if let Some(canonical_target) = collect_intra_home_link_chain(
                        &path,
                        home,
                        category,
                        true,
                        visited,
                        planned,
                        skipped_counts,
                        layout_link_targets,
                        None,
                        None,
                    )? {
                        if seen_targets.insert(canonical_target.clone()) {
                            pending.push(canonical_target);
                        }
                    }
                }
            } else if !include {
                continue;
            }
        } else if !ftype.is_file() {
            if include {
                return Err(invalid(format!(
                    "cannot back up special file {}",
                    path.display()
                )));
            }
            continue;
        }

        let override_bytes = if ftype.is_symlink() {
            None
        } else {
            mcp_overrides.get(&rel).cloned()
        };
        record_candidate_file(
            rel,
            category,
            metadata,
            ftype.is_symlink(),
            override_bytes,
            include,
            force_include,
            visited,
            planned,
            skipped_counts,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_candidate_file(
    relative: PathBuf,
    category: BackupCategory,
    metadata: fs::Metadata,
    is_symlink: bool,
    override_bytes: Option<Vec<u8>>,
    include: bool,
    force_include: bool,
    visited: &mut BTreeMap<PathBuf, Option<(BackupCategory, u64)>>,
    planned: &mut Vec<PlannedFile>,
    skipped_counts: &mut BTreeMap<BackupCategory, (usize, u64)>,
) {
    let size = override_bytes
        .as_ref()
        .map_or(if is_symlink { 0 } else { metadata.len() }, |b| {
            b.len() as u64
        });
    if include {
        match visited.get(&relative) {
            // Already scheduled for inclusion.
            Some(None) => return,
            // Previously scanned as excluded; only promote when explicitly forced (`--include`).
            Some(Some((prev_cat, prev_bytes))) if force_include => {
                if let Some(entry) = skipped_counts.get_mut(prev_cat) {
                    entry.0 = entry.0.saturating_sub(1);
                    entry.1 = entry.1.saturating_sub(*prev_bytes);
                }
                visited.insert(relative.clone(), None);
            }
            Some(Some(_)) => return,
            None => {
                visited.insert(relative.clone(), None);
            }
        }
        planned.push(PlannedFile {
            relative,
            category,
            metadata,
            override_bytes,
            is_symlink,
        });
    } else {
        if visited.contains_key(&relative) {
            return;
        }
        visited.insert(relative, Some((category, size)));
        let entry = skipped_counts.entry(category).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);
    }
}

fn strip_home_prefix(path: &Path, home: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(home) {
        return Some(rel.to_path_buf());
    }
    let canon_home = fs::canonicalize(home).ok()?;
    if let Ok(rel) = path.strip_prefix(&canon_home) {
        return Some(rel.to_path_buf());
    }
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        prefix.push(comp.as_os_str());
        if prefix.components().count() >= 2
            && fs::canonicalize(&prefix).ok().as_ref() == Some(&canon_home)
        {
            if let Ok(rel) = path.strip_prefix(&prefix) {
                return Some(rel.to_path_buf());
            }
        }
    }
    None
}

fn relative_link_path(link_rel: &Path, target_rel: &Path) -> PathBuf {
    let from_dir = link_rel.parent().unwrap_or(Path::new(""));
    let from_parts: Vec<_> = from_dir.components().collect();
    let to_parts: Vec<_> = target_rel.components().collect();
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut out = PathBuf::new();
    for _ in common..from_parts.len() {
        out.push("..");
    }
    for part in &to_parts[common..] {
        out.push(part.as_os_str());
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

fn resolve_link_join_posix(base: Option<&Path>, target: &Path) -> io::Result<PathBuf> {
    let raw = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.ok_or_else(|| invalid("symlink has no parent"))?
            .join(target)
    };
    let mut resolved = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // On POSIX filesystems, symlink components preceding `..` resolve before
                // stepping to the parent directory.
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                } else if fs::symlink_metadata(&resolved)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(invalid("cannot traverse '..' across unresolved symlink"));
                } else if !resolved.as_os_str().is_empty() && !resolved.exists() {
                    return Err(invalid(
                        "cannot traverse '..' across missing path component",
                    ));
                }
                if !resolved.pop() {
                    return Err(invalid("symlink escapes root directory"));
                }
            }
            Component::Normal(part) => resolved.push(part),
            Component::Prefix(_) => return Err(invalid("unsupported path prefix in symlink")),
        }
    }
    Ok(resolved)
}

#[allow(clippy::too_many_arguments)]
fn collect_intra_home_link_chain(
    start_link: &Path,
    home: &Path,
    category: BackupCategory,
    include: bool,
    visited: &mut BTreeMap<PathBuf, Option<(BackupCategory, u64)>>,
    planned: &mut Vec<PlannedFile>,
    skipped_counts: &mut BTreeMap<BackupCategory, (usize, u64)>,
    layout_link_targets: &mut BTreeMap<PathBuf, PathBuf>,
    deferred_layout_links: Option<&mut Vec<DeferredLayoutLink>>,
    deferred_profile: Option<&str>,
) -> io::Result<Option<PathBuf>> {
    let start_norm = resolve_link_join_posix(None, start_link)?;
    let mut current = start_norm.clone();
    let mut hops: Vec<(PathBuf, fs::Metadata)> = Vec::new();
    let start_meta = match fs::symlink_metadata(start_link) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let start_rel = strip_home_prefix(&start_norm, home).and_then(|r| clean_relative_path(&r).ok());

    for _ in 0..40 {
        let Some(under_home) = strip_home_prefix(&current, home) else {
            return Ok(None);
        };
        let components: Vec<_> = under_home.components().collect();
        let mut ancestor = home.to_path_buf();
        let mut expanded = false;
        for (idx, comp) in components.iter().enumerate() {
            ancestor.push(comp.as_os_str());
            let meta = match fs::symlink_metadata(&ancestor) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            if meta.file_type().is_symlink() {
                let ancestor_rel = clean_relative_path(
                    &strip_home_prefix(&ancestor, home)
                        .ok_or_else(|| invalid("intermediate symlink outside HOME"))?,
                )?;
                if Some(&ancestor_rel) != start_rel.as_ref() {
                    hops.push((ancestor_rel, meta));
                }
                let target = fs::read_link(&ancestor)?;
                let mut next = resolve_link_join_posix(ancestor.parent(), &target)?;
                for rest in &components[idx + 1..] {
                    next.push(rest.as_os_str());
                }
                current = resolve_link_join_posix(None, &next)?;
                expanded = true;
                break;
            }
        }
        if !expanded {
            let target_rel = relative_to_home(home, &current).ok();
            let target_is_dir = current.is_dir();
            if let Some(target_rel) = target_rel.filter(|p| !p.as_os_str().is_empty()) {
                if let Some(start_rel) = start_rel.filter(|p| !p.as_os_str().is_empty()) {
                    layout_link_targets.insert(start_rel.clone(), target_rel.clone());
                    if target_is_dir {
                        if let Some(deferred) = deferred_layout_links {
                            deferred.push(DeferredLayoutLink {
                                link_rel: start_rel,
                                target_rel: target_rel.clone(),
                                metadata: start_meta.clone(),
                                profile: deferred_profile.map(str::to_string),
                            });
                            for (hop_rel, hop_meta) in &hops {
                                layout_link_targets.insert(hop_rel.clone(), target_rel.clone());
                                deferred.push(DeferredLayoutLink {
                                    link_rel: hop_rel.clone(),
                                    target_rel: target_rel.clone(),
                                    metadata: hop_meta.clone(),
                                    profile: deferred_profile.map(str::to_string),
                                });
                            }
                        } else {
                            for (hop_rel, _) in &hops {
                                layout_link_targets.insert(hop_rel.clone(), target_rel.clone());
                            }
                        }
                    } else {
                        for (hop_rel, _) in &hops {
                            layout_link_targets.insert(hop_rel.clone(), target_rel.clone());
                        }
                    }
                }
            }
            for (hop_rel, hop_meta) in hops {
                record_candidate_file(
                    hop_rel,
                    category,
                    hop_meta,
                    true,
                    None,
                    include,
                    false,
                    visited,
                    planned,
                    skipped_counts,
                );
            }
            return Ok(Some(current));
        }
    }
    Err(invalid("too many symlinks in backup source"))
}

fn count_dir_files(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(p);
            } else {
                count += 1;
                if meta.file_type().is_file() {
                    bytes = bytes.saturating_add(meta.len());
                }
            }
        }
    }
    (count, bytes)
}

// ── V2 Single-Pass Capture (Pure-Rust tar + Pinned scrypt) ──────────────────

fn validate_manifest_v2(manifest: &ManifestV2) -> io::Result<()> {
    if manifest.version != 2 || !manifest.home.is_absolute() {
        return Err(invalid("unsupported or incomplete v2 backup manifest"));
    }
    if manifest.selected_categories.is_empty() {
        return Err(invalid("v2 backup manifest has no selected categories"));
    }
    if !valid_relative(&manifest.omp) || !valid_relative(&manifest.config) {
        return Err(invalid("invalid OMP or configuration path in v2 backup"));
    }
    let mut seen = HashSet::new();
    for entry in &manifest.entries {
        if !valid_relative(&entry.relative) {
            return Err(invalid(format!(
                "invalid entry path in v2 backup manifest: {}",
                entry.relative.display()
            )));
        }
        if is_protected_synapse_state_path(&entry.relative, &manifest.config) {
            return Err(invalid(format!(
                "v2 backup manifest contains protected machine state path: {}",
                entry.relative.display()
            )));
        }
        if !seen.insert(&entry.relative) {
            return Err(invalid(format!(
                "duplicate entry in v2 backup manifest: {}",
                entry.relative.display()
            )));
        }
    }
    for (name, value) in &manifest.mcp_secrets {
        if !secrets::valid_env_name(name) {
            return Err(invalid(format!(
                "invalid secret environment variable name in backup: {name:?}"
            )));
        }
        if value.contains('\0') {
            return Err(invalid(format!(
                "secret environment variable {name:?} contains a NUL byte"
            )));
        }
    }
    for (name, value) in &manifest.layout_metadata {
        if !secrets::valid_env_name(name) || value.contains('\0') {
            return Err(invalid("invalid layout metadata in backup"));
        }
    }
    for (link, target) in &manifest.layout_link_targets {
        if !valid_relative(link) || !valid_relative(target) {
            return Err(invalid("invalid layout link dependency path in backup"));
        }
    }
    Ok(())
}

fn is_protected_synapse_state_path(rel: &Path, synapse_config_rel: &Path) -> bool {
    for base in [synapse_config_rel, Path::new(".config/synapse")] {
        if let Ok(sub) = rel.strip_prefix(base) {
            if matches!(
                sub.to_str(),
                Some("state.json" | ".lock" | "secrets.env" | "secrets.fish")
            ) {
                return true;
            }
        }
    }
    false
}

fn capture_v2_to(output: &Path, built: &BuiltCapture, passphrase: SecretString) -> io::Result<()> {
    validate_manifest_v2(&built.manifest)?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let name = output
        .file_name()
        .ok_or_else(|| invalid("backup output needs a filename"))?;
    let resolved_output = parent.join(name);
    if path_exists(&resolved_output)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "backup output already exists",
        ));
    }

    // Refuse writing the backup inside any captured directory or over any captured file.
    for file in &built.files {
        let abs = built.manifest.home.join(&file.relative);
        if resolved_output == abs {
            return Err(invalid("backup output must be outside every captured path"));
        }
    }
    for root in &built.manifest.roots {
        let abs_root = built.manifest.home.join(root);
        if let Ok(canon) = abs_root.canonicalize() {
            if resolved_output == canon || (canon.is_dir() && resolved_output.starts_with(&canon)) {
                return Err(invalid(
                    "backup output must be outside every captured directory",
                ));
            }
        }
    }

    let encoded = serde_json::to_vec(&built.manifest).map_err(invalid)?;
    if encoded.len() > MAX_MANIFEST_V2 {
        return Err(invalid("backup manifest exceeds maximum size"));
    }

    let source_records: Vec<SourceRecord> = built
        .files
        .iter()
        .map(|f| SourceRecord {
            relative: f.relative.clone(),
            metadata: f.metadata.clone(),
        })
        .collect();

    let mut temporary = tempfile::Builder::new()
        .prefix(".synapse-backup-")
        .tempfile_in(&parent)?;
    let header_probe = temporary.reopen()?;

    // Use pinned DEFAULT_SCRYPT_WORK_FACTOR via secrets::scrypt_encryptor so capture
    // never produces an archive rejected by default verify/restore.
    let encryptor = secrets::scrypt_encryptor(passphrase);
    {
        let mut encrypted = encryptor
            .wrap_output(temporary.as_file_mut())
            .map_err(invalid)?;
        ensure_recoverable_work_factor(BufReader::new(header_probe), DEFAULT_SCRYPT_WORK_FACTOR)?;
        encrypted.write_all(MAGIC_V2)?;
        encrypted.write_all(&(encoded.len() as u32).to_be_bytes())?;
        encrypted.write_all(&encoded)?;

        let mut tar_builder = tar::Builder::new(&mut encrypted);
        tar_builder.follow_symlinks(false);
        for file in &built.files {
            let src_path = built.manifest.home.join(&file.relative);
            if file.is_symlink {
                let raw_target = fs::read_link(&src_path)?;
                let has_parent_dir = raw_target
                    .components()
                    .any(|c| matches!(c, Component::ParentDir));
                let target = if raw_target.is_absolute() {
                    match resolve_link_join_posix(None, &raw_target) {
                        Ok(resolved) => {
                            if let Some(rel_target) =
                                strip_home_prefix(&resolved, &built.manifest.home)
                            {
                                built.manifest.home.join(rel_target)
                            } else {
                                resolved
                            }
                        }
                        Err(err) => {
                            if strip_home_prefix(&raw_target, &built.manifest.home).is_some() {
                                return Err(err);
                            }
                            raw_target
                        }
                    }
                } else if has_parent_dir {
                    let resolved = resolve_link_join_posix(src_path.parent(), &raw_target)?;
                    if let Some(rel_target) = strip_home_prefix(&resolved, &built.manifest.home) {
                        relative_link_path(&file.relative, &rel_target)
                    } else {
                        resolved
                    }
                } else {
                    raw_target
                };
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_mtime(file.metadata.mtime().max(0) as u64);
                tar_builder.append_link(&mut header, &file.relative, &target)?;
            } else if let Some(bytes) = &file.override_bytes {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(bytes.len() as u64);
                header.set_mode(file.metadata.mode() & 0o7777);
                header.set_mtime(file.metadata.mtime().max(0) as u64);
                tar_builder.append_data(&mut header, &file.relative, bytes.as_slice())?;
            } else {
                let mut f = File::open(&src_path)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(file.metadata.len());
                header.set_mode(file.metadata.mode() & 0o7777);
                header.set_mtime(file.metadata.mtime().max(0) as u64);
                tar_builder.append_data(&mut header, &file.relative, &mut f)?;
            }
        }
        tar_builder.finish()?;
        drop(tar_builder);

        verify_sources_unchanged(&built.manifest.home, &source_records)?;
        encrypted.finish().map_err(invalid)?;
    }

    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(&resolved_output)
        .map_err(|error| error.error)?;
    Ok(())
}

// ── Pre-Restore Preview (`plan_restore_for_home`) ────────────────────────────

fn plan_restore_for_home(
    input: &Path,
    target_home: &Path,
    target_config: &Path,
    options: &RestoreOptions,
    passphrase: SecretString,
) -> io::Result<RestorePlan> {
    let mut reader = open_backup(File::open(input)?, passphrase, options.allow_high_memory)?;
    let parsed = read_any_manifest(&mut reader)?;

    match parsed {
        ParsedManifest::V2(manifest) => {
            plan_restore_v2(*manifest, reader, target_home, target_config, options)
        }
        ParsedManifest::V1(manifest) => {
            plan_restore_v1(manifest, reader, target_home, target_config, options)
        }
    }
}

fn plan_restore_v2(
    manifest: ManifestV2,
    reader: impl Read,
    target_home: &Path,
    target_config: &Path,
    options: &RestoreOptions,
) -> io::Result<RestorePlan> {
    let selected_categories = resolve_restore_categories(&manifest.selected_categories, options)?;
    let profile_filter = validate_restore_profile_filter(&manifest, &options.profiles)?;
    let selected_restore_entries = compute_selected_restore_entries(
        &manifest,
        &selected_categories,
        profile_filter.as_ref(),
        options,
    );
    let needs_home_rebase = manifest.home != target_home;

    // Single-pass verify AND inspect text configs for target-machine non-migratable paths.
    let mut archive = tar::Archive::new(reader);
    let expected: BTreeMap<&Path, &CapturedEntry> = manifest
        .entries
        .iter()
        .map(|e| (e.relative.as_path(), e))
        .collect();
    let mut seen = HashSet::new();
    let mut parents = HashSet::new();
    let mut symlinks = HashSet::new();
    let mut non_migratable: BTreeSet<NonMigratableNotice> =
        manifest.non_migratable_paths.iter().cloned().collect();
    let mut selected_mcp_refs: BTreeSet<String> = BTreeSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = archive_relative(&entry.path()?)?;
        let Some(meta) = expected.get(rel.as_path()) else {
            return Err(invalid("backup archive contains an unexpected path"));
        };
        verify_tar_entry_safety(&mut entry, &rel, &mut seen, &mut parents, &mut symlinks)?;

        let will_extract = selected_restore_entries.contains(&rel);
        if will_extract && entry.header().entry_type().is_symlink() {
            if let Some(link_target) = entry.link_name()? {
                let target_path = link_target.into_owned();
                if target_path.is_absolute()
                    && !target_path.starts_with(&manifest.home)
                    && !target_path.exists()
                {
                    non_migratable.insert(NonMigratableNotice {
                        source_file: rel.clone(),
                        path: target_path.display().to_string(),
                        reason:
                            "symlink target outside original HOME does not exist on this machine"
                                .to_string(),
                    });
                }
            }
            io::copy(&mut entry, &mut io::sink())?;
        } else if will_extract
            && entry.header().entry_type().is_file()
            && is_rebasable_text_config(&rel)
            && entry.header().size().unwrap_or(0) <= MAX_PREVIEW_SCAN_BYTES
        {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            if let Ok(raw_text) = String::from_utf8(buf) {
                if meta.category == BackupCategory::Mcp {
                    collect_mcp_secret_refs_from_text(&raw_text, &mut selected_mcp_refs);
                }
                let text = if needs_home_rebase {
                    rebase_config_text(&rel, &raw_text, &manifest.home, target_home).0
                } else {
                    raw_text
                };
                for finding in
                    omp::scan_non_migratable_paths(&rel, &text, &manifest.home, target_home)
                {
                    non_migratable.insert(NonMigratableNotice {
                        source_file: finding.source_file,
                        path: finding.referenced_path,
                        reason: finding.reason,
                    });
                }
            }
        } else {
            io::copy(&mut entry, &mut io::sink())?;
        }
    }
    if seen.len() != expected.len() {
        return Err(invalid("backup archive is missing declared entries"));
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;

    let mut paths_to_replace = Vec::new();
    let mut paths_to_create = Vec::new();
    for entry in &manifest.entries {
        if !selected_restore_entries.contains(&entry.relative) {
            continue;
        }
        let dest = target_home.join(&entry.relative);
        if path_exists(&dest)? {
            paths_to_replace.push(entry.relative.clone());
        } else {
            paths_to_create.push(entry.relative.clone());
        }
    }

    let mut paths_preserved = Vec::new();
    let state_json = target_config.join("state.json");
    if state_json.exists() {
        paths_preserved.push(format!(
            "{} (existing Synapse package state preserved)",
            state_json.display()
        ));
    } else {
        paths_preserved
            .push("~/.config/synapse/state.json (never overwritten by restore)".to_string());
    }
    let excluded_categories: Vec<BackupCategory> = manifest
        .selected_categories
        .iter()
        .copied()
        .filter(|c| !selected_categories.contains(c))
        .collect();
    for cat in &excluded_categories {
        paths_preserved.push(format!(
            "category '{}' (not selected for restore)",
            cat.as_str()
        ));
    }
    let will_restore_keychain = manifest.includes_keychain
        && selected_categories.contains(&BackupCategory::Credentials)
        && options.restore_keychain;
    if manifest.includes_keychain && !will_restore_keychain {
        paths_preserved
            .push("Library/Keychains (skipped unless --restore-keychain is passed)".to_string());
    }

    let external_dependencies =
        evaluate_restore_dependencies(&manifest.external_dependencies, &manifest.home, target_home);

    let selected_secrets =
        selected_secret_names(&manifest, &selected_restore_entries, &selected_mcp_refs);
    let will_restore_secrets = options.with_secrets && !selected_secrets.is_empty();
    let mut reauth_set = filter_reauth_items(&manifest, &selected_restore_entries);
    if !selected_secrets.is_empty() && !options.with_secrets {
        for name in &selected_secrets {
            reauth_set.insert(ReauthItem {
                kind: "mcp-credential".to_string(),
                name: name.clone(),
                source: "backup:mcp_secrets".to_string(),
                reason: "Secret is present in archive but --with-secrets was not passed; re-run with --with-secrets or export manually".to_string(),
            });
        }
    }
    if manifest.includes_keychain && !will_restore_keychain {
        reauth_set.insert(ReauthItem {
            kind: "os-keychain".to_string(),
            name: "OS Keychain".to_string(),
            source: "Library/Keychains".to_string(),
            reason: "Keychain restoration is skipped by default; sign in again on this machine"
                .to_string(),
        });
    }

    let secret_names_available: Vec<String> = selected_secrets.into_iter().collect();
    let profiles: Vec<String> = manifest
        .profiles
        .iter()
        .filter(|p| {
            profile_filter
                .as_ref()
                .is_none_or(|set| set.contains(&p.name))
        })
        .map(|p| p.name.clone())
        .collect();

    Ok(RestorePlan {
        archive_format: "v2".to_string(),
        original_home: manifest.home,
        target_home: target_home.to_path_buf(),
        needs_home_rebase,
        available_categories: manifest.selected_categories.into_iter().collect(),
        selected_categories: selected_categories.into_iter().collect(),
        excluded_categories,
        unknown_entries: Vec::new(),
        legacy_warning: None,
        paths_to_replace,
        paths_to_create,
        paths_preserved,
        external_dependencies,
        non_migratable_paths: non_migratable.into_iter().collect(),
        reauth_items: reauth_set.into_iter().collect(),
        secrets_available_count: secret_names_available.len(),
        secret_names_available,
        will_restore_secrets,
        profiles,
        active_profile: manifest.active_profile,
        includes_keychain: manifest.includes_keychain,
        will_restore_keychain,
        scope_notice: RESTORE_SCOPE_NOTICE.to_string(),
    })
}

fn plan_restore_v1(
    manifest: ManifestV1,
    reader: impl Read,
    target_home: &Path,
    target_config: &Path,
    options: &RestoreOptions,
) -> io::Result<RestorePlan> {
    let mut archive = tar::Archive::new(reader);
    let mut seen = HashSet::new();
    let mut parents = HashSet::new();
    let mut symlinks = HashSet::new();
    let mut found = vec![false; manifest.roots.len()];

    let mut detected_categories: BTreeSet<BackupCategory> = BTreeSet::new();
    let mut unknown_entries: BTreeSet<PathBuf> = BTreeSet::new();
    let mut non_migratable: BTreeSet<NonMigratableNotice> = BTreeSet::new();
    let mut external_deps: BTreeSet<ExternalDepSummary> = BTreeSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = archive_relative(&entry.path()?)?;
        if !allowed_entry(&rel, &manifest.roots) {
            return Err(invalid("backup archive contains an unexpected path"));
        }
        verify_tar_entry_safety(&mut entry, &rel, &mut seen, &mut parents, &mut symlinks)?;
        for (index, root) in manifest.roots.iter().enumerate() {
            if rel.starts_with(root) {
                found[index] = true;
            }
        }

        if let Some(cat) = classify_home_path(&rel, &manifest.omp) {
            detected_categories.insert(cat);
        } else {
            // Unrecognized root/path in legacy v1 archive -> explicitly label unknown/unclassified!
            let matching_root = manifest
                .roots
                .iter()
                .find(|r| rel.starts_with(r))
                .cloned()
                .unwrap_or_else(|| rel.clone());
            unknown_entries.insert(matching_root);
        }

        if entry.header().entry_type().is_file()
            && is_rebasable_text_config(&rel)
            && entry.header().size().unwrap_or(0) <= MAX_PREVIEW_SCAN_BYTES
        {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            if let Ok(text) = String::from_utf8(buf) {
                if rel.file_name().and_then(|n| n.to_str()) == Some("mcp.json") {
                    if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                        for (server, cmd) in omp::extract_mcp_commands(&doc) {
                            external_deps.insert(ExternalDepSummary {
                                name: cmd,
                                kind: "mcp-command".to_string(),
                                source: format!("{}:{server}", rel.display()),
                                required_version: None,
                            });
                        }
                    }
                }
                for finding in
                    omp::scan_non_migratable_paths(&rel, &text, &manifest.home, target_home)
                {
                    non_migratable.insert(NonMigratableNotice {
                        source_file: finding.source_file,
                        path: finding.referenced_path,
                        reason: finding.reason,
                    });
                }
            }
        } else {
            io::copy(&mut entry, &mut io::sink())?;
        }
    }
    if found.iter().any(|ok| !ok) {
        return Err(invalid("backup archive is missing a captured path"));
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;

    let keychain = Path::new("Library/Keychains");
    let includes_keychain = manifest
        .roots
        .iter()
        .any(|r| r.starts_with(keychain) || keychain.starts_with(r));
    let will_restore_keychain = includes_keychain && options.restore_keychain;

    let mut paths_to_replace = Vec::new();
    let mut paths_to_create = Vec::new();
    for root in &manifest.roots {
        if !options.restore_keychain && root.starts_with(keychain) {
            continue;
        }
        let dest = target_home.join(root);
        if path_exists(&dest)? {
            paths_to_replace.push(root.clone());
        } else {
            paths_to_create.push(root.clone());
        }
    }

    let mut paths_preserved = vec![format!(
        "{} (existing Synapse package state preserved)",
        target_config.join("state.json").display()
    )];
    if includes_keychain && !will_restore_keychain {
        paths_preserved
            .push("Library/Keychains (skipped unless --restore-keychain is passed)".to_string());
    }

    let secret_names_available: Vec<String> = manifest
        .environment
        .keys()
        .filter(|k| !is_layout_env_var(k))
        .cloned()
        .collect();
    let mut reauth_items = Vec::new();
    if includes_keychain && !will_restore_keychain {
        reauth_items.push(ReauthItem {
            kind: "os-keychain".to_string(),
            name: "OS Keychain".to_string(),
            source: "Library/Keychains".to_string(),
            reason: "Keychain restoration is skipped unless --restore-keychain is passed"
                .to_string(),
        });
    }
    reauth_items.push(ReauthItem {
        kind: "hardware-key".to_string(),
        name: "Hardware-bound credentials & external sessions".to_string(),
        source: "machine-bound".to_string(),
        reason: "Hardware-bound credentials and OAuth sessions may require signing in again"
            .to_string(),
    });

    let external_dependencies = evaluate_restore_dependencies(
        &external_deps.into_iter().collect::<Vec<_>>(),
        &manifest.home,
        target_home,
    );

    let legacy_warning = Some(if unknown_entries.is_empty() {
        "Legacy v1 archive lacks category metadata; contents were inferred from paths and restore as a full backup to the same HOME."
            .to_string()
    } else {
        format!(
            "Legacy v1 archive lacks category metadata; {} unrecognized path(s) are labeled unknown/unclassified (never assumed absent). Legacy v1 archives restore as a full backup to the same HOME.",
            unknown_entries.len()
        )
    });

    let avail: Vec<BackupCategory> = detected_categories.into_iter().collect();
    Ok(RestorePlan {
        archive_format: "v1-legacy-full".to_string(),
        original_home: manifest.home.clone(),
        target_home: target_home.to_path_buf(),
        needs_home_rebase: manifest.home != target_home,
        available_categories: avail.clone(),
        selected_categories: avail,
        excluded_categories: Vec::new(),
        unknown_entries: unknown_entries.into_iter().collect(),
        legacy_warning,
        paths_to_replace,
        paths_to_create,
        paths_preserved,
        external_dependencies,
        non_migratable_paths: non_migratable.into_iter().collect(),
        reauth_items,
        secrets_available_count: secret_names_available.len(),
        secret_names_available,
        will_restore_secrets: !manifest.environment.is_empty(),
        profiles: Vec::new(),
        active_profile: None,
        includes_keychain,
        will_restore_keychain,
        scope_notice: RESTORE_SCOPE_NOTICE.to_string(),
    })
}

fn evaluate_restore_dependencies(
    deps: &[ExternalDepSummary],
    old_home: &Path,
    target_home: &Path,
) -> Vec<RestoreDependencyStatus> {
    deps.iter()
        .map(|dep| {
            let (available, resolved_path, install_hint) = match dep.kind.as_str() {
                "managed-tool" => {
                    let found = omp::resolve_managed_bin(&dep.name);
                    let hint = match &dep.required_version {
                        Some(v) => format!(
                            "Install `{}` (captured version {v}) via `synapse install`",
                            dep.name
                        ),
                        None => format!("Install `{}` via `synapse install`", dep.name),
                    };
                    (found.is_some(), found, hint)
                }
                "omp-plugin" => {
                    let hint = format!(
                        "Reinstall plugin `{}` with `omp plugin install {}` if missing",
                        dep.name,
                        dep.source
                            .split_once(':')
                            .map_or(dep.source.as_str(), |(_, s)| s)
                    );
                    (true, None, hint)
                }
                _ => {
                    let (rebased_cmd, _) =
                        omp::rebase_path_string(&dep.name, old_home, target_home);
                    let found = omp::find_executable_in_path(&rebased_cmd)
                        .or_else(|| omp::resolve_managed_bin(&rebased_cmd));
                    let hint = format!(
                        "Install `{rebased_cmd}` and ensure it is on PATH (required by {})",
                        dep.source
                    );
                    (found.is_some(), found, hint)
                }
            };
            RestoreDependencyStatus {
                name: dep.name.clone(),
                kind: dep.kind.clone(),
                source: dep.source.clone(),
                required_version: dep.required_version.clone(),
                available,
                resolved_path,
                install_hint,
            }
        })
        .collect()
}

// ── V2 Single-Pass Restore + Cross-Home Rebasing ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
struct RestoreOutcome {
    archive_format: String,
    restored_categories: Vec<BackupCategory>,
    restored_files: usize,
    previous_files_retained: Vec<PathBuf>,
    skipped_keychain: bool,
    rebased_home: bool,
    rebased_path_count: usize,
    secrets_restored_count: usize,
    active_profile_restored: Option<String>,
    missing_dependencies: Vec<RestoreDependencyStatus>,
    non_migratable_paths: Vec<NonMigratableNotice>,
    reauth_items: Vec<ReauthItem>,
    scope_notice: String,
}

fn restore_any_from(
    input: &Path,
    target_home: &Path,
    target_config: &Path,
    passphrase: SecretString,
    options: &RestoreOptions,
) -> io::Result<RestoreOutcome> {
    let mut reader = open_backup(
        File::open(input)?,
        passphrase.clone(),
        options.allow_high_memory,
    )?;
    let parsed = read_any_manifest(&mut reader)?;

    match parsed {
        ParsedManifest::V2(manifest) => {
            restore_v2_stream(*manifest, reader, target_home, target_config, options)
        }
        ParsedManifest::V1(manifest) => {
            if options.has_category_filter() || !options.profiles.is_empty() {
                return Err(invalid(
                    "selective category/profile restore requires a v2 backup archive; legacy v1 archives can only be restored as a full backup (use --preview to inspect)",
                ));
            }
            drop(reader);
            let _lock = state::acquire(target_config).map_err(|e| invalid(e.to_string()))?;
            let (saved, skipped_keychain) = restore_v1_from_inner(
                input,
                target_home,
                target_config,
                passphrase,
                options.force,
                options.restore_keychain,
                options.allow_high_memory,
            )?;
            let secret_count = count_v1_secret_vars(&manifest.environment);
            Ok(RestoreOutcome {
                archive_format: "v1-legacy-full".to_string(),
                restored_categories: Vec::new(),
                restored_files: manifest.roots.len(),
                previous_files_retained: saved,
                skipped_keychain,
                rebased_home: false,
                rebased_path_count: 0,
                secrets_restored_count: secret_count,
                active_profile_restored: None,
                missing_dependencies: Vec::new(),
                non_migratable_paths: Vec::new(),
                reauth_items: vec![ReauthItem {
                    kind: "hardware-key".to_string(),
                    name: "Hardware-bound credentials & external sessions".to_string(),
                    source: "machine-bound".to_string(),
                    reason: "Hardware-bound credentials and external services may require signing in again".to_string(),
                }],
                scope_notice: RESTORE_SCOPE_NOTICE.to_string(),
            })
        }
    }
}

fn validate_restore_profile_filter(
    manifest: &ManifestV2,
    requested: &[String],
) -> io::Result<Option<BTreeSet<String>>> {
    if requested.is_empty() {
        return Ok(None);
    }
    let available: BTreeSet<&str> = manifest.profiles.iter().map(|p| p.name.as_str()).collect();
    let mut filter = BTreeSet::new();
    for name in requested {
        if !available.contains(name.as_str()) {
            return Err(invalid(format!(
                "profile {name:?} is not present in this backup; available profiles: {}",
                available.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
        filter.insert(name.clone());
    }
    Ok(Some(filter))
}

fn entry_profile_name_direct(rel: &Path, manifest: &ManifestV2) -> Option<String> {
    let mut best: Option<((usize, bool), &str)> = None;
    for profile in &manifest.profiles {
        for candidate in
            std::iter::once(&profile.relative_path).chain(profile.target_relative_path.iter())
        {
            if rel == candidate || rel.starts_with(candidate) {
                let score = (
                    candidate.components().count(),
                    profile.name != omp::DEFAULT_PROFILE,
                );
                if best.is_none_or(|(best_score, _)| score > best_score) {
                    best = Some((score, profile.name.as_str()));
                }
            }
        }
    }
    if let Some((_, name)) = best {
        if name != omp::DEFAULT_PROFILE {
            return Some(name.to_string());
        }
    }
    let default_target = manifest
        .profiles
        .iter()
        .find(|p| p.name == omp::DEFAULT_PROFILE)
        .and_then(|p| p.target_relative_path.as_deref());
    let under_omp = rel
        .strip_prefix(&manifest.omp)
        .ok()
        .or_else(|| default_target.and_then(|target| rel.strip_prefix(target).ok()));
    if let Some(under_omp) = under_omp {
        if let Ok(after_profiles) = under_omp.strip_prefix("profiles") {
            if let Some(Component::Normal(p)) = after_profiles.components().next() {
                return Some(p.to_string_lossy().into_owned());
            }
            return None;
        }
        return Some(omp::DEFAULT_PROFILE.to_string());
    }
    best.map(|(_, name)| name.to_string())
}

fn entry_profile_name(rel: &Path, manifest: &ManifestV2) -> Option<String> {
    let direct = entry_profile_name_direct(rel, manifest);
    if direct
        .as_deref()
        .is_some_and(|name| name != omp::DEFAULT_PROFILE)
    {
        return direct;
    }
    let mut best_link: Option<((usize, bool), String)> = None;
    for (link_rel, target_rel) in &manifest.layout_link_targets {
        if rel == target_rel || rel.starts_with(target_rel) {
            if let Some(pname) = entry_profile_name_direct(link_rel, manifest) {
                let score = (
                    target_rel.components().count(),
                    pname != omp::DEFAULT_PROFILE,
                );
                if best_link
                    .as_ref()
                    .is_none_or(|(best_score, _)| score > *best_score)
                {
                    best_link = Some((score, pname));
                }
            }
        }
    }
    best_link.map(|(_, name)| name).or(direct)
}

fn is_custom_included(entry: &CapturedEntry, manifest: &ManifestV2) -> bool {
    manifest
        .custom_includes
        .iter()
        .any(|inc| entry.relative == *inc || entry.relative.starts_with(inc))
}

fn entry_selected_for_restore(
    entry: &CapturedEntry,
    manifest: &ManifestV2,
    selected_categories: &BTreeSet<BackupCategory>,
    profile_filter: Option<&BTreeSet<String>>,
    options: &RestoreOptions,
) -> bool {
    if !selected_categories.contains(&entry.category) {
        let allowed_custom = is_custom_included(entry, manifest)
            && !options.exclude_categories.contains(&entry.category)
            && options
                .only_categories
                .as_ref()
                .is_none_or(|only| only.contains(&entry.category));
        if !allowed_custom {
            return false;
        }
    }
    if !options.restore_keychain && entry.relative.starts_with("Library/Keychains") {
        return false;
    }
    if let Some(filter) = profile_filter {
        if let Some(pname) = entry_profile_name(&entry.relative, manifest) {
            if !filter.contains(&pname) {
                return false;
            }
        }
    }
    true
}

fn compute_selected_restore_entries(
    manifest: &ManifestV2,
    selected_categories: &BTreeSet<BackupCategory>,
    profile_filter: Option<&BTreeSet<String>>,
    options: &RestoreOptions,
) -> BTreeSet<PathBuf> {
    let mut selected: BTreeSet<PathBuf> = manifest
        .entries
        .iter()
        .filter(|e| {
            entry_selected_for_restore(e, manifest, selected_categories, profile_filter, options)
        })
        .map(|e| e.relative.clone())
        .collect();

    loop {
        let mut added = false;
        for entry in &manifest.entries {
            if !entry.is_symlink || selected.contains(&entry.relative) {
                continue;
            }
            if !options.restore_keychain && entry.relative.starts_with("Library/Keychains") {
                continue;
            }
            if let Some(filter) = profile_filter {
                if let Some(pname) = entry_profile_name(&entry.relative, manifest) {
                    if !filter.contains(&pname) {
                        continue;
                    }
                }
            }
            let target = manifest
                .layout_link_targets
                .get(&entry.relative)
                .map(PathBuf::as_path)
                .or_else(|| {
                    if entry.relative == Path::new(".omp") && manifest.omp != Path::new(".omp") {
                        Some(manifest.omp.as_path())
                    } else {
                        manifest.profiles.iter().find_map(|p| {
                            (p.relative_path == entry.relative)
                                .then_some(p.target_relative_path.as_deref())
                                .flatten()
                        })
                    }
                });
            let Some(target) = target else {
                continue;
            };
            if !options.restore_keychain && target.starts_with("Library/Keychains") {
                continue;
            }
            if selected
                .iter()
                .any(|sel| sel == target || sel.starts_with(target))
            {
                selected.insert(entry.relative.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    selected
}

fn restore_v2_stream(
    manifest: ManifestV2,
    reader: impl Read,
    target_home: &Path,
    target_config: &Path,
    options: &RestoreOptions,
) -> io::Result<RestoreOutcome> {
    let selected_categories = resolve_restore_categories(&manifest.selected_categories, options)?;
    let profile_filter = validate_restore_profile_filter(&manifest, &options.profiles)?;
    let selected_restore_entries = compute_selected_restore_entries(
        &manifest,
        &selected_categories,
        profile_filter.as_ref(),
        options,
    );
    let needs_home_rebase = manifest.home != target_home;

    let skipped_keychain = manifest.includes_keychain
        && (selected_categories.contains(&BackupCategory::Credentials)
            || (!options
                .exclude_categories
                .contains(&BackupCategory::Credentials)
                && manifest
                    .custom_includes
                    .iter()
                    .any(|inc| inc.starts_with("Library/Keychains"))))
        && !options.restore_keychain;

    // Collect entries that will be restored and pre-check collisions BEFORE staging or mutating.
    let to_restore: Vec<&CapturedEntry> = manifest
        .entries
        .iter()
        .filter(|e| selected_restore_entries.contains(&e.relative))
        .collect();

    for entry in &to_restore {
        let dest = target_home.join(&entry.relative);
        if path_exists(&dest)? && !options.force {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists; pass --force to preserve it and restore",
                    dest.display()
                ),
            ));
        }
    }

    // Single-pass decrypt + verify + selective extract into staging directory inside target_home.
    let stage = tempfile::Builder::new()
        .prefix(".synapse-restore-")
        .tempdir_in(target_home)?;

    let expected: BTreeMap<&Path, &CapturedEntry> = manifest
        .entries
        .iter()
        .map(|e| (e.relative.as_path(), e))
        .collect();
    let mut seen = HashSet::new();
    let mut parents = HashSet::new();
    let mut symlinks = HashSet::new();
    let mut staged_relatives: Vec<PathBuf> = Vec::new();
    let mut non_migratable: BTreeSet<NonMigratableNotice> =
        manifest.non_migratable_paths.iter().cloned().collect();
    let mut rebased_path_count = 0usize;

    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = archive_relative(&entry.path()?)?;
        let Some(_meta) = expected.get(rel.as_path()) else {
            return Err(invalid("backup archive contains an unexpected path"));
        };
        verify_tar_entry_safety(&mut entry, &rel, &mut seen, &mut parents, &mut symlinks)?;

        if !selected_restore_entries.contains(&rel) {
            io::copy(&mut entry, &mut io::sink())?;
            continue;
        }

        let staged_path = stage.path().join(&rel);
        let rel_parent = rel.parent().unwrap_or(Path::new(""));
        no_symlink_components(stage.path(), rel_parent)?;
        if let Some(p) = staged_path.parent() {
            fs::create_dir_all(p)?;
        }

        let kind = entry.header().entry_type();
        if kind.is_symlink() {
            let raw_target = entry
                .link_name()?
                .ok_or_else(|| invalid("symlink entry has no target"))?
                .into_owned();
            let final_target = rebase_symlink_target(
                &rel,
                &raw_target,
                &manifest.home,
                target_home,
                &mut rebased_path_count,
                &mut non_migratable,
            )?;
            symlink(&final_target, &staged_path)?;
            staged_relatives.push(rel);
        } else if kind.is_file() {
            let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
            let mut out = File::create(&staged_path)?;
            io::copy(&mut entry, &mut out)?;
            drop(out);

            // Rebase text config files & scan for non-migratable paths in staging.
            if is_rebasable_text_config(&rel) {
                if let Ok(raw_text) = fs::read_to_string(&staged_path) {
                    let final_text = if needs_home_rebase {
                        let (rebased, count) =
                            rebase_config_text(&rel, &raw_text, &manifest.home, target_home);
                        if count > 0 {
                            rebased_path_count += count;
                            fs::write(&staged_path, rebased.as_bytes())?;
                        }
                        rebased
                    } else {
                        raw_text
                    };
                    for finding in omp::scan_non_migratable_paths(
                        &rel,
                        &final_text,
                        &manifest.home,
                        target_home,
                    ) {
                        non_migratable.insert(NonMigratableNotice {
                            source_file: finding.source_file,
                            path: finding.referenced_path,
                            reason: finding.reason,
                        });
                    }
                }
            }

            fs::set_permissions(&staged_path, fs::Permissions::from_mode(mode))?;
            staged_relatives.push(rel);
        } else if kind.is_hard_link() {
            let link_target = entry
                .link_name()?
                .ok_or_else(|| invalid("hard link has no target"))?;
            let target_rel = archive_relative(&link_target)?;
            let staged_target = stage.path().join(&target_rel);
            if !staged_target.is_file() {
                return Err(invalid(
                    "hard link target is not present in selected restore entries",
                ));
            }
            fs::hard_link(&staged_target, &staged_path)?;
            staged_relatives.push(rel);
        } else {
            io::copy(&mut entry, &mut io::sink())?;
        }
    }

    if seen.len() != expected.len() {
        return Err(invalid("backup archive is missing declared entries"));
    }
    // Drain the remaining age stream so authentication is verified BEFORE touching target_home!
    io::copy(&mut archive.into_inner(), &mut io::sink())?;

    // Acquire Synapse state lock around filesystem mutations and secrets write.
    let _lock = state::acquire(target_config).map_err(|e| invalid(e.to_string()))?;

    // When performing a selective `--profile` restore, prevent archived active-profile markers
    // or settings/config keys pointing to an excluded profile from overwriting target state or
    // activating an un-restored profile.
    if let Some(filter) = &profile_filter {
        for filename in ["active-profile", "current-profile", "profile"] {
            let marker_rel = manifest.omp.join(filename);
            if let Some((resolved_marker, exclusive_rels)) =
                resolve_staged_file_with_chain(stage.path(), target_home, &marker_rel)
            {
                if let Ok(text) = fs::read_to_string(&resolved_marker) {
                    let selected_name = text
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty() && !line.starts_with('#'));
                    if selected_name.is_some_and(|name| !filter.contains(name)) {
                        for drop_rel in exclusive_rels {
                            let _ = fs::remove_file(stage.path().join(&drop_rel));
                            staged_relatives.retain(|p| p != &drop_rel);
                        }
                    }
                }
            }
        }
        for filename in ["config.yml", "config.yaml"] {
            let cfg_rel = manifest.omp.join(filename);
            if let Some(resolved_cfg) = resolve_staged_path(stage.path(), target_home, &cfg_rel) {
                if let Ok(text) = fs::read_to_string(&resolved_cfg) {
                    if let Ok(serde_yaml::Value::Mapping(mut map)) =
                        serde_yaml::from_str::<serde_yaml::Value>(&text)
                    {
                        let mut modified = false;
                        for key in ["activeProfile", "active_profile"] {
                            let yaml_key = serde_yaml::Value::String(key.to_string());
                            if map
                                .get(&yaml_key)
                                .and_then(serde_yaml::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .is_some_and(|name| !filter.contains(name))
                            {
                                map.remove(&yaml_key);
                                modified = true;
                            }
                        }
                        if modified {
                            let serialized = serde_yaml::to_string(&serde_yaml::Value::Mapping(
                                map,
                            ))
                            .map_err(|e| invalid(format!("failed to serialize {filename}: {e}")))?;
                            fs::write(&resolved_cfg, serialized.as_bytes())?;
                        }
                    }
                }
            }
        }
        for filename in ["settings.json", "config.json"] {
            let cfg_rel = manifest.omp.join(filename);
            if let Some(resolved_cfg) = resolve_staged_path(stage.path(), target_home, &cfg_rel) {
                if let Ok(text) = fs::read_to_string(&resolved_cfg) {
                    if let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&text) {
                        let mut modified = false;
                        for key in ["activeProfile", "active_profile"] {
                            if map
                                .get(key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .is_some_and(|name| !filter.contains(name))
                            {
                                map.remove(key);
                                modified = true;
                            }
                        }
                        if modified {
                            let serialized = serde_json::to_string_pretty(&Value::Object(map))
                                .map_err(|e| {
                                    invalid(format!("failed to serialize {filename}: {e}"))
                                })?;
                            fs::write(&resolved_cfg, format!("{serialized}\n").as_bytes())?;
                        }
                    }
                }
            }
        }
    }

    // Check whether active-profile marker needs to be written after restoring OmpProfiles.
    let mut active_profile_restored: Option<String> = None;
    let active_marker_rel = manifest.omp.join("active-profile");
    let mut staged_active_marker = false;
    if selected_categories.contains(&BackupCategory::OmpProfiles) {
        if let Some(active) = &manifest.active_profile {
            let should_write = profile_filter.as_ref().is_none_or(|f| f.contains(active));
            if should_write {
                active_profile_restored = Some(active.clone());
                if detect_disk_active_profile_in_stage(stage.path(), target_home, &manifest.omp)
                    .as_deref()
                    != Some(active.as_str())
                {
                    let marker_dest = target_home.join(&active_marker_rel);
                    if path_exists(&marker_dest)? && !options.force {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "{} already exists; pass --force to preserve it and restore",
                                marker_dest.display()
                            ),
                        ));
                    }
                    let staged_marker = stage.path().join(&active_marker_rel);
                    if let Some(p) = staged_marker.parent() {
                        fs::create_dir_all(p)?;
                    }
                    if fs::symlink_metadata(&staged_marker)
                        .is_ok_and(|meta| meta.file_type().is_symlink())
                    {
                        fs::remove_file(&staged_marker)?;
                    }
                    fs::write(&staged_marker, format!("{active}\n"))?;
                    if !staged_relatives.contains(&active_marker_rel) {
                        staged_relatives.push(active_marker_rel);
                    }
                    staged_active_marker = true;
                }
            }
        }
    }
    let _ = staged_active_marker;

    // Prepare and validate non-secret layout overrides and (when `--with-secrets`) encrypted MCP
    // credentials BEFORE touching any target file on disk so malformed existing `secrets.env`
    // fails cleanly and env writes participate in the same atomic rollback transaction.
    let mut env_to_write: BTreeMap<String, String> = BTreeMap::new();
    let restore_layout = selected_categories.iter().any(|c| {
        matches!(
            c,
            BackupCategory::OmpProfiles
                | BackupCategory::Mcp
                | BackupCategory::Plugins
                | BackupCategory::ToolConfig
        )
    });
    if restore_layout {
        for (key, value) in &manifest.layout_metadata {
            if value.contains('\0') || value.contains('\n') || value.contains('\r') {
                continue;
            }
            if matches!(key.as_str(), "OMP_PROFILE" | "PI_PROFILE")
                && profile_filter
                    .as_ref()
                    .is_some_and(|filter| !filter.contains(value.trim()))
            {
                continue;
            }
            let (rebased, count) = if needs_home_rebase {
                omp::rebase_path_string(value, &manifest.home, target_home)
            } else {
                (value.clone(), 0)
            };
            // Only restore path-valued layout overrides if relative (PI_CONFIG_DIR) or under target_home.
            let is_path_var = matches!(
                key.as_str(),
                "PI_CODING_AGENT_DIR"
                    | "XDG_DATA_HOME"
                    | "XDG_STATE_HOME"
                    | "XDG_CACHE_HOME"
                    | "XDG_CONFIG_HOME"
                    | "SYNAPSE_OMP_DIR"
            );
            if is_path_var {
                let p = Path::new(&rebased);
                if !p.starts_with(target_home) {
                    continue;
                }
            }
            rebased_path_count += count;
            env_to_write.insert(key.clone(), rebased);
        }
    }

    let staged_mcp_refs =
        collect_staged_mcp_secret_refs(stage.path(), target_home, &manifest, &staged_relatives);
    let selected_secrets =
        selected_secret_names(&manifest, &selected_restore_entries, &staged_mcp_refs);
    let mut secrets_restored_count = 0usize;
    let mut reauth_set = filter_reauth_items(&manifest, &selected_restore_entries);
    if options.with_secrets && !selected_secrets.is_empty() {
        for k in &selected_secrets {
            if let Some(v) = manifest.mcp_secrets.get(k) {
                env_to_write.insert(k.clone(), v.clone());
                secrets_restored_count += 1;
            }
        }
    } else if !selected_secrets.is_empty() {
        for name in &selected_secrets {
            reauth_set.insert(ReauthItem {
                kind: "mcp-credential".to_string(),
                name: name.clone(),
                source: "backup:mcp_secrets".to_string(),
                reason: "MCP secret was omitted during restore (--with-secrets not passed); re-run with --with-secrets or export manually".to_string(),
            });
        }
    }

    let mut env_stage_dirs: Vec<tempfile::TempDir> = Vec::new();
    let mut env_backup_dirs: Vec<tempfile::TempDir> = Vec::new();
    // Each entry: (destination_path, staged_path, backup_path)
    let mut staged_env_ops: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
    if !env_to_write.is_empty() {
        let mut env_dirs = vec![target_config.to_path_buf()];
        let default_synapse = target_home.join(".config/synapse");
        if default_synapse != target_config {
            env_dirs.push(default_synapse);
        }
        for env_dir in env_dirs {
            let (env_text, fish_text) =
                secrets::render_merged_local_environment(&env_dir, &env_to_write)?;
            fs::create_dir_all(&env_dir)?;
            let env_stage = tempfile::Builder::new()
                .prefix(".synapse-env-stage-")
                .tempdir_in(&env_dir)?;
            let env_backup = tempfile::Builder::new()
                .prefix(".synapse-env-prev-")
                .tempdir_in(&env_dir)?;
            for (file_name, text) in [("secrets.env", env_text), ("secrets.fish", fish_text)] {
                let staged_file = env_stage.path().join(file_name);
                fs::write(&staged_file, text.as_bytes())?;
                fs::set_permissions(&staged_file, fs::Permissions::from_mode(0o600))?;
                let dest_file = env_dir.join(file_name);
                let prev_file = env_backup.path().join(file_name);
                staged_env_ops.push((dest_file, staged_file, prev_file));
            }
            env_stage_dirs.push(env_stage);
            env_backup_dirs.push(env_backup);
        }
    }

    // Atomically move staged files (and staged env files) into target_home with full rollback on error.
    let mut installed: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut saved: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
    let mut installed_env: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut saved_env: Vec<(PathBuf, PathBuf)> = Vec::new();
    let move_result = (|| -> io::Result<()> {
        for rel in &staged_relatives {
            let target = target_home.join(rel);
            let staged = stage.path().join(rel);
            let rel_parent = rel.parent().unwrap_or(Path::new(""));
            no_symlink_components(target_home, rel_parent)?;
            let parent = target
                .parent()
                .ok_or_else(|| invalid("restore target has no parent"))?;
            fs::create_dir_all(parent)?;
            if path_exists(&target)? {
                if !options.force {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} appeared during restore", target.display()),
                    ));
                }
                let directory = tempfile::Builder::new()
                    .prefix(".synapse-before-")
                    .tempdir_in(parent)?
                    .keep();
                let previous = directory.join(
                    target
                        .file_name()
                        .ok_or_else(|| invalid("invalid restore target"))?,
                );
                if let Err(error) = rename_exclusive(&target, &previous) {
                    let _ = fs::remove_dir(&directory);
                    return Err(error);
                }
                saved.push((target.clone(), previous, directory));
            }
            rename_exclusive(&staged, &target)?;
            installed.push((target, staged));
        }
        for (dest, staged, prev) in &staged_env_ops {
            if path_exists(dest)? {
                rename_exclusive(dest, prev)?;
                saved_env.push((dest.clone(), prev.clone()));
            }
            rename_exclusive(staged, dest)?;
            installed_env.push((dest.clone(), staged.clone()));
        }
        Ok(())
    })();

    if let Err(error) = move_result {
        let mut rollback_errors = Vec::new();
        for (target, staged) in installed_env.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&target, &staged) {
                rollback_errors.push(format!("{}: {rollback}", target.display()));
            }
        }
        for (target, previous) in saved_env.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&previous, &target) {
                rollback_errors.push(format!("{}: {rollback}", target.display()));
            }
        }
        for (target, staged) in installed.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&target, &staged) {
                rollback_errors.push(format!("{}: {rollback}", target.display()));
            }
        }
        for (target, previous, directory) in saved.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&previous, &target) {
                rollback_errors.push(format!(
                    "{}: {rollback}; previous files at {}",
                    target.display(),
                    previous.display()
                ));
            } else {
                let _ = fs::remove_dir(directory);
            }
        }
        drop(env_stage_dirs);
        drop(env_backup_dirs);
        if !rollback_errors.is_empty() {
            return Err(io::Error::other(format!(
                "restore failed: {error}; rollback failed: {}",
                rollback_errors.join("; ")
            )));
        }
        return Err(error);
    }
    drop(env_stage_dirs);
    drop(env_backup_dirs);
    if skipped_keychain {
        reauth_set.insert(ReauthItem {
            kind: "os-keychain".to_string(),
            name: "OS Keychain".to_string(),
            source: "Library/Keychains".to_string(),
            reason: "Keychain restoration was skipped (--restore-keychain not passed)".to_string(),
        });
    }

    let evaluated_deps =
        evaluate_restore_dependencies(&manifest.external_dependencies, &manifest.home, target_home);
    let missing_dependencies: Vec<RestoreDependencyStatus> = evaluated_deps
        .into_iter()
        .filter(|d| !d.available)
        .collect();

    Ok(RestoreOutcome {
        archive_format: "v2".to_string(),
        restored_categories: selected_categories.into_iter().collect(),
        restored_files: staged_relatives.len(),
        previous_files_retained: saved.into_iter().map(|(_, prev, _)| prev).collect(),
        skipped_keychain,
        rebased_home: needs_home_rebase,
        rebased_path_count,
        secrets_restored_count,
        active_profile_restored,
        missing_dependencies,
        non_migratable_paths: non_migratable.into_iter().collect(),
        reauth_items: reauth_set.into_iter().collect(),
        scope_notice: RESTORE_SCOPE_NOTICE.to_string(),
    })
}

fn rebase_config_text(rel: &Path, text: &str, old_home: &Path, new_home: &Path) -> (String, usize) {
    if rel.extension().and_then(|e| e.to_str()) == Some("json") {
        if let Ok(mut doc) = serde_json::from_str::<Value>(text) {
            let count = omp::rebase_json_value(&mut doc, old_home, new_home);
            if count > 0 {
                if let Ok(pretty) = serde_json::to_string_pretty(&doc) {
                    return (format!("{pretty}\n"), count);
                }
            }
            return (text.to_string(), 0);
        }
    }
    omp::rebase_yaml_or_text(text, old_home, new_home)
}

fn rebase_symlink_target(
    rel: &Path,
    raw_target: &Path,
    old_home: &Path,
    target_home: &Path,
    rebased_count: &mut usize,
    non_migratable: &mut BTreeSet<NonMigratableNotice>,
) -> io::Result<PathBuf> {
    if raw_target.is_absolute() {
        for base in [Some(old_home.to_path_buf()), old_home.canonicalize().ok()]
            .into_iter()
            .flatten()
        {
            if let Ok(suffix) = raw_target.strip_prefix(&base) {
                if suffix
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
                {
                    return Err(invalid(format!(
                        "symlink {} contains '..' traversal in target {}",
                        rel.display(),
                        raw_target.display()
                    )));
                }
                let rebased = target_home.join(suffix);
                if base != target_home {
                    *rebased_count += 1;
                }
                return Ok(rebased);
            }
        }
        if !raw_target.exists() {
            non_migratable.insert(NonMigratableNotice {
                source_file: rel.to_path_buf(),
                path: raw_target.display().to_string(),
                reason: "symlink target outside original HOME does not exist on this machine"
                    .to_string(),
            });
        }
        return Ok(raw_target.to_path_buf());
    }

    // Relative symlink: ensure lexically it does not escape target_home.
    let mut depth: isize = rel
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count() as isize
        })
        .unwrap_or(0);
    for comp in raw_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(invalid(format!(
                        "symlink {} escapes HOME via relative target {}",
                        rel.display(),
                        raw_target.display()
                    )));
                }
            }
            _ => return Err(invalid("invalid relative symlink target")),
        }
    }
    Ok(raw_target.to_path_buf())
}

fn resolve_staged_file_with_chain(
    stage_root: &Path,
    target_home: &Path,
    rel: &Path,
) -> Option<(PathBuf, Vec<PathBuf>)> {
    let mut current = clean_relative_path(rel).ok()?;
    let mut exclusive_rels = Vec::new();
    for _ in 0..40 {
        let comps: Vec<_> = current.components().collect();
        let mut probe = stage_root.to_path_buf();
        let mut expanded = false;
        for (idx, comp) in comps.iter().enumerate() {
            probe.push(comp.as_os_str());
            let meta = fs::symlink_metadata(&probe).ok()?;
            if meta.file_type().is_symlink() {
                if idx + 1 == comps.len() {
                    if let Ok(link_rel) = clean_relative_path(&current) {
                        exclusive_rels.push(link_rel);
                    }
                }
                let raw_target = fs::read_link(&probe).ok()?;
                let next_rel = if raw_target.is_absolute() {
                    let suffix = strip_home_prefix(&raw_target, target_home)?;
                    clean_relative_path(&suffix).ok()?
                } else {
                    let mut rel_parts: Vec<std::ffi::OsString> = current
                        .components()
                        .take(idx)
                        .filter_map(|c| match c {
                            Component::Normal(p) => Some(p.to_os_string()),
                            _ => None,
                        })
                        .collect();
                    for tcomp in raw_target.components() {
                        match tcomp {
                            Component::CurDir => {}
                            Component::Normal(p) => rel_parts.push(p.to_os_string()),
                            Component::ParentDir => {
                                rel_parts.pop()?;
                            }
                            _ => return None,
                        }
                    }
                    rel_parts.into_iter().collect()
                };
                let mut next_full = next_rel;
                for rest in &comps[idx + 1..] {
                    next_full.push(rest.as_os_str());
                }
                current = clean_relative_path(&next_full).ok()?;
                expanded = true;
                break;
            }
        }
        if !expanded {
            if probe.is_file() {
                exclusive_rels.push(current);
                return Some((probe, exclusive_rels));
            }
            return None;
        }
    }
    None
}

fn resolve_staged_path(stage_root: &Path, target_home: &Path, rel: &Path) -> Option<PathBuf> {
    resolve_staged_file_with_chain(stage_root, target_home, rel).map(|(path, _)| path)
}

fn detect_disk_active_profile_in_stage(
    stage_root: &Path,
    target_home: &Path,
    omp_rel: &Path,
) -> Option<String> {
    for filename in ["active-profile", "current-profile", "profile"] {
        if let Some(path) = resolve_staged_path(stage_root, target_home, &omp_rel.join(filename)) {
            if let Ok(text) = fs::read_to_string(&path) {
                if let Some(line) = text
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty() && !line.starts_with('#'))
                {
                    return Some(line.to_string());
                }
            }
        }
    }
    for filename in ["config.yml", "config.yaml"] {
        if let Some(path) = resolve_staged_path(stage_root, target_home, &omp_rel.join(filename)) {
            if let Ok(text) = fs::read_to_string(&path) {
                if let Ok(yaml) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
                    for key in ["activeProfile", "active_profile"] {
                        if let Some(name) = yaml
                            .get(key)
                            .and_then(serde_yaml::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            return Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    for filename in ["settings.json", "config.json"] {
        if let Some(path) = resolve_staged_path(stage_root, target_home, &omp_rel.join(filename)) {
            if let Ok(text) = fs::read_to_string(&path) {
                if let Ok(json) = serde_json::from_str::<Value>(&text) {
                    for key in ["activeProfile", "active_profile"] {
                        if let Some(name) = json
                            .get(key)
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            return Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn collect_mcp_secret_refs_from_text(text: &str, out: &mut BTreeSet<String>) {
    if let Ok(doc) = serde_json::from_str::<Value>(text) {
        collect_mcp_env_refs(&doc, out);
        collect_bare_mcp_env_refs(&doc, out);
    } else if let Ok(yaml) = serde_yaml::from_str::<serde_yaml::Value>(text) {
        if let Ok(doc) = serde_json::to_value(yaml) {
            collect_mcp_env_refs(&doc, out);
            collect_bare_mcp_env_refs(&doc, out);
        }
    }
}

fn collect_staged_mcp_secret_refs(
    stage_root: &Path,
    target_home: &Path,
    manifest: &ManifestV2,
    staged_relatives: &[PathBuf],
) -> BTreeSet<String> {
    let mcp_paths: BTreeSet<&Path> = manifest
        .entries
        .iter()
        .filter(|e| e.category == BackupCategory::Mcp)
        .map(|e| e.relative.as_path())
        .collect();
    let mut referenced = BTreeSet::new();
    for rel in staged_relatives {
        if !mcp_paths.contains(rel.as_path()) {
            continue;
        }
        if let Some(path) = resolve_staged_path(stage_root, target_home, rel) {
            if let Ok(text) = fs::read_to_string(&path) {
                collect_mcp_secret_refs_from_text(&text, &mut referenced);
            }
        }
    }
    referenced
}

fn selected_secret_names(
    manifest: &ManifestV2,
    selected_restore_entries: &BTreeSet<PathBuf>,
    referenced_in_selected_mcp: &BTreeSet<String>,
) -> BTreeSet<String> {
    manifest
        .mcp_secrets
        .keys()
        .filter(|name| {
            referenced_in_selected_mcp.contains(*name)
                || manifest
                    .mcp_secret_sources
                    .get(*name)
                    .is_some_and(|srcs| srcs.iter().any(|p| selected_restore_entries.contains(p)))
        })
        .cloned()
        .collect()
}

fn filter_reauth_items(
    manifest: &ManifestV2,
    selected_restore_entries: &BTreeSet<PathBuf>,
) -> BTreeSet<ReauthItem> {
    let all_entries: BTreeSet<&Path> = manifest
        .entries
        .iter()
        .map(|e| e.relative.as_path())
        .collect();
    manifest
        .reauth_items
        .iter()
        .filter(|item| {
            let src_path = Path::new(&item.source);
            !all_entries.contains(src_path) || selected_restore_entries.contains(src_path)
        })
        .cloned()
        .collect()
}

// ── Human-Readable Preview & Outcome Formatting ──────────────────────────────

/// Render a human-readable pre-capture preview (never contains secret values).
pub fn format_capture_plan(plan: &CapturePlan) -> String {
    let mut out = String::new();
    out.push_str("=== Synapse Backup Capture Preview ===\n");
    out.push_str(&format!(
        "Preset: {}{}\n",
        plan.preset,
        if plan.is_custom_selection {
            " (customized)"
        } else {
            ""
        }
    ));
    out.push_str(&format!("Destination: {}\n", plan.destination.display()));
    if !plan.profiles.is_empty() {
        out.push_str(&format!("Profiles: {}\n", plan.profiles.join(", ")));
    }
    if let Some(active) = &plan.active_profile {
        out.push_str(&format!("Active profile: {active}\n"));
    }

    out.push_str("\nIncluded categories:\n");
    for item in &plan.selected_categories {
        out.push_str(&format!(
            "  + {:<15} {:>5} file(s), ~{} — {}\n",
            item.category.as_str(),
            item.file_count,
            format_bytes(item.estimated_uncompressed_bytes),
            item.description
        ));
        for note in &item.dependency_notes {
            out.push_str(&format!("      note: {note}\n"));
        }
    }

    if !plan.excluded_categories.is_empty() {
        out.push_str("\nExcluded categories:\n");
        for item in &plan.excluded_categories {
            out.push_str(&format!(
                "  - {:<15} {:>5} file(s) skipped (~{}) — {}\n",
                item.category.as_str(),
                item.skipped_file_count,
                format_bytes(item.skipped_estimated_bytes),
                item.description
            ));
        }
    }

    out.push_str(&format!(
        "\nTotal selected: {} file(s), ~{}\n",
        plan.total_file_count,
        format_bytes(plan.total_estimated_uncompressed_bytes)
    ));
    out.push_str(&format!("Size note: {}\n", plan.size_note));

    if plan.omitted_runtime_sockets > 0 {
        out.push_str(&format!(
            "Omitted ephemeral runtime sockets/locks: {}\n",
            plan.omitted_runtime_sockets
        ));
    }

    if plan.with_secrets {
        out.push_str(&format!(
            "\nMCP secrets (--with-secrets): {} variable(s) selected [names only]: {}\n",
            plan.secret_names_selected.len(),
            if plan.secret_names_selected.is_empty() {
                "(none found)".to_string()
            } else {
                plan.secret_names_selected.join(", ")
            }
        ));
    } else if !plan.reauth_items_if_omitted.is_empty() {
        out.push_str("\nOmitted credentials / re-authentication required after restore:\n");
        for item in &plan.reauth_items_if_omitted {
            out.push_str(&format!(
                "  * [{}] {} ({}): {}\n",
                item.kind, item.name, item.source, item.reason
            ));
        }
    }

    if !plan.sensitive_warnings.is_empty() {
        out.push_str("\nSensitive data warnings:\n");
        for warn in &plan.sensitive_warnings {
            out.push_str(&format!("  ! {warn}\n"));
        }
    }

    out.push_str(&format!("\nScope: {}\n", plan.scope_explanation));
    out
}

/// Render a human-readable pre-restore preview (never contains secret values).
pub fn format_restore_plan(plan: &RestorePlan) -> String {
    let mut out = String::new();
    out.push_str("=== Synapse Backup Restore Preview ===\n");
    out.push_str(&format!("Archive format: {}\n", plan.archive_format));
    out.push_str(&format!(
        "Original home:  {}\n",
        plan.original_home.display()
    ));
    out.push_str(&format!("Target home:    {}\n", plan.target_home.display()));
    if plan.needs_home_rebase {
        out.push_str(if plan.archive_format == "v2" {
            "Cross-home migration: paths inside config files and symlinks will be rebased to the target HOME.\n"
        } else {
            "Warning: legacy v1 archives require restoring to the original HOME path.\n"
        });
    }
    if let Some(warn) = &plan.legacy_warning {
        out.push_str(&format!("Legacy notice: {warn}\n"));
    }

    out.push_str(&format!(
        "\nSelected categories ({}): {}\n",
        plan.selected_categories.len(),
        plan.selected_categories
            .iter()
            .map(BackupCategory::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if !plan.excluded_categories.is_empty() {
        out.push_str(&format!(
            "Excluded categories ({}): {}\n",
            plan.excluded_categories.len(),
            plan.excluded_categories
                .iter()
                .map(BackupCategory::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !plan.unknown_entries.is_empty() {
        out.push_str("\nUnknown / unclassified legacy entries:\n");
        for path in &plan.unknown_entries {
            out.push_str(&format!("  ? {}\n", path.display()));
        }
    }

    out.push_str(&format!(
        "\nFilesystem changes: {} path(s) to create, {} existing path(s) to replace\n",
        plan.paths_to_create.len(),
        plan.paths_to_replace.len()
    ));
    if !plan.paths_to_replace.is_empty() {
        out.push_str("Existing paths that will be replaced (requires --force; previous copies kept in .synapse-before-*):\n");
        for path in plan.paths_to_replace.iter().take(20) {
            out.push_str(&format!("  ~ {}\n", path.display()));
        }
        if plan.paths_to_replace.len() > 20 {
            out.push_str(&format!(
                "  ... and {} more\n",
                plan.paths_to_replace.len() - 20
            ));
        }
    }
    if !plan.paths_preserved.is_empty() {
        out.push_str("Preserved / untouched:\n");
        for item in &plan.paths_preserved {
            out.push_str(&format!("  = {item}\n"));
        }
    }

    out.push_str(&format!(
        "\nEncrypted MCP secrets in archive: {} (will restore: {})\n",
        plan.secrets_available_count,
        if plan.will_restore_secrets {
            "yes -> mode-0600 secrets.env & secrets.fish"
        } else {
            "no (pass --with-secrets to restore)"
        }
    ));
    if !plan.secret_names_available.is_empty() {
        out.push_str(&format!(
            "  Secret names [values hidden]: {}\n",
            plan.secret_names_available.join(", ")
        ));
    }

    if !plan.external_dependencies.is_empty() {
        out.push_str("\nExternal dependencies:\n");
        for dep in &plan.external_dependencies {
            let status = if dep.available { "ok" } else { "MISSING" };
            out.push_str(&format!(
                "  [{status}] {} ({}) from {}",
                dep.name, dep.kind, dep.source
            ));
            if !dep.available {
                out.push_str(&format!(" -> {}", dep.install_hint));
            }
            out.push('\n');
        }
    }

    if !plan.non_migratable_paths.is_empty() {
        out.push_str("\nNon-migratable host paths detected:\n");
        for notice in &plan.non_migratable_paths {
            out.push_str(&format!(
                "  ! {} -> {} ({})\n",
                notice.source_file.display(),
                notice.path,
                notice.reason
            ));
        }
    }

    if !plan.reauth_items.is_empty() {
        out.push_str("\nRe-authentication checklist:\n");
        for item in &plan.reauth_items {
            out.push_str(&format!(
                "  * [{}] {} ({}): {}\n",
                item.kind, item.name, item.source, item.reason
            ));
        }
    }

    out.push_str(&format!("\nScope: {}\n", plan.scope_notice));
    out
}

fn format_restore_outcome(outcome: &RestoreOutcome) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "OMP backup restored ({}) — {} item(s) restored.\n",
        outcome.archive_format, outcome.restored_files
    ));
    if !outcome.restored_categories.is_empty() {
        out.push_str(&format!(
            "Restored categories: {}\n",
            outcome
                .restored_categories
                .iter()
                .map(BackupCategory::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if outcome.rebased_home {
        out.push_str(&format!(
            "Cross-home path rebasing applied ({} path reference(s) updated).\n",
            outcome.rebased_path_count
        ));
    }
    if let Some(active) = &outcome.active_profile_restored {
        out.push_str(&format!("Active profile restored: {active}\n"));
    }
    for path in &outcome.previous_files_retained {
        out.push_str(&format!("Previous files retained at {}\n", path.display()));
    }
    if outcome.skipped_keychain {
        out.push_str("Keychains were left unchanged; the encrypted backup still contains them.\n");
    }
    if outcome.secrets_restored_count > 0 {
        out.push_str(&format!(
            "Restored {} MCP secret(s) into mode-0600 secrets.env and secrets.fish.\n",
            outcome.secrets_restored_count
        ));
    }
    if !outcome.missing_dependencies.is_empty() {
        out.push_str("\nMissing external tools/executables on this machine:\n");
        for dep in &outcome.missing_dependencies {
            out.push_str(&format!("  ! {} — {}\n", dep.name, dep.install_hint));
        }
    }
    if !outcome.non_migratable_paths.is_empty() {
        out.push_str("\nNon-migratable host paths (review and update manually):\n");
        for notice in &outcome.non_migratable_paths {
            out.push_str(&format!(
                "  ! {} -> {} ({})\n",
                notice.source_file.display(),
                notice.path,
                notice.reason
            ));
        }
    }
    if !outcome.reauth_items.is_empty() {
        out.push_str("\nItems requiring re-authentication:\n");
        for item in &outcome.reauth_items {
            out.push_str(&format!(
                "  * [{}] {} ({}): {}\n",
                item.kind, item.name, item.source, item.reason
            ));
        }
    }
    out.push_str("\nRun `synapse setup-shell`, then start a new shell.\n");
    out.push_str(&format!("{}\n", outcome.scope_notice));
    out
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

fn is_layout_env_var(name: &str) -> bool {
    matches!(
        name,
        "PI_CONFIG_DIR"
            | "PI_CODING_AGENT_DIR"
            | "XDG_DATA_HOME"
            | "XDG_STATE_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_CONFIG_HOME"
            | "OMP_PROFILE"
            | "PI_PROFILE"
            | "SYNAPSE_OMP_DIR"
    )
}

fn count_v1_secret_vars(env_map: &BTreeMap<String, String>) -> usize {
    env_map.keys().filter(|k| !is_layout_env_var(k)).count()
}

fn resolve_target_synapse_config_dir(target_home: &Path) -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                return p.join("synapse");
            }
        }
    }
    target_home.join(".config/synapse")
}

// ── Shared & Legacy V1 Helpers (100% Backward Compatible) ────────────────────

#[allow(dead_code)]
fn capture_omp_environment(
    omp: &Path,
    extra_roots: &[PathBuf],
    agent: Option<&Path>,
) -> io::Result<BTreeMap<String, String>> {
    let mut values = stack::capture_mcp_environment(omp, agent)?;
    for root in extra_roots {
        values.extend(stack::capture_mcp_environment(root, Some(root))?);
    }
    Ok(values)
}

fn skillshare_sources(config_path: &Path, home: &Path) -> io::Result<Vec<PathBuf>> {
    let text = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let config: serde_yaml::Value = serde_yaml::from_str(&text).map_err(invalid)?;
    if !config.is_mapping() {
        return Err(invalid("Skillshare configuration must be a mapping"));
    }
    let base = config_path
        .parent()
        .ok_or_else(|| invalid("Skillshare configuration has no parent"))?;
    let sources = match config.get("sources").filter(|value| !value.is_null()) {
        Some(value) => Some(
            value
                .as_mapping()
                .ok_or_else(|| invalid("Skillshare sources must be a mapping"))?,
        ),
        None => None,
    };
    if let Some(sources) = sources {
        for name in sources.keys() {
            if !matches!(name.as_str(), Some("skills" | "agents" | "extras" | "mcp")) {
                return Err(invalid("unsupported Skillshare source category"));
            }
        }
    }
    let configured = |name: &str, legacy: &str| {
        sources
            .and_then(|sources| sources.get(name))
            .or_else(|| config.get(legacy))
    };
    let skills_config = configured("skills", "source");
    let skills = match skills_config {
        Some(value) => skillshare_source_path(value, base, home)?,
        None => base.join("skills"),
    };
    let mut paths = Vec::new();
    if skills_config.is_some() || path_exists(&skills)? {
        paths.push(skills.clone());
    }
    if let Some(value) = configured("agents", "agents_source") {
        paths.push(skillshare_source_path(value, base, home)?);
    }
    match configured("extras", "extras_source") {
        Some(value) => paths.push(skillshare_source_path(value, base, home)?),
        None => {
            let extras = skills.parent().unwrap_or(base).join("extras");
            if path_exists(&extras)? {
                paths.push(extras);
            }
        }
    }
    if let Some(value) = sources.and_then(|sources| sources.get("mcp")) {
        paths.push(skillshare_source_path(value, base, home)?);
    }
    if let Some(extras) = config.get("extras").filter(|value| !value.is_null()) {
        let extras = extras
            .as_sequence()
            .ok_or_else(|| invalid("Skillshare extras must be a sequence"))?;
        for extra in extras {
            let extra = extra
                .as_mapping()
                .ok_or_else(|| invalid("Skillshare extra must be a mapping"))?;
            if let Some(source) = extra.get("source") {
                paths.push(skillshare_source_path(source, base, home)?);
            }
        }
    }
    Ok(paths)
}

fn skillshare_source_path(
    value: &serde_yaml::Value,
    base: &Path,
    home: &Path,
) -> io::Result<PathBuf> {
    let value = value
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("Skillshare source path must be a nonempty string"))?;
    if value == "~" {
        Ok(home.to_path_buf())
    } else if let Some(relative) = value.strip_prefix("~/") {
        Ok(home.join(relative))
    } else if value.starts_with('~') || value.starts_with('$') {
        Err(invalid("unsupported Skillshare source path expansion"))
    } else {
        let path = PathBuf::from(value);
        Ok(if path.is_absolute() {
            path
        } else {
            base.join(path)
        })
    }
}

fn layout_environment() -> io::Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for name in [
        "PI_CONFIG_DIR",
        "PI_CODING_AGENT_DIR",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "OMP_PROFILE",
        "PI_PROFILE",
        "SYNAPSE_OMP_DIR",
    ] {
        if let Some(value) = env::var_os(name).filter(|value| !value.is_empty()) {
            values.insert(
                name.to_string(),
                value
                    .into_string()
                    .map_err(|_| invalid(format!("{name} is not valid Unicode")))?,
            );
        }
    }
    Ok(values)
}

fn omp_locations(
    home: &Path,
    layout: &BTreeMap<String, String>,
) -> io::Result<(PathBuf, Vec<PathBuf>, Option<PathBuf>)> {
    let config_name = Path::new(layout.get("PI_CONFIG_DIR").map_or(".omp", String::as_str));
    let clean_config = clean_relative_path(config_name)
        .map_err(|_| invalid("PI_CONFIG_DIR must be a relative path below HOME"))?;
    let config_root = home.join(clean_config);
    let mut extra = Vec::new();
    for name in ["XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"] {
        if let Some(value) = layout.get(name) {
            let base = PathBuf::from(value);
            if !base.is_absolute() || base.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(invalid(format!(
                    "{name} must be an absolute path without '..'"
                )));
            }
            let path = base.join("omp");
            if path_exists(&path)? {
                extra.push(path);
            }
        }
    }
    let agent = layout.get("PI_CODING_AGENT_DIR").map(PathBuf::from);
    if let Some(path) = &agent {
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(invalid(
                "PI_CODING_AGENT_DIR must be an absolute path without '..'",
            ));
        }
        extra.push(path.clone());
    }
    if let Some(path) = layout.get("SYNAPSE_OMP_DIR") {
        let path = PathBuf::from(path);
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(invalid(
                "SYNAPSE_OMP_DIR must be an absolute path without '..'",
            ));
        }
        extra.push(path);
    }
    Ok((config_root, extra, agent))
}

fn reject_dotenv_layout_overrides(home: &Path, omp: &Path, agent: Option<&Path>) -> io::Result<()> {
    let mut files = vec![home.join(".env"), omp.join(".env"), omp.join("agent/.env")];
    if let Some(agent) = agent {
        files.push(agent.join(".env"));
    }
    let profiles = omp.join("profiles");
    if profiles.is_dir() {
        for entry in fs::read_dir(profiles)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                files.push(entry.path().join(".env"));
                files.push(entry.path().join("agent/.env"));
            }
        }
    }
    for file in files {
        let text = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}').trim_start();
            if line.starts_with('#') {
                continue;
            }
            let line = match line.strip_prefix("export") {
                Some(rest) if rest.chars().next().is_some_and(char::is_whitespace) => {
                    rest.trim_start()
                }
                _ => line,
            };
            let Some((name, _)) = line.split_once('=') else {
                continue;
            };
            if matches!(
                name.trim(),
                "PI_CONFIG_DIR"
                    | "OMP_CONFIG_DIR"
                    | "PI_CODING_AGENT_DIR"
                    | "OMP_CODING_AGENT_DIR"
                    | "XDG_DATA_HOME"
                    | "XDG_STATE_HOME"
                    | "XDG_CACHE_HOME"
                    | "XDG_CONFIG_HOME"
            ) {
                return Err(invalid(format!(
                    "OMP directory overrides in {} cannot be captured safely; use a full-machine backup",
                    file.display()
                )));
            }
        }
    }
    Ok(())
}

fn require_stopped(confirmed: bool) -> io::Result<()> {
    if !confirmed {
        return Err(invalid(
            "stop OMP and applications using its data, then pass --confirm-stopped",
        ));
    }
    Ok(())
}

fn home() -> io::Result<PathBuf> {
    state::home_dir()
        .ok_or_else(|| invalid("cannot resolve HOME"))?
        .canonicalize()
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn valid_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}

fn clean_relative_path(path: &Path) -> io::Result<PathBuf> {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => cleaned.push(part),
            _ => {
                return Err(invalid(format!(
                    "path must be relative and contain no '..': {}",
                    path.display()
                )))
            }
        }
    }
    if cleaned.as_os_str().is_empty() {
        return Err(invalid("backup path cannot be empty"));
    }
    Ok(cleaned)
}

// Resolve the existing ancestor, but retain the final component if it is a symlink.
fn relative_to_home(home: &Path, path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid(format!(
            "path must be absolute and contain no '..': {}",
            path.display()
        )));
    }
    // Lexically normalize any `./` segments before canonicalizing.
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            normalized.push(comp.as_os_str());
        }
    }
    let mut ancestor: &Path = &normalized;
    let mut suffix = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(real) => {
                let mut resolved = real;
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                let relative = strip_home_prefix(&resolved, home)
                    .ok_or_else(|| invalid(format!("path is outside HOME: {}", path.display())))?;
                if !valid_relative(&relative) {
                    return Err(invalid("backup paths must be below HOME"));
                }
                return Ok(relative);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = ancestor.file_name().ok_or(error)?;
                suffix.push(name.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| invalid("path has no parent"))?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn insert_root(roots: &mut Vec<PathBuf>, path: PathBuf) {
    if roots.iter().any(|root| path.starts_with(root)) {
        return;
    }
    roots.retain(|root| !root.starts_with(&path));
    roots.push(path);
}

#[allow(dead_code)]
fn add_source(
    home: &Path,
    path: &Path,
    required: bool,
    roots: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let raw_relative = match path.strip_prefix(home) {
        Ok(relative) => relative.to_path_buf(),
        Err(_) => {
            let alias = state::home_dir()
                .filter(|alias| alias.canonicalize().ok().as_deref() == Some(home))
                .ok_or_else(|| {
                    invalid(format!("backup source is outside HOME: {}", path.display()))
                })?;
            path.strip_prefix(&alias)
                .map_err(|_| invalid(format!("backup source is outside HOME: {}", path.display())))?
                .to_path_buf()
        }
    };
    let relative = clean_relative_path(&raw_relative)
        .map_err(|_| invalid("backup source must be below HOME and contain no '..'"))?;
    let path = home.join(&relative);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut ancestor = home.to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            ancestor.push(component.as_os_str());
            let meta = match fs::symlink_metadata(&ancestor) {
                Ok(m) => m,
                Err(error) if error.kind() == io::ErrorKind::NotFound && !required => return Ok(()),
                Err(error) => return Err(error),
            };
            if meta.file_type().is_symlink() {
                let link = ancestor.strip_prefix(home).map_err(invalid)?;
                // Automatically include symlinked ~/.config if its target is under HOME.
                if link == Path::new(".config") {
                    if let Ok(target) = ancestor.canonicalize() {
                        if target.starts_with(home) {
                            insert_root(roots, link.to_path_buf());
                            if let Ok(target_rel) = target.strip_prefix(home) {
                                if valid_relative(target_rel) {
                                    insert_root(roots, target_rel.to_path_buf());
                                }
                            }
                            continue;
                        }
                    }
                }
                if !roots.iter().any(|root| link.starts_with(root)) {
                    return Err(invalid(format!(
                        "source ancestor {} is a symlink outside the backup; add --include for that link",
                        ancestor.display()
                    )));
                }
            }
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("backup source has no parent"))?;
    let parent = parent.canonicalize()?;
    let path = parent.join(
        path.file_name()
            .ok_or_else(|| invalid("invalid backup source"))?,
    );
    let relative = path
        .strip_prefix(home)
        .map_err(|_| invalid(format!("backup source is outside HOME: {}", path.display())))?;
    if !valid_relative(relative) {
        return Err(invalid("backup sources must be below HOME"));
    }
    if metadata.file_type().is_symlink() {
        let target = match path.canonicalize() {
            Ok(target) => target,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !required => {
                eprintln!(
                    "warning: skipping dangling optional symlink {}",
                    path.display()
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if !target.starts_with(home) {
            return Err(invalid(format!(
                "backup source links outside HOME: {}",
                path.display()
            )));
        }
        insert_root(roots, relative.to_path_buf());
        add_source(home, &target, true, roots)?;
    } else {
        insert_root(roots, relative.to_path_buf());
    }
    Ok(())
}

fn validate_manifest(manifest: &ManifestV1) -> io::Result<()> {
    if manifest.version != 1 || !manifest.home.is_absolute() || manifest.roots.is_empty() {
        return Err(invalid("unsupported or incomplete backup manifest"));
    }
    if !valid_relative(&manifest.omp) || !valid_relative(&manifest.config) {
        return Err(invalid("invalid OMP or configuration path in backup"));
    }
    if manifest.roots.len() > 1024 || manifest.roots.iter().any(|path| !valid_relative(path)) {
        return Err(invalid("invalid backup path list"));
    }
    for (index, path) in manifest.roots.iter().enumerate() {
        if manifest.roots[..index]
            .iter()
            .any(|other| path.starts_with(other) || other.starts_with(path))
        {
            return Err(invalid("overlapping backup paths"));
        }
    }
    if !manifest
        .roots
        .iter()
        .any(|root| manifest.omp.starts_with(root))
    {
        return Err(invalid("backup does not contain the OMP directory"));
    }
    for (name, value) in &manifest.environment {
        if !secrets::valid_env_name(name) {
            return Err(invalid("invalid environment variable in backup"));
        }
        if value.contains('\0') {
            return Err(invalid("environment variable value contains a NUL byte"));
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn capture_to(output: &Path, manifest: &ManifestV1, passphrase: SecretString) -> io::Result<()> {
    validate_manifest(manifest)?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let name = output
        .file_name()
        .ok_or_else(|| invalid("backup output needs a filename"))?;
    let output = parent.join(name);
    if path_exists(&output)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "backup output already exists",
        ));
    }
    let source_paths: Vec<PathBuf> = manifest
        .roots
        .iter()
        .map(|root| manifest.home.join(root))
        .collect();
    let sources: Vec<PathBuf> = source_paths
        .iter()
        .map(|root| root.canonicalize())
        .collect::<io::Result<_>>()?;
    let keychain_location = manifest.home.join("Library/Keychains");
    let keychain = keychain_location.canonicalize().ok();
    let runtime_roots = omp_runtime_roots(manifest);
    let mut files = Vec::new();
    for (root, resolved) in manifest.roots.iter().zip(&sources) {
        let source = manifest.home.join(root);
        if output == *resolved || (resolved.is_dir() && output.starts_with(resolved)) {
            return Err(invalid(
                "backup output must be outside every captured directory",
            ));
        }
        check_source_tree(
            &source,
            &sources,
            &source_paths,
            keychain.as_deref(),
            &manifest.home,
            &runtime_roots,
            &mut files,
        )?;
    }

    let files = Arc::new(files);
    let encoded = serde_json::to_vec(manifest).map_err(invalid)?;
    if encoded.len() > MAX_MANIFEST_V1 {
        return Err(invalid("backup manifest exceeds 1 MiB"));
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".synapse-backup-")
        .tempfile_in(&parent)?;
    let header = temporary.reopen()?;
    let encryptor = secrets::scrypt_encryptor(passphrase);
    {
        let mut encrypted = encryptor
            .wrap_output(temporary.as_file_mut())
            .map_err(invalid)?;
        ensure_recoverable_work_factor(BufReader::new(header), MAX_SCRYPT_WORK_FACTOR)?;
        encrypted.write_all(MAGIC_V1)?;
        encrypted.write_all(&(encoded.len() as u32).to_be_bytes())?;
        encrypted.write_all(&encoded)?;
        let mut child = Command::new("tar")
            .args([
                "--create",
                "--file=-",
                "--acls",
                "--xattrs",
                "--no-recursion",
                "--null",
                "-C",
            ])
            .arg(&manifest.home)
            .args(["-T", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| invalid("cannot write tar file list"))?;
        let listed_files = Arc::clone(&files);
        let writer = std::thread::spawn(move || -> io::Result<()> {
            for file in listed_files.iter() {
                stdin.write_all(b"./")?;
                stdin.write_all(file.relative.as_os_str().as_bytes())?;
                stdin.write_all(b"\0")?;
            }
            Ok(())
        });
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| invalid("cannot read tar output"))?;
        let copied = io::copy(&mut stdout, &mut encrypted);
        drop(stdout);
        let status = child.wait()?;
        let written = writer
            .join()
            .map_err(|_| invalid("tar file-list writer failed"))?;
        copied?;
        written?;
        if !status.success() {
            return Err(invalid("tar could not capture all backup files"));
        }
        verify_sources_unchanged(&manifest.home, &files)?;
        encrypted.finish().map_err(invalid)?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(&output)
        .map_err(|error| error.error)?;
    Ok(())
}

fn ensure_recoverable_work_factor(header: impl Read, limit: u8) -> io::Result<()> {
    let decryptor = age::Decryptor::new(header).map_err(invalid)?;
    let mut probe = age::scrypt::Identity::new(SecretString::from(String::new()));
    // A zero limit reports the header's work factor without deriving its key.
    probe.set_max_work_factor(0);
    match decryptor.decrypt(std::iter::once(&probe as &dyn age::Identity)) {
        Err(age::DecryptError::ExcessiveWork { required, .. }) if required <= limit => Ok(()),
        Err(age::DecryptError::ExcessiveWork { required, .. })
            if required <= MAX_SCRYPT_WORK_FACTOR =>
        {
            Err(invalid(
                "backup requires more than the default memory budget; use --allow-high-memory only if at least 4 GiB is available",
            ))
        }
        Err(age::DecryptError::ExcessiveWork { required, .. }) => Err(invalid(format!(
            "backup work factor {required} exceeds the supported recovery limit {MAX_SCRYPT_WORK_FACTOR}"
        ))),
        _ => Err(invalid("could not determine backup work factor")),
    }
}

#[allow(dead_code)]
fn omp_runtime_roots(manifest: &ManifestV1) -> Vec<PathBuf> {
    let mut roots = vec![manifest.home.join(&manifest.omp)];
    for name in ["XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"] {
        if let Some(value) = manifest.environment.get(name) {
            let root = PathBuf::from(value).join("omp");
            roots.push(root.canonicalize().unwrap_or(root));
        }
    }
    for name in ["PI_CODING_AGENT_DIR", "SYNAPSE_OMP_DIR"] {
        if let Some(value) = manifest.environment.get(name) {
            let root = PathBuf::from(value);
            roots.push(root.canonicalize().unwrap_or(root));
        }
    }
    roots
}

#[allow(dead_code)]
fn check_source_tree(
    root: &Path,
    sources: &[PathBuf],
    source_paths: &[PathBuf],
    keychain: Option<&Path>,
    home: &Path,
    runtime_roots: &[PathBuf],
    files: &mut Vec<SourceRecord>,
) -> io::Result<()> {
    let keychain_location = home.join("Library/Keychains");
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        let kind = metadata.file_type();
        if kind.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if kind.is_socket()
            && (is_omp_runtime_socket(&path, runtime_roots) || is_ssh_agent_socket(&path, home))
        {
            continue;
        } else if kind.is_symlink() {
            let target = resolve_link_target(&path)?;
            if is_browser_singleton(&path, root, &target) {
                continue;
            }
            ensure_link_chain_captured(&path, source_paths)?;
            if keychain.is_some_and(|keychain| {
                target.starts_with(keychain)
                    && !path.starts_with(keychain)
                    && !path.starts_with(&keychain_location)
            }) {
                return Err(invalid(format!(
                    "link {} depends on Keychain files that are skipped by default",
                    path.display()
                )));
            }
            if !sources.iter().any(|source| target.starts_with(source)) {
                return Err(invalid(format!(
                    "link {} targets {} outside the backup; add --include for targets under HOME, or use a full-machine backup",
                    path.display(),
                    target.display()
                )));
            }
        } else if !kind.is_file() {
            return Err(invalid(format!(
                "cannot back up a socket or special file {}; stop applications using this data",
                path.display()
            )));
        }
        files.push(SourceRecord {
            relative: path
                .strip_prefix(home)
                .map_err(|_| invalid("backup source escaped HOME"))?
                .to_path_buf(),
            metadata,
        });
    }
    Ok(())
}

fn verify_sources_unchanged(home: &Path, files: &[SourceRecord]) -> io::Result<()> {
    for file in files {
        let current = fs::symlink_metadata(home.join(&file.relative)).map_err(|_| {
            invalid(format!(
                "backup source changed during capture: {}",
                file.relative.display()
            ))
        })?;
        let previous = &file.metadata;
        if current.dev() != previous.dev()
            || current.ino() != previous.ino()
            || current.mode() != previous.mode()
            || current.nlink() != previous.nlink()
            || current.size() != previous.size()
            || current.mtime() != previous.mtime()
            || current.mtime_nsec() != previous.mtime_nsec()
            || current.ctime() != previous.ctime()
            || current.ctime_nsec() != previous.ctime_nsec()
        {
            return Err(invalid(format!(
                "backup source changed during capture: {}",
                file.relative.display()
            )));
        }
    }
    Ok(())
}

fn is_omp_runtime_socket(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        let daemon = root.join("run/daemon");
        let daemons = root.join("run/daemons");
        (path.parent() == Some(daemon.as_path())
            && matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("daemon.sock" | "touch.sock")
            ))
            || (path.starts_with(&daemons)
                && path.file_name().is_some_and(|name| name == "broker.sock"))
    })
}

fn is_ssh_agent_socket(path: &Path, home: &Path) -> bool {
    path.parent() == Some(home.join(".ssh/agent").as_path())
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("s."))
}

#[allow(dead_code)]
fn ensure_link_chain_captured(link: &Path, sources: &[PathBuf]) -> io::Result<()> {
    let mut pending: VecDeque<_> = link
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut current = PathBuf::from("/");
    let mut followed = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            current.pop();
            continue;
        }
        current.push(&part);
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        if !sources.iter().any(|root| current.starts_with(root)) {
            return Err(invalid(format!(
                "symlink chain component {} is outside the backup; add --include for that link",
                current.display()
            )));
        }
        followed += 1;
        if followed > 40 {
            return Err(invalid("too many symlinks in backup source"));
        }
        let target = fs::read_link(&current)?;
        current.pop();
        if target.is_absolute() {
            current = PathBuf::from("/");
        }
        for component in target.components().rev() {
            match component {
                Component::Normal(value) => pending.push_front(value.to_os_string()),
                Component::ParentDir => pending.push_front("..".into()),
                _ => {}
            }
        }
    }
    Ok(())
}

fn resolve_link_target(link: &Path) -> io::Result<PathBuf> {
    let target = fs::read_link(link)?;
    let mut ancestor = if target.is_absolute() {
        target
    } else {
        link.parent()
            .ok_or_else(|| invalid("symlink has no parent"))?
            .join(target)
    };
    let mut suffix = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(mut resolved) => {
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = ancestor
                    .file_name()
                    .ok_or_else(|| invalid("cannot resolve missing symlink target"))?;
                suffix.push(name.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| invalid("cannot resolve symlink target"))?
                    .to_path_buf();
            }
            Err(error) => return Err(error),
        }
    }
}

fn is_browser_singleton(path: &Path, root: &Path, target: &Path) -> bool {
    if path
        .file_name()
        .is_none_or(|name| name != "SingletonSocket")
        || target
            .file_name()
            .is_none_or(|name| name != "SingletonSocket")
    {
        return false;
    }
    let headless = path.starts_with(root.join("run"))
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "omp.browser.headless.profile");
    if !headless && !path.starts_with(root.join("browser-profiles")) {
        return false;
    }
    match fs::metadata(path) {
        Ok(metadata) => metadata.file_type().is_socket(),
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

fn open_backup(
    input: impl Read + Seek,
    passphrase: SecretString,
    allow_high_memory: bool,
) -> io::Result<impl Read> {
    let limit = if allow_high_memory {
        MAX_SCRYPT_WORK_FACTOR
    } else {
        DEFAULT_SCRYPT_WORK_FACTOR
    };
    let mut input = BufReader::new(input);
    input.rewind()?;
    ensure_recoverable_work_factor(&mut input, limit)?;
    input.rewind()?;
    let decryptor = age::Decryptor::new(input).map_err(invalid)?;
    let identity = secrets::scrypt_identity(passphrase, allow_high_memory);
    decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|error| match error {
            age::DecryptError::ExcessiveWork { .. } => invalid(format!(
                "backup requires too much decryption work for this machine: {error}"
            )),
            _ => invalid("wrong backup passphrase or corrupt backup"),
        })
}

fn read_any_manifest(reader: &mut impl Read) -> io::Result<ParsedManifest> {
    let mut magic = [0u8; 22];
    debug_assert_eq!(MAGIC_V1.len(), 22);
    debug_assert_eq!(MAGIC_V2.len(), 22);
    reader.read_exact(&mut magic)?;
    if magic == MAGIC_V1 {
        let mut len = [0u8; 4];
        reader.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_MANIFEST_V1 {
            return Err(invalid("backup manifest exceeds 1 MiB"));
        }
        let mut encoded = vec![0; len];
        reader.read_exact(&mut encoded)?;
        let manifest: ManifestV1 = serde_json::from_slice(&encoded).map_err(invalid)?;
        validate_manifest(&manifest)?;
        Ok(ParsedManifest::V1(manifest))
    } else if magic == MAGIC_V2 {
        let mut len = [0u8; 4];
        reader.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_MANIFEST_V2 {
            return Err(invalid("backup manifest exceeds maximum size"));
        }
        let mut encoded = vec![0; len];
        reader.read_exact(&mut encoded)?;
        let manifest: ManifestV2 = serde_json::from_slice(&encoded).map_err(invalid)?;
        validate_manifest_v2(&manifest)?;
        Ok(ParsedManifest::V2(Box::new(manifest)))
    } else {
        Err(invalid("not a supported Synapse backup"))
    }
}

fn read_manifest(reader: &mut impl Read) -> io::Result<ManifestV1> {
    match read_any_manifest(reader)? {
        ParsedManifest::V1(m) => Ok(m),
        ParsedManifest::V2(_) => Err(invalid("expected legacy v1 backup manifest")),
    }
}

fn archive_relative(path: &Path) -> io::Result<PathBuf> {
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir if relative.as_os_str().is_empty() => {}
            Component::Normal(part) => relative.push(part),
            _ => return Err(invalid("backup archive contains an invalid path")),
        }
    }
    if !valid_relative(&relative) {
        return Err(invalid("backup archive contains an empty path"));
    }
    Ok(relative)
}

fn allowed_entry(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        if path.starts_with(root) {
            return true;
        }
        // macOS tar can store root-level extended attributes as AppleDouble files.
        path.parent() == root.parent()
            && root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    path.file_name()
                        .and_then(|file| file.to_str())
                        .is_some_and(|file| file == format!("._{name}"))
                })
    })
}

fn verify_tar_entry_safety<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    path: &Path,
    seen: &mut HashSet<PathBuf>,
    parents: &mut HashSet<PathBuf>,
    symlinks: &mut HashSet<PathBuf>,
) -> io::Result<()> {
    if !seen.insert(path.to_path_buf()) {
        return Err(invalid("backup archive contains duplicate paths"));
    }
    let kind = entry.header().entry_type();
    if !kind.is_file() && !kind.is_dir() && !kind.is_symlink() && !kind.is_hard_link() {
        return Err(invalid("backup archive contains a special file"));
    }
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        if symlinks.contains(parent) {
            return Err(invalid("backup archive traverses a symlink"));
        }
        parents.insert(parent.to_path_buf());
    }
    if kind.is_symlink() {
        if parents.contains(path) {
            return Err(invalid(
                "backup archive replaces a directory with a symlink",
            ));
        }
        symlinks.insert(path.to_path_buf());
    }
    if kind.is_hard_link() {
        let target = entry
            .link_name()?
            .ok_or_else(|| invalid("hard link has no target"))?;
        let target = archive_relative(&target)?;
        if target == path || !seen.contains(&target) || symlinks.contains(&target) {
            return Err(invalid("backup archive contains an unsafe hard link"));
        }
    }
    Ok(())
}

fn verify_any_file(
    input: impl Read + Seek,
    passphrase: SecretString,
    allow_high_memory: bool,
) -> io::Result<ParsedManifest> {
    let mut reader = open_backup(input, passphrase, allow_high_memory)?;
    let parsed = read_any_manifest(&mut reader)?;
    match parsed {
        ParsedManifest::V1(manifest) => {
            verify_tar_v1(&manifest, reader)?;
            Ok(ParsedManifest::V1(manifest))
        }
        ParsedManifest::V2(manifest) => {
            verify_tar_v2(&manifest, reader)?;
            Ok(ParsedManifest::V2(manifest))
        }
    }
}

fn verify_tar_v1(manifest: &ManifestV1, reader: impl Read) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut seen = HashSet::new();
    let mut parents = HashSet::new();
    let mut symlinks = HashSet::new();
    let mut found = vec![false; manifest.roots.len()];
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = archive_relative(&entry.path()?)?;
        if !allowed_entry(&path, &manifest.roots) {
            return Err(invalid("backup archive contains an unexpected path"));
        }
        verify_tar_entry_safety(&mut entry, &path, &mut seen, &mut parents, &mut symlinks)?;
        for (index, root) in manifest.roots.iter().enumerate() {
            if path.starts_with(root) {
                found[index] = true;
            }
        }
        io::copy(&mut entry, &mut io::sink())?;
    }
    if found.iter().any(|found| !found) {
        return Err(invalid("backup archive is missing a captured path"));
    }
    // A tar reader stops at its end marker; drain the age stream so truncation
    // or corruption after that marker cannot bypass authentication.
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    Ok(())
}

fn verify_tar_v2(manifest: &ManifestV2, reader: impl Read) -> io::Result<()> {
    let expected: HashSet<&Path> = manifest
        .entries
        .iter()
        .map(|e| e.relative.as_path())
        .collect();
    let mut archive = tar::Archive::new(reader);
    let mut seen = HashSet::new();
    let mut parents = HashSet::new();
    let mut symlinks = HashSet::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = archive_relative(&entry.path()?)?;
        if !expected.contains(path.as_path()) {
            return Err(invalid("backup archive contains an unexpected path"));
        }
        verify_tar_entry_safety(&mut entry, &path, &mut seen, &mut parents, &mut symlinks)?;
        if entry.header().entry_type().is_symlink() {
            let target = entry
                .link_name()?
                .ok_or_else(|| invalid("symlink entry has no target"))?
                .into_owned();
            if !target.is_absolute() {
                let mut dummy_count = 0usize;
                let mut dummy_notices = BTreeSet::new();
                rebase_symlink_target(
                    &path,
                    &target,
                    &manifest.home,
                    &manifest.home,
                    &mut dummy_count,
                    &mut dummy_notices,
                )?;
            }
        }
        io::copy(&mut entry, &mut io::sink())?;
    }
    if seen.len() != expected.len() {
        return Err(invalid("backup archive is missing declared entries"));
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    Ok(())
}

#[allow(dead_code)]
fn verify_file(
    input: impl Read + Seek,
    passphrase: SecretString,
    allow_high_memory: bool,
) -> io::Result<ManifestV1> {
    match verify_any_file(input, passphrase, allow_high_memory)? {
        ParsedManifest::V1(manifest) => Ok(manifest),
        ParsedManifest::V2(_) => Err(invalid("expected legacy v1 backup")),
    }
}

fn extract_to(
    input: &mut File,
    passphrase: SecretString,
    stage: &Path,
    allow_high_memory: bool,
) -> io::Result<()> {
    let mut reader = open_backup(input, passphrase, allow_high_memory)?;
    read_manifest(&mut reader)?;
    let mut child = Command::new("tar")
        .args([
            "--extract",
            "--file=-",
            "--acls",
            "--xattrs",
            "--no-same-owner",
            "-C",
        ])
        .arg(stage)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| invalid("cannot write tar input"))?;
    let copied = io::copy(&mut reader, &mut stdin);
    drop(stdin);
    let status = child.wait()?;
    match copied {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe && status.success() => {
            io::copy(&mut reader, &mut io::sink())?;
        }
        Err(error) => return Err(error),
    }
    if !status.success() {
        return Err(invalid("tar could not restore the backup into staging"));
    }
    // Ensure the final age authentication record was read even if tar exited
    // immediately after its archive end marker.
    io::copy(&mut reader, &mut io::sink())?;
    Ok(())
}

fn no_symlink_components(base: &Path, relative: &Path) -> io::Result<()> {
    let mut current = base.to_path_buf();
    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "refusing to write through symlink {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn reject_skipped_keychain_symlinks(stage: &Path, roots: &[PathBuf]) -> io::Result<()> {
    let keychain = Path::new("Library/Keychains");
    let mut pending: Vec<_> = roots
        .iter()
        .filter(|root| root.starts_with(keychain))
        .map(|root| stage.join(root))
        .collect();
    while let Some(path) = pending.pop() {
        let kind = fs::symlink_metadata(&path)?.file_type();
        if kind.is_symlink() {
            return Err(invalid(
                "cannot safely skip a Keychain backup containing symlinks; use macOS migration",
            ));
        }
        if kind.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(())
}

fn snapshot_backup(input: &Path, home: &Path) -> io::Result<File> {
    let mut snapshot = tempfile::tempfile_in(home)?;
    io::copy(&mut File::open(input)?, &mut snapshot)?;
    Ok(snapshot)
}

#[allow(dead_code)]
fn restore_from(
    input: &Path,
    home: &Path,
    passphrase: SecretString,
    force: bool,
    restore_keychain: bool,
    allow_high_memory: bool,
) -> io::Result<(Vec<PathBuf>, bool)> {
    let target_config = home.join(".config/synapse");
    restore_v1_from_inner(
        input,
        home,
        &target_config,
        passphrase,
        force,
        restore_keychain,
        allow_high_memory,
    )
}

fn restore_v1_from_inner(
    input: &Path,
    home: &Path,
    _target_config: &Path,
    passphrase: SecretString,
    force: bool,
    restore_keychain: bool,
    allow_high_memory: bool,
) -> io::Result<(Vec<PathBuf>, bool)> {
    let mut snapshot = snapshot_backup(input, home)?;
    let manifest = verify_file(&mut snapshot, passphrase.clone(), allow_high_memory)?;
    restore_verified(
        &mut snapshot,
        manifest,
        home,
        passphrase,
        force,
        restore_keychain,
        allow_high_memory,
    )
}

fn restore_verified(
    input: &mut File,
    manifest: ManifestV1,
    home: &Path,
    passphrase: SecretString,
    force: bool,
    restore_keychain: bool,
    allow_high_memory: bool,
) -> io::Result<(Vec<PathBuf>, bool)> {
    let keychain = Path::new("Library/Keychains");
    if !restore_keychain
        && manifest
            .roots
            .iter()
            .any(|root| root != keychain && keychain.starts_with(root))
    {
        return Err(invalid(
            "backup includes a parent of Library/Keychains; restore it only with --restore-keychain",
        ));
    }
    let skipped_keychain =
        !restore_keychain && manifest.roots.iter().any(|root| root.starts_with(keychain));
    if manifest.home != home {
        return Err(invalid(format!(
            "backup belongs to {}; legacy v1 archives must restore to the same HOME to preserve absolute paths",
            manifest.home.display()
        )));
    }
    let mut roots = manifest.roots.clone();
    if skipped_keychain {
        roots.retain(|root| !root.starts_with(keychain));
    }
    // Never unconditionally insert .config/synapse into `roots` just for `manifest.environment` —
    // that used to wipe target `state.json`! We merge `secrets.env` after staging instead.
    roots.sort();

    // Check all collisions before moving anything. Restoring over existing
    // state always requires an explicit opt-in and keeps the previous files.
    for root in &roots {
        let target = home.join(root);
        if path_exists(&target)? && !force {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists; pass --force to preserve it and restore",
                    target.display()
                ),
            ));
        }
    }
    let stage = tempfile::Builder::new()
        .prefix(".synapse-restore-")
        .tempdir_in(home)?;
    extract_to(input, passphrase, stage.path(), allow_high_memory)?;
    if skipped_keychain {
        reject_skipped_keychain_symlinks(stage.path(), &manifest.roots)?;
    }

    // If the v1 archive captured `.config/synapse` (or `manifest.config`) itself, preserve any
    // pre-existing target `state.json` (and remove archived `.lock`) so machine-local Nix paths
    // are never clobbered.
    for cfg_rel in [&manifest.config, &PathBuf::from(".config/synapse")] {
        if roots.iter().any(|r| cfg_rel.starts_with(r)) {
            let target_state = home.join(cfg_rel).join("state.json");
            let staged_cfg = stage.path().join(cfg_rel);
            if staged_cfg.is_dir() {
                let _ = fs::remove_file(staged_cfg.join(".lock"));
                if target_state.is_file() {
                    let _ = fs::copy(&target_state, staged_cfg.join("state.json"));
                }
            }
        }
    }

    let mut installed: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut saved: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
    let result = (|| {
        for root in &roots {
            let target = home.join(root);
            let staged = stage.path().join(root);
            let relative_parent = root.parent().unwrap_or(Path::new(""));
            no_symlink_components(home, relative_parent)?;
            let parent = target
                .parent()
                .ok_or_else(|| invalid("restore target has no parent"))?;
            fs::create_dir_all(parent)?;
            if path_exists(&target)? {
                if !force {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} appeared during restore", target.display()),
                    ));
                }
                let directory = tempfile::Builder::new()
                    .prefix(".synapse-before-")
                    .tempdir_in(parent)?
                    .keep();
                let previous = directory.join(
                    target
                        .file_name()
                        .ok_or_else(|| invalid("invalid restore target"))?,
                );
                if let Err(error) = rename_exclusive(&target, &previous) {
                    let _ = fs::remove_dir(&directory);
                    return Err(error);
                }
                saved.push((target.clone(), previous, directory));
            }
            rename_exclusive(&staged, &target)?;
            installed.push((target, staged));
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        for (target, staged) in installed.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&target, &staged) {
                rollback_errors.push(format!("{}: {rollback}", target.display()));
            }
        }
        for (target, previous, directory) in saved.into_iter().rev() {
            if let Err(rollback) = rename_exclusive(&previous, &target) {
                rollback_errors.push(format!(
                    "{}: {rollback}; previous files at {}",
                    target.display(),
                    previous.display()
                ));
            } else {
                let _ = fs::remove_dir(directory);
            }
        }
        if !rollback_errors.is_empty() {
            return Err(io::Error::other(format!(
                "restore failed: {error}; rollback failed: {}",
                rollback_errors.join("; ")
            )));
        }
        return Err(error);
    }

    // Merge `manifest.environment` into mode-0600 `secrets.env` and `secrets.fish` AFTER staging,
    // preserving pre-existing `state.json`!
    if !manifest.environment.is_empty() {
        no_symlink_components(home, &manifest.config.join("secrets.env"))?;
        secrets::write_local_environment_at(&home.join(&manifest.config), &manifest.environment)?;
        let default_config = Path::new(".config/synapse");
        if manifest.config != default_config {
            no_symlink_components(home, &default_config.join("secrets.env"))?;
            secrets::write_local_environment_at(&home.join(default_config), &manifest.environment)?;
        }
    }

    Ok((
        saved.into_iter().map(|(_, previous, _)| previous).collect(),
        skipped_keychain,
    ))
}

fn path_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

// An ordinary rename can overwrite a file created after collision checks.
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let from_c = CString::new(from.as_os_str().as_bytes()).map_err(invalid)?;
        let to_c = CString::new(to.as_os_str().as_bytes()).map_err(invalid)?;
        // SAFETY: both paths are NUL-terminated and remain alive for the call.
        #[cfg(target_os = "macos")]
        let result = unsafe {
            libc::renameatx_np(
                libc::AT_FDCWD,
                from_c.as_ptr(),
                libc::AT_FDCWD,
                to_c.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from_c.as_ptr(),
                libc::AT_FDCWD,
                to_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        #[cfg(target_os = "linux")]
        if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
            if path_exists(to)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists", to.display()),
                ));
            }
            return fs::rename(from, to);
        }
        Err(error)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (from, to);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exclusive rename is not supported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    type Manifest = ManifestV1;
    const MAGIC: &[u8] = MAGIC_V1;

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

    fn passphrase() -> SecretString {
        SecretString::from("a synthetic recovery passphrase".to_string())
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, Manifest) {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        fs::create_dir(&home).unwrap();
        let home = home.canonicalize().unwrap();
        fs::create_dir_all(home.join(".omp/agent/sessions")).unwrap();
        fs::create_dir_all(home.join(".omp/banks/project")).unwrap();
        fs::create_dir_all(home.join(".config/skillshare/skills/example")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(
            home.join(".omp/agent/sessions/session.jsonl"),
            b"private conversation",
        )
        .unwrap();
        fs::write(
            home.join(".omp/banks/project/mnemopi.db"),
            b"memory database and WAL",
        )
        .unwrap();
        fs::write(home.join(".omp/agent/config.yml"), b"model: chosen-model").unwrap();
        fs::write(
            home.join(".config/skillshare/skills/example/SKILL.md"),
            b"uncommitted skill",
        )
        .unwrap();
        fs::write(home.join(".ssh/id_example"), b"synthetic private key").unwrap();
        fs::set_permissions(
            home.join(".ssh/id_example"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        symlink(
            home.join(".config/skillshare/skills"),
            home.join(".omp/skills"),
        )
        .unwrap();
        let manifest = Manifest {
            version: 1,
            home: home.clone(),
            omp: PathBuf::from(".omp"),
            config: PathBuf::from(".config/synapse"),
            roots: vec![
                PathBuf::from(".omp"),
                PathBuf::from(".config/skillshare"),
                PathBuf::from(".ssh"),
            ],
            environment: BTreeMap::from([(
                "SYNAPSE_TEST_TOKEN".into(),
                "synthetic credential".into(),
            )]),
        };
        (directory, home, manifest)
    }

    /// Rich multi-profile OMP + Skillshare + Synapse fixture for v2 tests.
    fn rich_v2_fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("alice-home");
        fs::create_dir_all(&home).unwrap();
        let home = home.canonicalize().unwrap();

        // Default OMP profile
        fs::create_dir_all(home.join(".omp/agent/sessions")).unwrap();
        fs::create_dir_all(home.join(".omp/agent/blobs")).unwrap();
        fs::create_dir_all(home.join(".omp/banks/main")).unwrap();
        fs::create_dir_all(home.join(".omp/browser-profiles/default")).unwrap();
        fs::create_dir_all(home.join(".omp/cache/models")).unwrap();
        fs::create_dir_all(home.join(".omp/plugins/local-tool/node_modules/pkg")).unwrap();
        fs::write(home.join(".omp/active-profile"), "work\n").unwrap();
        fs::write(
            home.join(".omp/agent/config.yml"),
            format!(
                "model: claude-opus\nworkspace: {}/projects\n",
                home.display()
            ),
        )
        .unwrap();
        fs::write(
            home.join(".omp/agent/mcp.json"),
            format!(
                r#"{{
  "mcpServers": {{
    "demo": {{
      "command": "definitely-missing-mcp-bin",
      "args": ["--root", "{}/data", "--portable", "${{HOME}}/portable", "--host", "/opt/nonexistent/tool"],
      "env": {{
        "DEMO_API_TOKEN": "${{DEMO_API_TOKEN}}"
      }}
    }}
  }}
}}"#,
                home.display()
            ),
        )
        .unwrap();
        fs::write(
            home.join(".omp/omp-plugins.lock.json"),
            r#"{
  "plugins": {
    "my-plugin": {
      "version": "1.2.3",
      "source": "npm:@acme/my-plugin@1.2.3",
      "settings": { "theme": "solarized", "enabled": true }
    }
  }
}"#,
        )
        .unwrap();
        fs::write(
            home.join(".omp/plugins/local-tool/index.js"),
            b"export const tool = 1;\n",
        )
        .unwrap();
        fs::write(
            home.join(".omp/plugins/local-tool/node_modules/pkg/cached.js"),
            b"huge cached module",
        )
        .unwrap();

        // Named OMP profile: `work`
        fs::create_dir_all(home.join(".omp/profiles/work/agent")).unwrap();
        fs::write(
            home.join(".omp/profiles/work/agent/config.yml"),
            "model: work-model\n",
        )
        .unwrap();
        fs::write(
            home.join(".omp/profiles/work/agent/mcp.json"),
            format!(
                r#"{{
  "mcpServers": {{
    "work-srv": {{
      "command": "{}/bin/work-mcp",
      "headers": {{ "Authorization": "Bearer inline-super-secret-value" }}
    }}
  }}
}}"#,
                home.display()
            ),
        )
        .unwrap();

        // Conversations + coupled blobs/attachments
        fs::write(
            home.join(".omp/agent/sessions/chat-1.jsonl"),
            b"{\"role\":\"user\",\"content\":\"secret chat history\"}\n",
        )
        .unwrap();
        fs::write(
            home.join(".omp/agent/blobs/attachment-1.bin"),
            b"attached image payload",
        )
        .unwrap();

        // Memories, Browser, Caches
        fs::write(home.join(".omp/banks/main/memory.db"), b"sqlite memory db").unwrap();
        fs::write(
            home.join(".omp/browser-profiles/default/Cookies"),
            b"browser cookie jar",
        )
        .unwrap();
        fs::write(home.join(".omp/cache/models/weights.bin"), b"cached model").unwrap();

        // OAuth session file inside OMP
        fs::write(home.join(".omp/agent/auth.json"), b"{\"oauth\":\"tok\"}").unwrap();

        // Skillshare config & skills + symlink from .omp/skills
        fs::create_dir_all(home.join(".config/skillshare/skills/rust-expert")).unwrap();
        fs::create_dir_all(home.join(".config/skillshare/agents")).unwrap();
        fs::write(
            home.join(".config/skillshare/config.yaml"),
            format!(
                "git_root: root\nsources:\n  skills: {}/.config/skillshare/skills\n  agents: {}/.config/skillshare/agents\n",
                home.display(),
                home.display()
            ),
        )
        .unwrap();
        fs::write(
            home.join(".config/skillshare/skills/rust-expert/SKILL.md"),
            b"# Rust Expert\n",
        )
        .unwrap();
        fs::write(
            home.join(".config/skillshare/agents/reviewer.md"),
            b"# Reviewer Agent\n",
        )
        .unwrap();
        symlink(
            home.join(".config/skillshare/skills"),
            home.join(".omp/skills"),
        )
        .unwrap();

        // Synapse config: portable auto-update.yaml + machine-specific state.json + secrets.env
        fs::create_dir_all(home.join(".config/synapse")).unwrap();
        fs::write(
            home.join(".config/synapse/auto-update.yaml"),
            "enabled: true\nschedule: daily\n",
        )
        .unwrap();
        fs::write(
            home.join(".config/synapse/state.json"),
            r#"{"packages":{"omp":{"version":"18.1.21","installed_at":100,"store_path":"/nix/store/old-machine-omp"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".config/synapse/secrets.env"),
            "export EXISTING_LOCAL_SECRET='never-copy-in-tool-config'\n",
        )
        .unwrap();

        // OS/CLI credentials & Keychain
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_ed25519"), b"private ssh key material").unwrap();
        fs::write(home.join(".ssh/id_ed25519_sk"), b"hardware sk handle").unwrap();
        fs::create_dir_all(home.join(".config/gh")).unwrap();
        fs::write(
            home.join(".config/gh/hosts.yml"),
            b"github.com: oauth_token",
        )
        .unwrap();
        fs::write(home.join(".env"), b"MY_DOTENV_SECRET=topsecret\n").unwrap();
        fs::create_dir_all(home.join("Library/Keychains")).unwrap();
        fs::write(
            home.join("Library/Keychains/login.keychain-db"),
            b"macos keychain db",
        )
        .unwrap();

        (dir, home)
    }

    // ── Legacy V1 Regression Tests (All 22 Preserved) ────────────────────────

    #[test]
    fn capture_rejects_work_factors_above_recovery_limit() {
        fn header(work_factor: u8) -> Vec<u8> {
            let mut bytes = format!(
                "age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA {work_factor}\n\
                 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
                 --- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
            )
            .into_bytes();
            bytes.extend_from_slice(&[0; 16]);
            bytes
        }

        ensure_recoverable_work_factor(
            &header(DEFAULT_SCRYPT_WORK_FACTOR)[..],
            DEFAULT_SCRYPT_WORK_FACTOR,
        )
        .unwrap();
        let default_error = ensure_recoverable_work_factor(
            &header(DEFAULT_SCRYPT_WORK_FACTOR + 1)[..],
            DEFAULT_SCRYPT_WORK_FACTOR,
        )
        .unwrap_err();
        assert!(default_error.to_string().contains("--allow-high-memory"));
        ensure_recoverable_work_factor(&header(MAX_SCRYPT_WORK_FACTOR)[..], MAX_SCRYPT_WORK_FACTOR)
            .unwrap();
        let error = ensure_recoverable_work_factor(
            &header(MAX_SCRYPT_WORK_FACTOR + 1)[..],
            MAX_SCRYPT_WORK_FACTOR,
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("exceeds the supported recovery limit"));
        assert!(ensure_recoverable_work_factor(
            &b"not an age backup"[..],
            DEFAULT_SCRYPT_WORK_FACTOR
        )
        .is_err());
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join("high-memory.age");
        fs::write(&backup, header(DEFAULT_SCRYPT_WORK_FACTOR + 1)).unwrap();
        let error = match open_backup(File::open(&backup).unwrap(), passphrase(), false) {
            Ok(_) => panic!("high-memory backup accepted without opt-in"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("--allow-high-memory"));
    }

    #[test]
    fn backup_decrypts_with_default_and_high_memory_limits() {
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join("low-memory.age");
        let mut recipient = age::scrypt::Recipient::new(passphrase());
        recipient.set_work_factor(10);
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut encrypted = encryptor
            .wrap_output(File::create(&backup).unwrap())
            .unwrap();
        encrypted.write_all(b"recoverable").unwrap();
        encrypted.finish().unwrap();

        for allow_high_memory in [false, true] {
            let mut plaintext = String::new();
            open_backup(
                File::open(&backup).unwrap(),
                passphrase(),
                allow_high_memory,
            )
            .unwrap()
            .read_to_string(&mut plaintext)
            .unwrap();
            assert_eq!(plaintext, "recoverable");
        }
    }

    #[test]
    fn encrypted_backup_restores_sessions_memory_skills_links_and_credentials() {
        let (directory, home, manifest) = fixture();
        let backup = directory.path().join("backup.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        let ciphertext = fs::read(&backup).unwrap();
        for secret in [
            b"private conversation".as_slice(),
            b"synthetic credential",
            b"synthetic private key",
        ] {
            assert!(!ciphertext
                .windows(secret.len())
                .any(|bytes| bytes == secret));
        }
        verify_file(File::open(&backup).unwrap(), passphrase(), true).unwrap();
        assert!(restore_from(&backup, &home, passphrase(), false, false, true).is_err());
        assert_eq!(
            fs::read(home.join(".omp/agent/sessions/session.jsonl")).unwrap(),
            b"private conversation"
        );
        fs::write(home.join(".omp/agent/config.yml"), b"changed after backup").unwrap();
        let (saved, skipped_keychain) =
            restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert!(!skipped_keychain);
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );
        assert_eq!(
            fs::read(home.join(".omp/banks/project/mnemopi.db")).unwrap(),
            b"memory database and WAL"
        );
        assert_eq!(
            fs::read(home.join(".omp/skills/example/SKILL.md")).unwrap(),
            b"uncommitted skill"
        );
        assert_eq!(
            fs::read(home.join(".ssh/id_example")).unwrap(),
            b"synthetic private key"
        );
        assert_eq!(
            fs::metadata(home.join(".ssh/id_example"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(fs::read_to_string(home.join(".config/synapse/secrets.env"))
            .unwrap()
            .contains("synthetic credential"));
        assert!(saved
            .iter()
            .any(|path| path.join("agent/config.yml").is_file()));
    }

    #[test]
    fn restore_uses_verified_snapshot_after_backup_path_is_replaced() {
        let (directory, home, mut manifest) = fixture();
        let backup = directory.path().join("backup.age");
        let replacement = directory.path().join("replacement.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();

        fs::write(home.join(".omp/agent/config.yml"), b"replacement model").unwrap();
        manifest
            .environment
            .insert("SYNAPSE_TEST_TOKEN".into(), "replacement credential".into());
        capture_to(&replacement, &manifest, passphrase()).unwrap();

        let mut snapshot = snapshot_backup(&backup, &home).unwrap();
        let verified = verify_file(&mut snapshot, passphrase(), true).unwrap();
        fs::rename(&replacement, &backup).unwrap();
        fs::write(home.join(".omp/agent/config.yml"), b"current model").unwrap();

        restore_verified(
            &mut snapshot,
            verified,
            &home,
            passphrase(),
            true,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );
        let credentials = fs::read_to_string(home.join(".config/synapse/secrets.env")).unwrap();
        assert!(credentials.contains("synthetic credential"));
        assert!(!credentials.contains("replacement credential"));
    }

    #[test]
    fn restore_skips_keychains_by_default_and_restores_them_only_when_requested() {
        let (directory, home, mut manifest) = fixture();
        let keychain = home.join("Library/Keychains/login.keychain-db");
        fs::create_dir_all(keychain.parent().unwrap()).unwrap();
        fs::write(&keychain, b"archived keychain").unwrap();
        manifest.roots.push(PathBuf::from("Library/Keychains"));
        let backup = directory.path().join("backup.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(&keychain, b"current keychain").unwrap();
        fs::write(home.join(".omp/agent/config.yml"), b"changed").unwrap();

        let (_, skipped) = restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert!(skipped);
        assert_eq!(fs::read(&keychain).unwrap(), b"current keychain");
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );

        let (_, skipped) = restore_from(&backup, &home, passphrase(), true, true, true).unwrap();
        assert!(!skipped);
        assert_eq!(fs::read(&keychain).unwrap(), b"archived keychain");

        manifest
            .roots
            .retain(|root| root != Path::new("Library/Keychains"));
        manifest.roots.push(PathBuf::from("Library"));
        let parent_backup = directory.path().join("library.age");
        capture_to(&parent_backup, &manifest, passphrase()).unwrap();
        fs::write(&keychain, b"current keychain").unwrap();
        assert!(restore_from(&parent_backup, &home, passphrase(), true, false, true).is_err());
        assert_eq!(fs::read(&keychain).unwrap(), b"current keychain");
    }

    #[test]
    fn skipping_linked_keychains_never_restores_their_target() {
        let (directory, home, mut manifest) = fixture();
        let target = home.join(".keychain-target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("login"), b"archived keychain").unwrap();
        fs::create_dir(home.join("Library")).unwrap();
        let keychain = home.join("Library/Keychains");
        symlink(&target, &keychain).unwrap();
        add_source(&home, &keychain, true, &mut manifest.roots).unwrap();
        let backup = directory.path().join("linked-keychain.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(target.join("login"), b"live keychain").unwrap();
        assert!(restore_from(&backup, &home, passphrase(), true, false, true).is_err());
        assert_eq!(fs::read(target.join("login")).unwrap(), b"live keychain");
    }

    #[test]
    fn configured_skillshare_sources_are_preserved_independently() {
        let (directory, home, mut manifest) = fixture();
        let config = home.join(".config/skillshare/config.yaml");
        let skills = home.join("custom/skills");
        let agents = home.join("custom-agents");
        let extras = home.join("custom-extras");
        let extra = home.join("individual-extra");
        let mcp = home.join("outside-mcp.yaml");
        for path in [&skills, &agents, &extras, &extra] {
            fs::create_dir_all(path).unwrap();
            fs::write(
                path.join("state"),
                path.file_name().unwrap().as_encoded_bytes(),
            )
            .unwrap();
        }
        fs::write(&mcp, b"external MCP data").unwrap();
        fs::write(
            &config,
            "source: ~/obsolete-skills\nagents_source: ~/custom-agents\nsources:\n  skills: ~/custom/skills\n  extras: ~/custom-extras\n  mcp: ~/outside-mcp.yaml\nextras:\n  - name: rules\n    source: ~/individual-extra\n",
        )
        .unwrap();
        let sources = skillshare_sources(&config, &home).unwrap();
        assert!(sources.contains(&skills));
        assert!(sources.contains(&agents));
        assert!(sources.contains(&extras));
        assert!(sources.contains(&extra));
        assert!(sources.contains(&mcp));
        assert!(!sources.contains(&home.join("obsolete-skills")));
        for path in sources {
            add_source(&home, &path, true, &mut manifest.roots).unwrap();
        }
        let backup = directory.path().join("skillshare.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(skills.join("state"), b"changed").unwrap();
        fs::write(agents.join("state"), b"changed").unwrap();
        fs::write(extra.join("state"), b"changed").unwrap();
        fs::write(&mcp, b"changed").unwrap();
        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(fs::read(skills.join("state")).unwrap(), b"skills");
        assert_eq!(fs::read(agents.join("state")).unwrap(), b"custom-agents");
        assert_eq!(fs::read(extra.join("state")).unwrap(), b"individual-extra");
        assert_eq!(fs::read(&mcp).unwrap(), b"external MCP data");
    }

    #[test]
    fn skillshare_default_extras_follow_custom_skills_source() {
        let (_directory, home, _manifest) = fixture();
        let config = home.join(".config/skillshare/config.yaml");
        let skills = home.join("shared/skills");
        let extras = home.join("shared/extras");
        fs::create_dir_all(&skills).unwrap();
        fs::create_dir_all(&extras).unwrap();
        fs::write(&config, "sources:\n  skills: ~/shared/skills\n").unwrap();
        let sources = skillshare_sources(&config, &home).unwrap();
        assert!(sources.contains(&skills));
        assert!(sources.contains(&extras));
    }

    #[test]
    fn skillshare_symlinked_parent_must_be_included() {
        let (directory, home, mut manifest) = fixture();
        let shared = home.join("shared");
        let link = home.join("shared-link");
        fs::create_dir_all(shared.join("skills")).unwrap();
        fs::write(shared.join("skills/state"), b"linked skill").unwrap();
        symlink(&shared, &link).unwrap();
        let config = home.join(".config/skillshare/config.yaml");
        fs::write(&config, "sources:\n  skills: ~/shared-link/skills\n").unwrap();
        let sources = skillshare_sources(&config, &home).unwrap();
        assert!(add_source(&home, &sources[0], true, &mut manifest.roots).is_err());

        add_source(&home, &link, true, &mut manifest.roots).unwrap();
        for source in sources {
            add_source(&home, &source, true, &mut manifest.roots).unwrap();
        }
        let backup = directory.path().join("linked-source.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(shared.join("skills/state"), b"changed").unwrap();
        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(
            fs::read(link.join("skills/state")).unwrap(),
            b"linked skill"
        );
    }

    #[test]
    fn intermediate_symlinks_in_link_chains_must_be_included() {
        let (directory, home, mut manifest) = fixture();
        let shared = home.join("shared");
        let first = home.join("first-link");
        let second = home.join("second-link");
        fs::create_dir(&shared).unwrap();
        fs::write(shared.join("state"), b"linked state").unwrap();
        symlink(&second, &first).unwrap();
        symlink(&shared, &second).unwrap();
        add_source(&home, &first, true, &mut manifest.roots).unwrap();
        let backup = directory.path().join("link-chain.age");
        let error = capture_to(&backup, &manifest, passphrase()).unwrap_err();
        assert!(error.to_string().contains("symlink chain component"));
        assert!(!backup.exists());
        add_source(&home, &second, true, &mut manifest.roots).unwrap();
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(shared.join("state"), b"changed").unwrap();
        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(fs::read(first.join("state")).unwrap(), b"linked state");
    }

    #[test]
    fn captures_mcp_environment_from_additional_omp_roots() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let _guard = EnvSnapshot::capture(&["SYNAPSE_EXTRA_MCP_TOKEN"]);
        env::set_var("SYNAPSE_EXTRA_MCP_TOKEN", "extra credential");
        let (_directory, home, _manifest) = fixture();
        let extra = home.join("extra-omp");
        fs::create_dir_all(extra.join("profiles/work/agent")).unwrap();
        fs::write(
            extra.join("profiles/work/agent/mcp.json"),
            r#"{"mcpServers":{"extra":{"command":"tool","env":{"TOKEN":"${SYNAPSE_EXTRA_MCP_TOKEN}"}}}}"#,
        )
        .unwrap();
        let values = capture_omp_environment(&home.join(".omp"), &[extra], None).unwrap();
        assert_eq!(
            values.get("SYNAPSE_EXTRA_MCP_TOKEN").map(String::as_str),
            Some("extra credential")
        );
    }

    #[test]
    fn split_xdg_and_custom_agent_roots_round_trip() {
        let (directory, home, mut manifest) = fixture();
        let data = home.join("xdg/data");
        let state = home.join("xdg/state");
        let cache = home.join("xdg/cache");
        let agent = home.join("custom-agent");
        let xdg_config = home.join("xdg/config");
        for base in [&data, &state, &cache] {
            fs::create_dir_all(base.join("omp")).unwrap();
        }
        fs::create_dir_all(&agent).unwrap();
        fs::write(data.join("omp/session.db-wal"), b"data WAL").unwrap();
        fs::write(state.join("omp/history"), b"state").unwrap();
        fs::write(cache.join("omp/models"), b"cache").unwrap();
        fs::write(agent.join("mcp.json"), b"custom agent").unwrap();
        let layout = BTreeMap::from([
            ("XDG_DATA_HOME".into(), data.to_str().unwrap().into()),
            ("XDG_STATE_HOME".into(), state.to_str().unwrap().into()),
            ("XDG_CACHE_HOME".into(), cache.to_str().unwrap().into()),
            (
                "XDG_CONFIG_HOME".into(),
                xdg_config.to_str().unwrap().into(),
            ),
            ("PI_CODING_AGENT_DIR".into(), agent.to_str().unwrap().into()),
        ]);
        let (omp, extras, selected_agent) = omp_locations(&home, &layout).unwrap();
        assert_eq!(omp, home.join(".omp"));
        assert_eq!(selected_agent.as_deref(), Some(agent.as_path()));
        for path in extras {
            add_source(&home, &path, true, &mut manifest.roots).unwrap();
        }
        manifest.config = PathBuf::from("xdg/config/synapse");
        manifest.environment.extend(layout);
        let backup = directory.path().join("backup.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(data.join("omp/session.db-wal"), b"changed").unwrap();
        fs::write(state.join("omp/history"), b"changed").unwrap();
        fs::write(cache.join("omp/models"), b"changed").unwrap();
        fs::write(agent.join("mcp.json"), b"changed").unwrap();

        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(
            fs::read(data.join("omp/session.db-wal")).unwrap(),
            b"data WAL"
        );
        assert_eq!(fs::read(state.join("omp/history")).unwrap(), b"state");
        assert_eq!(fs::read(cache.join("omp/models")).unwrap(), b"cache");
        assert_eq!(fs::read(agent.join("mcp.json")).unwrap(), b"custom agent");
        for dir in [home.join(".config/synapse"), xdg_config.join("synapse")] {
            let environment = fs::read_to_string(dir.join("secrets.env")).unwrap();
            assert!(environment.contains("XDG_CONFIG_HOME"));
            assert!(environment.contains("PI_CODING_AGENT_DIR"));
        }
    }

    #[test]
    fn rejects_unresolved_dotenv_directory_overrides() {
        let (_directory, home, _manifest) = fixture();
        fs::write(
            home.join(".env"),
            b"export\tXDG_STATE_HOME=/another/location\n",
        )
        .unwrap();
        assert!(reject_dotenv_layout_overrides(&home, &home.join(".omp"), None).is_err());
        fs::remove_file(home.join(".env")).unwrap();
        let profile = home.join(".omp/profiles/work/agent");
        fs::create_dir_all(&profile).unwrap();
        fs::write(
            profile.join(".env"),
            b"PI_CODING_AGENT_DIR=/another/agent\n",
        )
        .unwrap();
        assert!(reject_dotenv_layout_overrides(&home, &home.join(".omp"), None).is_err());
    }

    #[test]
    fn wrong_password_truncation_and_existing_output_never_replace_files() {
        let (directory, home, manifest) = fixture();
        let backup = directory.path().join("backup.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        assert!(capture_to(&backup, &manifest, passphrase()).is_err());
        assert!(restore_from(
            &backup,
            &home,
            SecretString::from("wrong".to_string()),
            true,
            false,
            true
        )
        .is_err());
        let bytes = fs::read(&backup).unwrap();
        fs::write(&backup, &bytes[..bytes.len() - 10]).unwrap();
        assert!(restore_from(&backup, &home, passphrase(), true, false, true).is_err());
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );
    }

    #[test]
    fn backup_rejects_symlink_traversal_before_touching_the_home() {
        let (directory, home, manifest) = fixture();
        let backup = directory.path().join("malicious.age");
        let mut encrypted = secrets::scrypt_encryptor(passphrase())
            .wrap_output(File::create(&backup).unwrap())
            .unwrap();
        let encoded = serde_json::to_vec(&manifest).unwrap();
        encrypted.write_all(MAGIC).unwrap();
        encrypted
            .write_all(&(encoded.len() as u32).to_be_bytes())
            .unwrap();
        encrypted.write_all(&encoded).unwrap();
        let mut tar = tar::Builder::new(encrypted);
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        tar.append_link(&mut link, ".omp/link", "/tmp").unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(4);
        file.set_mode(0o600);
        tar.append_data(&mut file, ".omp/link/escape", &b"evil"[..])
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        let error = restore_from(&backup, &home, passphrase(), true, false, true).unwrap_err();
        assert!(error.to_string().contains("symlink"));
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );
    }

    #[test]
    fn linked_agent_requires_its_target_and_round_trips_when_included() {
        let (directory, home, mut manifest) = fixture();
        let agent = home.join(".omp/agent");
        let target = home.join("linked-agent");
        fs::rename(&agent, &target).unwrap();
        symlink(&target, &agent).unwrap();
        let backup = directory.path().join("linked-agent.age");

        let error = capture_to(&backup, &manifest, passphrase()).unwrap_err();
        assert!(error.to_string().contains("outside the backup"));
        assert!(!backup.exists());

        add_source(&home, &target, true, &mut manifest.roots).unwrap();
        capture_to(&backup, &manifest, passphrase()).unwrap();
        fs::write(target.join("config.yml"), b"changed").unwrap();
        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(
            fs::read(agent.join("config.yml")).unwrap(),
            b"model: chosen-model"
        );
        assert_eq!(
            fs::read(agent.join("sessions/session.jsonl")).unwrap(),
            b"private conversation"
        );
    }

    #[test]
    fn external_and_missing_link_targets_fail_capture() {
        let (directory, home, manifest) = fixture();
        let target = directory.path().join("external-agent");
        fs::create_dir(&target).unwrap();
        symlink(&target, home.join(".omp/agent/external")).unwrap();
        let backup = directory.path().join("external.age");
        assert!(capture_to(&backup, &manifest, passphrase()).is_err());
        fs::remove_dir(&target).unwrap();
        assert!(capture_to(&backup, &manifest, passphrase()).is_err());
        assert!(!backup.exists());
    }

    #[test]
    fn only_transient_browser_singleton_sockets_are_exempt() {
        let (directory, home, manifest) = fixture();
        let profile = home.join(".omp/run/daemons/slot/omp.browser.headless.profile");
        fs::create_dir_all(&profile).unwrap();
        let target = directory.path().join("SingletonSocket");
        let link = profile.join("SingletonSocket");
        fs::write(&target, b"persistent file").unwrap();
        symlink(&target, &link).unwrap();
        let backup = directory.path().join("singleton.age");
        assert!(capture_to(&backup, &manifest, passphrase()).is_err());
        fs::remove_file(&target).unwrap();
        let socket = std::os::unix::net::UnixListener::bind(&target).unwrap();
        capture_to(&backup, &manifest, passphrase()).unwrap();
        verify_file(File::open(&backup).unwrap(), passphrase(), true).unwrap();
        drop(socket);
        fs::remove_file(&target).unwrap();
        let stale_backup = directory.path().join("stale-singleton.age");
        capture_to(&stale_backup, &manifest, passphrase()).unwrap();

        symlink(&target, home.join(".omp/agent/SingletonSocket")).unwrap();
        let unrelated = directory.path().join("unrelated-singleton.age");
        assert!(capture_to(&unrelated, &manifest, passphrase()).is_err());
    }

    #[test]
    fn backup_refuses_omp_links_to_skipped_keychain_data() {
        let (directory, home, mut manifest) = fixture();
        let keychain = home.join("Library/Keychains");
        fs::create_dir_all(&keychain).unwrap();
        fs::write(keychain.join("login"), b"credential").unwrap();
        manifest.roots.push(PathBuf::from("Library/Keychains"));
        symlink(
            keychain.join("login"),
            home.join(".omp/agent/keychain-link"),
        )
        .unwrap();
        let backup = directory.path().join("keychain-link.age");
        let error = capture_to(&backup, &manifest, passphrase()).unwrap_err();
        assert!(error.to_string().contains("skipped by default"));
        assert!(!backup.exists());
    }

    #[test]
    fn runtime_sockets_are_omitted_without_excluding_similar_files() {
        let directory = tempfile::Builder::new()
            .prefix("synapse-socket-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = directory.path().join("home");
        fs::create_dir(&home).unwrap();
        let home = home.canonicalize().unwrap();
        let daemon = home.join(".omp/run/daemon");
        let worker = home.join(".omp/run/daemons/slot");
        let decoy = home.join(".omp/archive/.omp/run/daemon");
        let ssh_agent = home.join(".ssh/agent");
        fs::create_dir_all(&daemon).unwrap();
        fs::create_dir_all(&worker).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        fs::create_dir_all(&ssh_agent).unwrap();
        fs::write(ssh_agent.join("s.keep"), b"persistent SSH file").unwrap();
        fs::write(decoy.join("daemon.sock"), b"persistent decoy").unwrap();
        fs::write(home.join(".omp/-C"), b"option-like name").unwrap();
        fs::write(home.join(".omp/line\nbreak"), b"newline name").unwrap();
        let first = std::os::unix::net::UnixListener::bind(daemon.join("daemon.sock")).unwrap();
        let second = std::os::unix::net::UnixListener::bind(daemon.join("touch.sock")).unwrap();
        let third = std::os::unix::net::UnixListener::bind(worker.join("broker.sock")).unwrap();
        let fourth = std::os::unix::net::UnixListener::bind(ssh_agent.join("s.test")).unwrap();
        let manifest = Manifest {
            version: 1,
            home: home.clone(),
            omp: PathBuf::from(".omp"),
            config: PathBuf::from(".config/synapse"),
            roots: vec![PathBuf::from(".omp"), PathBuf::from(".ssh")],
            environment: BTreeMap::new(),
        };
        let backup = directory.path().join("runtime.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();
        verify_file(File::open(&backup).unwrap(), passphrase(), true).unwrap();
        drop((first, second, third, fourth));
        fs::remove_file(ssh_agent.join("s.test")).unwrap();
        fs::remove_file(daemon.join("daemon.sock")).unwrap();
        fs::remove_file(daemon.join("touch.sock")).unwrap();
        fs::remove_file(worker.join("broker.sock")).unwrap();
        restore_from(&backup, &home, passphrase(), true, false, true).unwrap();
        assert_eq!(
            fs::read(decoy.join("daemon.sock")).unwrap(),
            b"persistent decoy"
        );
        assert_eq!(fs::read(home.join(".omp/-C")).unwrap(), b"option-like name");
        assert_eq!(
            fs::read(home.join(".omp/line\nbreak")).unwrap(),
            b"newline name"
        );
        assert_eq!(
            fs::read(ssh_agent.join("s.keep")).unwrap(),
            b"persistent SSH file"
        );
        assert!(!ssh_agent.join("s.test").exists());
        assert!(!daemon.join("daemon.sock").exists());
        assert!(!daemon.join("touch.sock").exists());
        assert!(!worker.join("broker.sock").exists());
    }

    #[test]
    fn capture_detects_files_changed_during_backup() {
        let (_directory, home, _manifest) = fixture();
        let relative = PathBuf::from(".omp/agent/config.yml");
        let metadata = fs::symlink_metadata(home.join(&relative)).unwrap();
        let files = vec![SourceRecord {
            relative: relative.clone(),
            metadata,
        }];
        fs::write(home.join(&relative), b"a different configuration").unwrap();
        let error = verify_sources_unchanged(&home, &files).unwrap_err();
        assert!(error.to_string().contains("changed during capture"));
    }

    #[test]
    fn backup_refuses_output_inside_source_and_special_files() {
        let (_directory, home, manifest) = fixture();
        assert!(capture_to(&home.join(".omp/backup.age"), &manifest, passphrase()).is_err());
        let socket =
            std::os::unix::net::UnixListener::bind(home.join(".omp/agent/socket")).unwrap();
        let backup = home.parent().unwrap().join("socket.age");
        assert!(capture_to(&backup, &manifest, passphrase()).is_err());
        drop(socket);
    }

    // ── New V2 Tests (Issues #26, #27, #28 + Audit Fixes) ────────────────────

    #[test]
    fn default_essentials_capture_excludes_optional_data_and_secrets() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "DEMO_API_TOKEN",
            "OMP_PROFILE",
            "PI_PROFILE",
            "SYNAPSE_SKILLSHARE_CONFIG",
        ]);
        env::set_var("DEMO_API_TOKEN", "ultra-secret-demo-token-999");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");

        let (dir, home) = rich_v2_fixture();
        let backup = dir.path().join("essentials.age");
        let options = CaptureOptions {
            output: Some(backup.clone()),
            ..CaptureOptions::default()
        };
        assert_eq!(options.preset, BackupPreset::Essentials);

        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &options,
        )
        .unwrap();

        // Excluded categories must NOT appear in captured entries.
        let captured_paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(captured_paths.contains(Path::new(".omp/agent/config.yml")));
        assert!(captured_paths.contains(Path::new(".omp/profiles/work/agent/config.yml")));
        assert!(captured_paths.contains(Path::new(".omp/agent/mcp.json")));
        assert!(captured_paths.contains(Path::new(".omp/omp-plugins.lock.json")));
        assert!(captured_paths.contains(Path::new(".omp/plugins/local-tool/index.js")));
        assert!(captured_paths.contains(Path::new(".config/skillshare/config.yaml")));
        assert!(
            captured_paths.contains(Path::new(".config/skillshare/skills/rust-expert/SKILL.md"))
        );
        assert!(captured_paths.contains(Path::new(".config/synapse/auto-update.yaml")));

        // Verify optional & sensitive items are EXCLUDED from Essentials!
        assert!(!captured_paths.contains(Path::new(".omp/agent/sessions/chat-1.jsonl")));
        assert!(!captured_paths.contains(Path::new(".omp/agent/blobs/attachment-1.bin")));
        assert!(!captured_paths.contains(Path::new(".omp/banks/main/memory.db")));
        assert!(!captured_paths.contains(Path::new(".omp/browser-profiles/default/Cookies")));
        assert!(!captured_paths.contains(Path::new(".omp/cache/models/weights.bin")));
        assert!(!captured_paths.contains(Path::new(
            ".omp/plugins/local-tool/node_modules/pkg/cached.js"
        )));
        assert!(!captured_paths.contains(Path::new(".ssh/id_ed25519")));
        assert!(!captured_paths.contains(Path::new(".config/gh/hosts.yml")));
        assert!(!captured_paths.contains(Path::new(".env")));
        assert!(!captured_paths.contains(Path::new("Library/Keychains/login.keychain-db")));
        assert!(!captured_paths.contains(Path::new(".config/synapse/state.json")));
        assert!(!captured_paths.contains(Path::new(".config/synapse/secrets.env")));
        assert!(built.manifest.mcp_secrets.is_empty());

        // Capture archive and verify it decrypts and contains NO secret values!
        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let ParsedManifest::V2(verified) =
            verify_any_file(File::open(&backup).unwrap(), passphrase(), false).unwrap()
        else {
            panic!("expected v2 manifest");
        };
        assert_eq!(verified.preset, BackupPreset::Essentials);
        assert!(verified.mcp_secrets.is_empty());

        // Verify inline literal secret in work/agent/mcp.json was sanitized out of archive!
        let mut reader = open_backup(File::open(&backup).unwrap(), passphrase(), false).unwrap();
        let _ = read_any_manifest(&mut reader).unwrap();
        let mut raw_tar = Vec::new();
        reader.read_to_end(&mut raw_tar).unwrap();
        for forbidden in [
            b"ultra-secret-demo-token-999".as_slice(),
            b"inline-super-secret-value",
            b"never-copy-in-tool-config",
            b"private ssh key material",
            b"secret chat history",
        ] {
            assert!(
                !raw_tar.windows(forbidden.len()).any(|w| w == forbidden),
                "forbidden payload leaked into essentials archive"
            );
        }
        // Source files on disk MUST remain completely untouched!
        assert!(
            fs::read_to_string(home.join(".omp/profiles/work/agent/mcp.json"))
                .unwrap()
                .contains("inline-super-secret-value")
        );
        assert!(home.join(".omp/agent/sessions/chat-1.jsonl").exists());
    }

    #[test]
    fn clean_machine_cross_home_restore_rebases_paths_and_preserves_state_json() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "DEMO_API_TOKEN",
            "OMP_PROFILE",
            "PI_PROFILE",
            "SYNAPSE_SKILLSHARE_CONFIG",
        ]);
        env::set_var("DEMO_API_TOKEN", "demo-secret-val-123");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");

        let (dir, source_home) = rich_v2_fixture();
        let backup = dir.path().join("portable-with-secrets.age");

        let cap_opts = CaptureOptions {
            output: Some(backup.clone()),
            with_secrets: true,
            ..CaptureOptions::default()
        };
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &cap_opts,
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        // Prepare clean target machine with a DIFFERENT $HOME and pre-existing state.json!
        let target_home = dir.path().join("bob-new-machine");
        let target_config = target_home.join(".config/synapse");
        fs::create_dir_all(&target_config).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let target_config = target_home.join(".config/synapse");
        let target_state_content = r#"{"packages":{"omp":{"version":"18.2.0","installed_at":999,"store_path":"/nix/store/new-machine-omp"}}}"#;
        fs::write(target_config.join("state.json"), target_state_content).unwrap();

        let restore_opts = RestoreOptions {
            with_secrets: true,
            trust: true,
            confirm_stopped: true,
            ..RestoreOptions::default()
        };
        let outcome = restore_any_from(
            &backup,
            &target_home,
            &target_config,
            passphrase(),
            &restore_opts,
        )
        .unwrap();

        assert_eq!(outcome.archive_format, "v2");
        assert!(outcome.rebased_home);
        assert!(outcome.rebased_path_count >= 4);
        assert_eq!(outcome.active_profile_restored.as_deref(), Some("work"));
        assert_eq!(outcome.secrets_restored_count, 2);

        // 1. Multiple OMP profiles & active profile restored.
        assert_eq!(
            fs::read_to_string(target_home.join(".omp/active-profile")).unwrap(),
            "work\n"
        );
        let default_cfg = fs::read_to_string(target_home.join(".omp/agent/config.yml")).unwrap();
        assert!(default_cfg.contains(&format!("{}/projects", target_home.display())));
        assert!(!default_cfg.contains(&source_home.display().to_string()));
        assert_eq!(
            fs::read_to_string(target_home.join(".omp/profiles/work/agent/config.yml")).unwrap(),
            "model: work-model\n"
        );

        // 2. Plugin lockfile with `settings` preserved.
        let lock_text = fs::read_to_string(target_home.join(".omp/omp-plugins.lock.json")).unwrap();
        assert!(lock_text.contains("solarized"));
        assert!(target_home
            .join(".omp/plugins/local-tool/index.js")
            .is_file());

        // 3. Skillshare config.yaml & symlink `.omp/skills` rebased to target_home!
        let ss_cfg =
            fs::read_to_string(target_home.join(".config/skillshare/config.yaml")).unwrap();
        assert!(ss_cfg.contains(&format!(
            "{}/.config/skillshare/skills",
            target_home.display()
        )));
        assert!(!ss_cfg.contains(&source_home.display().to_string()));
        assert_eq!(
            fs::read_link(target_home.join(".omp/skills")).unwrap(),
            target_home.join(".config/skillshare/skills")
        );
        assert_eq!(
            fs::read_to_string(target_home.join(".omp/skills/rust-expert/SKILL.md")).unwrap(),
            "# Rust Expert\n"
        );
        assert!(target_home
            .join(".config/skillshare/agents/reviewer.md")
            .is_file());

        // 4. MCP JSON rebased literal old-home paths while preserving `${HOME}`!
        let mcp_text = fs::read_to_string(target_home.join(".omp/agent/mcp.json")).unwrap();
        assert!(mcp_text.contains(&format!("{}/data", target_home.display())));
        assert!(mcp_text.contains("${HOME}/portable"));
        assert!(!mcp_text.contains(&source_home.display().to_string()));

        // 5. Portable auto-update.yaml restored while pre-existing target state.json is UNTOUCHED!
        assert_eq!(
            fs::read_to_string(target_config.join("auto-update.yaml")).unwrap(),
            "enabled: true\nschedule: daily\n"
        );
        assert_eq!(
            fs::read_to_string(target_config.join("state.json")).unwrap(),
            target_state_content
        );

        // 6. Encrypted MCP secrets restored into mode-0600 secrets.env AND secrets.fish!
        let env_path = target_config.join("secrets.env");
        let fish_path = target_config.join("secrets.fish");
        assert_eq!(
            fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fish_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let env_content = fs::read_to_string(&env_path).unwrap();
        assert!(env_content.contains("DEMO_API_TOKEN='demo-secret-val-123'"));
        assert!(env_content.contains("inline-super-secret-value"));
        let fish_content = fs::read_to_string(&fish_path).unwrap();
        assert!(fish_content.contains("set -gx DEMO_API_TOKEN 'demo-secret-val-123'"));

        // 7. Missing executable and non-migratable `/opt/nonexistent/tool` detected!
        assert!(outcome
            .missing_dependencies
            .iter()
            .any(|d| d.name == "definitely-missing-mcp-bin"));
        assert!(outcome
            .non_migratable_paths
            .iter()
            .any(|n| n.path == "/opt/nonexistent/tool"));

        // 8. Without `--with-secrets`, restoring to another fresh home omits secrets.env & lists reauth!
        let target_home_no_sec = dir.path().join("carol-no-secrets");
        fs::create_dir_all(&target_home_no_sec).unwrap();
        let target_home_no_sec = target_home_no_sec.canonicalize().unwrap();
        let target_cfg_no_sec = target_home_no_sec.join(".config/synapse");
        let no_sec_opts = RestoreOptions {
            with_secrets: false,
            trust: true,
            confirm_stopped: true,
            ..RestoreOptions::default()
        };
        let outcome2 = restore_any_from(
            &backup,
            &target_home_no_sec,
            &target_cfg_no_sec,
            passphrase(),
            &no_sec_opts,
        )
        .unwrap();
        assert_eq!(outcome2.secrets_restored_count, 0);
        assert!(!target_cfg_no_sec.join("secrets.env").exists());
        assert!(outcome2
            .reauth_items
            .iter()
            .any(|r| r.kind == "mcp-credential" && r.name == "DEMO_API_TOKEN"));
        let formatted = format_restore_outcome(&outcome2);
        assert!(!formatted.contains("demo-secret-val-123"));
        assert!(!formatted.contains("inline-super-secret-value"));
    }

    #[test]
    fn opting_into_conversations_pulls_coupled_blobs_and_selective_restore_validates_categories() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let (dir, source_home) = rich_v2_fixture();
        let backup = dir.path().join("with-conv-and-mem.age");
        let cap_opts = CaptureOptions {
            output: Some(backup.clone()),
            include_categories: vec![BackupCategory::Conversations, BackupCategory::Memories],
            ..CaptureOptions::default()
        };
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &cap_opts,
        )
        .unwrap();

        // Coupled blobs/attachments MUST be pulled with Conversations!
        let paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(paths.contains(Path::new(".omp/agent/sessions/chat-1.jsonl")));
        assert!(paths.contains(Path::new(".omp/agent/blobs/attachment-1.bin")));
        assert!(paths.contains(Path::new(".omp/banks/main/memory.db")));
        assert!(!paths.contains(Path::new(".omp/cache/models/weights.bin")));
        assert!(built
            .plan
            .selected_categories
            .iter()
            .find(|c| c.category == BackupCategory::Conversations)
            .unwrap()
            .dependency_notes
            .iter()
            .any(|n| n.contains("blobs")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();

        // Selective restore requesting unavailable `caches` MUST fail clearly listing available!
        let target_home = dir.path().join("selective-target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let bad_opts = RestoreOptions {
            only_categories: Some(vec![BackupCategory::Caches]),
            trust: true,
            confirm_stopped: true,
            ..RestoreOptions::default()
        };
        let err = restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &bad_opts,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not present in this backup"));
        assert!(err.to_string().contains("conversations"));

        // Selective restore of ONLY `conversations` restores chat + blob and NOTHING else!
        let only_conv = RestoreOptions {
            only_categories: Some(vec![BackupCategory::Conversations]),
            trust: true,
            confirm_stopped: true,
            ..RestoreOptions::default()
        };
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &only_conv,
        )
        .unwrap();
        assert!(target_home
            .join(".omp/agent/sessions/chat-1.jsonl")
            .is_file());
        assert!(target_home
            .join(".omp/agent/blobs/attachment-1.bin")
            .is_file());
        assert!(!target_home.join(".omp/banks/main/memory.db").exists());
        assert!(!target_home.join(".omp/agent/config.yml").exists());
    }

    #[test]
    fn previews_report_all_details_in_text_and_json_without_mutation_or_secret_leaks() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "DEMO_API_TOKEN",
            "OMP_PROFILE",
            "PI_PROFILE",
            "SYNAPSE_SKILLSHARE_CONFIG",
        ]);
        env::set_var("DEMO_API_TOKEN", "do-not-ever-print-this-secret");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");

        let (dir, source_home) = rich_v2_fixture();
        let backup = dir.path().join("preview-test.age");
        let cap_opts = CaptureOptions {
            output: Some(backup.clone()),
            with_secrets: true,
            preview: true,
            ..CaptureOptions::default()
        };

        // Pre-capture preview must NOT create output or leak secret values!
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &cap_opts,
        )
        .unwrap();
        assert!(!backup.exists());

        let cap_text = format_capture_plan(&built.plan);
        let cap_json = serde_json::to_string_pretty(&built.plan).unwrap();
        for rendered in [&cap_text, &cap_json] {
            assert!(!rendered.contains("do-not-ever-print-this-secret"));
            assert!(!rendered.contains("inline-super-secret-value"));
            assert!(rendered.contains("DEMO_API_TOKEN"));
            assert!(rendered.contains("not the final encrypted archive size"));
            assert!(rendered.contains("whole-machine backup"));
            assert!(rendered.contains("conversations"));
        }
        assert!(!built.plan.sensitive_warnings.is_empty());
        assert!(!built.plan.excluded_categories.is_empty());

        // Write archive and run pre-restore preview into a target home with 1 existing file!
        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("preview-target");
        fs::create_dir_all(target_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(target_home.join(".config/synapse")).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        fs::write(target_home.join(".omp/agent/config.yml"), b"existing").unwrap();
        fs::write(target_home.join(".config/synapse/state.json"), b"{}").unwrap();

        let rplan = plan_restore_for_home(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            &RestoreOptions {
                preview: true,
                with_secrets: false,
                ..RestoreOptions::default()
            },
            passphrase(),
        )
        .unwrap();

        // Zero mutation on target!
        assert_eq!(
            fs::read(target_home.join(".omp/agent/config.yml")).unwrap(),
            b"existing"
        );
        assert!(!target_home.join(".omp/agent/mcp.json").exists());
        assert!(!target_home.join(".config/synapse/secrets.env").exists());

        assert!(rplan.needs_home_rebase);
        assert!(rplan
            .paths_to_replace
            .contains(&PathBuf::from(".omp/agent/config.yml")));
        assert!(rplan
            .paths_to_create
            .contains(&PathBuf::from(".omp/agent/mcp.json")));
        assert!(rplan
            .paths_preserved
            .iter()
            .any(|p| p.contains("state.json")));
        assert!(rplan
            .non_migratable_paths
            .iter()
            .any(|n| n.path == "/opt/nonexistent/tool"));
        assert!(rplan
            .external_dependencies
            .iter()
            .any(|d| d.name == "definitely-missing-mcp-bin" && !d.available));
        assert!(rplan
            .reauth_items
            .iter()
            .any(|r| r.kind == "mcp-credential" && r.name == "DEMO_API_TOKEN"));

        let rest_text = format_restore_plan(&rplan);
        let rest_json = serde_json::to_string_pretty(&rplan).unwrap();
        for rendered in [&rest_text, &rest_json] {
            assert!(!rendered.contains("do-not-ever-print-this-secret"));
            assert!(!rendered.contains("inline-super-secret-value"));
            assert!(rendered.contains("DEMO_API_TOKEN"));
            assert!(rendered.contains("/opt/nonexistent/tool"));
            assert!(rendered.contains("not the entire machine"));
        }
    }

    #[test]
    fn legacy_v1_preview_labels_unknown_paths_and_restore_preserves_state_json() {
        let (dir, home, mut manifest) = fixture();
        // Add an unrecognized custom `--include` path into a legacy v1 archive.
        let mystery = home.join("custom-mystery-folder");
        fs::create_dir_all(&mystery).unwrap();
        fs::write(mystery.join("notes.txt"), b"unclassified user data").unwrap();
        manifest.roots.push(PathBuf::from("custom-mystery-folder"));
        let backup = dir.path().join("legacy-v1.age");
        capture_to(&backup, &manifest, passphrase()).unwrap();

        // Pre-existing state.json in target home MUST survive legacy v1 restore!
        fs::create_dir_all(home.join(".config/synapse")).unwrap();
        let existing_state = r#"{"packages":{"omp":{"version":"18.1.21","installed_at":42}}}"#;
        fs::write(home.join(".config/synapse/state.json"), existing_state).unwrap();

        let plan = plan_restore_for_home(
            &backup,
            &home,
            &home.join(".config/synapse"),
            &RestoreOptions {
                preview: true,
                ..RestoreOptions::default()
            },
            passphrase(),
        )
        .unwrap();
        assert_eq!(plan.archive_format, "v1-legacy-full");
        assert!(plan
            .unknown_entries
            .contains(&PathBuf::from("custom-mystery-folder")));
        assert!(plan
            .legacy_warning
            .as_deref()
            .unwrap()
            .contains("unknown/unclassified"));
        assert!(plan
            .available_categories
            .contains(&BackupCategory::OmpProfiles));
        assert!(plan
            .available_categories
            .contains(&BackupCategory::Conversations));
        assert!(plan
            .available_categories
            .contains(&BackupCategory::Credentials));

        // Selective category restore on legacy v1 archive MUST fail cleanly.
        assert!(restore_any_from(
            &backup,
            &home,
            &home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                only_categories: Some(vec![BackupCategory::OmpProfiles]),
                trust: true,
                force: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .is_err());

        // Full legacy v1 restore succeeds AND preserves pre-existing state.json!
        fs::write(home.join(".omp/agent/config.yml"), b"modified").unwrap();
        restore_any_from(
            &backup,
            &home,
            &home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                force: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read(home.join(".omp/agent/config.yml")).unwrap(),
            b"model: chosen-model"
        );
        assert_eq!(
            fs::read_to_string(home.join(".config/synapse/state.json")).unwrap(),
            existing_state
        );
        assert!(fs::read_to_string(home.join(".config/synapse/secrets.env"))
            .unwrap()
            .contains("synthetic credential"));
    }

    #[test]
    fn v2_excludes_ephemeral_runtime_sockets_and_per_profile_browser_locks_across_presets() {
        let dir = tempfile::Builder::new()
            .prefix("synapse-v2-sock-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".omp/agent")).unwrap();
        fs::create_dir_all(home.join(".omp/run/daemon")).unwrap();
        fs::create_dir_all(home.join(".omp/profiles/work/run/daemons/slot")).unwrap();
        fs::create_dir_all(home.join(".omp/profiles/work/browser-profiles/p1")).unwrap();
        fs::create_dir_all(home.join(".ssh/agent")).unwrap();
        let home = home.canonicalize().unwrap();

        fs::write(home.join(".omp/agent/config.yml"), b"model: ok\n").unwrap();
        fs::write(
            home.join(".omp/profiles/work/browser-profiles/p1/Preferences"),
            b"{}",
        )
        .unwrap();
        let _s1 = std::os::unix::net::UnixListener::bind(home.join(".omp/run/daemon/daemon.sock"))
            .unwrap();
        let _s2 = std::os::unix::net::UnixListener::bind(
            home.join(".omp/profiles/work/run/daemons/slot/broker.sock"),
        )
        .unwrap();
        let _s3 = std::os::unix::net::UnixListener::bind(home.join(".ssh/agent/s.9999")).unwrap();
        symlink(
            "/tmp/nonexistent-lock",
            home.join(".omp/profiles/work/browser-profiles/p1/SingletonLock"),
        )
        .unwrap();

        for preset in [BackupPreset::Essentials, BackupPreset::Full] {
            let backup = dir.path().join(format!("{preset}.age"));
            let opts = CaptureOptions {
                output: Some(backup.clone()),
                preset,
                ..CaptureOptions::default()
            };
            let built = build_capture_for_home(
                &home,
                &home.join(".config/synapse"),
                &BTreeMap::new(),
                &opts,
            )
            .unwrap();
            assert!(built.plan.omitted_runtime_sockets >= 4);
            for entry in &built.manifest.entries {
                assert!(!omp::is_ephemeral_runtime_path(
                    &entry.relative,
                    Path::new(".omp")
                ));
            }
            capture_v2_to(&backup, &built, passphrase()).unwrap();
            verify_any_file(File::open(&backup).unwrap(), passphrase(), false).unwrap();
        }
    }

    #[test]
    fn add_source_handles_curdir_and_skips_dangling_optional_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".config/skillshare")).unwrap();
        let home = home.canonicalize().unwrap();

        // `./` normalization
        let mut roots = Vec::new();
        let with_dot = home.join("./.config/./skillshare");
        add_source(&home, &with_dot, true, &mut roots).unwrap();
        assert_eq!(roots, vec![PathBuf::from(".config/skillshare")]);

        // Dangling optional symlink is skipped instead of failing capture.
        let dangling = home.join(".zshrc");
        symlink(home.join("does-not-exist"), &dangling).unwrap();
        add_source(&home, &dangling, false, &mut roots).unwrap();
        assert!(!roots.contains(&PathBuf::from(".zshrc")));

        // Validate manifest v1 rejects NUL bytes in environment values.
        let mut bad_v1 = ManifestV1 {
            version: 1,
            home: home.clone(),
            omp: PathBuf::from(".omp"),
            config: PathBuf::from(".config/synapse"),
            roots: vec![PathBuf::from(".omp")],
            environment: BTreeMap::from([("BAD".into(), "val\0nul".into())]),
        };
        assert!(validate_manifest(&bad_v1).is_err());
        bad_v1.environment.clear();
        assert!(validate_manifest(&bad_v1).is_ok());
    }

    #[test]
    fn interactive_capture_selection_toggles_categories_and_cancels_cleanly() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "HOME",
            "XDG_CONFIG_HOME",
            "SYNAPSE_SKILLSHARE_CONFIG",
            "OMP_PROFILE",
            "PI_PROFILE",
        ]);
        let (dir, home) = rich_v2_fixture();
        env::set_var("HOME", &home);
        env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        // Toggle #6 (conversations) and `s` (with_secrets), confirm with `y`.
        let mut input = io::Cursor::new(b"6 s\n\ny\n".to_vec());
        let mut output = Vec::new();
        let initial = CaptureOptions {
            output: Some(dir.path().join("interactive.age")),
            interactive: true,
            ..CaptureOptions::default()
        };
        let chosen = run_interactive_capture_selection(&initial, &mut input, &mut output).unwrap();
        assert!(chosen.with_secrets);
        assert!(chosen
            .only_categories
            .as_ref()
            .unwrap()
            .contains(&BackupCategory::Conversations));

        // Pressing `q` cancels cleanly.
        let mut cancel_in = io::Cursor::new(b"q\n".to_vec());
        let mut cancel_out = Vec::new();
        let err = run_interactive_capture_selection(&initial, &mut cancel_in, &mut cancel_out)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn mcp_without_omp_profiles_preserves_profile_mcp_paths_and_dependency_note() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let (dir, source_home) = rich_v2_fixture();
        let backup = dir.path().join("mcp-only.age");
        let opts = CaptureOptions {
            output: Some(backup.clone()),
            only_categories: Some(vec![BackupCategory::Mcp]),
            ..CaptureOptions::default()
        };
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &opts,
        )
        .unwrap();

        let mcp_item = built
            .plan
            .selected_categories
            .iter()
            .find(|c| c.category == BackupCategory::Mcp)
            .unwrap();
        assert!(mcp_item
            .dependency_notes
            .iter()
            .any(|n| n.contains("profile")));
        let paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(paths.contains(Path::new(".omp/agent/mcp.json")));
        assert!(paths.contains(Path::new(".omp/profiles/work/agent/mcp.json")));
        assert!(!paths.contains(Path::new(".omp/agent/config.yml")));
        assert!(!paths.contains(Path::new(".omp/profiles/work/agent/config.yml")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("mcp-only-target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target_home.join(".omp/agent/mcp.json").is_file());
        assert!(target_home
            .join(".omp/profiles/work/agent/mcp.json")
            .is_file());
        assert!(!target_home.join(".omp/agent/config.yml").exists());
    }

    #[test]
    fn full_preset_secret_defaults_and_symlink_escape_rejection() {
        let full = CaptureOptions {
            preset: BackupPreset::Full,
            ..CaptureOptions::default()
        };
        let (full_cats, _) = resolve_capture_categories(&full).unwrap();
        assert!(full.effective_with_secrets(&full_cats));

        let full_no_creds = CaptureOptions {
            preset: BackupPreset::Full,
            exclude_categories: vec![BackupCategory::Credentials],
            ..CaptureOptions::default()
        };
        let (cats_no_creds, _) = resolve_capture_categories(&full_no_creds).unwrap();
        assert!(!full_no_creds.effective_with_secrets(&cats_no_creds));

        let essentials = CaptureOptions::default();
        let (ess_cats, _) = resolve_capture_categories(&essentials).unwrap();
        assert!(!essentials.effective_with_secrets(&ess_cats));

        // Reject empty category selection.
        let empty = CaptureOptions {
            only_categories: Some(Vec::new()),
            ..CaptureOptions::default()
        };
        assert!(resolve_capture_categories(&empty).is_err());

        // Enum FromStr / Display round-trip.
        assert_eq!(
            BackupPreset::from_str("essentials").unwrap().to_string(),
            "essentials"
        );
        assert_eq!(BackupPreset::from_str("full").unwrap().to_string(), "full");
        assert!(BackupPreset::from_str("unknown").is_err());
        for &cat in BackupCategory::all() {
            assert_eq!(BackupCategory::from_str(cat.as_str()).unwrap(), cat);
        }

        // Symlink rebasing rejects `..` escape in both relative and intra-home absolute targets.
        let mut count = 0;
        let mut notices = BTreeSet::new();
        assert!(rebase_symlink_target(
            Path::new(".omp/link"),
            Path::new("../../../etc/passwd"),
            Path::new("/Users/alice"),
            Path::new("/home/bob"),
            &mut count,
            &mut notices,
        )
        .is_err());
        assert!(rebase_symlink_target(
            Path::new(".omp/link"),
            Path::new("/Users/alice/../../etc/passwd"),
            Path::new("/Users/alice"),
            Path::new("/home/bob"),
            &mut count,
            &mut notices,
        )
        .is_err());
    }

    #[test]
    fn explicit_include_overrides_excluded_scan_and_restores_under_essentials() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let (dir, home) = rich_v2_fixture();
        let backup = dir.path().join("include-ssh-key.age");
        let opts = CaptureOptions {
            output: Some(backup.clone()),
            include_paths: vec![PathBuf::from(".ssh/id_ed25519")],
            ..CaptureOptions::default()
        };
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &opts,
        )
        .unwrap();

        let paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(
            paths.contains(Path::new(".ssh/id_ed25519")),
            "explicitly included .ssh/id_ed25519 must be captured under essentials"
        );
        // Other excluded credentials (like .config/gh/hosts.yml) must remain excluded.
        assert!(!paths.contains(Path::new(".config/gh/hosts.yml")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("include-restore-target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(target_home.join(".ssh/id_ed25519")).unwrap(),
            "private ssh key material"
        );
        assert!(!target_home.join(".config/gh/hosts.yml").exists());
    }

    #[test]
    fn symlinked_profile_contents_are_classified_individually_and_mcp_secrets_sanitized() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("home");
        let real_profile = home.join("external-profiles/linked-work");
        fs::create_dir_all(home.join(".omp/profiles")).unwrap();
        fs::create_dir_all(real_profile.join("agent/sessions")).unwrap();
        fs::create_dir_all(real_profile.join("cache")).unwrap();
        fs::create_dir_all(real_profile.join("browser-profiles/default")).unwrap();
        fs::write(real_profile.join("agent/config.yml"), "model: linked\n").unwrap();
        fs::write(
            real_profile.join("agent/mcp.json"),
            r#"{"mcpServers":{"linked-srv":{"command":"npx","env":{"API_KEY":"linked-secret-xyz"}}}}"#,
        )
        .unwrap();
        fs::write(real_profile.join("agent/auth.json"), r#"{"oauth":"x"}"#).unwrap();
        fs::write(real_profile.join("agent/sessions/chat.jsonl"), "secret\n").unwrap();
        fs::write(real_profile.join("cache/model.bin"), "cache\n").unwrap();
        fs::write(
            real_profile.join("browser-profiles/default/Cookies"),
            "cookie\n",
        )
        .unwrap();
        symlink(&real_profile, home.join(".omp/profiles/linked-work")).unwrap();

        let home = home.canonicalize().unwrap();
        let backup = dir.path().join("symlinked-profile.age");
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        let paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(paths.contains(Path::new(".omp/profiles/linked-work")));
        assert!(paths.contains(Path::new("external-profiles/linked-work/agent/config.yml")));
        assert!(paths.contains(Path::new("external-profiles/linked-work/agent/mcp.json")));
        assert!(!paths.contains(Path::new(
            "external-profiles/linked-work/agent/sessions/chat.jsonl"
        )));
        assert!(!paths.contains(Path::new("external-profiles/linked-work/cache/model.bin")));
        assert!(!paths.contains(Path::new(
            "external-profiles/linked-work/browser-profiles/default/Cookies"
        )));
        assert!(!paths.contains(Path::new("external-profiles/linked-work/agent/auth.json")));

        // Verify literal secret in symlinked profile's mcp.json was sanitized out of the archive!
        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let mut reader = open_backup(File::open(&backup).unwrap(), passphrase(), false).unwrap();
        let _ = read_any_manifest(&mut reader).unwrap();
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw).unwrap();
        assert!(
            !raw.windows(b"linked-secret-xyz".len())
                .any(|w| w == b"linked-secret-xyz"),
            "symlinked profile literal MCP secret leaked into archive"
        );
    }

    #[test]
    fn restores_rebased_layout_metadata_alongside_files() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let source_home = dir.path().join("alice");
        fs::create_dir_all(source_home.join("custom-omp/agent")).unwrap();
        fs::create_dir_all(source_home.join("custom-agent")).unwrap();
        fs::write(source_home.join("custom-omp/agent/config.yml"), "ok: 1\n").unwrap();
        fs::write(
            source_home.join("custom-agent/mcp.json"),
            r#"{"mcpServers":{}}"#,
        )
        .unwrap();
        let source_home = source_home.canonicalize().unwrap();

        let mut layout = BTreeMap::new();
        layout.insert("PI_CONFIG_DIR".to_string(), "custom-omp".to_string());
        layout.insert(
            "PI_CODING_AGENT_DIR".to_string(),
            source_home.join("custom-agent").display().to_string(),
        );
        layout.insert("OMP_PROFILE".to_string(), "default".to_string());

        let backup = dir.path().join("custom-layout.age");
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &layout,
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("bob");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let target_config = target_home.join(".config/synapse");
        restore_any_from(
            &backup,
            &target_home,
            &target_config,
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert!(target_home.join("custom-omp/agent/config.yml").is_file());
        assert!(target_home.join("custom-agent/mcp.json").is_file());
        let env_text = fs::read_to_string(target_config.join("secrets.env")).unwrap();
        assert!(env_text.contains("PI_CONFIG_DIR='custom-omp'"));
        assert!(env_text.contains(&format!(
            "PI_CODING_AGENT_DIR='{}/custom-agent'",
            target_home.display()
        )));
        assert!(env_text.contains("OMP_PROFILE='default'"));
        let fish_text = fs::read_to_string(target_config.join("secrets.fish")).unwrap();
        assert!(fish_text.contains(&format!(
            "set -gx PI_CODING_AGENT_DIR '{}/custom-agent'",
            target_home.display()
        )));
    }

    #[test]
    fn namespaces_duplicate_mcp_secret_keys_across_servers_and_profiles() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let source_home = dir.path().join("src");
        fs::create_dir_all(source_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(source_home.join(".omp/profiles/work/agent")).unwrap();
        fs::write(
            source_home.join(".omp/agent/mcp.json"),
            r#"{"mcpServers":{"srv_a":{"command":"npx","env":{"API_KEY":"secret-alpha"}},"srv_b":{"command":"npx","env":{"API_KEY":"secret-beta"}}}}"#,
        )
        .unwrap();
        fs::write(
            source_home.join(".omp/profiles/work/agent/mcp.json"),
            r#"{"mcpServers":{"srv_a":{"command":"npx","env":{"API_KEY":"secret-gamma"}}}}"#,
        )
        .unwrap();
        let source_home = source_home.canonicalize().unwrap();

        let backup = dir.path().join("namespaced-secrets.age");
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert_eq!(built.manifest.mcp_secrets.len(), 3);
        let vals: BTreeSet<&str> = built
            .manifest
            .mcp_secrets
            .values()
            .map(String::as_str)
            .collect();
        assert!(vals.contains("secret-alpha"));
        assert!(vals.contains("secret-beta"));
        assert!(vals.contains("secret-gamma"));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("dst");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let target_config = target_home.join(".config/synapse");
        let outcome = restore_any_from(
            &backup,
            &target_home,
            &target_config,
            passphrase(),
            &RestoreOptions {
                with_secrets: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(outcome.secrets_restored_count, 3);
        let env_text = fs::read_to_string(target_config.join("secrets.env")).unwrap();
        assert!(env_text.contains("secret-alpha"));
        assert!(env_text.contains("secret-beta"));
        assert!(env_text.contains("secret-gamma"));
    }

    #[test]
    fn literal_dollar_signs_in_mcp_credentials_are_externalized_while_env_refs_are_kept() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        assert!(is_supported_env_reference("${API_KEY}"));
        assert!(is_supported_env_reference("Bearer ${API_TOKEN}"));
        assert!(is_supported_env_reference("$API_KEY"));
        assert!(is_supported_env_reference("Bearer $API_TOKEN"));
        assert!(is_supported_env_reference("!printenv API_KEY"));
        assert!(!is_supported_env_reference("key$123"));
        assert!(!is_supported_env_reference("Bearer tok$456"));
        assert!(!is_supported_env_reference("p@ss$word"));

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".omp/agent")).unwrap();
        fs::write(
            home.join(".omp/agent/mcp.json"),
            r#"{"mcpServers":{"srv":{"command":"npx","env":{"API_KEY":"key$123"},"headers":{"Authorization":"Bearer tok$456"}}}}"#,
        )
        .unwrap();
        let home = home.canonicalize().unwrap();

        let backup = dir.path().join("dollar-secret.age");
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                with_secrets: false,
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        assert!(built.manifest.mcp_secrets.is_empty());
        assert_eq!(built.plan.reauth_items_if_omitted.len(), 2);

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let mut reader = open_backup(File::open(&backup).unwrap(), passphrase(), false).unwrap();
        let _ = read_any_manifest(&mut reader).unwrap();
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw).unwrap();
        assert!(!raw.windows(b"key$123".len()).any(|w| w == b"key$123"));
        assert!(!raw.windows(b"tok$456".len()).any(|w| w == b"tok$456"));
    }

    #[test]
    fn intermediate_links_in_intra_home_chain_are_captured_and_restored() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("alice");
        fs::create_dir_all(home.join(".omp")).unwrap();
        fs::create_dir_all(home.join("links")).unwrap();
        fs::create_dir_all(home.join("real-skills/my-skill")).unwrap();
        fs::write(home.join("real-skills/my-skill/SKILL.md"), "# Skill\n").unwrap();
        symlink(home.join("real-skills"), home.join("links/skills")).unwrap();
        symlink(home.join("links/skills"), home.join(".omp/skills")).unwrap();
        let home = home.canonicalize().unwrap();

        let backup = dir.path().join("link-chain.age");
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        let paths: HashSet<PathBuf> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.clone())
            .collect();
        assert!(paths.contains(Path::new(".omp/skills")));
        assert!(paths.contains(Path::new("links/skills")));
        assert!(paths.contains(Path::new("real-skills/my-skill/SKILL.md")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("bob");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target_home.join(".omp/skills/my-skill/SKILL.md")).unwrap(),
            "# Skill\n"
        );
    }

    #[test]
    fn profile_filter_excludes_symlinked_profile_canonical_target_entries() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("src");
        let ext_work = home.join("external-profiles/work");
        fs::create_dir_all(home.join(".omp/agent")).unwrap();
        fs::create_dir_all(home.join(".omp/profiles")).unwrap();
        fs::create_dir_all(ext_work.join("agent")).unwrap();
        fs::write(home.join(".omp/agent/config.yml"), "model: default\n").unwrap();
        fs::write(ext_work.join("agent/config.yml"), "model: work\n").unwrap();
        symlink(&ext_work, home.join(".omp/profiles/work")).unwrap();
        let home = home.canonicalize().unwrap();

        let backup = dir.path().join("multi-profile.age");
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("dst");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert!(target_home.join(".omp/agent/config.yml").is_file());
        assert!(!target_home.join(".omp/profiles/work").exists());
        assert!(!target_home
            .join("external-profiles/work/agent/config.yml")
            .exists());
    }

    #[test]
    fn malformed_existing_secrets_env_aborts_before_modifying_target_files() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "DEMO_API_TOKEN",
            "SYNAPSE_SKILLSHARE_CONFIG",
            "OMP_PROFILE",
            "PI_PROFILE",
        ]);
        env::set_var("DEMO_API_TOKEN", "demo-secret-val-123");
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let (dir, source_home) = rich_v2_fixture();
        let backup = dir.path().join("tx-test.age");
        let built = build_capture_for_home(
            &source_home,
            &source_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("dst");
        let target_config = target_home.join(".config/synapse");
        fs::create_dir_all(target_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(&target_config).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let target_config = target_home.join(".config/synapse");

        let original_mcp = r#"{"mcpServers":{"existing":{"command":"keep"}}}"#;
        fs::write(target_home.join(".omp/agent/mcp.json"), original_mcp).unwrap();
        fs::write(target_config.join("secrets.env"), "UNCLOSED='oops\n").unwrap();

        let err = restore_any_from(
            &backup,
            &target_home,
            &target_config,
            passphrase(),
            &RestoreOptions {
                with_secrets: true,
                trust: true,
                force: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Existing mcp.json MUST remain untouched!
        assert_eq!(
            fs::read_to_string(target_home.join(".omp/agent/mcp.json")).unwrap(),
            original_mcp
        );
    }

    #[test]
    fn invalid_skillshare_config_fails_capture_when_skills_agents_selected() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".omp")).unwrap();
        fs::create_dir_all(home.join(".config/skillshare")).unwrap();
        fs::write(
            home.join(".config/skillshare/config.yaml"),
            "not: [valid: yaml",
        )
        .unwrap();
        let home = home.canonicalize().unwrap();

        let err = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(dir.path().join("bad-ss.age")),
                ..CaptureOptions::default()
            },
        )
        .err()
        .expect("invalid skillshare config.yaml must fail capture");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn restore_profile_filter_matches_named_profile_before_default_root() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(src_home.join(".omp/profiles/work/agent")).unwrap();
        fs::write(
            src_home.join(".omp/agent/settings.json"),
            r#"{"theme":"src-default"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/profiles/work/agent/settings.json"),
            r#"{"theme":"src-work"}"#,
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("multi.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        // Restore ONLY `--profile work` with `--force`: default settings must NOT be overwritten.
        let target_work = dir.path().join("target_work");
        fs::create_dir_all(target_work.join(".omp/agent")).unwrap();
        fs::create_dir_all(target_work.join(".omp/profiles/work/agent")).unwrap();
        let target_work = target_work.canonicalize().unwrap();
        fs::write(
            target_work.join(".omp/agent/settings.json"),
            r#"{"theme":"keep-default"}"#,
        )
        .unwrap();
        fs::write(
            target_work.join(".omp/profiles/work/agent/settings.json"),
            r#"{"theme":"old-work"}"#,
        )
        .unwrap();

        restore_any_from(
            &backup,
            &target_work,
            &target_work.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["work".to_string()],
                trust: true,
                force: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target_work.join(".omp/profiles/work/agent/settings.json")).unwrap(),
            r#"{"theme":"src-work"}"#
        );
        assert_eq!(
            fs::read_to_string(target_work.join(".omp/agent/settings.json")).unwrap(),
            r#"{"theme":"keep-default"}"#
        );

        // Restore ONLY `--profile default` with `--force`: work settings must NOT be overwritten.
        let target_default = dir.path().join("target_default");
        fs::create_dir_all(target_default.join(".omp/agent")).unwrap();
        fs::create_dir_all(target_default.join(".omp/profiles/work/agent")).unwrap();
        let target_default = target_default.canonicalize().unwrap();
        fs::write(
            target_default.join(".omp/agent/settings.json"),
            r#"{"theme":"old-default"}"#,
        )
        .unwrap();
        fs::write(
            target_default.join(".omp/profiles/work/agent/settings.json"),
            r#"{"theme":"keep-work"}"#,
        )
        .unwrap();

        restore_any_from(
            &backup,
            &target_default,
            &target_default.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                trust: true,
                force: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target_default.join(".omp/agent/settings.json")).unwrap(),
            r#"{"theme":"src-default"}"#
        );
        assert_eq!(
            fs::read_to_string(target_default.join(".omp/profiles/work/agent/settings.json"))
                .unwrap(),
            r#"{"theme":"keep-work"}"#
        );
    }

    #[test]
    fn skillshare_mcp_source_inside_config_dir_is_classified_as_mcp() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(home.join(".omp")).unwrap();
        fs::create_dir_all(home.join(".config/skillshare/skills/alpha")).unwrap();
        fs::write(
            home.join(".config/skillshare/config.yaml"),
            "sources:\n  skills: skills\n  mcp: mcp.yaml\n",
        )
        .unwrap();
        fs::write(
            home.join(".config/skillshare/skills/alpha/SKILL.md"),
            "# Alpha\n",
        )
        .unwrap();
        fs::write(home.join(".config/skillshare/mcp.yaml"), "servers: []\n").unwrap();
        let home = home.canonicalize().unwrap();

        // 1. Capture with `--exclude-category mcp`: `mcp.yaml` must be excluded!
        let no_mcp = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(dir.path().join("no-mcp.age")),
                exclude_categories: vec![BackupCategory::Mcp],
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(
            !no_mcp
                .manifest
                .entries
                .iter()
                .any(|e| e.relative == Path::new(".config/skillshare/mcp.yaml")),
            "Skillshare sources.mcp must be excluded when Mcp category is excluded"
        );
        assert!(no_mcp
            .manifest
            .entries
            .iter()
            .any(|e| e.relative == Path::new(".config/skillshare/skills/alpha/SKILL.md")));

        // 2. Capture essentials: `mcp.yaml` must be tagged `BackupCategory::Mcp` and restorable via `--only-category mcp`.
        let backup = dir.path().join("full-essentials.age");
        let built = build_capture_for_home(
            &home,
            &home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let mcp_entry = built
            .manifest
            .entries
            .iter()
            .find(|e| e.relative == Path::new(".config/skillshare/mcp.yaml"))
            .expect("mcp.yaml must be captured");
        assert_eq!(mcp_entry.category, BackupCategory::Mcp);
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target = dir.path().join("target_mcp_only");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                only_categories: Some(vec![BackupCategory::Mcp]),
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target.join(".config/skillshare/mcp.yaml").exists());
        assert!(!target
            .join(".config/skillshare/skills/alpha/SKILL.md")
            .exists());
    }

    #[test]
    fn bare_mcp_env_references_are_resolved_and_preserved() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "SYNAPSE_SKILLSHARE_CONFIG",
            "OMP_PROFILE",
            "PI_PROFILE",
            "API_KEY",
            "SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN",
        ]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");
        env::set_var("API_KEY", "real-api-key-value");
        env::set_var("SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN", "real-scoped-secret");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        let mcp_json = serde_json::json!({
            "mcpServers": {
                "svc": {
                    "command": "node",
                    "env": {
                        "API_KEY": "API_KEY",
                        "SCOPED_TOKEN": "SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN",
                        "LITERAL_TOKEN": "literal-inline-secret"
                    }
                }
            }
        });
        fs::write(
            src_home.join(".omp/agent/mcp.json"),
            serde_json::to_string_pretty(&mcp_json).unwrap(),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("bare-refs.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            built
                .manifest
                .mcp_secrets
                .get("API_KEY")
                .map(String::as_str),
            Some("real-api-key-value")
        );
        assert_eq!(
            built
                .manifest
                .mcp_secrets
                .get("SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN")
                .map(String::as_str),
            Some("real-scoped-secret")
        );
        let literal_var = built
            .manifest
            .mcp_secrets
            .iter()
            .find_map(|(k, v)| (v == "literal-inline-secret").then(|| k.clone()))
            .expect("literal secret must still be externalized");

        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        let target_config = target_home.join(".config/synapse");
        restore_any_from(
            &backup,
            &target_home,
            &target_config,
            passphrase(),
            &RestoreOptions {
                with_secrets: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        let restored_doc: Value = serde_json::from_str(
            &fs::read_to_string(target_home.join(".omp/agent/mcp.json")).unwrap(),
        )
        .unwrap();
        let restored_env = restored_doc["mcpServers"]["svc"]["env"]
            .as_object()
            .unwrap();
        assert_eq!(restored_env["API_KEY"].as_str(), Some("API_KEY"));
        assert_eq!(
            restored_env["SCOPED_TOKEN"].as_str(),
            Some("SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN")
        );
        assert_eq!(
            restored_env["LITERAL_TOKEN"].as_str(),
            Some(format!("${{{literal_var}}}").as_str())
        );

        let secrets_env = fs::read_to_string(target_config.join("secrets.env")).unwrap();
        assert!(secrets_env.contains("API_KEY='real-api-key-value'"));
        assert!(secrets_env.contains("SYNAPSE_MCP_SVC_ENV_SCOPED_TOKEN='real-scoped-secret'"));
        assert!(secrets_env.contains(&format!("{literal_var}='literal-inline-secret'")));
    }

    #[test]
    fn symlinked_mcp_file_target_uses_sanitized_override_without_with_secrets() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(src_home.join("shared")).unwrap();
        fs::write(
            src_home.join("shared/mcp.json"),
            r#"{"mcpServers":{"svc":{"command":"node","env":{"API_KEY":"super-secret-literal"}}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            Path::new("../../shared/mcp.json"),
            src_home.join(".omp/agent/mcp.json"),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("symlink-mcp.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                with_secrets: false,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built.manifest.mcp_secrets.is_empty());
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        let restored_shared = fs::read_to_string(target_home.join("shared/mcp.json")).unwrap();
        assert!(
            !restored_shared.contains("super-secret-literal"),
            "symlinked MCP target must be sanitized before archiving: {restored_shared}"
        );
        assert!(restored_shared.contains("${SYNAPSE_MCP_"));
        let via_link = fs::read_to_string(target_home.join(".omp/agent/mcp.json")).unwrap();
        assert_eq!(via_link, restored_shared);
    }

    #[test]
    fn skillshare_symlink_target_inside_home_is_captured_and_restored() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join(".config/skillshare/skills")).unwrap();
        fs::create_dir_all(src_home.join("private-skills/custom/nested")).unwrap();
        fs::write(
            src_home.join(".config/skillshare/config.yaml"),
            "sources:\n  skills: skills\n",
        )
        .unwrap();
        fs::write(
            src_home.join("private-skills/custom/nested/SKILL.md"),
            "# Private Skill\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            Path::new("../../../private-skills/custom"),
            src_home.join(".config/skillshare/skills/custom"),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("ss-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built
            .manifest
            .entries
            .iter()
            .any(|e| e.relative == Path::new("private-skills/custom/nested/SKILL.md")));
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(
                target_home.join(".config/skillshare/skills/custom/nested/SKILL.md")
            )
            .unwrap(),
            "# Private Skill\n"
        );
    }

    #[test]
    fn selective_profile_restore_filters_omp_profile_and_pi_profile_env() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::set_var("OMP_PROFILE", "work");
        env::set_var("PI_PROFILE", "work");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(src_home.join(".omp/profiles/work/agent")).unwrap();
        fs::write(src_home.join(".omp/agent/settings.json"), "{}").unwrap();
        fs::write(
            src_home.join(".omp/profiles/work/agent/settings.json"),
            "{}",
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("profile-env.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &layout_environment().unwrap(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup, &built, passphrase()).unwrap();

        // 1. Restoring only `--profile default` must NOT write OMP_PROFILE=work or PI_PROFILE=work.
        let target_default = dir.path().join("target_default");
        fs::create_dir_all(&target_default).unwrap();
        let target_default = target_default.canonicalize().unwrap();
        let cfg_default = target_default.join(".config/synapse");
        restore_any_from(
            &backup,
            &target_default,
            &cfg_default,
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        if cfg_default.join("secrets.env").exists() {
            let env_text = fs::read_to_string(cfg_default.join("secrets.env")).unwrap();
            assert!(!env_text.contains("OMP_PROFILE"));
            assert!(!env_text.contains("PI_PROFILE"));
        }

        // 2. Restoring `--profile work` MUST write OMP_PROFILE and PI_PROFILE.
        let target_work = dir.path().join("target_work");
        fs::create_dir_all(&target_work).unwrap();
        let target_work = target_work.canonicalize().unwrap();
        let cfg_work = target_work.join(".config/synapse");
        restore_any_from(
            &backup,
            &target_work,
            &cfg_work,
            passphrase(),
            &RestoreOptions {
                profiles: vec!["work".to_string()],
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        let env_text = fs::read_to_string(cfg_work.join("secrets.env")).unwrap();
        assert!(env_text.contains("OMP_PROFILE='work'"));
        assert!(env_text.contains("PI_PROFILE='work'"));
    }

    #[test]
    fn symlinked_omp_root_classifies_contents_individually_and_excludes_non_essentials() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join("dotfiles/omp/agent")).unwrap();
        fs::create_dir_all(src_home.join("dotfiles/omp/sessions")).unwrap();
        fs::create_dir_all(src_home.join("dotfiles/omp/caches")).unwrap();
        fs::create_dir_all(src_home.join("dotfiles/omp/profiles/work/agent")).unwrap();
        fs::write(src_home.join("dotfiles/omp/agent/settings.json"), "{}").unwrap();
        fs::write(
            src_home.join("dotfiles/omp/agent/auth.json"),
            r#"{"token":"secret-oauth"}"#,
        )
        .unwrap();
        fs::write(src_home.join("dotfiles/omp/sessions/s1.jsonl"), "{}").unwrap();
        fs::write(src_home.join("dotfiles/omp/caches/c1.bin"), "cache").unwrap();
        fs::write(
            src_home.join("dotfiles/omp/profiles/work/agent/settings.json"),
            r#"{"work":true}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(Path::new("dotfiles/omp"), src_home.join(".omp")).unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("symlink-omp-root.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                profiles: vec!["default".to_string()],
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        let paths: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(paths.contains(Path::new(".omp")));
        assert!(paths.contains(Path::new("dotfiles/omp/agent/settings.json")));
        assert!(!paths.contains(Path::new("dotfiles/omp/agent/auth.json")));
        assert!(!paths.contains(Path::new("dotfiles/omp/sessions/s1.jsonl")));
        assert!(!paths.contains(Path::new("dotfiles/omp/caches/c1.bin")));
        assert!(!paths.contains(Path::new("dotfiles/omp/profiles/work/agent/settings.json")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target_home.join(".omp/agent/settings.json").exists());
        assert!(!target_home.join(".omp/agent/auth.json").exists());
        assert!(!target_home.join(".omp/sessions/s1.jsonl").exists());
    }

    #[test]
    fn extra_omp_root_preserves_symlink_paths_and_captures_target_end_to_end() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap = EnvSnapshot::capture(&[
            "SYNAPSE_SKILLSHARE_CONFIG",
            "OMP_PROFILE",
            "PI_PROFILE",
            "PI_CODING_AGENT_DIR",
        ]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("custom-agent/agent")).unwrap();
        fs::create_dir_all(src_home.join("private-skills/helper")).unwrap();
        let src_home = src_home.canonicalize().unwrap();

        fs::write(src_home.join("custom-agent/agent/settings.json"), "{}").unwrap();
        fs::write(
            src_home.join("private-skills/helper/SKILL.md"),
            "# Extra Root Skill\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            Path::new("../private-skills"),
            src_home.join("custom-agent/skills"),
        )
        .unwrap();

        let mut layout = BTreeMap::new();
        layout.insert(
            "PI_CODING_AGENT_DIR".to_string(),
            src_home.join("custom-agent").display().to_string(),
        );

        let backup = dir.path().join("extra-root-symlink.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &layout,
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        let link_entry = built
            .manifest
            .entries
            .iter()
            .find(|e| e.relative == Path::new("custom-agent/skills"))
            .expect("custom-agent/skills symlink must preserve its source path");
        assert!(link_entry.is_symlink);
        assert!(built
            .manifest
            .entries
            .iter()
            .any(|e| e.relative == Path::new("private-skills/helper/SKILL.md")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();

        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target_home.join("custom-agent/skills/helper/SKILL.md")).unwrap(),
            "# Extra Root Skill\n"
        );
    }

    #[test]
    fn mcp_auth_and_oauth_literal_credentials_are_externalized() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        let mcp_json = serde_json::json!({
            "mcpServers": {
                "authsvc": {
                    "url": "https://example.com/mcp",
                    "auth": {
                        "type": "client_credentials",
                        "clientId": "public-client-id",
                        "clientSecret": "literal-auth-client-secret",
                        "tokenUrl": "https://example.com/oauth/token"
                    },
                    "oauth": {
                        "clientId": "oauth-public-id",
                        "clientSecret": "literal-oauth-client-secret",
                        "redirectUri": "http://localhost:8080/cb"
                    }
                }
            }
        });
        fs::write(
            src_home.join(".omp/agent/mcp.json"),
            serde_json::to_string_pretty(&mcp_json).unwrap(),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        // 1. Without `--with-secrets`: literal credentials must be sanitized and absent from archive.
        let secret_free_backup = dir.path().join("mcp-auth-secret-free.age");
        let built_free = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(secret_free_backup.clone()),
                with_secrets: false,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built_free.manifest.mcp_secrets.is_empty());
        assert!(built_free.manifest.reauth_items.len() >= 2);
        capture_v2_to(&secret_free_backup, &built_free, passphrase()).unwrap();

        let target_free = dir.path().join("target_free");
        fs::create_dir_all(&target_free).unwrap();
        let target_free = target_free.canonicalize().unwrap();
        restore_any_from(
            &secret_free_backup,
            &target_free,
            &target_free.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        let restored_free_raw =
            fs::read_to_string(target_free.join(".omp/agent/mcp.json")).unwrap();
        assert!(!restored_free_raw.contains("literal-auth-client-secret"));
        assert!(!restored_free_raw.contains("literal-oauth-client-secret"));
        let restored_free: Value = serde_json::from_str(&restored_free_raw).unwrap();
        assert_eq!(
            restored_free["mcpServers"]["authsvc"]["auth"]["clientId"].as_str(),
            Some("public-client-id")
        );
        assert_eq!(
            restored_free["mcpServers"]["authsvc"]["auth"]["tokenUrl"].as_str(),
            Some("https://example.com/oauth/token")
        );
        assert!(
            restored_free["mcpServers"]["authsvc"]["oauth"]["clientSecret"]
                .as_str()
                .unwrap()
                .starts_with("${SYNAPSE_MCP_")
        );

        // 2. With `--with-secrets`: encrypted manifest captures both and restore writes secrets.env.
        let full_backup = dir.path().join("mcp-auth-with-secrets.age");
        let built_full = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(full_backup.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built_full
            .manifest
            .mcp_secrets
            .values()
            .any(|v| v == "literal-auth-client-secret"));
        assert!(built_full
            .manifest
            .mcp_secrets
            .values()
            .any(|v| v == "literal-oauth-client-secret"));
        capture_v2_to(&full_backup, &built_full, passphrase()).unwrap();

        let target_full = dir.path().join("target_full");
        fs::create_dir_all(&target_full).unwrap();
        let target_full = target_full.canonicalize().unwrap();
        let cfg_full = target_full.join(".config/synapse");
        restore_any_from(
            &full_backup,
            &target_full,
            &cfg_full,
            passphrase(),
            &RestoreOptions {
                with_secrets: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        let secrets_env = fs::read_to_string(cfg_full.join("secrets.env")).unwrap();
        assert!(secrets_env.contains("literal-auth-client-secret"));
        assert!(secrets_env.contains("literal-oauth-client-secret"));
    }

    #[test]
    fn symlinked_omp_subdir_classifies_contents_individually() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("agent-state/sessions")).unwrap();
        fs::create_dir_all(src_home.join("agent-state/caches")).unwrap();
        fs::write(src_home.join("agent-state/settings.json"), r#"{"ok":1}"#).unwrap();
        fs::write(
            src_home.join("agent-state/mcp.json"),
            r#"{"mcpServers":{"db":{"command":"node","env":{"DATABASE_URL":"postgresql://u:p@h/db"}}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("agent-state/auth.json"),
            r#"{"token":"excluded-oauth"}"#,
        )
        .unwrap();
        fs::write(src_home.join("agent-state/sessions/s1.jsonl"), "{}").unwrap();
        fs::write(src_home.join("agent-state/caches/c1.bin"), "cache").unwrap();
        std::os::unix::fs::symlink(Path::new("../agent-state"), src_home.join(".omp/agent"))
            .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup = dir.path().join("subdir-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();

        let paths: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(paths.contains(Path::new(".omp/agent")));
        assert!(paths.contains(Path::new("agent-state/settings.json")));
        assert!(paths.contains(Path::new("agent-state/mcp.json")));
        assert!(!paths.contains(Path::new("agent-state/auth.json")));
        assert!(!paths.contains(Path::new("agent-state/sessions/s1.jsonl")));
        assert!(!paths.contains(Path::new("agent-state/caches/c1.bin")));

        capture_v2_to(&backup, &built, passphrase()).unwrap();
        let target_home = dir.path().join("target");
        fs::create_dir_all(&target_home).unwrap();
        let target_home = target_home.canonicalize().unwrap();
        restore_any_from(
            &backup,
            &target_home,
            &target_home.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert!(target_home.join(".omp/agent/settings.json").exists());
        assert!(target_home.join(".omp/agent/mcp.json").exists());
        assert!(!target_home.join(".omp/agent/auth.json").exists());
        assert!(!target_home.join(".omp/agent/sessions/s1.jsonl").exists());
    }

    #[test]
    fn mcp_non_secret_looking_env_names_and_headers_are_externalized() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        fs::write(
            src_home.join(".omp/agent/mcp.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "db": {
                        "command": "node",
                        "env": {
                            "DATABASE_URL": "postgresql://user:supersecret@db.internal/app"
                        },
                        "headers": {
                            "X-Custom-Tenant": "tenant-credential-999"
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup_free = dir.path().join("nonsecret-name-free.age");
        let built_free = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_free.clone()),
                with_secrets: false,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built_free.manifest.mcp_secrets.is_empty());
        assert!(built_free.manifest.reauth_items.len() >= 2);
        capture_v2_to(&backup_free, &built_free, passphrase()).unwrap();

        let target_free = dir.path().join("target_free");
        fs::create_dir_all(&target_free).unwrap();
        let target_free = target_free.canonicalize().unwrap();
        restore_any_from(
            &backup_free,
            &target_free,
            &target_free.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        let raw_free = fs::read_to_string(target_free.join(".omp/agent/mcp.json")).unwrap();
        assert!(!raw_free.contains("supersecret"));
        assert!(!raw_free.contains("tenant-credential-999"));
        assert!(raw_free.contains("${SYNAPSE_MCP_"));

        let backup_sec = dir.path().join("nonsecret-name-sec.age");
        let built_sec = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_sec.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert!(built_sec
            .manifest
            .mcp_secrets
            .values()
            .any(|v| v == "postgresql://user:supersecret@db.internal/app"));
        assert!(built_sec
            .manifest
            .mcp_secrets
            .values()
            .any(|v| v == "tenant-credential-999"));
    }

    #[test]
    fn selective_mcp_capture_and_restore_preserves_omp_root_and_agent_link_dependencies() {
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _snap =
            EnvSnapshot::capture(&["SYNAPSE_SKILLSHARE_CONFIG", "OMP_PROFILE", "PI_PROFILE"]);
        env::remove_var("SYNAPSE_SKILLSHARE_CONFIG");
        env::remove_var("OMP_PROFILE");
        env::remove_var("PI_PROFILE");

        let dir = tempfile::TempDir::new().unwrap();
        let src_home = dir.path().join("src");
        fs::create_dir_all(src_home.join("dotfiles/omp")).unwrap();
        fs::create_dir_all(src_home.join("agent-state")).unwrap();
        fs::write(
            src_home.join("dotfiles/omp/settings.json"),
            r#"{"theme":"default"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("agent-state/mcp.json"),
            r#"{"mcpServers":{"svc":{"command":"node"}}}"#,
        )
        .unwrap();
        fs::write(src_home.join("agent-state/auth.json"), r#"{"oauth":"no"}"#).unwrap();
        std::os::unix::fs::symlink(Path::new("dotfiles/omp"), src_home.join(".omp")).unwrap();
        std::os::unix::fs::symlink(
            Path::new("../../agent-state"),
            src_home.join("dotfiles/omp/agent"),
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        // Part A: Capture `--only-category mcp` — root `.omp` and `dotfiles/omp/agent` symlinks must be kept!
        let mcp_only_backup = dir.path().join("mcp-only.age");
        let built_mcp = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(mcp_only_backup.clone()),
                only_categories: Some(vec![BackupCategory::Mcp]),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let mcp_paths: BTreeSet<&Path> = built_mcp
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(mcp_paths.contains(Path::new(".omp")));
        assert!(mcp_paths.contains(Path::new("dotfiles/omp/agent")));
        assert!(mcp_paths.contains(Path::new("agent-state/mcp.json")));
        assert!(!mcp_paths.contains(Path::new("dotfiles/omp/settings.json")));
        assert!(!mcp_paths.contains(Path::new("agent-state/auth.json")));
        capture_v2_to(&mcp_only_backup, &built_mcp, passphrase()).unwrap();

        let target_a = dir.path().join("target_a");
        fs::create_dir_all(&target_a).unwrap();
        let target_a = target_a.canonicalize().unwrap();
        restore_any_from(
            &mcp_only_backup,
            &target_a,
            &target_a.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target_a.join(".omp/agent/mcp.json").exists());

        // Part B: Capture essentials archive, then restore ONLY `--only-category mcp`.
        let ess_backup = dir.path().join("essentials.age");
        let built_ess = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(ess_backup.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&ess_backup, &built_ess, passphrase()).unwrap();

        let target_b = dir.path().join("target_b");
        fs::create_dir_all(&target_b).unwrap();
        let target_b = target_b.canonicalize().unwrap();
        restore_any_from(
            &ess_backup,
            &target_b,
            &target_b.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                only_categories: Some(vec![BackupCategory::Mcp]),
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target_b.join(".omp/agent/mcp.json").exists());
        assert!(!target_b.join("dotfiles/omp/settings.json").exists());
        assert!(!target_b.join("agent-state/auth.json").exists());
    }

    #[test]
    fn unmanaged_local_plugin_in_node_modules_is_captured_and_restored_without_caches() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp/plugins/node_modules/local-tool/src")).unwrap();
        fs::create_dir_all(
            src_home.join(".omp/plugins/node_modules/local-tool/node_modules/nested-dep"),
        )
        .unwrap();
        fs::create_dir_all(src_home.join(".omp/plugins/node_modules/@scope/reg-pkg")).unwrap();
        fs::create_dir_all(src_home.join(".omp/plugins/node_modules/transitive-dep")).unwrap();

        fs::write(
            src_home.join(".omp/plugins/package.json"),
            r#"{"dependencies":{"@scope/reg-pkg":"1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/omp-plugins.lock.json"),
            r#"{"plugins":{"local-tool":{},"@scope/reg-pkg":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/package.json"),
            r#"{"name":"local-tool","version":"0.1.0"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/src/index.js"),
            "export const ok = true;\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/node_modules/nested-dep/index.js"),
            "module.exports = {};\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/@scope/reg-pkg/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/transitive-dep/index.js"),
            "module.exports = 2;\n",
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup_path = dir.path().join("plugins.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new(".omp/plugins/package.json")));
        assert!(captured.contains(Path::new(".omp/plugins/omp-plugins.lock.json")));
        assert!(captured.contains(Path::new(
            ".omp/plugins/node_modules/local-tool/package.json"
        )));
        assert!(captured.contains(Path::new(
            ".omp/plugins/node_modules/local-tool/src/index.js"
        )));
        assert!(!captured.contains(Path::new(
            ".omp/plugins/node_modules/local-tool/node_modules/nested-dep/index.js"
        )));
        assert!(!captured.contains(Path::new(
            ".omp/plugins/node_modules/@scope/reg-pkg/index.js"
        )));
        assert!(!captured.contains(Path::new(
            ".omp/plugins/node_modules/transitive-dep/index.js"
        )));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target
            .join(".omp/plugins/node_modules/local-tool/src/index.js")
            .exists());
        assert!(!target
            .join(".omp/plugins/node_modules/local-tool/node_modules/nested-dep/index.js")
            .exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_profiles_container_preserves_link_and_filters_named_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("omp-profiles/work/agent")).unwrap();
        fs::create_dir_all(src_home.join("omp-profiles/personal")).unwrap();

        fs::write(
            src_home.join("omp-profiles/work/settings.json"),
            r#"{"theme":"work"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("omp-profiles/work/agent/mcp.json"),
            r#"{"mcpServers":{"svc":{"command":"node"}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("omp-profiles/personal/settings.json"),
            r#"{"theme":"personal"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(Path::new("../omp-profiles"), src_home.join(".omp/profiles"))
            .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup_path = dir.path().join("profiles-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new(".omp/profiles")));
        assert!(captured.contains(Path::new("omp-profiles/work/settings.json")));
        assert!(captured.contains(Path::new("omp-profiles/work/agent/mcp.json")));
        assert!(captured.contains(Path::new("omp-profiles/personal/settings.json")));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["work".to_string()],
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(fs::symlink_metadata(target.join(".omp/profiles"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(target.join(".omp/profiles/work/settings.json").exists());
        assert!(target.join(".omp/profiles/work/agent/mcp.json").exists());
        assert!(!target.join("omp-profiles/personal/settings.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_extra_omp_root_classifies_descendants_individually() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("agent-state/sessions")).unwrap();

        fs::write(
            src_home.join("agent-state/mcp.json"),
            r#"{"mcpServers":{"svc":{"command":"node"}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("agent-state/settings.json"),
            r#"{"theme":"light"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("agent-state/auth.json"),
            r#"{"oauth":"secret"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join("agent-state/sessions/s1.jsonl"),
            "{\"msg\":1}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(Path::new("agent-state"), src_home.join("custom-agent"))
            .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let env_overrides = BTreeMap::from([(
            "PI_CODING_AGENT_DIR".to_string(),
            src_home.join("custom-agent").display().to_string(),
        )]);
        let backup_path = dir.path().join("extra-root-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &env_overrides,
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new("custom-agent")));
        assert!(captured.contains(Path::new("agent-state/mcp.json")));
        assert!(captured.contains(Path::new("agent-state/settings.json")));
        assert!(!captured.contains(Path::new("agent-state/auth.json")));
        assert!(!captured.contains(Path::new("agent-state/sessions/s1.jsonl")));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(target.join("custom-agent/mcp.json").exists());
        assert!(target.join("custom-agent/settings.json").exists());
        assert!(!target.join("agent-state/auth.json").exists());
        assert!(!target.join("agent-state/sessions/s1.jsonl").exists());
    }

    #[test]
    fn selective_restore_filters_archived_active_profile_markers_and_preserves_target() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp/profiles/work")).unwrap();
        fs::create_dir_all(src_home.join(".omp/profiles/default")).unwrap();

        fs::write(src_home.join(".omp/active-profile"), "work\n").unwrap();
        fs::write(
            src_home.join(".omp/settings.json"),
            r#"{"activeProfile":"work","theme":"nord"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/config.yml"),
            "active_profile: work\neditor: nvim\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/profiles/work/settings.json"),
            r#"{"theme":"work"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/profiles/default/settings.json"),
            r#"{"theme":"default"}"#,
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let backup_path = dir.path().join("selective-active.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        // Target already has active-profile = "default"; restoring --profile default --force must preserve it.
        let target = dir.path().join("target");
        fs::create_dir_all(target.join(".omp")).unwrap();
        fs::write(target.join(".omp/active-profile"), "default\n").unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                force: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(target.join(".omp/active-profile")).unwrap(),
            "default\n"
        );
        assert!(target.join(".omp/profiles/default/settings.json").exists());
        assert!(!target.join(".omp/profiles/work").exists());
        let restored_json: Value =
            serde_json::from_str(&fs::read_to_string(target.join(".omp/settings.json")).unwrap())
                .unwrap();
        assert_eq!(restored_json["theme"], "nord");
        assert!(restored_json.get("activeProfile").is_none());
        let restored_yaml: serde_yaml::Value =
            serde_yaml::from_str(&fs::read_to_string(target.join(".omp/config.yml")).unwrap())
                .unwrap();
        assert_eq!(restored_yaml["editor"], "nvim");
        assert!(restored_yaml.get("active_profile").is_none());

        // Clean target must also not inherit "work" from the archive when restoring --profile default.
        let clean_target = dir.path().join("clean_target");
        fs::create_dir_all(&clean_target).unwrap();
        let clean_target = clean_target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &clean_target,
            &clean_target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(!clean_target.join(".omp/active-profile").exists());
        assert!(clean_target
            .join(".omp/profiles/default/settings.json")
            .exists());
    }

    #[cfg(unix)]
    #[test]
    fn alias_home_symlink_prefix_is_stripped_and_rebased_on_capture_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let real_home = dir.path().join("real_home");
        fs::create_dir_all(real_home.join(".omp")).unwrap();
        fs::create_dir_all(real_home.join("agent-state")).unwrap();
        fs::write(
            real_home.join("agent-state/mcp.json"),
            r#"{"mcpServers":{"svc":{"command":"node"}}}"#,
        )
        .unwrap();
        let canon_home = real_home.canonicalize().unwrap();
        let alias_home = dir.path().join("alias_home");
        std::os::unix::fs::symlink(&canon_home, &alias_home).unwrap();

        // Point .omp/agent through the uncanonicalized alias_home path (mirrors macOS /var -> /private/var).
        std::os::unix::fs::symlink(
            alias_home.join("agent-state"),
            canon_home.join(".omp/agent"),
        )
        .unwrap();

        let backup_path = dir.path().join("alias-home.age");
        let built = build_capture_for_home(
            &canon_home,
            &canon_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new(".omp/agent")));
        assert!(captured.contains(Path::new("agent-state/mcp.json")));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_link(target.join(".omp/agent")).unwrap(),
            target.join("agent-state")
        );
        assert!(target.join(".omp/agent/mcp.json").exists());
    }

    #[test]
    fn unmanaged_local_plugin_credentials_are_excluded_from_plugins_and_essentials() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp/plugins/node_modules/local-tool/certs")).unwrap();
        fs::write(
            src_home.join(".omp/plugins/omp-plugins.lock.json"),
            r#"{"plugins":{"local-tool":{}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/index.js"),
            "export default 1;\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/.env"),
            "API_KEY=super-secret\n",
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/auth.json"),
            r#"{"token":"secret"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/plugins/node_modules/local-tool/certs/dev.key"),
            "PRIVATE KEY\n",
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let ess_path = dir.path().join("ess.age");
        let built_ess = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(ess_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built_ess
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new(".omp/plugins/node_modules/local-tool/index.js")));
        assert!(!captured.contains(Path::new(".omp/plugins/node_modules/local-tool/.env")));
        assert!(!captured.contains(Path::new(".omp/plugins/node_modules/local-tool/auth.json")));
        assert!(!captured.contains(Path::new(
            ".omp/plugins/node_modules/local-tool/certs/dev.key"
        )));

        let plugins_only_path = dir.path().join("plugins-only.age");
        let built_plugins = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(plugins_only_path),
                only_categories: Some(vec![BackupCategory::Plugins]),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let plugin_entries: BTreeSet<&Path> = built_plugins
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(plugin_entries.contains(Path::new(".omp/plugins/node_modules/local-tool/index.js")));
        assert!(!plugin_entries.contains(Path::new(".omp/plugins/node_modules/local-tool/.env")));
        assert!(
            !plugin_entries.contains(Path::new(".omp/plugins/node_modules/local-tool/auth.json"))
        );
        assert!(!plugin_entries.contains(Path::new(
            ".omp/plugins/node_modules/local-tool/certs/dev.key"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn absolute_symlink_target_with_parent_dir_across_symlink_preserves_posix_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("skills")).unwrap();
        fs::create_dir_all(src_home.join("projects/nested")).unwrap();
        fs::create_dir_all(src_home.join("projects/skills")).unwrap();
        fs::write(src_home.join("skills/wrong.md"), "# wrong\n").unwrap();
        fs::write(src_home.join("projects/skills/right.md"), "# right\n").unwrap();
        let src_home = src_home.canonicalize().unwrap();

        std::os::unix::fs::symlink(src_home.join("projects/nested"), src_home.join("alias"))
            .unwrap();
        std::os::unix::fs::symlink(
            src_home.join("alias/../skills"),
            src_home.join(".omp/skills"),
        )
        .unwrap();

        let backup_path = dir.path().join("posix-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new("projects/skills/right.md")));
        assert!(!captured.contains(Path::new("skills/wrong.md")));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_link(target.join(".omp/skills")).unwrap(),
            target.join("projects/skills")
        );
        assert!(target.join(".omp/skills/right.md").exists());
        assert!(!target.join(".omp/skills/wrong.md").exists());

        // Broken intra-home `..` traversal must be rejected rather than lexically rewritten.
        let bad_home = dir.path().join("bad_home");
        fs::create_dir_all(bad_home.join(".omp")).unwrap();
        let bad_home = bad_home.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            bad_home.join("missing/../skills"),
            bad_home.join(".omp/skills"),
        )
        .unwrap();
        let built_bad = build_capture_for_home(
            &bad_home,
            &bad_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(dir.path().join("bad.age")),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let err = capture_v2_to(&dir.path().join("bad.age"), &built_bad, passphrase()).unwrap_err();
        assert!(
            err.to_string().contains("missing path component"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_symlink_target_with_parent_dir_across_symlink_preserves_posix_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp")).unwrap();
        fs::create_dir_all(src_home.join("skills")).unwrap();
        fs::create_dir_all(src_home.join("projects/nested")).unwrap();
        fs::create_dir_all(src_home.join("projects/skills")).unwrap();
        fs::write(src_home.join("skills/wrong.md"), "# wrong\n").unwrap();
        fs::write(src_home.join("projects/skills/right.md"), "# right\n").unwrap();
        let src_home = src_home.canonicalize().unwrap();

        std::os::unix::fs::symlink(Path::new("projects/nested"), src_home.join("alias")).unwrap();
        std::os::unix::fs::symlink(
            Path::new("../alias/../skills"),
            src_home.join(".omp/skills"),
        )
        .unwrap();

        let backup_path = dir.path().join("rel-posix-link.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(backup_path.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let captured: BTreeSet<&Path> = built
            .manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        assert!(captured.contains(Path::new("projects/skills/right.md")));
        assert!(!captured.contains(Path::new("skills/wrong.md")));
        assert!(!captured.contains(Path::new("alias")));
        capture_v2_to(&backup_path, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target = target.canonicalize().unwrap();
        restore_any_from(
            &backup_path,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_link(target.join(".omp/skills")).unwrap(),
            Path::new("../projects/skills")
        );
        assert!(!target.join("alias").exists());
        assert!(target.join(".omp/skills/right.md").exists());
        assert!(!target.join(".omp/skills/wrong.md").exists());

        // Broken relative `..` traversal must also be rejected rather than lexically rewritten.
        let bad_home = dir.path().join("bad_home");
        fs::create_dir_all(bad_home.join(".omp")).unwrap();
        let bad_home = bad_home.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            Path::new("../missing/../skills"),
            bad_home.join(".omp/skills"),
        )
        .unwrap();
        let built_bad = build_capture_for_home(
            &bad_home,
            &bad_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(dir.path().join("bad-rel.age")),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        let err =
            capture_v2_to(&dir.path().join("bad-rel.age"), &built_bad, passphrase()).unwrap_err();
        assert!(
            err.to_string().contains("missing path component"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_with_symlinked_active_profile_selector_never_escapes_staging() {
        let dir = tempfile::tempdir().unwrap();

        // Part A: selector symlink target IS captured (`selectors/current`) -> clean restore preserves symlink.
        let src_a = dir.path().join("src_a");
        fs::create_dir_all(src_a.join(".omp/profiles/work")).unwrap();
        fs::create_dir_all(src_a.join("selectors")).unwrap();
        fs::write(src_a.join("selectors/current"), "work\n").unwrap();
        fs::write(
            src_a.join(".omp/profiles/work/settings.json"),
            r#"{"theme":"work"}"#,
        )
        .unwrap();
        let src_a = src_a.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            src_a.join("selectors/current"),
            src_a.join(".omp/active-profile"),
        )
        .unwrap();

        let archive_a = dir.path().join("selector-captured.age");
        let built_a = build_capture_for_home(
            &src_a,
            &src_a.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(archive_a.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&archive_a, &built_a, passphrase()).unwrap();

        let target_a = dir.path().join("target_a");
        fs::create_dir_all(&target_a).unwrap();
        let target_a = target_a.canonicalize().unwrap();
        restore_any_from(
            &archive_a,
            &target_a,
            &target_a.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_link(target_a.join(".omp/active-profile")).unwrap(),
            target_a.join("selectors/current")
        );
        assert_eq!(
            fs::read_to_string(target_a.join(".omp/active-profile")).unwrap(),
            "work\n"
        );

        // Part B: selector symlink target (`selectors/current.jsonl`) is excluded (Conversations),
        // so `.omp/active-profile` symlink in staging points at unrestored `target/selectors/current.jsonl`.
        // Restore must neither fail on clean target nor overwrite a live target file before transaction!
        let src_b = dir.path().join("src_b");
        fs::create_dir_all(src_b.join(".omp/profiles/work")).unwrap();
        fs::create_dir_all(src_b.join("selectors")).unwrap();
        fs::write(src_b.join("selectors/current.jsonl"), "work\n").unwrap();
        fs::write(
            src_b.join(".omp/profiles/work/settings.json"),
            r#"{"theme":"work"}"#,
        )
        .unwrap();
        let src_b = src_b.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            src_b.join("selectors/current.jsonl"),
            src_b.join(".omp/active-profile"),
        )
        .unwrap();

        let archive_b = dir.path().join("selector-excluded.age");
        let mut built_b = build_capture_for_home(
            &src_b,
            &src_b.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(archive_b.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        // Simulate an archive that recorded `active_profile = Some("work")` and `.omp/active-profile`
        // symlink without carrying its target file (`selectors/current.jsonl`).
        built_b
            .files
            .retain(|f| f.relative != Path::new("selectors/current.jsonl"));
        built_b
            .manifest
            .entries
            .retain(|e| e.relative != Path::new("selectors/current.jsonl"));
        built_b.manifest.layout_link_targets.clear();
        capture_v2_to(&archive_b, &built_b, passphrase()).unwrap();

        let clean_b = dir.path().join("clean_b");
        fs::create_dir_all(&clean_b).unwrap();
        let clean_b = clean_b.canonicalize().unwrap();
        restore_any_from(
            &archive_b,
            &clean_b,
            &clean_b.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert!(!fs::symlink_metadata(clean_b.join(".omp/active-profile"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read_to_string(clean_b.join(".omp/active-profile")).unwrap(),
            "work\n"
        );

        let existing_b = dir.path().join("existing_b");
        fs::create_dir_all(existing_b.join("selectors")).unwrap();
        fs::write(
            existing_b.join("selectors/current.jsonl"),
            "LIVE_DO_NOT_TOUCH\n",
        )
        .unwrap();
        let existing_b = existing_b.canonicalize().unwrap();
        restore_any_from(
            &archive_b,
            &existing_b,
            &existing_b.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                force: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(existing_b.join("selectors/current.jsonl")).unwrap(),
            "LIVE_DO_NOT_TOUCH\n"
        );
        assert_eq!(
            fs::read_to_string(existing_b.join(".omp/active-profile")).unwrap(),
            "work\n"
        );
    }

    #[test]
    fn selective_profile_restore_with_secrets_only_writes_selected_profile_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp/agent")).unwrap();
        fs::create_dir_all(src_home.join(".omp/profiles/work/agent")).unwrap();
        fs::write(
            src_home.join(".omp/agent/mcp.json"),
            r#"{"mcpServers":{"def_srv":{"command":"node","env":{"TOKEN":"def-literal-secret"}}}}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/profiles/work/agent/mcp.json"),
            r#"{"mcpServers":{"work_srv":{"command":"node","env":{"WORK_API_KEY":"work-literal-secret"}}}}"#,
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();

        let archive = dir.path().join("multi-profile-secrets.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(archive.clone()),
                with_secrets: true,
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        assert_eq!(built.manifest.mcp_secrets.len(), 2);
        capture_v2_to(&archive, &built, passphrase()).unwrap();

        let target = dir.path().join("target");
        let target_cfg = target.join(".config/synapse");
        fs::create_dir_all(&target_cfg).unwrap();
        let target = target.canonicalize().unwrap();
        let target_cfg = target.join(".config/synapse");

        let work_key = "SYNAPSE_MCP_WORK_WORK_SRV_ENV_WORK_API_KEY";
        let def_key = "SYNAPSE_MCP_DEFAULT_DEF_SRV_ENV_TOKEN";
        fs::write(
            target_cfg.join("secrets.env"),
            format!("export {work_key}='existing-work-secret'\n"),
        )
        .unwrap();

        let plan = plan_restore_for_home(
            &archive,
            &target,
            &target_cfg,
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                with_secrets: true,
                ..RestoreOptions::default()
            },
            passphrase(),
        )
        .unwrap();
        assert_eq!(plan.secret_names_available, vec![def_key.to_string()]);
        assert!(plan.will_restore_secrets);

        let outcome = restore_any_from(
            &archive,
            &target,
            &target_cfg,
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                with_secrets: true,
                force: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();
        assert_eq!(outcome.secrets_restored_count, 1);

        let env_text = fs::read_to_string(target_cfg.join("secrets.env")).unwrap();
        assert!(env_text.contains(&format!("{def_key}='def-literal-secret'")));
        assert!(env_text.contains(&format!("{work_key}='existing-work-secret'")));
        assert!(!env_text.contains("work-literal-secret"));
    }

    #[cfg(unix)]
    #[test]
    fn selective_restore_preserves_symlinked_active_profile_selector_and_target() {
        let dir = tempfile::tempdir().unwrap();
        let src_home = dir.path().join("src_home");
        fs::create_dir_all(src_home.join(".omp/profiles/work")).unwrap();
        fs::create_dir_all(src_home.join(".omp/profiles/default")).unwrap();
        fs::create_dir_all(src_home.join("selectors")).unwrap();
        fs::write(src_home.join("selectors/current"), "work\n").unwrap();
        fs::write(
            src_home.join(".omp/profiles/work/settings.json"),
            r#"{"theme":"work"}"#,
        )
        .unwrap();
        fs::write(
            src_home.join(".omp/profiles/default/settings.json"),
            r#"{"theme":"default"}"#,
        )
        .unwrap();
        let src_home = src_home.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            src_home.join("selectors/current"),
            src_home.join(".omp/active-profile"),
        )
        .unwrap();

        let archive = dir.path().join("selector-selective.age");
        let built = build_capture_for_home(
            &src_home,
            &src_home.join(".config/synapse"),
            &BTreeMap::new(),
            &CaptureOptions {
                output: Some(archive.clone()),
                ..CaptureOptions::default()
            },
        )
        .unwrap();
        capture_v2_to(&archive, &built, passphrase()).unwrap();

        // Target uses the same selector-link layout pointing to "default".
        let target = dir.path().join("target");
        fs::create_dir_all(target.join(".omp")).unwrap();
        fs::create_dir_all(target.join("selectors")).unwrap();
        fs::write(target.join("selectors/current"), "default\n").unwrap();
        let target = target.canonicalize().unwrap();
        std::os::unix::fs::symlink(
            target.join("selectors/current"),
            target.join(".omp/active-profile"),
        )
        .unwrap();

        restore_any_from(
            &archive,
            &target,
            &target.join(".config/synapse"),
            passphrase(),
            &RestoreOptions {
                profiles: vec!["default".to_string()],
                force: true,
                trust: true,
                confirm_stopped: true,
                ..RestoreOptions::default()
            },
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target.join("selectors/current")).unwrap(),
            "default\n"
        );
        assert_eq!(
            fs::read_to_string(target.join(".omp/active-profile")).unwrap(),
            "default\n"
        );
        assert!(target.join(".omp/profiles/default/settings.json").exists());
        assert!(!target.join(".omp/profiles/work").exists());
    }
}
