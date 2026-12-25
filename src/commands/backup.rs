//! Encrypted, streaming backups of the local OMP environment.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::env;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::{secrets, state};

use super::stack;

const MAGIC: &[u8] = b"synapse-omp-backup-v1\n";
const MAX_MANIFEST: usize = 1024 * 1024;
const DEFAULT_SCRYPT_WORK_FACTOR: u8 = 18;
const MAX_SCRYPT_WORK_FACTOR: u8 = 22;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    home: PathBuf,
    omp: PathBuf,
    config: PathBuf,
    roots: Vec<PathBuf>,
    environment: BTreeMap<String, String>,
}

struct SourceRecord {
    relative: PathBuf,
    metadata: fs::Metadata,
}

pub fn capture(
    output: &Path,
    include: &[PathBuf],
    confirm_stopped: bool,
    passphrase_stdin: bool,
) -> io::Result<()> {
    require_stopped(confirm_stopped)?;
    let home = home()?;
    let layout = layout_environment()?;
    let (omp, extra_roots, agent) = omp_locations(&home, &layout)?;
    reject_dotenv_layout_overrides(&home, &omp, agent.as_deref())?;
    let config = state::config_dir();
    let config_parent = config
        .parent()
        .ok_or_else(|| invalid("invalid configuration directory"))?;
    let skillshare_config = env::var_os("SYNAPSE_SKILLSHARE_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| config_parent.join("skillshare/config.yaml"));
    let skillshare_dir = skillshare_config
        .parent()
        .ok_or_else(|| invalid("invalid Skillshare configuration path"))?;

    let mut roots = Vec::new();
    for path in include {
        let path = if path.is_absolute() {
            path.clone()
        } else {
            home.join(path)
        };
        add_source(&home, &path, true, &mut roots)?;
    }
    add_source(&home, &omp, true, &mut roots)?;
    for path in &extra_roots {
        add_source(&home, path, true, &mut roots)?;
    }
    add_source(&home, skillshare_dir, false, &mut roots)?;
    for path in skillshare_sources(&skillshare_config, &home)? {
        add_source(&home, &path, true, &mut roots)?;
    }
    if let Some((repo, _)) = stack::skillshare_config_location()? {
        add_source(&home, &repo, false, &mut roots)?;
    }
    for path in [
        config.clone(),
        home.join(".config/synapse"),
        home.join(".env"),
        config_parent.join("gh"),
        config_parent.join("git"),
        home.join(".ssh"),
        home.join(".gitconfig"),
        home.join(".zshenv"),
        home.join(".zprofile"),
        home.join(".zshrc"),
        home.join(".bash_profile"),
        home.join(".bashrc"),
        home.join(".profile"),
        home.join(".config/fish"),
    ] {
        add_source(&home, &path, false, &mut roots)?;
    }
    if cfg!(target_os = "macos") {
        add_source(&home, &home.join("Library/Keychains"), false, &mut roots)?;
    }
    roots.sort();

    let mut environment = capture_omp_environment(&omp, &extra_roots, agent.as_deref())?;
    environment.extend(layout);
    let manifest = Manifest {
        version: 1,
        home: home.clone(),
        omp: relative_to_home(&home, &omp)?,
        config: relative_to_home(&home, &config)?,
        roots,
        environment,
    };
    validate_manifest(&manifest)?;
    let passphrase = secrets::prompt_new_passphrase(passphrase_stdin)?;
    capture_to(output, &manifest, passphrase)?;
    println!("Encrypted OMP backup saved to {}", output.display());
    println!("Keep the passphrase separately and run `synapse backup verify` before resetting.");
    Ok(())
}

pub fn verify(input: &Path, passphrase_stdin: bool, allow_high_memory: bool) -> io::Result<()> {
    let passphrase = secrets::prompt_passphrase(passphrase_stdin)?;
    let manifest = verify_file(File::open(input)?, passphrase, allow_high_memory)?;
    println!("Backup verified: {}", input.display());
    println!("Original home: {}", manifest.home.display());
    println!("Captured paths: {}", manifest.roots.len());
    Ok(())
}

pub fn restore(
    input: &Path,
    trust: bool,
    force: bool,
    confirm_stopped: bool,
    restore_keychain: bool,
    passphrase_stdin: bool,
    allow_high_memory: bool,
) -> io::Result<()> {
    require_stopped(confirm_stopped)?;
    if !trust {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backup contains executable configuration; review its source and pass --trust",
        ));
    }
    let passphrase = secrets::prompt_passphrase(passphrase_stdin)?;
    let home = home()?;
    let (saved, skipped_keychain) = restore_from(
        input,
        &home,
        passphrase,
        force,
        restore_keychain,
        allow_high_memory,
    )?;
    for path in saved {
        println!("Previous files retained at {}", path.display());
    }
    if skipped_keychain {
        println!("Keychains were left unchanged; the encrypted backup still contains them.");
    }
    println!("OMP backup restored. Run `synapse setup-shell`, then start a new shell.");
    println!("Hardware-bound credentials and external services may require signing in again.");
    Ok(())
}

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
    if !valid_relative(config_name) {
        return Err(invalid("PI_CONFIG_DIR must be a relative path below HOME"));
    }
    let config_root = home.join(config_name);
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

// Resolve the existing ancestor, but retain the final component if it is a symlink.
fn relative_to_home(home: &Path, path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid(format!(
            "path must be absolute and contain no '..': {}",
            path.display()
        )));
    }
    let mut ancestor = path;
    let mut suffix = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(real) => {
                let mut resolved = real;
                for part in suffix.iter().rev() {
                    resolved.push(part);
                }
                let relative = resolved
                    .strip_prefix(home)
                    .map_err(|_| invalid(format!("path is outside HOME: {}", path.display())))?;
                if !valid_relative(relative) {
                    return Err(invalid("backup paths must be below HOME"));
                }
                return Ok(relative.to_path_buf());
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

fn add_source(
    home: &Path,
    path: &Path,
    required: bool,
    roots: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let relative = match path.strip_prefix(home) {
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
    if !valid_relative(&relative) {
        return Err(invalid(
            "backup source must be below HOME and contain no '..'",
        ));
    }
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
            if fs::symlink_metadata(&ancestor)?.file_type().is_symlink() {
                let link = ancestor.strip_prefix(home).map_err(invalid)?;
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
    insert_root(roots, relative.to_path_buf());
    if metadata.file_type().is_symlink() {
        let target = path.canonicalize()?;
        if !target.starts_with(home) {
            return Err(invalid(format!(
                "backup source links outside HOME: {}",
                path.display()
            )));
        }
        add_source(home, &target, true, roots)?;
    }
    Ok(())
}

fn validate_manifest(manifest: &Manifest) -> io::Result<()> {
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
    if manifest
        .environment
        .keys()
        .any(|name| !secrets::valid_env_name(name))
    {
        return Err(invalid("invalid environment variable in backup"));
    }
    Ok(())
}

fn capture_to(output: &Path, manifest: &Manifest, passphrase: SecretString) -> io::Result<()> {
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
    if encoded.len() > MAX_MANIFEST {
        return Err(invalid("backup manifest exceeds 1 MiB"));
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".synapse-backup-")
        .tempfile_in(&parent)?;
    let header = temporary.reopen()?;
    let encryptor = age::Encryptor::with_user_passphrase(passphrase);
    {
        let mut encrypted = encryptor
            .wrap_output(temporary.as_file_mut())
            .map_err(invalid)?;
        ensure_recoverable_work_factor(BufReader::new(header), MAX_SCRYPT_WORK_FACTOR)?;
        encrypted.write_all(MAGIC)?;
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

fn omp_runtime_roots(manifest: &Manifest) -> Vec<PathBuf> {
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
    let mut identity = age::scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(limit);
    decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|error| match error {
            age::DecryptError::ExcessiveWork { .. } => invalid(format!(
                "backup requires too much decryption work for this machine: {error}"
            )),
            _ => invalid("wrong backup passphrase or corrupt backup"),
        })
}

fn read_manifest(reader: &mut impl Read) -> io::Result<Manifest> {
    let mut magic = vec![0; MAGIC.len()];
    reader.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(invalid("not a supported Synapse backup"));
    }
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MANIFEST {
        return Err(invalid("backup manifest exceeds 1 MiB"));
    }
    let mut encoded = vec![0; len];
    reader.read_exact(&mut encoded)?;
    let manifest: Manifest = serde_json::from_slice(&encoded).map_err(invalid)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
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

fn verify_file(
    input: impl Read + Seek,
    passphrase: SecretString,
    allow_high_memory: bool,
) -> io::Result<Manifest> {
    let mut reader = open_backup(input, passphrase, allow_high_memory)?;
    let manifest = read_manifest(&mut reader)?;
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
        if !seen.insert(path.clone()) {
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
            if parents.contains(&path) {
                return Err(invalid(
                    "backup archive replaces a directory with a symlink",
                ));
            }
            symlinks.insert(path.clone());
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
    Ok(manifest)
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

fn restore_from(
    input: &Path,
    home: &Path,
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
    manifest: Manifest,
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
            "backup belongs to {}; restore to the same HOME to preserve absolute paths",
            manifest.home.display()
        )));
    }
    let mut roots = manifest.roots.clone();
    if skipped_keychain {
        roots.retain(|root| !root.starts_with(keychain));
    }
    if !manifest.environment.is_empty() {
        insert_root(&mut roots, manifest.config.clone());
        insert_root(&mut roots, PathBuf::from(".config/synapse"));
    }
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
    if !manifest.environment.is_empty() {
        no_symlink_components(stage.path(), &manifest.config.join("secrets.env"))?;
        secrets::write_local_environment_at(
            &stage.path().join(&manifest.config),
            &manifest.environment,
        )?;
        let default_config = Path::new(".config/synapse");
        if manifest.config != default_config {
            no_symlink_components(stage.path(), &default_config.join("secrets.env"))?;
            secrets::write_local_environment_at(
                &stage.path().join(default_config),
                &manifest.environment,
            )?;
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
    let from = CString::new(from.as_os_str().as_bytes()).map_err(invalid)?;
    let to = CString::new(to.as_os_str().as_bytes()).map_err(invalid)?;
    // SAFETY: both paths are NUL-terminated and remain alive for the call.
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = -1;
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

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
        struct Guard(Option<std::ffi::OsString>);
        impl Drop for Guard {
            fn drop(&mut self) {
                match &self.0 {
                    Some(value) => env::set_var("SYNAPSE_EXTRA_MCP_TOKEN", value),
                    None => env::remove_var("SYNAPSE_EXTRA_MCP_TOKEN"),
                }
            }
        }
        let _lock = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let _guard = Guard(env::var_os("SYNAPSE_EXTRA_MCP_TOKEN"));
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
        let mut encrypted = age::Encryptor::with_user_passphrase(passphrase())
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
}
