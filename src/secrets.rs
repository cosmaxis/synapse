//! Passphrase-encrypted portable secret snapshots.
//!
//! The ciphertext is safe to track in Git. Decrypted values are written only to
//! a mode-0600 local environment file that Synapse-managed shells source.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use age::secrecy::{ExposeSecret, SecretString};

pub const STACK_SECRETS_FILE: &str = "secrets.age";
/// Default scrypt work factor (`N = 2^18`, ~256 MiB RAM).
pub const DEFAULT_SCRYPT_WORK_FACTOR: u8 = 18;
/// Maximum scrypt work factor permitted when `--allow-high-memory` is enabled (`N = 2^22`, ~4 GiB RAM).
pub const MAX_SCRYPT_WORK_FACTOR: u8 = 22;
/// Maximum allowed `secrets.age` file size before decryption (4 MiB).
pub const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
const SECRET_FORMAT_VERSION: u8 = 1;
const LOCAL_SECRETS_FILE: &str = "secrets.env";
const LOCAL_FISH_SECRETS_FILE: &str = "secrets.fish";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct SecretSnapshot {
    version: u8,
    values: BTreeMap<String, String>,
}

/// Build an scrypt recipient pinned to [`DEFAULT_SCRYPT_WORK_FACTOR`] so captures
/// never exceed the work factor that default verification/restore accepts.
pub fn new_scrypt_recipient(passphrase: SecretString) -> age::scrypt::Recipient {
    let mut recipient = age::scrypt::Recipient::new(passphrase);
    // Pin to DEFAULT_SCRYPT_WORK_FACTOR in real binaries so fast machines never
    // emit an archive rejected by default verification; use a lower bounded work
    // factor in unoptimized unit tests so `cargo test` stays fast.
    #[cfg(not(test))]
    let work_factor = DEFAULT_SCRYPT_WORK_FACTOR;
    #[cfg(test)]
    let work_factor = 12.min(DEFAULT_SCRYPT_WORK_FACTOR);
    recipient.set_work_factor(work_factor);
    recipient
}

/// Build an age [`age::Encryptor`] whose scrypt recipient is pinned to
/// [`DEFAULT_SCRYPT_WORK_FACTOR`].
#[allow(dead_code)]
pub fn scrypt_encryptor(passphrase: SecretString) -> age::Encryptor {
    let recipient = new_scrypt_recipient(passphrase);
    age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .expect("single scrypt recipient is always valid")
}

/// Build an scrypt identity bounded to [`DEFAULT_SCRYPT_WORK_FACTOR`] (or
/// [`MAX_SCRYPT_WORK_FACTOR`] when `allow_high_memory` is true).
pub fn scrypt_identity(passphrase: SecretString, allow_high_memory: bool) -> age::scrypt::Identity {
    let mut identity = age::scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(if allow_high_memory {
        MAX_SCRYPT_WORK_FACTOR
    } else {
        DEFAULT_SCRYPT_WORK_FACTOR
    });
    identity
}

pub fn prompt_new_passphrase(from_stdin: bool) -> io::Result<SecretString> {
    if from_stdin {
        return passphrase_stdin();
    }
    let passphrase =
        SecretString::from(rpassword::prompt_password("Secret snapshot passphrase: ")?);
    if passphrase.expose_secret().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret snapshot passphrase cannot be empty",
        ));
    }

    let confirmation = SecretString::from(rpassword::prompt_password("Confirm passphrase: ")?);
    if passphrase.expose_secret() != confirmation.expose_secret() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret snapshot passphrases do not match",
        ));
    }

    Ok(passphrase)
}

pub fn prompt_passphrase(from_stdin: bool) -> io::Result<SecretString> {
    if from_stdin {
        return passphrase_stdin();
    }
    let passphrase =
        SecretString::from(rpassword::prompt_password("Secret snapshot passphrase: ")?);
    if passphrase.expose_secret().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret snapshot passphrase cannot be empty",
        ));
    }
    Ok(passphrase)
}

fn passphrase_stdin() -> io::Result<SecretString> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--passphrase-stdin requires a pipe or file, not a terminal",
        ));
    }
    passphrase_from_reader(stdin.lock())
}

fn passphrase_from_reader(reader: impl Read) -> io::Result<SecretString> {
    const MAX_PASSPHRASE_BYTES: u64 = 1024 * 1024;
    let mut passphrase = String::new();
    reader
        .take(MAX_PASSPHRASE_BYTES + 1)
        .read_to_string(&mut passphrase)?;
    if passphrase.len() as u64 > MAX_PASSPHRASE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase exceeds 1 MiB",
        ));
    }
    if passphrase.ends_with('\n') {
        passphrase.pop();
        if passphrase.ends_with('\r') {
            passphrase.pop();
        }
    }
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret snapshot passphrase cannot be empty",
        ));
    }
    Ok(SecretString::from(passphrase))
}

pub fn write_snapshot(
    path: &Path,
    values: &BTreeMap<String, String>,
    passphrase: &SecretString,
) -> io::Result<()> {
    validate_values(values)?;
    let snapshot = SecretSnapshot {
        version: SECRET_FORMAT_VERSION,
        values: values.clone(),
    };
    let plaintext = serde_json::to_vec(&snapshot)
        .map_err(|error| io::Error::other(format!("cannot encode secret snapshot: {error}")))?;
    let recipient = new_scrypt_recipient(passphrase.clone());
    let ciphertext = age::encrypt(&recipient, &plaintext)
        .map_err(|error| io::Error::other(format!("cannot encrypt secret snapshot: {error}")))?;
    write_private(path, &ciphertext)
}

pub fn read_snapshot(
    path: &Path,
    passphrase: SecretString,
) -> io::Result<BTreeMap<String, String>> {
    read_snapshot_with_options(path, passphrase, false)
}

pub fn read_snapshot_with_options(
    path: &Path,
    passphrase: SecretString,
    allow_high_memory: bool,
) -> io::Result<BTreeMap<String, String>> {
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "secret snapshot exceeds maximum size of {} bytes",
                MAX_SNAPSHOT_BYTES
            ),
        ));
    }
    let mut ciphertext = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut ciphertext)?;
    if ciphertext.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "secret snapshot exceeds maximum size of {} bytes",
                MAX_SNAPSHOT_BYTES
            ),
        ));
    }

    let identity = scrypt_identity(passphrase, allow_high_memory);
    let plaintext = age::decrypt(&identity, &ciphertext).map_err(|error| match error {
        age::DecryptError::ExcessiveWork { .. } => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("secret snapshot requires too much decryption work for this machine: {error}"),
        ),
        _ => io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong secret snapshot passphrase or corrupted snapshot",
        ),
    })?;
    let snapshot: SecretSnapshot = serde_json::from_slice(&plaintext).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "secret snapshot has an unsupported format",
        )
    })?;
    if snapshot.version != SECRET_FORMAT_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported secret snapshot version {}", snapshot.version),
        ));
    }
    validate_values(&snapshot.values)?;
    Ok(snapshot.values)
}

#[allow(dead_code)]
pub fn local_fish_environment_path() -> Result<PathBuf, String> {
    let dir = crate::state::config_dir();
    if dir.is_relative() {
        return Err(
            "cannot resolve an absolute Synapse config directory for secrets.fish".to_string(),
        );
    }
    Ok(local_fish_environment_path_for(&dir))
}

pub fn local_fish_environment_path_for(config_dir: &Path) -> PathBuf {
    config_dir.join(LOCAL_FISH_SECRETS_FILE)
}

pub fn write_local_environment(values: &BTreeMap<String, String>) -> io::Result<PathBuf> {
    write_local_environment_at(&crate::state::config_dir(), values)
}

pub(crate) fn render_merged_local_environment(
    dir: &Path,
    values: &BTreeMap<String, String>,
) -> io::Result<(String, String)> {
    validate_values(values)?;
    // A relative fallback (.config under the CWD) would scatter decrypted
    // secrets wherever the command happens to run — refuse it outright.
    if dir.is_relative() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot resolve an absolute Synapse config directory for secrets.env",
        ));
    }
    let path = dir.join(LOCAL_SECRETS_FILE);
    // Merge with the existing file: MCP servers retained from an earlier
    // stack restore still need their variables, and a wholesale replace
    // would silently strip their credentials. New values win on conflict;
    // stale namespaced variables linger harmlessly.
    let mut merged = match fs::read_to_string(&path) {
        Ok(content) => parse_local_environment(&content)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
        // Any other read failure must not fall through to a wholesale
        // rewrite — that would silently destroy the retained credentials
        // this merge exists to protect.
        Err(error) => return Err(error),
    };
    merged.extend(
        values
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );

    let mut content = String::from("# Generated by Synapse. Contains secrets; mode 0600.\n");
    for (name, value) in &merged {
        content.push_str("export ");
        content.push_str(name);
        content.push('=');
        content.push_str(&shell_quote(value));
        content.push('\n');
    }

    let mut fish_content = String::from("# Generated by Synapse. Contains secrets; mode 0600.\n");
    for (name, value) in &merged {
        fish_content.push_str("set -gx ");
        fish_content.push_str(name);
        fish_content.push(' ');
        fish_content.push_str(&fish_quote(value));
        fish_content.push('\n');
    }
    Ok((content, fish_content))
}

pub(crate) fn write_local_environment_at(
    dir: &Path,
    values: &BTreeMap<String, String>,
) -> io::Result<PathBuf> {
    let (content, fish_content) = render_merged_local_environment(dir, values)?;
    let path = dir.join(LOCAL_SECRETS_FILE);
    write_private(&path, content.as_bytes())?;
    write_private(
        &local_fish_environment_path_for(dir),
        fish_content.as_bytes(),
    )?;
    Ok(path)
}

pub(crate) fn ensure_fish_environment_migrated_at(dir: &Path) -> io::Result<Option<PathBuf>> {
    let env_path = dir.join(LOCAL_SECRETS_FILE);
    let fish_path = local_fish_environment_path_for(dir);
    if !env_path.exists() || fish_path.exists() {
        return Ok(None);
    }
    let (_, fish_content) = render_merged_local_environment(dir, &BTreeMap::new())?;
    write_private(&fish_path, fish_content.as_bytes())?;
    Ok(Some(fish_path))
}

/// Parse the `export NAME='value'` records this module writes. Values may
/// span physical lines (shell_quote permits newlines), so this scans the
/// whole buffer rather than line-by-line. The file is machine-managed:
/// anything that is not a generated record — truncated quote, trailing
/// garbage, unquoted value — is an error, never a silent drop.
fn parse_local_environment(content: &str) -> io::Result<BTreeMap<String, String>> {
    fn invalid(reason: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed secrets.env: {reason}"),
        )
    }

    let mut values = BTreeMap::new();
    let mut rest = content;
    loop {
        rest = rest.trim_start_matches(char::is_whitespace);
        if rest.is_empty() {
            return Ok(values);
        }
        if let Some(comment) = rest.strip_prefix('#') {
            match comment.find('\n') {
                Some(index) => rest = &comment[index + 1..],
                None => return Ok(values),
            }
            continue;
        }
        let record = rest
            .strip_prefix("export ")
            .ok_or_else(|| invalid("expected an export record"))?;
        let equals = record.find('=').ok_or_else(|| invalid("missing '='"))?;
        let name = record[..equals].trim_end();
        if !valid_env_name(name) {
            return Err(invalid("invalid environment name"));
        }
        let quoted = record[equals + 1..]
            .strip_prefix('\'')
            .ok_or_else(|| invalid("value is not single-quoted"))?;
        // shell_quote emits ' as '\'' — a quote followed by \'' is part
        // of an escaped quote; any other quote closes the value.
        let mut value = String::new();
        let mut cursor = quoted;
        loop {
            let quote = cursor
                .find('\'')
                .ok_or_else(|| invalid("unterminated quote"))?;
            value.push_str(&cursor[..quote]);
            let after = &cursor[quote + 1..];
            match after.strip_prefix("\\''") {
                Some(remaining) => {
                    value.push('\'');
                    cursor = remaining;
                }
                None => {
                    cursor = after;
                    break;
                }
            }
        }
        // A record ends at end-of-line; anything else means the file was
        // edited or truncated after generation.
        let after = cursor.strip_prefix('\r').unwrap_or(cursor);
        if !after.is_empty() && !after.starts_with('\n') {
            return Err(invalid("trailing data after record"));
        }
        values.insert(name.to_string(), value);
        rest = after;
    }
}

pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('A'..='Z' | 'a'..='z' | '_'))
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn validate_values(values: &BTreeMap<String, String>) -> io::Result<()> {
    for (name, value) in values {
        if !valid_env_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("secret snapshot contains invalid environment name {name:?}"),
            ));
        }
        if value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("secret snapshot value {name:?} contains a NUL byte"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Quote a value for Fish shell single-quoted strings.
///
/// Inside Fish single quotes, only `\` and `'` are special (`\\` yields `\`,
/// `\'` yields `'`); `$`, `"`, whitespace, tabs, and newlines are all literal.
pub(crate) fn fish_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '\'' => quoted.push_str("\\'"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('\'');
    quoted
}

fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no parent directory", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    let temporary = parent.join(format!(
        ".{}.synapse-{}-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("secret"),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        fs::remove_file(&temporary).ok();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// Parse Fish `set -gx NAME '...'` records generated by this module,
    /// implementing Fish's exact single-quoted string unescaping (`\\` and `\'`).
    fn parse_fish_environment(content: &str) -> BTreeMap<String, String> {
        let mut values = BTreeMap::new();
        let mut rest = content;
        loop {
            rest = rest.trim_start_matches(char::is_whitespace);
            if rest.is_empty() {
                break;
            }
            if let Some(comment) = rest.strip_prefix('#') {
                match comment.find('\n') {
                    Some(idx) => rest = &comment[idx + 1..],
                    None => break,
                }
                continue;
            }
            let record = rest
                .strip_prefix("set -gx ")
                .expect("expected `set -gx ` record");
            let space = record
                .find(' ')
                .expect("expected space after variable name");
            let name = &record[..space];
            assert!(valid_env_name(name), "invalid env name {name:?}");
            let after_name = &record[space + 1..];
            let mut chars = after_name.chars();
            assert_eq!(chars.next(), Some('\''), "expected opening single quote");
            let mut decoded = String::new();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => match chars.next() {
                        Some('\\') => decoded.push('\\'),
                        Some('\'') => decoded.push('\''),
                        Some(other) => {
                            decoded.push('\\');
                            decoded.push(other);
                        }
                        None => panic!("unterminated escape in fish single quote"),
                    },
                    '\'' => {
                        closed = true;
                        break;
                    }
                    other => decoded.push(other),
                }
            }
            assert!(closed, "unterminated fish single quote for {name}");
            let remaining = chars.as_str();
            assert!(
                remaining.is_empty() || remaining.starts_with('\n'),
                "unexpected trailing data in fish record for {name}: {remaining:?}"
            );
            values.insert(name.to_string(), decoded);
            rest = remaining;
        }
        values
    }

    fn extract_age_scrypt_work_factor(ciphertext: &[u8]) -> u8 {
        let header = String::from_utf8_lossy(ciphertext);
        for line in header.lines() {
            if let Some(rest) = line.strip_prefix("-> scrypt ") {
                let mut parts = rest.split_whitespace();
                let _salt = parts.next().expect("scrypt salt");
                let log_n = parts.next().expect("scrypt work factor");
                return log_n.parse().expect("numeric scrypt work factor");
            }
        }
        panic!("no scrypt stanza found in age header");
    }

    #[test]
    fn piped_passphrase_preserves_tabs_and_decrypts_legacy_snapshots() {
        let directory = tempdir().unwrap();
        let snapshot = directory.path().join(STACK_SECRETS_FILE);
        let original = SecretString::from("legacy\tpassphrase".to_string());
        let values = BTreeMap::from([("TOKEN".to_string(), "example".to_string())]);
        write_snapshot(&snapshot, &values, &original).unwrap();

        let piped = passphrase_from_reader(&b"legacy\tpassphrase\r\n"[..]).unwrap();
        assert_eq!(piped.expose_secret(), original.expose_secret());
        assert_eq!(read_snapshot(&snapshot, piped).unwrap(), values);
        assert_eq!(
            passphrase_from_reader(&b"no trailing newline"[..])
                .unwrap()
                .expose_secret(),
            "no trailing newline"
        );
        assert!(passphrase_from_reader(&b"\n"[..]).is_err());
        assert!(passphrase_from_reader(&vec![b'x'; 1024 * 1024 + 1][..]).is_err());
    }

    #[test]
    fn encrypted_snapshot_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(STACK_SECRETS_FILE);
        let values = BTreeMap::from([
            (
                "API_TOKEN".to_string(),
                "correct horse battery staple".to_string(),
            ),
            ("WITH_QUOTE".to_string(), "don't leak me".to_string()),
        ]);
        let passphrase = SecretString::from("test passphrase".to_string());

        write_snapshot(&path, &values, &passphrase).unwrap();

        let ciphertext = fs::read(&path).unwrap();
        assert!(!ciphertext
            .windows(b"correct horse battery staple".len())
            .any(|window| window == b"correct horse battery staple"));
        assert_eq!(read_snapshot(&path, passphrase).unwrap(), values);
    }

    #[test]
    fn wrong_passphrase_cannot_decrypt_snapshot() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(STACK_SECRETS_FILE);
        let values = BTreeMap::from([("API_TOKEN".to_string(), "secret".to_string())]);

        write_snapshot(&path, &values, &SecretString::from("correct".to_string())).unwrap();
        let error = read_snapshot(&path, SecretString::from("wrong".to_string())).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn encrypted_snapshot_stays_within_default_scrypt_work_factor() {
        fn synthetic_age_header(work_factor: u8) -> Vec<u8> {
            let mut bytes = format!(
                "age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA {work_factor}\n\
                 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
                 --- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
            )
            .into_bytes();
            bytes.extend_from_slice(&[0; 16]);
            bytes
        }

        let dir = tempdir().unwrap();
        let path = dir.path().join(STACK_SECRETS_FILE);
        let values = BTreeMap::from([("TOKEN".to_string(), "value".to_string())]);
        let passphrase = SecretString::from("work-factor-test".to_string());

        write_snapshot(&path, &values, &passphrase).unwrap();
        let ciphertext = fs::read(&path).unwrap();
        let work_factor = extract_age_scrypt_work_factor(&ciphertext);
        assert!(
            work_factor <= DEFAULT_SCRYPT_WORK_FACTOR,
            "snapshot work factor {work_factor} exceeded DEFAULT_SCRYPT_WORK_FACTOR ({DEFAULT_SCRYPT_WORK_FACTOR})"
        );
        assert_eq!(read_snapshot(&path, passphrase.clone()).unwrap(), values);

        // Also verify scrypt_encryptor stays within DEFAULT_SCRYPT_WORK_FACTOR.
        let mut streamed = Vec::new();
        let encryptor = scrypt_encryptor(passphrase.clone());
        let mut writer = encryptor.wrap_output(&mut streamed).unwrap();
        writer.write_all(b"payload").unwrap();
        writer.finish().unwrap();
        let streamed_wf = extract_age_scrypt_work_factor(&streamed);
        assert!(
            streamed_wf <= DEFAULT_SCRYPT_WORK_FACTOR,
            "streamed work factor {streamed_wf} exceeded DEFAULT_SCRYPT_WORK_FACTOR ({DEFAULT_SCRYPT_WORK_FACTOR})"
        );

        // Verify a snapshot claiming work factor above DEFAULT_SCRYPT_WORK_FACTOR is rejected
        // by default read_snapshot without performing expensive work.
        let high_path = dir.path().join("high-work.age");
        fs::write(
            &high_path,
            synthetic_age_header(DEFAULT_SCRYPT_WORK_FACTOR + 1),
        )
        .unwrap();
        let err = read_snapshot(&high_path, passphrase.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("too much decryption work"),
            "unexpected error: {err}"
        );

        // And work factor above MAX_SCRYPT_WORK_FACTOR is rejected even with allow_high_memory.
        let extreme_path = dir.path().join("extreme-work.age");
        fs::write(
            &extreme_path,
            synthetic_age_header(MAX_SCRYPT_WORK_FACTOR + 1),
        )
        .unwrap();
        let extreme_err = read_snapshot_with_options(&extreme_path, passphrase, true).unwrap_err();
        assert_eq!(extreme_err.kind(), io::ErrorKind::InvalidData);
        assert!(
            extreme_err.to_string().contains("too much decryption work"),
            "unexpected error: {extreme_err}"
        );
    }

    #[test]
    fn read_snapshot_rejects_oversized_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(STACK_SECRETS_FILE);
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_SNAPSHOT_BYTES + 1).unwrap();
        drop(file);

        let err = read_snapshot(&path, SecretString::from("pass".to_string())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("exceeds maximum size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn local_environment_is_shell_quoted_and_private() {
        let quoted = shell_quote("a'$(not executed)\nvalue");
        assert_eq!(quoted, "'a'\\''$(not executed)\nvalue'");

        let dir = tempdir().unwrap();
        let path = dir.path().join("secrets.env");
        write_private(&path, b"export TOKEN='value'\n").unwrap();

        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn fish_environment_created_mode_0600_and_handles_special_characters() {
        let dir = tempdir().unwrap();
        let values = BTreeMap::from([
            ("BACKSLASH".to_string(), r"foo\bar".to_string()),
            ("TRAILING_BS".to_string(), r"trailing\".to_string()),
            ("DOUBLE_BS".to_string(), r"double\\".to_string()),
            ("BS_QUOTE".to_string(), r"\'".to_string()),
            ("SINGLE_QUOTES".to_string(), "it's 'quoted'".to_string()),
            ("DOLLAR_VAR".to_string(), "$HOME $(whoami)".to_string()),
            ("DOUBLE_QUOTES".to_string(), "\"quoted\"".to_string()),
            ("SPACES_TABS".to_string(), "a b\tc  d".to_string()),
            ("MULTILINE".to_string(), "line1\nline2\nline3".to_string()),
        ]);

        let env_path = write_local_environment_at(dir.path(), &values).unwrap();
        let fish_path = local_fish_environment_path_for(dir.path());

        assert!(env_path.exists());
        assert!(fish_path.exists(), "sibling secrets.fish was not created");
        assert_eq!(
            fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fish_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let fish_content = fs::read_to_string(&fish_path).unwrap();
        assert!(fish_content.contains("set -gx BACKSLASH 'foo\\\\bar'\n"));
        assert!(fish_content.contains("set -gx TRAILING_BS 'trailing\\\\'\n"));
        assert!(fish_content.contains("set -gx DOUBLE_BS 'double\\\\\\\\'\n"));
        assert!(fish_content.contains("set -gx BS_QUOTE '\\\\\\''\n"));

        let parsed_posix =
            parse_local_environment(&fs::read_to_string(&env_path).unwrap()).unwrap();
        let parsed_fish = parse_fish_environment(&fish_content);
        assert_eq!(parsed_posix, values);
        assert_eq!(parsed_fish, values);
    }

    #[test]
    fn local_environment_round_trips_quoted_and_multiline_values() {
        let values = BTreeMap::from([
            ("PLAIN".to_string(), "value".to_string()),
            ("MULTILINE".to_string(), "line1\nline2".to_string()),
            ("QUOTED".to_string(), "it's 'quoted'".to_string()),
            ("COMMAND".to_string(), "$(not executed)".to_string()),
        ]);
        let mut content = String::from("# Generated by Synapse. Contains secrets; mode 0600.\n");
        for (name, value) in &values {
            content.push_str("export ");
            content.push_str(name);
            content.push('=');
            content.push_str(&shell_quote(value));
            content.push('\n');
        }

        assert_eq!(parse_local_environment(&content).unwrap(), values);
    }

    #[test]
    fn local_environment_rejects_malformed_content() {
        // Fail closed: a corrupt or hand-edited file must error rather than
        // silently drop the credentials it contains.
        assert!(parse_local_environment("export A='unterminated\n").is_err());
        assert!(parse_local_environment("export A='v' trailing\n").is_err());
        assert!(parse_local_environment("not an export\n").is_err());
        assert!(parse_local_environment("export 1BAD='v'\n").is_err());
        assert!(parse_local_environment("# comment\n\nexport A='v'\n").is_ok());
    }
    #[test]
    fn local_environment_merge_preserves_retained_servers() {
        let _guard = crate::test_utils::XDG_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("XDG_CONFIG_HOME");
        let dir = tempdir().unwrap();
        std::env::set_var("XDG_CONFIG_HOME", dir.path());

        // First capture: server A credentials, including values that span
        // physical lines and contain quotes.
        write_local_environment(&BTreeMap::from([
            ("A_TOKEN".to_string(), "line1\nline2".to_string()),
            ("A_QUOTED".to_string(), "it's 'x'".to_string()),
        ]))
        .unwrap();

        // Second capture only knows server B; the merge must retain A.
        let path = write_local_environment(&BTreeMap::from([(
            "B_TOKEN".to_string(),
            "b-secret".to_string(),
        )]))
        .unwrap();

        let parsed = parse_local_environment(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed["A_TOKEN"], "line1\nline2");
        assert_eq!(parsed["A_QUOTED"], "it's 'x'");
        assert_eq!(parsed["B_TOKEN"], "b-secret");

        let fish_path = local_fish_environment_path().unwrap();
        let parsed_fish = parse_fish_environment(&fs::read_to_string(&fish_path).unwrap());
        assert_eq!(parsed_fish, parsed);

        match prev {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }
}
