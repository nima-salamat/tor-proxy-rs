use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tar::Archive;
use thiserror::Error;

const MAX_BUNDLE_BYTES: u64 = 300 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_TRANSPORT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVE_EXPANDED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 100_000;
const PT_CONFIG: &str = "tor/pluggable_transports/pt_config.json";
const TORRC_DEFAULTS: &str = "data/torrc-defaults";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinBridge {
    pub transport: String,
    pub records: Vec<String>,
    pub executable: PathBuf,
    pub protocols: String,
    pub arguments: Vec<String>,
}

#[derive(Debug, Error)]
pub enum BuiltinBridgeError {
    #[error("built-in bridge preset must be 'snowflake' or 'meek'")]
    InvalidPreset,
    #[error("built-in bridges require a TorProxy-managed Expert Bundle with verified provenance")]
    UnverifiedBundle,
    #[error("the selected Tor executable does not belong to a compatible managed Expert Bundle")]
    IncompatibleBundle,
    #[error("the bundle verification marker is missing, invalid, or unsupported")]
    InvalidMarker,
    #[error("the Expert Bundle archive is missing, too large, or cannot be read")]
    InvalidArchive,
    #[error("the Expert Bundle archive failed its recorded SHA-256 integrity check")]
    ArchiveDigestMismatch,
    #[error("the bundle does not provide a valid {0} bridge preset")]
    MissingPreset(&'static str),
    #[error("the bundle contains an unsafe or ambiguous bridge preset")]
    InvalidPresetData,
    #[error("the bundle does not provide one unambiguous managed transport declaration for {0}")]
    MissingTransportDeclaration(&'static str),
    #[error(
        "the bundled pluggable transport is missing, redirected, not executable, or differs from the verified archive"
    )]
    InvalidTransportExecutable,
    #[error("could not read the verified bundle archive: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not parse verified bundle metadata: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn load_builtin_bridge(
    tor_executable: &Path,
    preset: &str,
) -> Result<BuiltinBridge, BuiltinBridgeError> {
    let (aliases, transport, label): (&[&str], &str, &str) = match preset {
        "snowflake" => (&["snowflake"], "snowflake", "Snowflake"),
        "meek" => (&["meek-azure", "meek", "meek_lite"], "meek_lite", "Meek"),
        _ => return Err(BuiltinBridgeError::InvalidPreset),
    };

    let executable = tor_executable
        .canonicalize()
        .map_err(|_| BuiltinBridgeError::IncompatibleBundle)?;
    let tor_dir = executable
        .parent()
        .ok_or(BuiltinBridgeError::IncompatibleBundle)?;
    let root = tor_dir
        .parent()
        .ok_or(BuiltinBridgeError::IncompatibleBundle)?;
    let archive_path =
        verified_bundle_archive(&executable, true)?.ok_or(BuiltinBridgeError::UnverifiedBundle)?;

    let manifest_bytes = read_archive_member(&archive_path, PT_CONFIG, MAX_CONFIG_BYTES)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    let catalog = manifest
        .get("bridges")
        .and_then(Value::as_object)
        .ok_or(BuiltinBridgeError::InvalidPresetData)?;

    let selected_alias = aliases
        .iter()
        .copied()
        .find(|alias| {
            catalog
                .get(*alias)
                .and_then(Value::as_array)
                .is_some_and(|records| !records.is_empty())
        })
        .ok_or(BuiltinBridgeError::MissingPreset(label))?;

    let raw_records = catalog
        .get(selected_alias)
        .and_then(Value::as_array)
        .ok_or(BuiltinBridgeError::InvalidPresetData)?;

    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in raw_records {
        let raw = raw.as_str().ok_or(BuiltinBridgeError::InvalidPresetData)?;
        if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        let canonical = torproxy_core::bridges::normalize_bridge_record(raw)
            .map_err(|_| BuiltinBridgeError::InvalidPresetData)?;
        if canonical
            .split_whitespace()
            .next()
            .is_none_or(|name| !name.eq_ignore_ascii_case(transport))
            || canonical.contains('#')
        {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        if seen.insert(canonical.to_ascii_lowercase()) {
            records.push(canonical);
        }
    }
    if records.is_empty() || records.len() > 256 {
        return Err(BuiltinBridgeError::MissingPreset(label));
    }

    let declarations = match manifest.get("pluggableTransports") {
        None | Some(Value::Null) => read_torrc_defaults(&archive_path)?,
        Some(Value::Object(map)) if map.is_empty() => read_torrc_defaults(&archive_path)?,
        Some(Value::Object(map)) => map
            .values()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => return Err(BuiltinBridgeError::InvalidPresetData),
    };
    let (protocols, filename, arguments) =
        resolve_transport_declaration(&declarations, transport, label)?;

    let plugin_path = root
        .join("tor")
        .join("pluggable_transports")
        .join(&filename);
    let plugin_metadata = plugin_path
        .symlink_metadata()
        .map_err(|_| BuiltinBridgeError::InvalidTransportExecutable)?;
    if plugin_metadata.file_type().is_symlink() || !plugin_metadata.is_file() {
        return Err(BuiltinBridgeError::InvalidTransportExecutable);
    }
    if cfg!(windows) && !filename.to_ascii_lowercase().ends_with(".exe") {
        return Err(BuiltinBridgeError::InvalidTransportExecutable);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if plugin_metadata.permissions().mode() & 0o111 == 0 {
            return Err(BuiltinBridgeError::InvalidTransportExecutable);
        }
    }
    let canonical_plugin = plugin_path
        .canonicalize()
        .map_err(|_| BuiltinBridgeError::InvalidTransportExecutable)?;
    let expected_plugin = root
        .canonicalize()
        .map_err(|_| BuiltinBridgeError::IncompatibleBundle)?
        .join("tor")
        .join("pluggable_transports")
        .join(&filename);
    if canonical_plugin != expected_plugin {
        return Err(BuiltinBridgeError::InvalidTransportExecutable);
    }

    let archived_plugin = read_archive_member(
        &archive_path,
        &format!("tor/pluggable_transports/{filename}"),
        MAX_TRANSPORT_BYTES,
    )?;
    let installed_digest: [u8; 32] = digest_file(&canonical_plugin)?;
    let archived_digest: [u8; 32] = Sha256::digest(&archived_plugin).into();
    if archived_digest != installed_digest {
        return Err(BuiltinBridgeError::InvalidTransportExecutable);
    }

    Ok(BuiltinBridge {
        transport: transport.to_owned(),
        records,
        executable: canonical_plugin,
        protocols,
        arguments,
    })
}

/// Verify any managed Expert Bundle before a Tor process is launched.
/// Explicit external Tor binaries remain supported and return Ok without a
/// bundle check, matching the Python application's external-path behavior.
pub fn verify_managed_bundle(tor_executable: &Path) -> Result<(), BuiltinBridgeError> {
    let executable = tor_executable
        .canonicalize()
        .map_err(|_| BuiltinBridgeError::IncompatibleBundle)?;
    let _ = verified_bundle_archive(&executable, false)?;
    Ok(())
}

fn verified_bundle_archive(
    executable: &Path,
    require_trusted_provenance: bool,
) -> Result<Option<PathBuf>, BuiltinBridgeError> {
    let name = if cfg!(windows) { "tor.exe" } else { "tor" };
    let mut cursor = executable.parent();
    let mut managed_root = None;
    while let Some(directory) = cursor {
        if directory
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.starts_with("tor-expert-bundle-"))
        {
            managed_root = Some(directory.to_path_buf());
            break;
        }
        cursor = directory.parent();
    }
    let Some(root) = managed_root else {
        return Ok(None);
    };

    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let architecture = std::env::consts::ARCH;
    if architecture != "x86_64"
        || !root
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| {
                value.starts_with(&format!("tor-expert-bundle-{platform}-{architecture}-"))
            })
    {
        return Err(BuiltinBridgeError::IncompatibleBundle);
    }

    let canonical_root = root
        .canonicalize()
        .map_err(|_| BuiltinBridgeError::IncompatibleBundle)?;
    let expected_executable = canonical_root.join("tor").join(name);
    if executable != expected_executable {
        return Err(BuiltinBridgeError::IncompatibleBundle);
    }

    let marker_path = canonical_root.join(".torproxy-verified.json");
    let marker_bytes = read_limited_file(&marker_path, MAX_CONFIG_BYTES)
        .map_err(|_| BuiltinBridgeError::InvalidMarker)?;
    let marker: Value =
        serde_json::from_slice(&marker_bytes).map_err(|_| BuiltinBridgeError::InvalidMarker)?;
    let method = marker
        .get("verification_method")
        .and_then(Value::as_str)
        .unwrap_or("openpgp");
    let signature_verified = marker
        .get("signature_verified")
        .and_then(Value::as_bool)
        .ok_or(BuiltinBridgeError::InvalidMarker)?;
    let provenance_is_valid = (signature_verified && method == "openpgp")
        || (!signature_verified && matches!(method, "https_only" | "local_unverified"));
    if !provenance_is_valid {
        return Err(BuiltinBridgeError::InvalidMarker);
    }
    if require_trusted_provenance && method == "local_unverified" {
        return Err(BuiltinBridgeError::UnverifiedBundle);
    }

    let expected_digest = marker
        .get("archive_sha256")
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or(BuiltinBridgeError::InvalidMarker)?
        .to_ascii_lowercase();

    let archive_name = format!(
        "{}.tar.gz",
        canonical_root
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(BuiltinBridgeError::InvalidArchive)?
    );
    let archive_path = canonical_root.with_file_name(archive_name);
    let archive_metadata = archive_path
        .symlink_metadata()
        .map_err(|_| BuiltinBridgeError::InvalidArchive)?;
    if archive_metadata.file_type().is_symlink()
        || !archive_metadata.is_file()
        || archive_metadata.len() == 0
        || archive_metadata.len() > MAX_BUNDLE_BYTES
    {
        return Err(BuiltinBridgeError::InvalidArchive);
    }
    if signature_verified {
        let signature = archive_path.with_file_name(format!(
            "{}.asc",
            archive_path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(BuiltinBridgeError::InvalidArchive)?
        ));
        let signature_metadata = signature
            .symlink_metadata()
            .map_err(|_| BuiltinBridgeError::InvalidMarker)?;
        if signature_metadata.file_type().is_symlink() || !signature_metadata.is_file() {
            return Err(BuiltinBridgeError::InvalidMarker);
        }
    }

    let archive_digest = digest_file(&archive_path)?;
    if format_sha256(&archive_digest) != expected_digest {
        return Err(BuiltinBridgeError::ArchiveDigestMismatch);
    }
    Ok(Some(archive_path))
}

fn read_limited_file(path: &Path, max_size: u64) -> Result<Vec<u8>, std::io::Error> {
    let metadata = path.symlink_metadata()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > max_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file is not regular or exceeds its size limit",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(max_size + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds its size limit",
        ));
    }
    Ok(bytes)
}

fn format_sha256(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn digest_file(path: &Path) -> Result<[u8; 32], std::io::Error> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(digest.finalize().into())
}

fn read_archive_member(
    archive_path: &Path,
    wanted: &str,
    max_size: u64,
) -> Result<Vec<u8>, BuiltinBridgeError> {
    let file = File::open(archive_path)?;
    let mut archive = Archive::new(GzDecoder::new(file));
    let mut matched: Option<Vec<u8>> = None;
    let mut expanded_bytes = 0_u64;
    let mut entry_count = 0_usize;
    for entry in archive.entries()? {
        let entry = entry?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(BuiltinBridgeError::InvalidArchive);
        }
        let entry_size = entry.size();
        expanded_bytes = expanded_bytes
            .checked_add(entry_size)
            .filter(|total| *total <= MAX_ARCHIVE_EXPANDED_BYTES)
            .ok_or(BuiltinBridgeError::InvalidArchive)?;
        let path = entry.path()?;
        let path = path.to_string_lossy().replace('\\', "/");
        let path = path.trim_start_matches("./");
        if path != wanted {
            continue;
        }
        if matched.is_some()
            || !entry.header().entry_type().is_file()
            || entry_size == 0
            || entry_size > max_size
        {
            return Err(BuiltinBridgeError::InvalidArchive);
        }
        let mut data = Vec::with_capacity(entry_size as usize);
        entry.take(max_size + 1).read_to_end(&mut data)?;
        if data.len() as u64 != entry_size {
            return Err(BuiltinBridgeError::InvalidArchive);
        }
        matched = Some(data);
    }
    matched.ok_or(BuiltinBridgeError::InvalidArchive)
}

fn read_torrc_defaults(archive: &Path) -> Result<Vec<String>, BuiltinBridgeError> {
    let bytes = read_archive_member(archive, TORRC_DEFAULTS, MAX_CONFIG_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| BuiltinBridgeError::InvalidPresetData)?;
    Ok(text.lines().map(str::to_owned).collect())
}

fn resolve_transport_declaration(
    declarations: &[String],
    transport: &str,
    label: &'static str,
) -> Result<(String, String, Vec<String>), BuiltinBridgeError> {
    let mut matches = BTreeSet::new();
    for declaration in declarations {
        let Some(rest) = declaration.trim().strip_prefix("ClientTransportPlugin") else {
            continue;
        };
        if !rest.chars().next().is_some_and(char::is_whitespace) {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "exec" {
            continue;
        }
        let protocols: Vec<String> = fields[0]
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if protocols.is_empty()
            || protocols.iter().any(|name| {
                !name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            })
            || !protocols.iter().any(|name| name == transport)
        {
            continue;
        }
        let filename = validate_transport_filename(fields[2])?;
        let arguments = fields[3..]
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect::<Vec<_>>();
        if arguments.iter().any(|argument| {
            argument.is_empty()
                || !argument.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(
                            byte,
                            b'_' | b'.'
                                | b':'
                                | b'/'
                                | b'?'
                                | b'&'
                                | b'='
                                | b'+'
                                | b'@'
                                | b','
                                | b'%'
                                | b'~'
                                | b'-'
                        )
                })
        }) {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        matches.insert((protocols.join(","), filename, arguments));
    }
    if matches.len() != 1 {
        return Err(BuiltinBridgeError::MissingTransportDeclaration(label));
    }
    matches
        .into_iter()
        .next()
        .ok_or(BuiltinBridgeError::MissingTransportDeclaration(label))
}

fn validate_transport_filename(raw: &str) -> Result<String, BuiltinBridgeError> {
    let value = raw.replace('\\', "/");
    let filename = if value.contains(r"${pt_path}") || value.contains(r"${pt_extension}") {
        let path_placeholder = r"${pt_path}";
        let extension_placeholder = r"${pt_extension}";
        if value.matches(path_placeholder).count() != 1 || !value.starts_with(path_placeholder) {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        let replaced = value.replacen(path_placeholder, "", 1).replace(
            extension_placeholder,
            if cfg!(windows) { ".exe" } else { "" },
        );
        if replaced.contains('/') || replaced.contains('\\') {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        replaced
    } else {
        let path = Path::new(&value);
        if path.is_absolute()
            || value.contains(':')
            || path.components().any(|part| {
                matches!(
                    part,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        let components: Vec<_> = path
            .components()
            .filter_map(|part| match part {
                Component::Normal(value) => value.to_str(),
                _ => None,
            })
            .collect();
        let parent = &components[..components.len().saturating_sub(1)];
        if !matches!(
            parent,
            [] | ["PluggableTransports"] | ["TorBrowser", "Tor", "PluggableTransports"]
        ) {
            return Err(BuiltinBridgeError::InvalidPresetData);
        }
        components.last().copied().unwrap_or_default().to_owned()
    };
    if filename.is_empty()
        || !filename
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(BuiltinBridgeError::InvalidPresetData);
    }
    if cfg!(windows) != filename.to_ascii_lowercase().ends_with(".exe") {
        return Err(BuiltinBridgeError::InvalidPresetData);
    }
    Ok(filename)
}

#[cfg(test)]
mod tests {
    use super::{BuiltinBridgeError, load_builtin_bridge, verify_managed_bundle};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use tar::{Builder, Header};

    const FINGERPRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn make_bundle(
        preset: &str,
        records: serde_json::Value,
        transport_map: serde_json::Value,
    ) -> (PathBuf, PathBuf) {
        let platform = if cfg!(windows) { "windows" } else { "linux" };
        let arch = std::env::consts::ARCH;
        let root = std::env::temp_dir().join(format!(
            "tor-expert-bundle-{platform}-{arch}-bridge-test-{}-{preset}",
            std::process::id()
        ));
        let plugin_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let tor_dir = root.join("tor");
        let plugin_dir = tor_dir.join("pluggable_transports");
        fs::create_dir_all(&plugin_dir).unwrap();
        let tor_executable = tor_dir.join(if cfg!(windows) { "tor.exe" } else { "tor" });
        fs::write(&tor_executable, b"test tor executable").unwrap();
        fs::write(plugin_dir.join(plugin_name), b"verified lyrebird bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tor_executable, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(
                plugin_dir.join(plugin_name),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }

        let manifest = json!({
            "bridges": records,
            "pluggableTransports": transport_map
        });
        let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = Builder::new(&mut compressed);
            let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
            append(
                &mut tar,
                "tor/pluggable_transports/pt_config.json",
                &manifest_bytes,
            );
            append(
                &mut tar,
                &format!("tor/pluggable_transports/{plugin_name}"),
                b"verified lyrebird bytes",
            );
            tar.finish().unwrap();
        }
        let archive_bytes = compressed.finish().unwrap();
        let digest = format!("{:x}", Sha256::digest(&archive_bytes));
        let archive = root.with_file_name(format!(
            "{}.tar.gz",
            root.file_name().unwrap().to_string_lossy()
        ));
        fs::write(&archive, &archive_bytes).unwrap();
        fs::write(
            root.join(".torproxy-verified.json"),
            serde_json::to_vec(&json!({
                "signature_verified": false,
                "verification_method": "https_only",
                "archive_sha256": digest
            }))
            .unwrap(),
        )
        .unwrap();
        (tor_executable, archive)
    }

    fn append<W: std::io::Write>(tar: &mut Builder<W>, name: &str, data: &[u8]) {
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, Cursor::new(data))
            .unwrap();
    }

    #[test]
    fn loads_builtin_snowflake_from_a_hash_verified_bundle() {
        let bridge = format!(
            "snowflake 192.0.2.3:80 fingerprint={FINGERPRINT} url=https://bridge.example/ fronts=cdn.example"
        );
        let plugin_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let (tor, archive) = make_bundle(
            "snowflake",
            json!({"snowflake": [bridge.clone()]}),
            json!({
                "snowflake": format!(
                    "ClientTransportPlugin snowflake exec ./TorBrowser/Tor/PluggableTransports/{plugin_name}"
                )
            }),
        );
        let loaded = load_builtin_bridge(&tor, "snowflake").unwrap();
        assert_eq!(loaded.transport, "snowflake");
        assert_eq!(loaded.records, vec![bridge]);
        assert_eq!(loaded.protocols, "snowflake");
        let _ = fs::remove_dir_all(tor.parent().unwrap().parent().unwrap());
        let _ = fs::remove_file(archive);
    }

    #[test]
    fn loads_meek_alias_using_the_actual_meek_lite_transport() {
        let bridge = format!(
            "meek_lite 192.0.2.7:443 fingerprint={FINGERPRINT} url=https://meek.example/ front=cdn.example"
        );
        let plugin_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let (tor, archive) = make_bundle(
            "meek",
            json!({"meek-azure": [], "meek": [bridge.clone()]}),
            json!({
                "meek": format!(
                    "ClientTransportPlugin meek_lite exec ./TorBrowser/Tor/PluggableTransports/{plugin_name}"
                )
            }),
        );
        let loaded = load_builtin_bridge(&tor, "meek").unwrap();
        assert_eq!(loaded.transport, "meek_lite");
        assert_eq!(loaded.records, vec![bridge]);
        let _ = fs::remove_dir_all(tor.parent().unwrap().parent().unwrap());
        let _ = fs::remove_file(archive);
    }

    #[test]
    fn built_in_presets_reject_local_unverified_imports_but_tor_can_use_them() {
        let plugin_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let (tor, archive) = make_bundle(
            "snowflake-unverified",
            json!({"snowflake": [format!(
                "snowflake 192.0.2.3:80 fingerprint={FINGERPRINT} url=https://bridge.example/"
            )]}),
            json!({"snowflake": format!(
                "ClientTransportPlugin snowflake exec ./TorBrowser/Tor/PluggableTransports/{plugin_name}"
            )}),
        );
        let marker_path = tor
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(".torproxy-verified.json");
        let mut marker: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker_path).unwrap()).unwrap();
        marker["verification_method"] = serde_json::Value::String("local_unverified".to_owned());
        fs::write(&marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();

        assert!(matches!(
            load_builtin_bridge(&tor, "snowflake"),
            Err(BuiltinBridgeError::UnverifiedBundle)
        ));
        assert!(verify_managed_bundle(&tor).is_ok());

        let _ = fs::remove_dir_all(tor.parent().unwrap().parent().unwrap());
        let _ = fs::remove_file(archive);
    }

    #[test]
    fn external_tor_executable_does_not_require_a_bundle_marker() {
        let directory =
            std::env::temp_dir().join(format!("torproxy-external-tor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let executable = directory.join(if cfg!(windows) { "tor.exe" } else { "tor" });
        fs::write(&executable, b"external test executable").unwrap();

        assert!(verify_managed_bundle(&executable).is_ok());

        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn refuses_archive_tampering_and_unverified_local_bundles() {
        let plugin_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let (tor, archive) = make_bundle(
            "snowflake-tamper",
            json!({"snowflake": [format!(
                "snowflake 192.0.2.3:80 fingerprint={FINGERPRINT} url=https://bridge.example/"
            )]}),
            json!({"snowflake": format!(
                "ClientTransportPlugin snowflake exec ./TorBrowser/Tor/PluggableTransports/{plugin_name}"
            )}),
        );
        fs::write(&archive, b"tampered").unwrap();
        assert!(load_builtin_bridge(&tor, "snowflake").is_err());
        let _ = fs::remove_dir_all(tor.parent().unwrap().parent().unwrap());
        let _ = fs::remove_file(archive);
    }
}
