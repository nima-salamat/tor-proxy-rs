use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SUPPORTED_BRIDGE_TRANSPORTS: [&str; 4] = ["obfs4", "snowflake", "webtunnel", "meek_lite"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeParseError {
    pub errors: Vec<String>,
    pub invalid_records: Vec<String>,
}

impl std::fmt::Display for BridgeParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.errors.is_empty() {
            return write!(f, "Bridge input is invalid.");
        }
        write!(f, "{}", self.errors.join("; "))
    }
}

impl std::error::Error for BridgeParseError {}

pub fn normalize_bridge_record(input: &str) -> Result<String, String> {
    let mut line = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.len() >= 2
        && (line.starts_with('"') || line.starts_with('\''))
        && (line.ends_with('"') || line.ends_with('\''))
    {
        line = line[1..line.len() - 1].trim().to_owned();
    }
    if line.len() > 2_048 {
        return Err("A bridge record cannot exceed 2,048 bytes.".to_owned());
    }
    if line.is_empty() || !line.is_ascii() || line.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err("A bridge must be a non-empty printable ASCII record.".to_owned());
    }
    if line.to_ascii_lowercase().starts_with("bridge ") {
        line = line[7..].trim().to_owned();
    }

    let mut fields = line.split_whitespace();
    let first = fields
        .next()
        .ok_or_else(|| "A bridge address is required.".to_owned())?;
    let (transport, authority) =
        if SUPPORTED_BRIDGE_TRANSPORTS.contains(&first.to_ascii_lowercase().as_str()) {
            let authority = fields
                .next()
                .ok_or_else(|| "A transport bridge needs an address and port.".to_owned())?;
            (
                first.to_ascii_lowercase(),
                authority
                    .trim_matches(|character| character == '"' || character == '\'')
                    .to_owned(),
            )
        } else {
            (
                String::new(),
                first
                    .trim_matches(|character| character == '"' || character == '\'')
                    .to_owned(),
            )
        };
    let mut tail: Vec<String> = fields.map(str::to_owned).collect();

    let (host, port) = parse_authority(&authority)?;
    let canonical_authority = format!("{host}:{port}");

    let mut cleaned = Vec::new();
    for token in tail.drain(..) {
        let candidate = token.trim_matches(|character| character == '"' || character == '\'');
        if parse_authority(candidate).is_ok() {
            if candidate.eq_ignore_ascii_case(&canonical_authority) {
                continue;
            }
            return Err("A bridge record contains a second, different address:port.".to_owned());
        }
        cleaned.push(candidate.to_owned());
    }

    if transport.is_empty() {
        let option_names: HashSet<String> = cleaned
            .iter()
            .filter_map(|token| {
                token
                    .split_once('=')
                    .map(|(key, _)| key.to_ascii_lowercase())
            })
            .collect();
        if option_names.contains("url") && option_names.contains("ver") {
            // A missing WebTunnel label is a common copy/paste error. Restore the
            // explicit protocol token used by the original TorProxy parser.
            return normalize_bridge_with_transport("webtunnel", &canonical_authority, cleaned);
        }
        if !option_names.is_empty() && !option_names.contains("fingerprint") {
            return Err(
                "Bridge transport options require a transport label (for example, webtunnel)."
                    .to_owned(),
            );
        }
    }

    normalize_bridge_with_transport(&transport, &canonical_authority, cleaned)
}

fn normalize_bridge_with_transport(
    transport: &str,
    authority: &str,
    mut tail: Vec<String>,
) -> Result<String, String> {
    // Permit fingerprints split into multiple clipboard chunks only when they
    // form one exact 40-character Tor identity fingerprint.
    let mut first_option = tail
        .iter()
        .position(|token| token.contains('='))
        .unwrap_or(tail.len());
    if first_option > 1
        && tail[..first_option].iter().all(|token| {
            !token.is_empty()
                && token.len() <= 40
                && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        && tail[..first_option].iter().map(String::len).sum::<usize>() == 40
    {
        let joined = tail[..first_option].join("");
        tail.splice(..first_option, [joined]);
        first_option = 1;
    }

    let positional_fingerprint = if first_option > 0 {
        let fingerprint = tail[..first_option].join("");
        if fingerprint.len() != 40 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(
                "The bridge fingerprint must be exactly 40 hexadecimal characters.".to_owned(),
            );
        }
        tail.drain(..first_option);
        Some(fingerprint)
    } else {
        None
    };

    let mut output_options = Vec::new();
    for token in tail {
        let (key, value) = token.split_once('=').ok_or_else(|| {
            "All bridge options after the fingerprint must use key=value format.".to_owned()
        })?;
        if key.is_empty() || value.is_empty() || key.len() > 64 || value.len() > 1_024 {
            return Err("A bridge option has an empty or oversized key/value.".to_owned());
        }
        if key.eq_ignore_ascii_case("fingerprint")
            && (value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(
                "The fingerprint= option must contain exactly 40 hexadecimal characters."
                    .to_owned(),
            );
        }
        if key.eq_ignore_ascii_case("sni-imitation") {
            normalize_sni_hostname(value)?;
        }
        output_options.push(format!("{}={}", key.to_ascii_lowercase(), value));
    }
    let prefix = if transport.is_empty() {
        authority.to_owned()
    } else {
        format!("{transport} {authority}")
    };
    let mut suffix = Vec::new();
    if let Some(fingerprint) = positional_fingerprint {
        suffix.push(fingerprint);
    }
    suffix.extend(output_options);
    if suffix.is_empty() {
        Ok(prefix)
    } else {
        Ok(format!("{prefix} {}", suffix.join(" ")))
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16), String> {
    let (host, port_text) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 bridge addresses must use [address]:port notation.".to_owned())?;
        let parsed = host
            .parse::<Ipv6Addr>()
            .map_err(|_| "The bridge contains an invalid IPv6 address.".to_owned())?;
        (format!("[{}]", parsed), port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
            "Bridge addresses must use IPv4:port or bracketed IPv6:port.".to_owned()
        })?;
        let parsed = host
            .parse::<Ipv4Addr>()
            .map_err(|_| "The bridge contains an invalid IPv4 address.".to_owned())?;
        (parsed.to_string(), port)
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|_| "Bridge ports must be between 1 and 65535.".to_owned())?;
    if port == 0 {
        return Err("Bridge ports must be between 1 and 65535.".to_owned());
    }
    Ok((host, port))
}

fn bridge_start_end(line: &str, offset: usize) -> Option<usize> {
    let mut candidate = &line[offset..];
    let has_torrc_prefix = candidate
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bridge "));
    if has_torrc_prefix {
        candidate = candidate[7..].trim_start();
    }
    let mut fields = candidate.split_whitespace();
    let first = fields.next()?;
    let is_transport = SUPPORTED_BRIDGE_TRANSPORTS.contains(&first.to_ascii_lowercase().as_str());
    if !has_torrc_prefix && !is_transport {
        // A bare standard bridge address is valid as a whole record, but
        // cannot unambiguously start another record inside an argument tail.
        return None;
    }
    let authority = if is_transport { fields.next()? } else { first };
    let authority = authority.trim_matches(|character| character == '"' || character == '\'');
    parse_authority(authority).ok()?;
    let relative = line[offset..].find(authority)?;
    Some(offset + relative + authority.len())
}

fn split_bridge_candidates(line: &str) -> Vec<String> {
    let mut starts = Vec::new();
    let mut offset = 0usize;
    while offset < line.len() {
        let character = line[offset..]
            .chars()
            .next()
            .expect("offset is a UTF-8 boundary");
        let at_boundary = offset == 0
            || line[..offset]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if at_boundary && let Some(end) = bridge_start_end(line, offset) {
            starts.push(offset);
            offset = end;
            continue;
        }
        offset += character.len_utf8();
    }

    if starts.is_empty() {
        return vec![
            line.trim_matches(|character: char| {
                character.is_ascii_whitespace() || character == ',' || character == ';'
            })
            .to_owned(),
        ];
    }

    let mut chunks = Vec::new();
    let prefix = line[..starts[0]].trim_matches(|character: char| {
        character.is_ascii_whitespace() || character == ',' || character == ';'
    });
    if !prefix.is_empty() {
        chunks.push(prefix.to_owned());
    }
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(line.len());
        let chunk = line[*start..end].trim_matches(|character: char| {
            character.is_ascii_whitespace() || character == ',' || character == ';'
        });
        if !chunk.is_empty() {
            chunks.push(chunk.to_owned());
        }
    }
    chunks
}

pub fn parse_bridge_text(input: &str) -> Result<Vec<String>, BridgeParseError> {
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    let mut invalid_records = Vec::new();
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut item_number = 0usize;

    for raw in normalized.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .or_else(|| line.strip_prefix("• "))
        {
            line = rest.trim();
        } else {
            let bytes = line.as_bytes();
            let ordinal_end = bytes.iter().position(|byte| *byte == b'.' || *byte == b')');
            if let Some(end) = ordinal_end
                && end > 0
                && end <= 3
                && bytes.get(end + 1) == Some(&b' ')
                && bytes[..end].iter().all(u8::is_ascii_digit)
            {
                line = line[end + 1..].trim();
            }
        }

        for candidate in split_bridge_candidates(line) {
            let candidate = candidate.trim();
            if candidate.is_empty() {
                continue;
            }
            item_number += 1;
            match normalize_bridge_record(candidate) {
                Ok(record) => {
                    let key = record.to_ascii_lowercase();
                    if seen.insert(key) {
                        records.push(record);
                    }
                }
                Err(error) => {
                    errors.push(format!("Item {item_number}: {error}"));
                    invalid_records.push(candidate.to_owned());
                }
            }
        }
    }

    if invalid_records.is_empty() {
        Ok(records)
    } else {
        Err(BridgeParseError {
            errors,
            invalid_records,
        })
    }
}

pub fn infer_bridge_transport(records: &[String]) -> String {
    let mut transports = HashSet::new();
    for record in records {
        let first = record
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        transports.insert(if SUPPORTED_BRIDGE_TRANSPORTS.contains(&first.as_str()) {
            first
        } else {
            "direct".to_owned()
        });
    }
    match transports.len() {
        0 => "direct".to_owned(),
        1 => transports
            .into_iter()
            .next()
            .unwrap_or_else(|| "direct".to_owned()),
        _ => "mixed".to_owned(),
    }
}

pub fn normalize_sni_hostname(value: &str) -> Result<String, String> {
    let host = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Ok(String::new());
    }
    if host.len() > 253 || host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
        return Err("WebTunnel SNI must be a DNS hostname, not an IP address.".to_owned());
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("WebTunnel SNI must be a fully qualified DNS hostname.".to_owned());
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::{infer_bridge_transport, normalize_bridge_record, parse_bridge_text};

    const FINGERPRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn normalizes_ipv4_and_ipv6_bridge_records() {
        assert_eq!(
            normalize_bridge_record(&format!("Bridge OBFS4 198.51.100.8:443 {FINGERPRINT}"))
                .unwrap(),
            format!("obfs4 198.51.100.8:443 {FINGERPRINT}")
        );
        assert_eq!(
            normalize_bridge_record(&format!("[2001:0db8::1]:443 {FINGERPRINT}")).unwrap(),
            format!("[2001:db8::1]:443 {FINGERPRINT}")
        );
    }

    #[test]
    fn accepts_quoted_ipv6_authorities_and_complete_quoted_records() {
        let fingerprint = FINGERPRINT;
        assert_eq!(
            normalize_bridge_record(&format!("Bridge \"[2001:db8::1]:443\" {fingerprint}"))
                .unwrap(),
            format!("[2001:db8::1]:443 {fingerprint}")
        );
        assert_eq!(
            normalize_bridge_record(&format!("\"obfs4 [2001:db8::1]:443 {fingerprint}\"")).unwrap(),
            format!("obfs4 [2001:db8::1]:443 {fingerprint}")
        );
    }

    #[test]
    fn splits_concatenated_bridge_records_on_one_line() {
        let text = format!(
            "Bridge obfs4 198.51.100.8:443 {FINGERPRINT} Bridge snowflake 198.51.100.9:443 fingerprint={FINGERPRINT} url=https://front.example/"
        );
        let records = parse_bridge_text(&text).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records[0].starts_with("obfs4 "));
        assert!(records[1].starts_with("snowflake "));
    }

    #[test]
    fn splits_ordinary_direct_bridge_records_only_with_torrc_prefixes() {
        let text =
            format!("Bridge 198.51.100.8:443 {FINGERPRINT} Bridge 198.51.100.9:443 {FINGERPRINT}");
        let records = parse_bridge_text(&text).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records[0].starts_with("198.51.100.8:443 "));
        assert!(records[1].starts_with("198.51.100.9:443 "));

        let ambiguous = format!("198.51.100.8:443 {FINGERPRINT} 198.51.100.9:443 {FINGERPRINT}");
        assert!(parse_bridge_text(&ambiguous).is_err());
    }

    #[test]
    fn infers_webtunnel_when_transport_label_is_missing() {
        let record = normalize_bridge_record(
            "[2001:db8::1]:443 fingerprint=0123456789ABCDEF0123456789ABCDEF01234567 url=https://bridge.example/tunnel ver=0.0.1"
        ).unwrap();
        assert!(record.starts_with("webtunnel "));
    }

    #[test]
    fn rejects_incomplete_and_unsafe_records() {
        assert!(normalize_bridge_record("obfs4 198.51.100.8:0").is_err());
        assert!(normalize_bridge_record("obfs4 198.51.100.8:443\nControlPort 0").is_err());
        assert!(normalize_bridge_record("not-a-bridge").is_err());
    }

    #[test]
    fn parser_deduplicates_and_infers_a_transport_profile() {
        let text = format!(
            "obfs4 198.51.100.8:443 {FINGERPRINT}\nBridge obfs4 198.51.100.8:443 {FINGERPRINT}"
        );
        let records = parse_bridge_text(&text).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(infer_bridge_transport(&records), "obfs4");
    }
}
