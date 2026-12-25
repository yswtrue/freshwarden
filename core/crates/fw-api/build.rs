use std::fs;
use std::path::Path;

fn extract_top_level_json_string(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\"");
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    let bytes = json.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'"' => {
                if depth == 1 && json[i..].starts_with(&needle) {
                    let after_key = i + needle.len();
                    let rest = json[after_key..].trim_start();
                    if let Some(after_colon) = rest.strip_prefix(':') {
                        let val_start = after_colon.trim_start();
                        if let Some(content) = val_start.strip_prefix('"') {
                            return parse_json_string_content(content, key);
                        }
                        panic!("core/bitwarden-protocol.json field `{key}` must be a JSON string");
                    }
                }
                in_str = true;
            }
            _ => {}
        }
        i += 1;
    }

    panic!("missing required top-level field `{key}` in core/bitwarden-protocol.json");
}

fn parse_json_string_content(s: &str, key: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return out,
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000c}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => panic!("unsupported escape `\\{other}` in field `{key}`"),
                None => panic!("unterminated escape sequence in field `{key}`"),
            },
            c => out.push(c),
        }
    }
    panic!("unterminated JSON string for field `{key}` in core/bitwarden-protocol.json");
}

fn validate_calver(ver: &str) {
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        panic!("invalid client_version `{ver}` in core/bitwarden-protocol.json: expected YYYY.M.P");
    }
    let year: u32 = parts[0].parse().expect("numeric year");
    let month: u32 = parts[1].parse().expect("numeric month");
    if year < 2024 || !(1..=12).contains(&month) {
        panic!("invalid client_version `{ver}` in core/bitwarden-protocol.json: year must be >= 2024 and month 1..=12");
    }
}

fn validate_semver(ver: &str) {
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        panic!("invalid sdk_crate_version `{ver}` in core/bitwarden-protocol.json: expected X.Y.Z");
    }
}

fn validate_git_rev(rev: &str) {
    if rev.len() != 40 || !rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        panic!("invalid sdk_rev `{rev}` in core/bitwarden-protocol.json: expected 40 hex chars");
    }
}

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR set");
    let protocol_path = Path::new(&manifest_dir).join("../../bitwarden-protocol.json");
    println!("cargo:rerun-if-changed={}", protocol_path.display());

    let raw = fs::read_to_string(&protocol_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", protocol_path.display()));

    let client_version = extract_top_level_json_string(&raw, "client_version");
    let sdk_crate_version = extract_top_level_json_string(&raw, "sdk_crate_version");
    let sdk_rev = extract_top_level_json_string(&raw, "sdk_rev");

    validate_calver(&client_version);
    validate_semver(&sdk_crate_version);
    validate_git_rev(&sdk_rev);

    println!("cargo:rustc-env=FW_DEFAULT_BITWARDEN_CLIENT_VERSION={client_version}");
    println!("cargo:rustc-env=FW_BITWARDEN_SDK_VERSION={sdk_crate_version}");
    println!("cargo:rustc-env=FW_BITWARDEN_SDK_REV={sdk_rev}");
}
