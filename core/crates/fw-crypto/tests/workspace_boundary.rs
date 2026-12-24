use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

const WORKSPACE_CRATES: &[&str] = &[
    "fw-crypto",
    "fw-storage",
    "fw-api",
    "fw-core",
    "fw-agent",
    "fw-frb",
    "fw-cli",
    "fw-ffi",
];

const LEAF_CRATES: &[&str] = &["fw-crypto", "fw-api", "fw-storage"];

const ALLOWED_LICENSES: &[&str] = &[
    "GPL-3.0-only",
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    // Required by transitive foldhash (via rqrr -> lru -> hashbrown / indexmap) and zlib-rs (via image/png -> flate2)
    "Zlib",
    "Unicode-3.0",
    "BSL-1.0",
    "Unlicense",
    // Required by transitive webpki-root-certs (via bitwarden-crypto -> bitwarden-api-key-connector -> reqwest)
    "CDLA-Permissive-2.0",
];

const SDK_INTERNAL_URL: &str = "https://github.com/bitwarden/sdk-internal";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("fw-crypto manifest must live at core/crates/fw-crypto")
        .to_path_buf()
}

fn run_cargo_metadata(no_deps: bool) -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(workspace_root())
        .arg("metadata")
        .arg("--format-version")
        .arg("1");
    if no_deps {
        cmd.arg("--no-deps");
    }
    let output = cmd.output().expect("failed to execute cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("invalid JSON from cargo metadata")
}

fn workspace_packages(metadata: &Value) -> BTreeMap<String, &Value> {
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .expect("workspace_members must be array")
        .iter()
        .map(|v| v.as_str().expect("member id must be string"))
        .collect();

    metadata["packages"]
        .as_array()
        .expect("packages must be array")
        .iter()
        .filter(|pkg| members.contains(pkg["id"].as_str().unwrap_or("")))
        .map(|pkg| (pkg["name"].as_str().unwrap().to_string(), pkg))
        .collect()
}

fn is_40_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_rev_param(source: &str) -> Option<&str> {
    let query = source.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some(rev) = pair.strip_prefix("rev=") {
            return Some(rev);
        }
    }
    None
}

fn is_allowed_license_expr(expr: &str) -> bool {
    let tokens = tokenize_spdx(expr);
    if tokens.is_empty() {
        return false;
    }
    let mut pos = 0;
    let ok = parse_spdx_or(&tokens, &mut pos);
    ok && pos == tokens.len()
}

#[derive(Debug, PartialEq, Eq)]
enum SpdxToken<'a> {
    LParen,
    RParen,
    Or,
    And,
    With,
    Ident(&'a str),
}

fn tokenize_spdx(expr: &str) -> Vec<SpdxToken<'_>> {
    let mut tokens = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                tokens.push(SpdxToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(SpdxToken::RParen);
                i += 1;
            }
            // Legacy crates.io SPDX syntax uses `/` (with or without spaces) for OR, e.g. `MIT/Apache-2.0`
            b'/' => {
                tokens.push(SpdxToken::Or);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'/')
                {
                    i += 1;
                }
                let word = &expr[start..i];
                match word {
                    "OR" | "or" => tokens.push(SpdxToken::Or),
                    "AND" | "and" => tokens.push(SpdxToken::And),
                    "WITH" | "with" => tokens.push(SpdxToken::With),
                    _ => tokens.push(SpdxToken::Ident(word)),
                }
            }
        }
    }
    tokens
}

fn parse_spdx_or(tokens: &[SpdxToken<'_>], pos: &mut usize) -> bool {
    let mut result = parse_spdx_and(tokens, pos);
    while *pos < tokens.len() && tokens[*pos] == SpdxToken::Or {
        *pos += 1;
        let rhs = parse_spdx_and(tokens, pos);
        result = result || rhs;
    }
    result
}

fn parse_spdx_and(tokens: &[SpdxToken<'_>], pos: &mut usize) -> bool {
    let mut result = parse_spdx_primary(tokens, pos);
    while *pos < tokens.len() && tokens[*pos] == SpdxToken::And {
        *pos += 1;
        let rhs = parse_spdx_primary(tokens, pos);
        result = result && rhs;
    }
    result
}

fn parse_spdx_primary(tokens: &[SpdxToken<'_>], pos: &mut usize) -> bool {
    if *pos >= tokens.len() {
        return false;
    }
    match tokens[*pos] {
        SpdxToken::LParen => {
            *pos += 1;
            let inner = parse_spdx_or(tokens, pos);
            if *pos < tokens.len() && tokens[*pos] == SpdxToken::RParen {
                *pos += 1;
                inner
            } else {
                false
            }
        }
        SpdxToken::Ident(id) => {
            *pos += 1;
            let base_allowed = ALLOWED_LICENSES.contains(&id);
            if *pos < tokens.len() && tokens[*pos] == SpdxToken::With {
                *pos += 1;
                if *pos < tokens.len() {
                    if let SpdxToken::Ident(_exception) = tokens[*pos] {
                        *pos += 1;
                        return base_allowed;
                    }
                }
                return false;
            }
            base_allowed
        }
        _ => false,
    }
}

#[test]
fn test_sdk_internal_isolated_to_fw_crypto() {
    let metadata = run_cargo_metadata(true);
    let ws = workspace_packages(&metadata);

    for expected in WORKSPACE_CRATES {
        assert!(
            ws.contains_key(*expected),
            "missing workspace crate {expected}"
        );
    }

    for (name, pkg) in &ws {
        if name == "fw-crypto" {
            continue;
        }
        let deps = pkg["dependencies"]
            .as_array()
            .expect("dependencies must be array");
        for dep in deps {
            let dep_name = dep["name"].as_str().unwrap_or("");
            assert!(
                !dep_name.starts_with("bitwarden-") && !dep_name.starts_with("bitwarden_"),
                "crate {name} must not directly depend on bitwarden crate {dep_name}"
            );
            if let Some(source) = dep["source"].as_str() {
                assert!(
                    !source.contains("bitwarden/sdk-internal"),
                    "crate {name} must not directly depend on bitwarden/sdk-internal ({dep_name})"
                );
            }
        }
    }
}

#[test]
fn test_no_commercial_bitwarden_crates_in_graph() {
    let metadata = run_cargo_metadata(false);
    let packages = metadata["packages"]
        .as_array()
        .expect("packages must be array");

    let mut sdk_internal_packages = Vec::new();

    for pkg in packages {
        let name = pkg["name"].as_str().unwrap_or("");
        let name_lower = name.to_ascii_lowercase();
        let manifest_path = pkg["manifest_path"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        let source = pkg["source"].as_str().unwrap_or("");

        if name_lower.contains("bitwarden") {
            assert!(
                !name_lower.contains("commercial") && !name_lower.contains("license"),
                "forbidden commercial/license bitwarden crate in dependency graph: {name}"
            );
        }

        if source.contains("bitwarden/sdk-internal") {
            assert!(
                !manifest_path.contains("bitwarden_license") && !manifest_path.contains("commercial"),
                "forbidden bitwarden_license/commercial path in dependency graph: {name} ({manifest_path})"
            );
            let rev = extract_rev_param(source).unwrap_or_else(|| {
                panic!("bitwarden/sdk-internal crate {name} must be pinned with rev=<40-char-sha>, got source: {source}")
            });
            assert!(
                is_40_hex(rev),
                "bitwarden/sdk-internal crate {name} rev must be a 40-char hex SHA, got: {rev}"
            );
            sdk_internal_packages.push(name.to_string());
        }
    }

    assert!(
        !sdk_internal_packages.is_empty(),
        "expected fw-crypto to resolve at least one pinned crate from {SDK_INTERNAL_URL}"
    );

    let ws = workspace_packages(&metadata);
    let fw_crypto = ws.get("fw-crypto").expect("missing fw-crypto crate");
    let fw_crypto_deps = fw_crypto["dependencies"]
        .as_array()
        .expect("dependencies must be array");
    let has_pinned_bw_dep = fw_crypto_deps.iter().any(|dep| {
        let dep_name = dep["name"].as_str().unwrap_or("");
        let source = dep["source"].as_str().unwrap_or("");
        dep_name.starts_with("bitwarden-")
            && source.contains("bitwarden/sdk-internal")
            && extract_rev_param(source).is_some_and(is_40_hex)
    });
    assert!(
        has_pinned_bw_dep,
        "fw-crypto must directly depend on a bitwarden-* crate pinned to a 40-char rev from {SDK_INTERNAL_URL}"
    );
}

#[test]
fn test_unidirectional_crate_dag() {
    let metadata = run_cargo_metadata(true);
    let ws = workspace_packages(&metadata);
    let ws_set: BTreeSet<&str> = WORKSPACE_CRATES.iter().copied().collect();

    for leaf in LEAF_CRATES {
        let pkg = ws
            .get(*leaf)
            .unwrap_or_else(|| panic!("missing leaf crate {leaf}"));
        let deps = pkg["dependencies"]
            .as_array()
            .expect("dependencies must be array");
        for dep in deps {
            let dep_name = dep["name"].as_str().unwrap_or("");
            assert!(
                !ws_set.contains(dep_name),
                "leaf crate {leaf} must have zero dependencies on workspace crate {dep_name}"
            );
        }
    }

    let fw_core = ws.get("fw-core").expect("missing fw-core crate");
    for dep in fw_core["dependencies"]
        .as_array()
        .expect("dependencies must be array")
    {
        let dep_name = dep["name"].as_str().unwrap_or("");
        assert!(
            dep_name != "fw-agent"
                && dep_name != "fw-frb"
                && dep_name != "fw-cli"
                && dep_name != "fw-ffi",
            "fw-core must not depend on upper-layer crate {dep_name}"
        );
    }

    let fw_agent = ws.get("fw-agent").expect("missing fw-agent crate");
    for dep in fw_agent["dependencies"]
        .as_array()
        .expect("dependencies must be array")
    {
        let dep_name = dep["name"].as_str().unwrap_or("");
        assert!(
            dep_name != "fw-frb" && dep_name != "fw-cli" && dep_name != "fw-ffi",
            "fw-agent must not depend on upper-layer crate {dep_name}"
        );
    }

    let fw_frb = ws.get("fw-frb").expect("missing fw-frb crate");
    for dep in fw_frb["dependencies"]
        .as_array()
        .expect("dependencies must be array")
    {
        let dep_name = dep["name"].as_str().unwrap_or("");
        assert!(
            dep_name != "fw-cli"
                && dep_name != "fw-ffi"
                && !dep_name.starts_with("bitwarden-")
                && !dep_name.starts_with("bitwarden_"),
            "fw-frb must not depend on {dep_name}"
        );
    }

    let fw_ffi = ws.get("fw-ffi").expect("missing fw-ffi crate");
    for dep in fw_ffi["dependencies"]
        .as_array()
        .expect("dependencies must be array")
    {
        let dep_name = dep["name"].as_str().unwrap_or("");
        assert!(
            dep_name != "fw-agent"
                && dep_name != "fw-cli"
                && dep_name != "fw-frb"
                && dep_name != "fw-api"
                && !dep_name.starts_with("bitwarden-")
                && !dep_name.starts_with("bitwarden_"),
            "fw-ffi must not directly depend on {dep_name}"
        );
    }
}

#[test]
fn test_dependency_licenses_allowlist() {
    let metadata = run_cargo_metadata(false);
    let packages = metadata["packages"]
        .as_array()
        .expect("packages must be array");

    let mut violations = Vec::new();
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap_or("<unknown>");
        let version = pkg["version"].as_str().unwrap_or("?");
        match pkg["license"].as_str() {
            Some(expr) if is_allowed_license_expr(expr) => {}
            Some(expr) => violations.push(format!("{name} {version}: disallowed license `{expr}`")),
            None => {
                let license_file = pkg["license_file"].as_str().unwrap_or("<none>");
                // Audited exception: `allo-isolate` 0.1.27 from crates.io (required by
                // `flutter_rust_bridge =2.13.0`) omits the SPDX `license` field in Cargo.toml
                // while shipping the Apache-2.0 LICENSE file.
                let is_audited_allo_isolate = name == "allo-isolate"
                    && version == "0.1.27"
                    && pkg["source"].as_str().is_some_and(|s| {
                        s.starts_with("registry+https://github.com/rust-lang/crates.io-index")
                    })
                    && license_file == "LICENSE"
                    && pkg["manifest_path"]
                        .as_str()
                        .and_then(|mp| Path::new(mp).parent())
                        .and_then(|dir| std::fs::read_to_string(dir.join(license_file)).ok())
                        .is_some_and(|text| {
                            text.contains("Apache License")
                                && text.contains("Version 2.0, January 2004")
                        });
                if !is_audited_allo_isolate {
                    violations.push(format!(
                        "{name} {version}: missing SPDX license field (license_file={license_file})"
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "license allowlist violations ({}):\n{}",
        violations.len(),
        violations.join("\n")
    );
}
