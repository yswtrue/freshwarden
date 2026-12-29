use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use regex::{Regex, RegexBuilder};
use url::Url;

use crate::models::UriMatchType;

const REGEX_MAX_SIZE_BYTES: usize = 256 * 1024;
const REGEX_CACHE_CAPACITY: usize = 64;
const REGEX_CACHE_MAX_PATTERN_LEN: usize = 1024;

struct RegexCache {
    map: HashMap<String, Option<Regex>>,
    order: VecDeque<String>,
}

impl RegexCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, pattern: &str) -> Option<&Option<Regex>> {
        self.map.get(pattern)
    }

    fn insert(&mut self, pattern: String, compiled: Option<Regex>) {
        if self.map.contains_key(&pattern) {
            return;
        }
        while self.map.len() >= REGEX_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(pattern.clone());
        self.map.insert(pattern, compiled);
    }
}

fn regex_cache() -> &'static Mutex<RegexCache> {
    static CACHE: OnceLock<Mutex<RegexCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(RegexCache::new()))
}

fn match_regex_cached(pattern: &str, text: &str) -> bool {
    let cacheable = pattern.len() <= REGEX_CACHE_MAX_PATTERN_LEN;
    let cache = regex_cache();
    if cacheable {
        if let Ok(guard) = cache.lock() {
            if let Some(entry) = guard.get(pattern) {
                return entry.as_ref().is_some_and(|re| re.is_match(text));
            }
        }
    }
    let compiled = RegexBuilder::new(pattern)
        .size_limit(REGEX_MAX_SIZE_BYTES)
        .dfa_size_limit(REGEX_MAX_SIZE_BYTES)
        .build()
        .ok();
    let matched = compiled.as_ref().is_some_and(|re| re.is_match(text));
    if cacheable {
        if let Ok(mut guard) = cache.lock() {
            guard.insert(pattern.to_string(), compiled);
        }
    }
    matched
}

pub(crate) const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "net.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "go.jp",
    "ac.jp",
    "co.nz",
    "net.nz",
    "org.nz",
    "com.br",
    "net.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "co.in",
    "net.in",
    "org.in",
    "co.kr",
    "or.kr",
    "com.tw",
    "net.tw",
    "org.tw",
    "com.hk",
    "com.sg",
    "co.za",
    "com.mx",
    "com.tr",
    "com.ar",
    "com.co",
    "com.pe",
    "com.eg",
    "com.ng",
    "com.ph",
    "com.my",
    "co.id",
    "co.th",
    "com.vn",
    "co.il",
    "com.pl",
    "com.ru",
    "org.ru",
    "net.ru",
    "com.ua",
    // Multi-tenant hosting / user-content suffixes must never collapse into one login domain.
    "github.io",
    "gitlab.io",
    "googleusercontent.com",
    "appspot.com",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "workers.dev",
    "azurewebsites.net",
    "amazonaws.com",
    "cloudfront.net",
    "herokuapp.com",
    "myshopify.com",
    "notion.site",
    "webflow.io",
    "fly.dev",
    "onrender.com",
    "firebaseapp.com",
    "web.app",
    "supabase.co",
    "r2.dev",
    "glitch.me",
    "repl.co",
    "replit.app",
    "duckdns.org",
];

const BUILTIN_EQUIVALENT_DOMAINS: &[&[&str]] = &[
    &[
        "google.com",
        "youtube.com",
        "gmail.com",
        "google.co.uk",
        "google.de",
        "google.fr",
        "google.co.jp",
    ],
    &["apple.com", "icloud.com", "me.com", "mac.com"],
    &[
        "microsoft.com",
        "live.com",
        "outlook.com",
        "hotmail.com",
        "office.com",
        "office365.com",
        "microsoftonline.com",
    ],
    &[
        "amazon.com",
        "amazon.co.uk",
        "amazon.de",
        "amazon.fr",
        "amazon.co.jp",
        "amazon.ca",
    ],
    &["facebook.com", "fb.com", "instagram.com", "messenger.com"],
    &["x.com", "twitter.com"],
    &["reddit.com", "redd.it"],
    &["wikipedia.org", "wikimedia.org", "wiktionary.org"],
];

/// Pre-parsed target URI for amortizing URL and eTLD+1 parsing across all saved vault URIs.
pub(crate) struct TargetUri<'a> {
    trimmed: &'a str,
    parsed_url: Option<Url>,
    base_domain: Option<String>,
}

impl<'a> TargetUri<'a> {
    /// Parses `target_url` once for repeated matching against saved login URIs.
    pub(crate) fn parse(target_url: &'a str) -> Self {
        let trimmed = target_url.trim();
        if trimmed.is_empty() {
            return Self {
                trimmed,
                parsed_url: None,
                base_domain: None,
            };
        }
        let parsed_url = parse_url_lenient(trimmed);
        let base_domain = parsed_url
            .as_ref()
            .filter(|u| is_web_scheme(u.scheme()))
            .and_then(|u| u.host_str().and_then(extract_base_domain_from_host));
        Self {
            trimmed,
            parsed_url,
            base_domain,
        }
    }

    /// Evaluates whether `saved_uri` matches this pre-parsed target URI.
    pub(crate) fn matches(
        &self,
        saved_uri: &str,
        match_type: Option<UriMatchType>,
        extra_equivalent_domains: &[Vec<String>],
    ) -> bool {
        let saved = saved_uri.trim();
        if self.trimmed.is_empty() || saved.is_empty() {
            return false;
        }

        match match_type.unwrap_or(UriMatchType::BaseDomain) {
            UriMatchType::Never => false,
            UriMatchType::Exact => self.match_exact(saved),
            UriMatchType::StartsWith => self.trimmed.starts_with(saved),
            UriMatchType::Regex => match_regex_cached(saved, self.trimmed),
            UriMatchType::Host => self.match_host(saved),
            UriMatchType::BaseDomain => self.match_base_domain(saved, extra_equivalent_domains),
        }
    }

    fn match_exact(&self, saved: &str) -> bool {
        if self.trimmed == saved {
            return true;
        }
        match (&self.parsed_url, parse_url_lenient(saved)) {
            (Some(t), Some(s)) => t.as_str() == s.as_str(),
            _ => false,
        }
    }

    fn match_host(&self, saved: &str) -> bool {
        let (Some(t_url), Some(s_url)) = (&self.parsed_url, parse_url_lenient(saved)) else {
            return false;
        };
        let t_web = is_web_scheme(t_url.scheme());
        let s_web = is_web_scheme(s_url.scheme());
        if !t_web || !s_web {
            if t_web != s_web {
                return false;
            }
            return match_non_web_hierarchical_uris(t_url, &s_url, true);
        }
        let (Some(t_host), Some(s_host)) = (t_url.host_str(), s_url.host_str()) else {
            return false;
        };
        if !t_host.eq_ignore_ascii_case(s_host) {
            return false;
        }

        let saved_has_scheme = parse_with_scheme(saved).is_some();
        if !saved_has_scheme && !has_explicit_port(saved) {
            // When the saved URI omits both scheme and explicit port (e.g., `example.com` or
            // `localhost`), ignore default scheme ports (`http` 80 / `https` 443) while still
            // requiring non-default explicit ports on the target to match.
            return t_url.port().is_none();
        }

        t_url.port_or_known_default() == s_url.port_or_known_default()
    }

    fn match_base_domain(&self, saved: &str, extra_equivalent_domains: &[Vec<String>]) -> bool {
        let (Some(t_url), Some(s_url)) = (&self.parsed_url, parse_url_lenient(saved)) else {
            return false;
        };
        let t_web = is_web_scheme(t_url.scheme());
        let s_web = is_web_scheme(s_url.scheme());
        if !t_web || !s_web {
            if t_web != s_web {
                return false;
            }
            return match_non_web_hierarchical_uris(t_url, &s_url, false);
        }
        let (Some(t_base), Some(s_base)) = (
            self.base_domain.as_deref(),
            s_url.host_str().and_then(extract_base_domain_from_host),
        ) else {
            return false;
        };
        if t_base == s_base {
            return true;
        }

        for group in BUILTIN_EQUIVALENT_DOMAINS {
            if group.contains(&t_base) && group.contains(&s_base.as_str()) {
                return true;
            }
        }

        for group in extra_equivalent_domains {
            let has_t = group.iter().any(|d| d.eq_ignore_ascii_case(t_base));
            let has_s = group.iter().any(|d| d.eq_ignore_ascii_case(&s_base));
            if has_t && has_s {
                return true;
            }
        }

        false
    }
}

/// Evaluates whether a saved login URI matches `target_url` under Bitwarden's match rules.
pub fn uris_match(
    target_url: &str,
    saved_uri: &str,
    match_type: Option<UriMatchType>,
    extra_equivalent_domains: &[Vec<String>],
) -> bool {
    TargetUri::parse(target_url).matches(saved_uri, match_type, extra_equivalent_domains)
}

/// Extracts the registrable base domain (eTLD+1) from a URL or bare host string.
pub fn extract_base_domain(input: &str) -> Option<String> {
    let parsed = parse_url_lenient(input.trim())?;
    if !is_web_scheme(parsed.scheme()) {
        return None;
    }
    let host = parsed.host_str()?;
    extract_base_domain_from_host(host)
}

fn is_web_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
}

fn hierarchical_uri_identity(url: &Url) -> Option<(&str, &str)> {
    if url.cannot_be_a_base() {
        return None;
    }
    let host = url.host_str().filter(|h| !h.is_empty())?;
    Some((url.scheme(), host))
}

fn match_non_web_hierarchical_uris(t_url: &Url, s_url: &Url, check_port: bool) -> bool {
    match (
        hierarchical_uri_identity(t_url),
        hierarchical_uri_identity(s_url),
    ) {
        (Some((t_scheme, t_host)), Some((s_scheme, s_host))) => {
            if !t_scheme.eq_ignore_ascii_case(s_scheme) || !t_host.eq_ignore_ascii_case(s_host) {
                return false;
            }
            if check_port {
                t_url.port_or_known_default() == s_url.port_or_known_default()
            } else {
                true
            }
        }
        _ => false,
    }
}

fn extract_base_domain_from_host(host: &str) -> Option<String> {
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return None;
    }
    if host_lower == "localhost"
        || host_lower.parse::<std::net::IpAddr>().is_ok()
        || !host_lower.contains('.')
    {
        return Some(host_lower);
    }

    let labels: Vec<&str> = host_lower.split('.').collect();
    if labels.len() <= 2 {
        return Some(host_lower);
    }

    let tail_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_PART_PUBLIC_SUFFIXES.contains(&tail_two.as_str()) && labels.len() >= 3 {
        return Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ));
    }

    Some(tail_two)
}

fn parse_with_scheme(input: &str) -> Option<Url> {
    let u = Url::parse(input).ok()?;
    u.host_str().is_some().then_some(u)
}

fn parse_url_lenient(input: &str) -> Option<Url> {
    if let Ok(u) = Url::parse(input) {
        if !is_bare_host_with_port(input) {
            return Some(u);
        }
    }
    let scheme = if is_loopback_or_has_explicit_port(input) {
        "http"
    } else {
        "https"
    };
    Url::parse(&format!("{scheme}://{input}")).ok()
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_non_web_opaque_scheme(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "mailto"
            | "data"
            | "javascript"
            | "tel"
            | "sms"
            | "urn"
            | "about"
            | "blob"
            | "cid"
            | "androidapp"
            | "iosapp"
    )
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') {
        return false;
    }
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_bare_host_with_port(input: &str) -> bool {
    if input.contains("://") {
        return false;
    }
    let authority = input.split(['/', '?', '#']).next().unwrap_or(input);
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        return after_bracket
            .split_once(']')
            .and_then(|(host, rest)| {
                host.parse::<std::net::Ipv6Addr>().ok()?;
                rest.strip_prefix(':')
            })
            .is_some_and(is_valid_port);
    }
    let Some((host, port)) = authority.split_once(':') else {
        return false;
    };
    if !is_valid_port(port) || is_non_web_opaque_scheme(host) {
        return false;
    }
    host.parse::<std::net::Ipv4Addr>().is_ok() || is_valid_hostname(host)
}

fn has_explicit_port(input: &str) -> bool {
    let authority = input.split(['/', '?', '#']).next().unwrap_or(input);
    if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .and_then(|(_, rest)| rest.strip_prefix(':'))
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    } else {
        authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    }
}

fn is_loopback_or_has_explicit_port(input: &str) -> bool {
    let authority = input.split(['/', '?', '#']).next().unwrap_or(input);
    let lower = authority.to_ascii_lowercase();
    let is_loopback = lower == "localhost"
        || lower.starts_with("localhost:")
        || lower == "127.0.0.1"
        || lower.starts_with("127.0.0.1:")
        || lower == "[::1]"
        || lower.starts_with("[::1]:");
    is_loopback || has_explicit_port(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_match_ignores_default_scheme_ports_when_saved_scheme_omitted() {
        assert!(uris_match(
            "https://EXAMPLE.COM/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "http://example.com/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "http://example.com:80/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "https://example.com:443/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "https://example.com:8443/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "http://example.com:8080/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "https://sub.example.com/login",
            "example.com",
            Some(UriMatchType::Host),
            &[]
        ));

        // Explicit port in scheme-omitted saved URI must match only that port.
        assert!(uris_match(
            "https://example.com:8443/login",
            "example.com:8443",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "https://example.com/login",
            "example.com:8443",
            Some(UriMatchType::Host),
            &[]
        ));

        // Loopback without scheme ignores default http/https ports, respects explicit port.
        assert!(uris_match(
            "https://localhost/app",
            "localhost",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "http://localhost/app",
            "localhost",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "http://localhost:3000/app",
            "localhost",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "http://localhost:3000/app",
            "localhost:3000",
            Some(UriMatchType::Host),
            &[]
        ));

        // Explicit scheme in saved URI continues to enforce port equality (443 vs 80).
        assert!(!uris_match(
            "http://example.com/login",
            "https://example.com",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "https://example.com:443/login",
            "https://example.com",
            Some(UriMatchType::Host),
            &[]
        ));
    }

    #[test]
    fn test_app_scheme_uri_matching_blocks_cross_app_and_web_leaks() {
        assert_eq!(
            extract_base_domain("androidapp://com.company.mobile.app"),
            None
        );
        assert_eq!(extract_base_domain("iosapp://com.company.mobile.app"), None);

        for match_type in [
            None,
            Some(UriMatchType::BaseDomain),
            Some(UriMatchType::Host),
        ] {
            // Exact same app scheme + case-insensitive full package/bundle ID matches.
            assert!(uris_match(
                "androidapp://com.company.mobile.app",
                "androidapp://com.company.mobile.app",
                match_type,
                &[]
            ));
            assert!(uris_match(
                "ANDROIDAPP://com.Company.Mobile.App",
                "androidapp://com.company.mobile.app",
                match_type,
                &[]
            ));
            assert!(uris_match(
                "iosapp://com.company.mobile.app",
                "iosapp://com.Company.Mobile.App",
                match_type,
                &[]
            ));

            // Different app sharing trailing reverse-DNS segments must NEVER match.
            assert!(!uris_match(
                "androidapp://com.attacker.mobile.app",
                "androidapp://com.company.mobile.app",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "androidapp://org.other.android.app",
                "androidapp://com.bank.android.app",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "iosapp://com.attacker.mobile.app",
                "iosapp://com.company.mobile.app",
                match_type,
                &[]
            ));

            // Cross-scheme app URIs must NEVER match.
            assert!(!uris_match(
                "androidapp://com.company.mobile.app",
                "iosapp://com.company.mobile.app",
                match_type,
                &[]
            ));

            // App URIs must NEVER cross-match web URLs or bare hosts (in either direction).
            let eq = vec![vec![
                "mobile.app".to_string(),
                "com.company.mobile.app".to_string(),
            ]];
            for web in [
                "https://mobile.app",
                "https://com.company.mobile.app",
                "com.company.mobile.app",
                "mobile.app",
            ] {
                assert!(!uris_match(
                    "androidapp://com.company.mobile.app",
                    web,
                    match_type,
                    &eq
                ));
                assert!(!uris_match(
                    web,
                    "androidapp://com.company.mobile.app",
                    match_type,
                    &eq
                ));
                assert!(!uris_match(
                    "iosapp://com.company.mobile.app",
                    web,
                    match_type,
                    &eq
                ));
                assert!(!uris_match(
                    web,
                    "iosapp://com.company.mobile.app",
                    match_type,
                    &eq
                ));
            }

            // Empty or malformed package/bundle IDs must NEVER match (or leak as web hosts).
            assert!(!uris_match(
                "androidapp://",
                "androidapp://",
                match_type,
                &[]
            ));
            assert!(!uris_match("iosapp://", "iosapp://", match_type, &[]));
            assert!(!uris_match(
                "androidapp://",
                "https://androidapp",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "androidapp:com.company.app",
                "androidapp:com.company.app",
                match_type,
                &[]
            ));
        }
    }

    #[test]
    fn test_opaque_uris_never_reparse_as_web_hosts() {
        let opaque_uris = [
            "mailto:alice@bank.com",
            "data:,<form><input><input type=password>@bank.com",
            "javascript:x@bank.com",
            "tel:+15551234567",
            "tel:5551234",
            "tel:1234",
            "tel:1234@bank.com",
            "urn:isbn:0451450523@bank.com",
            "about:blank",
        ];

        for opaque in opaque_uris {
            assert_eq!(
                extract_base_domain(opaque),
                None,
                "opaque URI `{opaque}` must not extract a web base domain"
            );
            for match_type in [
                None,
                Some(UriMatchType::BaseDomain),
                Some(UriMatchType::Host),
            ] {
                for web in [
                    "https://bank.com",
                    "http://bank.com",
                    "bank.com",
                    "https://tel",
                    "tel",
                ] {
                    assert!(
                        !uris_match(opaque, web, match_type, &[]),
                        "opaque target `{opaque}` must not match web saved `{web}` ({match_type:?})"
                    );
                    assert!(
                        !uris_match(web, opaque, match_type, &[]),
                        "web target `{web}` must not match opaque saved `{opaque}` ({match_type:?})"
                    );
                }
                assert!(
                    !uris_match(opaque, opaque, match_type, &[]),
                    "opaque URI `{opaque}` must not match under `{match_type:?}`"
                );
            }
            // Exact matching still works for opaque URIs.
            assert!(uris_match(opaque, opaque, Some(UriMatchType::Exact), &[]));
        }
    }

    #[test]
    fn test_non_web_hierarchical_schemes_require_exact_scheme_and_never_match_web() {
        let non_web_cases = [
            "file://localhost/tmp/evil.html",
            "file://bank.com/phish.html",
            "file:///tmp/evil.html",
            "ftp://bank.com/pub",
            "chrome-extension://bank.com/popup.html",
            "customapp://bank.com/login",
        ];

        for uri in non_web_cases {
            assert_eq!(
                extract_base_domain(uri),
                None,
                "non-web URI `{uri}` must not extract a web base domain"
            );
        }

        let eq = vec![vec!["bank.com".to_string(), "localhost".to_string()]];
        for match_type in [
            None,
            Some(UriMatchType::BaseDomain),
            Some(UriMatchType::Host),
        ] {
            for non_web in non_web_cases {
                for web in [
                    "https://bank.com/login",
                    "http://bank.com/login",
                    "bank.com",
                    "https://localhost/app",
                    "http://localhost/app",
                    "localhost",
                ] {
                    assert!(
                        !uris_match(non_web, web, match_type, &eq),
                        "non-web `{non_web}` must not match web `{web}` ({match_type:?})"
                    );
                    assert!(
                        !uris_match(web, non_web, match_type, &eq),
                        "web `{web}` must not match non-web `{non_web}` ({match_type:?})"
                    );
                }
            }

            // Cross-scheme non-web URIs must NEVER match even with identical hosts.
            assert!(!uris_match(
                "file://bank.com/a",
                "ftp://bank.com/a",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "chrome-extension://bank.com/a",
                "customapp://bank.com/a",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "ftp://youtube.com/a",
                "ftp://google.com/a",
                match_type,
                &[]
            ));

            // Same non-web hierarchical scheme + exact same host matches.
            assert!(uris_match(
                "file://fileserver.local/share/a.html",
                "file://fileserver.local/share/b.html",
                match_type,
                &[]
            ));
            assert!(uris_match(
                "ftp://bank.com/pub/a",
                "ftp://bank.com/pub/b",
                match_type,
                &[]
            ));
            assert!(uris_match(
                "chrome-extension://abcdefghijklmnop/popup.html",
                "chrome-extension://abcdefghijklmnop/options.html",
                match_type,
                &[]
            ));
            assert!(uris_match(
                "customapp://bank.com/login",
                "customapp://bank.com/settings",
                match_type,
                &[]
            ));

            // Hostless file:/// (and WHATWG-normalized file://localhost/...) URIs do not
            // match arbitrary paths under BaseDomain/Host.
            assert!(!uris_match(
                "file:///tmp/a.html",
                "file:///tmp/b.html",
                match_type,
                &[]
            ));
            assert!(!uris_match(
                "file://localhost/tmp/a.html",
                "file://localhost/tmp/b.html",
                match_type,
                &[]
            ));
        }

        // Non-web Host matching enforces port equality.
        assert!(uris_match(
            "ftp://bank.com:21/pub",
            "ftp://bank.com/pub",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(!uris_match(
            "ftp://bank.com:2121/pub",
            "ftp://bank.com/pub",
            Some(UriMatchType::Host),
            &[]
        ));

        // Schemeless IPv4/IPv6/host:port web targets continue to work cleanly.
        assert_eq!(
            extract_base_domain("example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            extract_base_domain("localhost:8080/app"),
            Some("localhost".to_string())
        );
        assert_eq!(
            extract_base_domain("[::1]:8080/app"),
            Some("[::1]".to_string())
        );
        assert!(uris_match(
            "http://[::1]:8080/login",
            "[::1]:8080",
            Some(UriMatchType::Host),
            &[]
        ));
        assert!(uris_match(
            "http://127.0.0.1:8080/login",
            "127.0.0.1:8080",
            Some(UriMatchType::Host),
            &[]
        ));
    }

    #[test]
    fn test_multi_tenant_public_suffixes_isolate_tenants() {
        for suffix in [
            "vercel.app",
            "netlify.app",
            "workers.dev",
            "azurewebsites.net",
            "amazonaws.com",
            "herokuapp.com",
            "myshopify.com",
            "firebaseapp.com",
            "web.app",
            "supabase.co",
            "fly.dev",
            "onrender.com",
        ] {
            let a = format!("https://bank.{suffix}/login");
            let b = format!("https://evil.{suffix}/login");
            assert!(
                !uris_match(&a, &b, Some(UriMatchType::BaseDomain), &[]),
                "{a} must not match {b}"
            );
            assert_eq!(
                extract_base_domain(&a).as_deref(),
                Some(format!("bank.{suffix}").as_str())
            );
        }
        assert!(!uris_match(
            "https://foo.co.id/login",
            "https://bar.co.id/login",
            Some(UriMatchType::BaseDomain),
            &[]
        ));
        assert!(!uris_match(
            "https://foo.net.uk/login",
            "https://bar.net.uk/login",
            Some(UriMatchType::BaseDomain),
            &[]
        ));
    }

    #[test]
    fn test_regex_match_rejects_oversized_pattern_safely() {
        let huge = format!("a{{100000}}{}", "b".repeat(100));
        assert!(!uris_match(
            "https://example.com",
            &huge,
            Some(UriMatchType::Regex),
            &[]
        ));
        assert!(uris_match(
            "https://app.example.com/login",
            r"^https://app\.example\.com/",
            Some(UriMatchType::Regex),
            &[]
        ));
    }

    #[test]
    fn test_regex_cache_evicts_oldest_and_skips_long_patterns() {
        let mut cache = RegexCache::new();
        for i in 0..(REGEX_CACHE_CAPACITY + 5) {
            let pat = format!("^https://host-{i}\\.example\\.com$");
            cache.insert(pat, None);
        }
        assert_eq!(cache.map.len(), REGEX_CACHE_CAPACITY);
        assert_eq!(cache.order.len(), REGEX_CACHE_CAPACITY);
        assert!(cache.get("^https://host-0\\.example\\.com$").is_none());
        assert!(cache
            .get(&format!(
                "^https://host-{}\\.example\\.com$",
                REGEX_CACHE_CAPACITY + 4
            ))
            .is_some());

        // Duplicate insert must not duplicate FIFO tracking entries.
        let dup = format!(
            "^https://host-{}\\.example\\.com$",
            REGEX_CACHE_CAPACITY + 4
        );
        cache.insert(dup, None);
        assert_eq!(cache.order.len(), REGEX_CACHE_CAPACITY);

        // Patterns longer than REGEX_CACHE_MAX_PATTERN_LEN bypass the global cache.
        let long_pat = "a".repeat(REGEX_CACHE_MAX_PATTERN_LEN + 10);
        let _ = match_regex_cached(&long_pat, "bbb");
        if let Ok(guard) = regex_cache().lock() {
            assert!(guard.get(&long_pat).is_none());
        }
    }
}
