use regex::Regex;
use url::Url;

use crate::models::UriMatchType;

pub(crate) const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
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
    "co.il",
    "com.pl",
    // Multi-tenant hosting / user-content suffixes must never collapse into one login domain.
    "github.io",
    "gitlab.io",
    "googleusercontent.com",
    "appspot.com",
    "pages.dev",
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
            UriMatchType::Regex => Regex::new(saved).is_ok_and(|re| re.is_match(self.trimmed)),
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
        let (Some(t_base), Some(s_base)) =
            (self.base_domain.as_deref(), extract_base_domain(saved))
        else {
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
    let parsed = parse_url_lenient(input)?;
    let host = parsed.host_str()?;
    extract_base_domain_from_host(host)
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
    if let Some(u) = parse_with_scheme(input) {
        return Some(u);
    }
    let scheme = if is_loopback_or_has_explicit_port(input) {
        "http"
    } else {
        "https"
    };
    Url::parse(&format!("{scheme}://{input}")).ok()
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
}
