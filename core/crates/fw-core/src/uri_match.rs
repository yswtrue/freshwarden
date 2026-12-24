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

/// Evaluates whether a saved login URI matches `target_url` under Bitwarden's match rules.
pub fn uris_match(
    target_url: &str,
    saved_uri: &str,
    match_type: Option<UriMatchType>,
    extra_equivalent_domains: &[Vec<String>],
) -> bool {
    let target = target_url.trim();
    let saved = saved_uri.trim();
    if target.is_empty() || saved.is_empty() {
        return false;
    }

    match match_type.unwrap_or(UriMatchType::BaseDomain) {
        UriMatchType::Never => false,
        UriMatchType::Exact => match_exact(target, saved),
        UriMatchType::StartsWith => target.starts_with(saved),
        UriMatchType::Regex => Regex::new(saved).is_ok_and(|re| re.is_match(target)),
        UriMatchType::Host => match_host(target, saved),
        UriMatchType::BaseDomain => match_base_domain(target, saved, extra_equivalent_domains),
    }
}

/// Extracts the registrable base domain (eTLD+1) from a URL or bare host string.
pub fn extract_base_domain(input: &str) -> Option<String> {
    let host = extract_host(input)?;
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

fn match_exact(target: &str, saved: &str) -> bool {
    if target == saved {
        return true;
    }
    match (parse_url_lenient(target), parse_url_lenient(saved)) {
        (Some(t), Some(s)) => t.as_str() == s.as_str(),
        _ => false,
    }
}

fn match_host(target: &str, saved: &str) -> bool {
    let (Some(t_url), Some(s_url)) = (parse_url_lenient(target), parse_url_lenient(saved)) else {
        return false;
    };
    let (Some(t_host), Some(s_host)) = (t_url.host_str(), s_url.host_str()) else {
        return false;
    };
    t_host.eq_ignore_ascii_case(s_host)
        && t_url.port_or_known_default() == s_url.port_or_known_default()
}

fn match_base_domain(target: &str, saved: &str, extra_equivalent_domains: &[Vec<String>]) -> bool {
    let (Some(t_base), Some(s_base)) = (extract_base_domain(target), extract_base_domain(saved))
    else {
        return false;
    };
    if t_base == s_base {
        return true;
    }

    for group in BUILTIN_EQUIVALENT_DOMAINS {
        if group.contains(&t_base.as_str()) && group.contains(&s_base.as_str()) {
            return true;
        }
    }

    for group in extra_equivalent_domains {
        let has_t = group.iter().any(|d| d.eq_ignore_ascii_case(&t_base));
        let has_s = group.iter().any(|d| d.eq_ignore_ascii_case(&s_base));
        if has_t && has_s {
            return true;
        }
    }

    false
}

fn extract_host(input: &str) -> Option<String> {
    parse_url_lenient(input).and_then(|u| u.host_str().map(ToOwned::to_owned))
}

fn parse_url_lenient(input: &str) -> Option<Url> {
    if let Ok(u) = Url::parse(input) {
        if u.host_str().is_some() {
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

fn is_loopback_or_has_explicit_port(input: &str) -> bool {
    let authority = input.split(['/', '?', '#']).next().unwrap_or(input);
    let lower = authority.to_ascii_lowercase();
    let is_loopback = lower == "localhost"
        || lower.starts_with("localhost:")
        || lower == "127.0.0.1"
        || lower.starts_with("127.0.0.1:")
        || lower == "[::1]"
        || lower.starts_with("[::1]:");
    if is_loopback {
        return true;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .is_some_and(|(_, rest)| rest.starts_with(':'))
    } else {
        authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    }
}
