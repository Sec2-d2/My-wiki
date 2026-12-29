#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    Off,
    Detection,
    Blocking,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GeoIpMode {
    Allowlist,
    Denylist,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EdgeSecuritySettings {
    pub ddos_enabled: bool,
    pub ddos_rps_limit: i32,
    pub ddos_burst: i32,
    pub ddos_max_concurrent: i32,
    pub ddos_ban_minutes: i32,
    pub waf_enabled: bool,
    pub waf_mode: WafMode,
    pub waf_paranoia_level: i16,
    pub waf_auto_update_crs: bool,
    pub waf_block_sqli: bool,
    pub waf_block_xss: bool,
    pub waf_block_traversal: bool,
    pub waf_block_rce: bool,
    pub waf_block_bad_bots: bool,
    pub geoip_enabled: bool,
    pub geoip_mode: GeoIpMode,
    pub geoip_countries: Vec<String>,
    pub geoip_unknown_action: String,
    pub visitor_log_enabled: bool,
    pub visitor_retention_days: i32,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EdgeVerdict {
    pub allowed: bool,
    pub action: &'static str,
    pub rule_id: Option<&'static str>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ParsedDevice {
    pub device_type: &'static str,
    pub os_name: &'static str,
    pub browser_name: &'static str,
}

pub fn check_geoip(country_code: &str, settings: &EdgeSecuritySettings) -> EdgeVerdict {
    if !settings.geoip_enabled {
        return EdgeVerdict {
            allowed: true,
            action: "allow",
            rule_id: None,
            reason: "GeoIP filtering disabled".to_string(),
        };
    }

    let cc = country_code.trim().to_ascii_uppercase();
    if cc.len() != 2 || cc == "ZZ" || cc == "XX" {
        let block = settings.geoip_unknown_action == "block";
        return EdgeVerdict {
            allowed: !block,
            action: if block { "geoip_blocked" } else { "allow" },
            rule_id: if block { Some("GEOIP-UNKNOWN") } else { None },
            reason: if block {
                "Unknown GeoIP country blocked by policy".to_string()
            } else {
                "Unknown GeoIP country allowed by policy".to_string()
            },
        };
    }

    let listed = settings
        .geoip_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&cc));

    match settings.geoip_mode {
        GeoIpMode::Denylist if listed => EdgeVerdict {
            allowed: false,
            action: "geoip_blocked",
            rule_id: Some("GEOIP-DENY"),
            reason: format!("Country {cc} is in GeoIP denylist"),
        },
        GeoIpMode::Allowlist if !listed => EdgeVerdict {
            allowed: false,
            action: "geoip_blocked",
            rule_id: Some("GEOIP-ALLOW-ONLY"),
            reason: format!("Country {cc} is not in GeoIP allowlist"),
        },
        _ => EdgeVerdict {
            allowed: true,
            action: "allow",
            rule_id: None,
            reason: format!("Country {cc} permitted"),
        },
    }
}

pub fn inspect_waf_request(
    path_and_query: &str,
    user_agent: &str,
    body_snippet: &str,
    settings: &EdgeSecuritySettings,
) -> EdgeVerdict {
    if !settings.waf_enabled || settings.waf_mode == WafMode::Off {
        return EdgeVerdict {
            allowed: true,
            action: "allow",
            rule_id: None,
            reason: "WAF disabled".to_string(),
        };
    }

    let combined = format!("{path_and_query}\n{body_snippet}").to_ascii_lowercase();
    let ua = user_agent.to_ascii_lowercase();

    let hit: Option<(&'static str, &'static str)> = if settings.waf_block_bad_bots
        && ["sqlmap", "nikto", "masscan", "nuclei", "acunetix", "dirbuster"]
            .iter()
            .any(|b| ua.contains(b))
    {
        Some(("CRS-913100", "Scanner User-Agent detected"))
    } else if settings.waf_block_traversal
        && (combined.contains("../")
            || combined.contains("..\\")
            || combined.contains("%2e%2e%2f")
            || combined.contains("/etc/passwd"))
    {
        Some(("CRS-930110", "Path traversal attempt detected"))
    } else if settings.waf_block_sqli
        && (combined.contains("union select")
            || combined.contains("' or 1=1")
            || combined.contains("\" or 1=1")
            || combined.contains("drop table")
            || combined.contains("sleep("))
    {
        Some(("CRS-942100", "SQL injection signature detected"))
    } else if settings.waf_block_xss
        && (combined.contains("<script")
            || combined.contains("javascript:")
            || combined.contains("onerror=")
            || combined.contains("onload="))
    {
        Some(("CRS-941100", "XSS payload detected"))
    } else if settings.waf_block_rce
        && (combined.contains(";cat ")
            || combined.contains("|sh")
            || combined.contains("$(curl")
            || combined.contains("/bin/bash"))
    {
        Some(("CRS-932100", "Command injection signature detected"))
    } else {
        None
    };

    match hit {
        None => EdgeVerdict {
            allowed: true,
            action: "allow",
            rule_id: None,
            reason: "Clean".to_string(),
        },
        Some((rule_id, msg)) if settings.waf_mode == WafMode::Detection => EdgeVerdict {
            allowed: true,
            action: "waf_detected",
            rule_id: Some(rule_id),
            reason: format!("Detection only: {msg}"),
        },
        Some((rule_id, msg)) => EdgeVerdict {
            allowed: false,
            action: "waf_blocked",
            rule_id: Some(rule_id),
            reason: format!("Blocked by WAF: {msg}"),
        },
    }
}

pub fn parse_device(user_agent: &str) -> ParsedDevice {
    let ua = user_agent.to_ascii_lowercase();
    let is_bot = ["bot", "crawl", "spider", "sqlmap", "nikto", "curl", "python-requests", "nuclei"]
        .iter()
        .any(|k| ua.contains(k));
    let device_type = if is_bot {
        "bot"
    } else if ua.contains("ipad") || ua.contains("tablet") {
        "tablet"
    } else if ua.contains("mobile") || ua.contains("iphone") || ua.contains("android") {
        "mobile"
    } else {
        "desktop"
    };

    let os_name = if ua.contains("windows") {
        "Windows"
    } else if ua.contains("android") {
        "Android"
    } else if ua.contains("iphone") || ua.contains("ipad") {
        "iOS"
    } else if ua.contains("mac os") || ua.contains("macintosh") {
        "macOS"
    } else if ua.contains("linux") {
        "Linux"
    } else {
        "Unknown"
    };

    let browser_name = if ua.contains("edg/") {
        "Edge"
    } else if ua.contains("firefox/") {
        "Firefox"
    } else if ua.contains("opr/") || ua.contains("opera") {
        "Opera"
    } else if ua.contains("chrome/") {
        "Chrome"
    } else if ua.contains("safari/") {
        "Safari"
    } else if ua.contains("curl") {
        "curl"
    } else {
        "Other"
    };

    ParsedDevice {
        device_type,
        os_name,
        browser_name,
    }
}
