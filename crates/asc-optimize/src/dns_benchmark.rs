//! DNS latency benchmark and safe cross-platform DNS advisory planner.
//!
//! Online probing is strictly opt-in (`benchmark_dns_online`). Tests and
//! offline environments use [`benchmark_dns_with_probe`] with a deterministic
//! probe closure.

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::command::CommandSpec;

/// A curated public DNS resolver candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolver {
    pub id: String,
    pub name: String,
    pub primary_ip: String,
    pub secondary_ip: String,
    pub doh_url: String,
    pub privacy_note: String,
}

/// Curated set of privacy-conscious, high-availability public DNS resolvers.
pub fn curated_resolvers() -> Vec<DnsResolver> {
    vec![
        DnsResolver {
            id: "cloudflare".into(),
            name: "Cloudflare".into(),
            primary_ip: "1.1.1.1".into(),
            secondary_ip: "1.0.0.1".into(),
            doh_url: "https://cloudflare-dns.com/dns-query".into(),
            privacy_note: "No IP logging; supports DNSSEC and DoH/DoT.".into(),
        },
        DnsResolver {
            id: "quad9".into(),
            name: "Quad9".into(),
            primary_ip: "9.9.9.9".into(),
            secondary_ip: "149.112.112.112".into(),
            doh_url: "https://dns.quad9.net/dns-query".into(),
            privacy_note: "Swiss non-profit with built-in malware domain blocking.".into(),
        },
        DnsResolver {
            id: "google".into(),
            name: "Google Public DNS".into(),
            primary_ip: "8.8.8.8".into(),
            secondary_ip: "8.8.4.4".into(),
            doh_url: "https://dns.google/dns-query".into(),
            privacy_note: "Global anycast DNS with DNSSEC validation.".into(),
        },
        DnsResolver {
            id: "adguard".into(),
            name: "AdGuard DNS".into(),
            primary_ip: "94.140.14.14".into(),
            secondary_ip: "94.140.15.15".into(),
            doh_url: "https://dns.adguard-dns.com/dns-query".into(),
            privacy_note: "Blocks ads, trackers and phishing domains at DNS level.".into(),
        },
    ]
}

/// Measured latency for one resolver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsProbeResult {
    pub resolver: DnsResolver,
    pub latency_ms: Option<f64>,
    pub reachable: bool,
    pub error: Option<String>,
}

/// Ranked DNS benchmark output with safe per-platform advisory commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsBenchmarkReport {
    pub results: Vec<DnsProbeResult>,
    pub recommended: Option<DnsResolver>,
    pub advisory_commands: Vec<String>,
}

/// Run the DNS benchmark using a caller-provided probe function returning
/// latency in milliseconds (`Ok(ms)`) or an error message (`Err(msg)`).
pub fn benchmark_dns_with_probe<F>(resolvers: &[DnsResolver], mut probe: F) -> DnsBenchmarkReport
where
    F: FnMut(&DnsResolver) -> std::result::Result<f64, String>,
{
    let mut results: Vec<DnsProbeResult> = resolvers
        .iter()
        .cloned()
        .map(|resolver| match probe(&resolver) {
            Ok(ms) if ms.is_finite() && ms >= 0.0 => DnsProbeResult {
                resolver,
                latency_ms: Some((ms * 100.0).round() / 100.0),
                reachable: true,
                error: None,
            },
            Ok(_) => DnsProbeResult {
                resolver,
                latency_ms: None,
                reachable: false,
                error: Some("invalid latency sample".into()),
            },
            Err(err) => DnsProbeResult {
                resolver,
                latency_ms: None,
                reachable: false,
                error: Some(err),
            },
        })
        .collect();

    results.sort_by(|a, b| match (a.reachable, b.reachable) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a
            .latency_ms
            .partial_cmp(&b.latency_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.resolver.id.cmp(&b.resolver.id)),
        (false, false) => a.resolver.id.cmp(&b.resolver.id),
    });

    let recommended = results
        .iter()
        .find(|entry| entry.reachable)
        .map(|entry| entry.resolver.clone());
    let advisory_commands = recommended
        .as_ref()
        .map(dns_apply_advisories)
        .unwrap_or_default();

    DnsBenchmarkReport {
        results,
        recommended,
        advisory_commands,
    }
}

/// Opt-in online DNS latency benchmark measuring TCP connect time to port 53
/// (falling back to port 443) for each curated resolver.
pub fn benchmark_dns_online(timeout: Duration) -> DnsBenchmarkReport {
    let resolvers = curated_resolvers();
    benchmark_dns_with_probe(&resolvers, |resolver| {
        let mut last_err = None;
        for port in [53u16, 443u16] {
            let addr_text = format!("{}:{port}", resolver.primary_ip);
            let Ok(addr) = addr_text.parse::<SocketAddr>() else {
                return Err(format!("invalid resolver IP {}", resolver.primary_ip));
            };
            let started = Instant::now();
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(_stream) => return Ok(started.elapsed().as_secs_f64() * 1000.0),
                Err(error) => last_err = Some(error.to_string()),
            }
        }
        Err(last_err.unwrap_or_else(|| "unreachable".into()))
    })
}

/// Safe advisory commands showing how to configure a chosen resolver on each OS.
pub fn dns_apply_advisories(resolver: &DnsResolver) -> Vec<String> {
    vec![
        format!(
            "Linux (systemd-resolved): sudo resolvectl dns <iface> {} {}",
            resolver.primary_ip, resolver.secondary_ip
        ),
        format!(
            "Linux (NetworkManager): sudo nmcli con mod <conn> ipv4.dns \"{} {}\" && sudo nmcli con up <conn>",
            resolver.primary_ip, resolver.secondary_ip
        ),
        format!(
            "macOS: {}",
            macos_dns_advisory("Wi-Fi", &resolver.primary_ip, &resolver.secondary_ip).display()
        ),
        format!(
            "Windows: netsh interface ip set dns name=\"Ethernet\" static {} && netsh interface ip add dns name=\"Ethernet\" {} index=2",
            resolver.primary_ip, resolver.secondary_ip
        ),
    ]
}

/// Build an advisory `networksetup -setdnsservers` spec for macOS.
pub fn macos_dns_advisory(service: &str, primary: &str, secondary: &str) -> CommandSpec {
    CommandSpec::new("networksetup")
        .arg("-setdnsservers")
        .arg(service)
        .arg(primary)
        .arg(secondary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_resolvers_include_expected_providers() {
        let list = curated_resolvers();
        let ips: Vec<&str> = list.iter().map(|r| r.primary_ip.as_str()).collect();
        assert_eq!(ips, vec!["1.1.1.1", "9.9.9.9", "8.8.8.8", "94.140.14.14"]);
    }

    #[test]
    fn benchmark_ranks_fastest_reachable_resolver_and_puts_failures_last() {
        let resolvers = curated_resolvers();
        let report = benchmark_dns_with_probe(&resolvers, |r| match r.id.as_str() {
            "cloudflare" => Ok(18.4),
            "quad9" => Ok(9.25),
            "google" => Err("timed out".into()),
            "adguard" => Ok(24.1),
            _ => Err("unknown".into()),
        });

        assert_eq!(report.results.len(), 4);
        assert_eq!(report.results[0].resolver.id, "quad9");
        assert_eq!(report.results[0].latency_ms, Some(9.25));
        assert_eq!(report.results[1].resolver.id, "cloudflare");
        assert_eq!(report.results[2].resolver.id, "adguard");
        assert_eq!(report.results[3].resolver.id, "google");
        assert!(!report.results[3].reachable);
        assert_eq!(
            report.recommended.as_ref().map(|r| r.primary_ip.as_str()),
            Some("9.9.9.9")
        );
        assert!(report
            .advisory_commands
            .iter()
            .any(|cmd| cmd.contains("networksetup -setdnsservers Wi-Fi 9.9.9.9 149.112.112.112")));
    }
}
