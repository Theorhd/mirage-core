//! Pure Sans-I/O routing rules parser, evaluator, and client profile exporter.
//!
//! Parses `route-rules.conf` into an ordered rule table (first-match wins),
//! evaluates pre-DNS and post-DNS transport decisions, and exports deterministic
//! Clash/Mihomo and Shadowrocket client rules.
//!
//! Anti-SSRF protections in [`crate::egress::EgressPolicy`] always run outside
//! and above this module and cannot be bypassed by any routing rule.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::egress::{is_valid_domain, normalize_ip, TransportProtocol};

/// Maximum number of rules accepted in a single `route-rules.conf` file.
pub const MAX_ROUTE_RULES: usize = 4096;

/// Named routing profile or explicit transport action assigned to a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteProfile {
    /// Video streaming: denies UDP/443 (QUIC) to force HTTPS/TCP + Vision DirectCopy.
    Streaming,
    /// Real-time VoIP/calls: allows all UDP (incl. 443), extended UDP idle timeout, tighter TCP keepalive.
    Voip,
    /// Real-time gaming: allows all UDP (incl. 443), extended UDP idle timeout, lower-bufferbloat UDP buffer.
    Gaming,
    /// Explicitly allows TCP and UDP (overrides global `block_quic`).
    Allow,
    /// Denies UDP/443 (QUIC) only, allows all other TCP and UDP.
    BlockQuic,
    /// Allows TCP, denies all UDP.
    TcpOnly,
    /// Allows UDP, denies all TCP.
    UdpOnly,
    /// Denies both TCP and UDP.
    Block,
    /// Client-side direct bypass (`DIRECT`); treated as `Allow` if traffic reaches the server.
    Direct,
}

impl RouteProfile {
    fn parse(token: &str) -> Option<Self> {
        if token.eq_ignore_ascii_case("streaming") {
            Some(Self::Streaming)
        } else if token.eq_ignore_ascii_case("voip") {
            Some(Self::Voip)
        } else if token.eq_ignore_ascii_case("gaming") {
            Some(Self::Gaming)
        } else if token.eq_ignore_ascii_case("allow") {
            Some(Self::Allow)
        } else if token.eq_ignore_ascii_case("block-quic") {
            Some(Self::BlockQuic)
        } else if token.eq_ignore_ascii_case("tcp-only") {
            Some(Self::TcpOnly)
        } else if token.eq_ignore_ascii_case("udp-only") {
            Some(Self::UdpOnly)
        } else if token.eq_ignore_ascii_case("block") {
            Some(Self::Block)
        } else if token.eq_ignore_ascii_case("direct") {
            Some(Self::Direct)
        } else {
            None
        }
    }

    /// Evaluates whether this profile permits `(port, proto)`.
    #[must_use]
    pub const fn evaluate_transport(self, port: u16, proto: TransportProtocol) -> RouteDecision {
        let deny = match self {
            Self::Streaming | Self::BlockQuic => {
                if matches!(proto, TransportProtocol::Udp) && port == 443 {
                    Some(RouteDenyReason::QuicBlocked)
                } else {
                    None
                }
            }
            Self::Voip | Self::Gaming | Self::Allow | Self::Direct => None,
            Self::TcpOnly => match proto {
                TransportProtocol::Tcp => None,
                TransportProtocol::Udp => Some(RouteDenyReason::RuleBlocked),
            },
            Self::UdpOnly => match proto {
                TransportProtocol::Tcp => Some(RouteDenyReason::RuleBlocked),
                TransportProtocol::Udp => None,
            },
            Self::Block => Some(RouteDenyReason::RuleBlocked),
        };
        RouteDecision {
            profile: self,
            deny,
        }
    }
}

/// Fallback policy applied when no rule matches a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultPolicy {
    /// Inherit `vless.block_quic` from `config.toml`.
    Inherit,
    /// Apply an explicit [`RouteProfile`] to unmatched targets.
    Profile(RouteProfile),
}

impl DefaultPolicy {
    #[must_use]
    const fn resolve(self, fallback_block_quic: bool) -> RouteProfile {
        match self {
            Self::Inherit => {
                if fallback_block_quic {
                    RouteProfile::BlockQuic
                } else {
                    RouteProfile::Allow
                }
            }
            Self::Profile(profile) => profile,
        }
    }
}

/// Sanitized reason a target was denied by [`RouteTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDenyReason {
    /// Denied specifically as QUIC (UDP port 443) by `streaming` or `block-quic`.
    QuicBlocked,
    /// Denied by `tcp-only`, `udp-only`, or `block`.
    RuleBlocked,
}

/// Result of evaluating a target against [`RouteTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision {
    /// Selected routing profile for socket/timeout tuning.
    pub profile: RouteProfile,
    /// `Some(reason)` when the target must be rejected; `None` when allowed.
    pub deny: Option<RouteDenyReason>,
}

/// Result of pre-DNS routing evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreDnsDecision {
    /// A definitive routing decision was reached without waiting for DNS.
    Final(RouteDecision),
    /// A CIDR rule precedes any matching domain/port rule; resolve DNS first.
    NeedDns,
}

/// Category of syntax or validation failure in `route-rules.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteErrorKind {
    /// Malformed `default = ...` or unrecognized directive.
    InvalidDirective,
    /// More than one `default = ...` directive present.
    DuplicateDefault,
    /// Matcher prefix is not one of `domain:`, `exact:`, `cidr:`, `port:`, `tcp:`, `udp:`.
    UnknownMatcher,
    /// Domain failed strict RFC 1035/1123 FQDN validation.
    InvalidDomain,
    /// CIDR address or prefix length is invalid.
    InvalidCidr,
    /// Port number or range is invalid (`0`, out of range, or `start > end`).
    InvalidPort,
    /// Profile or action name is unrecognized.
    UnknownProfile,
    /// Rule line did not contain exactly `<matcher> <profile>`.
    MalformedLine,
    /// Rule count exceeded [`MAX_ROUTE_RULES`].
    TooManyRules,
}

impl RouteErrorKind {
    /// Returns a static, PII-free error description.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidDirective => "invalid directive",
            Self::DuplicateDefault => "duplicate default directive",
            Self::UnknownMatcher => "unknown rule matcher",
            Self::InvalidDomain => "invalid domain name",
            Self::InvalidCidr => "invalid CIDR range",
            Self::InvalidPort => "invalid port or port range",
            Self::UnknownProfile => "unknown route profile or action",
            Self::MalformedLine => "malformed rule line",
            Self::TooManyRules => "too many route rules",
        }
    }
}

/// Sanitized parse error for `route-rules.conf` (line number + category, zero PII).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteError {
    /// 1-based line number where validation failed.
    pub line: usize,
    /// Static error category.
    pub kind: RouteErrorKind,
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "route rules line {}: {}", self.line, self.kind.as_str())
    }
}

impl core::error::Error for RouteError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteMatcher {
    DomainSuffix(String),
    DomainExact(String),
    CidrV4 {
        net: u32,
        mask: u32,
        prefix: u8,
    },
    CidrV6 {
        net: u128,
        mask: u128,
        prefix: u8,
    },
    PortRange {
        proto: Option<TransportProtocol>,
        start: u16,
        end: u16,
    },
}

impl RouteMatcher {
    const fn is_cidr(&self) -> bool {
        matches!(self, Self::CidrV4 { .. } | Self::CidrV6 { .. })
    }

    fn matches_non_cidr(&self, domain: Option<&str>, port: u16, proto: TransportProtocol) -> bool {
        match self {
            Self::DomainSuffix(suffix) => domain.is_some_and(|d| domain_suffix_matches(d, suffix)),
            Self::DomainExact(exact) => domain.is_some_and(|d| domain_exact_matches(d, exact)),
            Self::PortRange {
                proto: rule_proto,
                start,
                end,
            } => {
                let proto_ok = rule_proto.is_none_or(|rp| rp == proto);
                proto_ok && port >= *start && port <= *end
            }
            Self::CidrV4 { .. } | Self::CidrV6 { .. } => false,
        }
    }

    fn matches_ip(&self, canonical_ip: IpAddr) -> bool {
        match (self, canonical_ip) {
            (Self::CidrV4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::CidrV6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }

    fn matches(
        &self,
        domain: Option<&str>,
        canonical_ip: IpAddr,
        port: u16,
        proto: TransportProtocol,
    ) -> bool {
        if self.is_cidr() {
            self.matches_ip(canonical_ip)
        } else {
            self.matches_non_cidr(domain, port, proto)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteRule {
    matcher: RouteMatcher,
    profile: RouteProfile,
}

/// Compiled, immutable, first-match-wins routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTable {
    default_policy: DefaultPolicy,
    rules: Vec<RouteRule>,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::default_inherit()
    }
}

impl RouteTable {
    /// Returns an empty routing table that inherits `config.toml`'s `block_quic`.
    #[must_use]
    pub const fn default_inherit() -> Self {
        Self {
            default_policy: DefaultPolicy::Inherit,
            rules: Vec::new(),
        }
    }

    /// Parses and validates a `route-rules.conf` text payload.
    pub fn parse(input: &str) -> Result<Self, RouteError> {
        let mut default_policy = DefaultPolicy::Inherit;
        let mut default_seen = false;
        let mut rules = Vec::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line = idx.saturating_add(1);
            if raw_line.as_bytes().contains(&0) {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::MalformedLine,
                });
            }

            let without_comment = raw_line.split_once('#').map_or(raw_line, |(head, _)| head);
            if without_comment
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t' && b != b'\r') || b == 0x7f)
            {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::MalformedLine,
                });
            }

            let trimmed = without_comment.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some((lhs, rhs)) = trimmed.split_once('=') {
                if !lhs.trim().eq_ignore_ascii_case("default") {
                    return Err(RouteError {
                        line,
                        kind: RouteErrorKind::InvalidDirective,
                    });
                }
                if default_seen {
                    return Err(RouteError {
                        line,
                        kind: RouteErrorKind::DuplicateDefault,
                    });
                }
                let val = rhs.trim();
                default_policy = if val.eq_ignore_ascii_case("inherit") {
                    DefaultPolicy::Inherit
                } else {
                    let profile = RouteProfile::parse(val).ok_or(RouteError {
                        line,
                        kind: RouteErrorKind::InvalidDirective,
                    })?;
                    DefaultPolicy::Profile(profile)
                };
                default_seen = true;
                continue;
            }

            let mut parts = trimmed.split_ascii_whitespace();
            let Some(matcher_tok) = parts.next() else {
                continue;
            };
            let Some(profile_tok) = parts.next() else {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::MalformedLine,
                });
            };
            if parts.next().is_some() {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::MalformedLine,
                });
            }

            if rules.len() >= MAX_ROUTE_RULES {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::TooManyRules,
                });
            }

            let matcher = parse_matcher(matcher_tok, line)?;
            let profile = RouteProfile::parse(profile_tok).ok_or(RouteError {
                line,
                kind: RouteErrorKind::UnknownProfile,
            })?;
            rules.push(RouteRule { matcher, profile });
        }

        Ok(Self {
            default_policy,
            rules,
        })
    }

    /// Returns the number of compiled rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no explicit rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns the configured fallback policy.
    #[must_use]
    pub const fn default_policy(&self) -> DefaultPolicy {
        self.default_policy
    }

    /// Evaluates routing rules before DNS resolution.
    ///
    /// Returns [`PreDnsDecision::Final`] whenever a definitive first-match result
    /// is known without DNS (literal IP, domain/port rule matched before any CIDR
    /// rule, or no CIDR rules present at all). Returns [`PreDnsDecision::NeedDns`]
    /// only when an earlier CIDR rule could take precedence over later rules.
    #[must_use]
    pub fn evaluate_pre_dns(
        &self,
        domain: Option<&str>,
        literal_ip: Option<IpAddr>,
        port: u16,
        proto: TransportProtocol,
        fallback_block_quic: bool,
    ) -> PreDnsDecision {
        if let Some(ip) = literal_ip {
            return PreDnsDecision::Final(self.evaluate(
                domain,
                ip,
                port,
                proto,
                fallback_block_quic,
            ));
        }

        for rule in &self.rules {
            if rule.matcher.is_cidr() {
                return PreDnsDecision::NeedDns;
            }
            if rule.matcher.matches_non_cidr(domain, port, proto) {
                return PreDnsDecision::Final(rule.profile.evaluate_transport(port, proto));
            }
        }

        let fallback = self.default_policy.resolve(fallback_block_quic);
        PreDnsDecision::Final(fallback.evaluate_transport(port, proto))
    }

    /// Evaluates routing rules against a resolved or literal IP and optional domain.
    #[must_use]
    pub fn evaluate(
        &self,
        domain: Option<&str>,
        ip: IpAddr,
        port: u16,
        proto: TransportProtocol,
        fallback_block_quic: bool,
    ) -> RouteDecision {
        let canonical_ip = normalize_ip(ip);
        for rule in &self.rules {
            if rule.matcher.matches(domain, canonical_ip, port, proto) {
                return rule.profile.evaluate_transport(port, proto);
            }
        }
        let fallback = self.default_policy.resolve(fallback_block_quic);
        fallback.evaluate_transport(port, proto)
    }

    /// Renders Clash/Mihomo YAML `rules:` list entries from this table.
    #[must_use]
    pub fn export_clash_rules(&self, fallback_block_quic: bool) -> String {
        let mut out = String::with_capacity(self.rules.len().saturating_mul(64).saturating_add(96));
        export_rules_with_dialect(self, fallback_block_quic, ExportDialect::Clash, &mut out);
        out
    }

    /// Renders a Shadowrocket `[Rule]` configuration block from this table.
    #[must_use]
    pub fn export_shadowrocket_conf(&self, fallback_block_quic: bool) -> String {
        let mut out = String::with_capacity(self.rules.len().saturating_mul(64).saturating_add(96));
        out.push_str("[Rule]\n");
        export_rules_with_dialect(
            self,
            fallback_block_quic,
            ExportDialect::Shadowrocket,
            &mut out,
        );
        out
    }
}

fn parse_matcher(token: &str, line: usize) -> Result<RouteMatcher, RouteError> {
    let Some((prefix, value)) = token.split_once(':') else {
        return Err(RouteError {
            line,
            kind: RouteErrorKind::UnknownMatcher,
        });
    };

    if prefix.eq_ignore_ascii_case("domain") {
        Ok(RouteMatcher::DomainSuffix(parse_domain(value, line)?))
    } else if prefix.eq_ignore_ascii_case("exact") {
        Ok(RouteMatcher::DomainExact(parse_domain(value, line)?))
    } else if prefix.eq_ignore_ascii_case("cidr") {
        parse_cidr(value, line)
    } else if prefix.eq_ignore_ascii_case("port") {
        parse_port_range(None, value, line)
    } else if prefix.eq_ignore_ascii_case("tcp") {
        parse_port_range(Some(TransportProtocol::Tcp), value, line)
    } else if prefix.eq_ignore_ascii_case("udp") {
        parse_port_range(Some(TransportProtocol::Udp), value, line)
    } else {
        Err(RouteError {
            line,
            kind: RouteErrorKind::UnknownMatcher,
        })
    }
}

fn parse_domain(value: &str, line: usize) -> Result<String, RouteError> {
    if value.ends_with('.') || !is_valid_domain(value) {
        return Err(RouteError {
            line,
            kind: RouteErrorKind::InvalidDomain,
        });
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_cidr(value: &str, line: usize) -> Result<RouteMatcher, RouteError> {
    let Some((ip_str, prefix_str)) = value.split_once('/') else {
        return Err(RouteError {
            line,
            kind: RouteErrorKind::InvalidCidr,
        });
    };
    let ip = ip_str.parse::<IpAddr>().map_err(|_| RouteError {
        line,
        kind: RouteErrorKind::InvalidCidr,
    })?;
    let prefix = prefix_str.parse::<u8>().map_err(|_| RouteError {
        line,
        kind: RouteErrorKind::InvalidCidr,
    })?;

    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::InvalidCidr,
                });
            }
            let mask = ipv4_prefix_mask(prefix);
            let net = u32::from(v4) & mask;
            Ok(RouteMatcher::CidrV4 { net, mask, prefix })
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(RouteError {
                    line,
                    kind: RouteErrorKind::InvalidCidr,
                });
            }
            let mask = ipv6_prefix_mask(prefix);
            let net = u128::from(v6) & mask;
            Ok(RouteMatcher::CidrV6 { net, mask, prefix })
        }
    }
}

const fn ipv4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        let shift = 32u32.saturating_sub(prefix as u32);
        match u32::MAX.checked_shl(shift) {
            Some(m) => m,
            None => 0,
        }
    }
}

const fn ipv6_prefix_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        let shift = 128u32.saturating_sub(prefix as u32);
        match u128::MAX.checked_shl(shift) {
            Some(m) => m,
            None => 0,
        }
    }
}

fn parse_port_range(
    proto: Option<TransportProtocol>,
    value: &str,
    line: usize,
) -> Result<RouteMatcher, RouteError> {
    let (start, end) = if let Some((s_str, e_str)) = value.split_once('-') {
        let s = s_str.parse::<u16>().map_err(|_| RouteError {
            line,
            kind: RouteErrorKind::InvalidPort,
        })?;
        let e = e_str.parse::<u16>().map_err(|_| RouteError {
            line,
            kind: RouteErrorKind::InvalidPort,
        })?;
        (s, e)
    } else {
        let p = value.parse::<u16>().map_err(|_| RouteError {
            line,
            kind: RouteErrorKind::InvalidPort,
        })?;
        (p, p)
    };

    if start == 0 || end == 0 || start > end {
        return Err(RouteError {
            line,
            kind: RouteErrorKind::InvalidPort,
        });
    }

    Ok(RouteMatcher::PortRange { proto, start, end })
}

fn trim_trailing_dot(domain: &str) -> &str {
    domain.strip_suffix('.').unwrap_or(domain)
}

fn domain_exact_matches(domain: &str, exact: &str) -> bool {
    trim_trailing_dot(domain).eq_ignore_ascii_case(exact)
}

fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    let host = trim_trailing_dot(domain);
    if host.eq_ignore_ascii_case(suffix) {
        return true;
    }
    if host.len() <= suffix.len() {
        return false;
    }
    let split_at = host.len().saturating_sub(suffix.len());
    let dot_idx = split_at.saturating_sub(1);
    host.as_bytes().get(dot_idx) == Some(&b'.')
        && host
            .get(split_at..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

#[derive(Debug, Clone, Copy)]
enum ExportDialect {
    Clash,
    Shadowrocket,
}

impl ExportDialect {
    const fn line_prefix(self) -> &'static str {
        match self {
            Self::Clash => "  - ",
            Self::Shadowrocket => "",
        }
    }

    const fn proto_kw(self) -> &'static str {
        match self {
            Self::Clash => "NETWORK",
            Self::Shadowrocket => "PROTOCOL",
        }
    }

    const fn port_kw(self) -> &'static str {
        match self {
            Self::Clash => "DST-PORT",
            Self::Shadowrocket => "DEST-PORT",
        }
    }

    const fn final_kw(self) -> &'static str {
        match self {
            Self::Clash => "MATCH",
            Self::Shadowrocket => "FINAL",
        }
    }
}

fn format_port_spec(start: u16, end: u16, out: &mut String) {
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

fn format_standalone_rule(
    matcher: &RouteMatcher,
    action: &str,
    dialect: ExportDialect,
    out: &mut String,
) {
    let pfx = dialect.line_prefix();
    let proto_kw = dialect.proto_kw();
    let port_kw = dialect.port_kw();

    match matcher {
        RouteMatcher::DomainSuffix(d) => {
            let _ = writeln!(out, "{pfx}DOMAIN-SUFFIX,{d},{action}");
        }
        RouteMatcher::DomainExact(d) => {
            let _ = writeln!(out, "{pfx}DOMAIN,{d},{action}");
        }
        RouteMatcher::CidrV4 { net, prefix, .. } => {
            let addr = Ipv4Addr::from(*net);
            let _ = writeln!(out, "{pfx}IP-CIDR,{addr}/{prefix},{action},no-resolve");
        }
        RouteMatcher::CidrV6 { net, prefix, .. } => {
            let addr = Ipv6Addr::from(*net);
            let _ = writeln!(out, "{pfx}IP-CIDR6,{addr}/{prefix},{action},no-resolve");
        }
        RouteMatcher::PortRange {
            proto: None,
            start,
            end,
        } => {
            out.push_str(pfx);
            out.push_str(port_kw);
            out.push(',');
            format_port_spec(*start, *end, out);
            let _ = writeln!(out, ",{action}");
        }
        RouteMatcher::PortRange {
            proto: Some(p),
            start,
            end,
        } => {
            let p_str = match p {
                TransportProtocol::Tcp => "TCP",
                TransportProtocol::Udp => "UDP",
            };
            out.push_str(pfx);
            let _ = write!(out, "AND,(({proto_kw},{p_str}),({port_kw},");
            format_port_spec(*start, *end, out);
            let _ = writeln!(out, ")),{action}");
        }
    }
}

fn format_and_atom(matcher: &RouteMatcher, dialect: ExportDialect, out: &mut String) {
    let port_kw = dialect.port_kw();
    match matcher {
        RouteMatcher::DomainSuffix(d) => {
            let _ = write!(out, "(DOMAIN-SUFFIX,{d})");
        }
        RouteMatcher::DomainExact(d) => {
            let _ = write!(out, "(DOMAIN,{d})");
        }
        RouteMatcher::CidrV4 { net, prefix, .. } => {
            let addr = Ipv4Addr::from(*net);
            let _ = write!(out, "(IP-CIDR,{addr}/{prefix},no-resolve)");
        }
        RouteMatcher::CidrV6 { net, prefix, .. } => {
            let addr = Ipv6Addr::from(*net);
            let _ = write!(out, "(IP-CIDR6,{addr}/{prefix},no-resolve)");
        }
        RouteMatcher::PortRange {
            proto: None,
            start,
            end,
        } => {
            let _ = write!(out, "({port_kw},");
            format_port_spec(*start, *end, out);
            out.push(')');
        }
        RouteMatcher::PortRange {
            proto: Some(p),
            start,
            end,
        } => {
            let proto_kw = dialect.proto_kw();
            let p_str = match p {
                TransportProtocol::Tcp => "TCP",
                TransportProtocol::Udp => "UDP",
            };
            let _ = write!(out, "({proto_kw},{p_str}),({port_kw},");
            format_port_spec(*start, *end, out);
            out.push(')');
        }
    }
}

fn export_rules_with_dialect(
    table: &RouteTable,
    fallback_block_quic: bool,
    dialect: ExportDialect,
    out: &mut String,
) {
    let pfx = dialect.line_prefix();
    let proto_kw = dialect.proto_kw();
    let port_kw = dialect.port_kw();
    let final_kw = dialect.final_kw();

    for rule in &table.rules {
        match rule.profile {
            RouteProfile::Voip | RouteProfile::Gaming | RouteProfile::Allow => {
                format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
            }
            RouteProfile::Direct => {
                format_standalone_rule(&rule.matcher, "DIRECT", dialect, out);
            }
            RouteProfile::Block => {
                format_standalone_rule(&rule.matcher, "REJECT", dialect, out);
            }
            RouteProfile::Streaming | RouteProfile::BlockQuic => match &rule.matcher {
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Tcp),
                    ..
                } => {
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Udp),
                    start,
                    end,
                } => {
                    if *start == 443 && *end == 443 {
                        format_standalone_rule(&rule.matcher, "REJECT", dialect, out);
                    } else if *start <= 443 && *end >= 443 {
                        let _ = writeln!(out, "{pfx}AND,(({proto_kw},UDP),({port_kw},443)),REJECT");
                        format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                    } else {
                        format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                    }
                }
                RouteMatcher::PortRange {
                    proto: None,
                    start,
                    end,
                } => {
                    if *start <= 443 && *end >= 443 {
                        let _ = writeln!(out, "{pfx}AND,(({proto_kw},UDP),({port_kw},443)),REJECT");
                    }
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
                _ => {
                    out.push_str(pfx);
                    out.push_str("AND,(");
                    format_and_atom(&rule.matcher, dialect, out);
                    let _ = writeln!(out, ",({proto_kw},UDP),({port_kw},443)),REJECT");
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
            },
            RouteProfile::TcpOnly => match &rule.matcher {
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Tcp),
                    ..
                } => {
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Udp),
                    ..
                } => {
                    format_standalone_rule(&rule.matcher, "REJECT", dialect, out);
                }
                _ => {
                    out.push_str(pfx);
                    out.push_str("AND,(");
                    format_and_atom(&rule.matcher, dialect, out);
                    let _ = writeln!(out, ",({proto_kw},UDP)),REJECT");
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
            },
            RouteProfile::UdpOnly => match &rule.matcher {
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Udp),
                    ..
                } => {
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
                RouteMatcher::PortRange {
                    proto: Some(TransportProtocol::Tcp),
                    ..
                } => {
                    format_standalone_rule(&rule.matcher, "REJECT", dialect, out);
                }
                _ => {
                    out.push_str(pfx);
                    out.push_str("AND,(");
                    format_and_atom(&rule.matcher, dialect, out);
                    let _ = writeln!(out, ",({proto_kw},TCP)),REJECT");
                    format_standalone_rule(&rule.matcher, "PROXY", dialect, out);
                }
            },
        }
    }

    match table.default_policy.resolve(fallback_block_quic) {
        RouteProfile::Streaming | RouteProfile::BlockQuic => {
            let _ = writeln!(out, "{pfx}AND,(({proto_kw},UDP),({port_kw},443)),REJECT");
            let _ = writeln!(out, "{pfx}{final_kw},PROXY");
        }
        RouteProfile::TcpOnly => {
            let _ = writeln!(out, "{pfx}{proto_kw},UDP,REJECT");
            let _ = writeln!(out, "{pfx}{final_kw},PROXY");
        }
        RouteProfile::UdpOnly => {
            let _ = writeln!(out, "{pfx}{proto_kw},TCP,REJECT");
            let _ = writeln!(out, "{pfx}{final_kw},PROXY");
        }
        RouteProfile::Block => {
            let _ = writeln!(out, "{pfx}{final_kw},REJECT");
        }
        RouteProfile::Direct => {
            let _ = writeln!(out, "{pfx}{final_kw},DIRECT");
        }
        RouteProfile::Voip | RouteProfile::Gaming | RouteProfile::Allow => {
            let _ = writeln!(out, "{pfx}{final_kw},PROXY");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::AddrParseError;

    #[test]
    fn parses_all_matchers_profiles_and_inline_comments() -> Result<(), RouteError> {
        let conf = "\
# Leading comment
default = block-quic # inline comment

domain:YouTube.COM        streaming   # video
exact:STUN.L.Google.com   voip
cidr:17.0.0.0/8           voip
cidr:2606:4700::/32       gaming
port:53                   allow
tcp:8080-8090             tcp-only
udp:3478-3497             udp-only
domain:ads.example.com    block
exact:bank.example.com    direct
";
        let table = RouteTable::parse(conf)?;
        assert_eq!(
            table.default_policy(),
            DefaultPolicy::Profile(RouteProfile::BlockQuic)
        );
        assert_eq!(table.len(), 9);
        assert!(!table.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_invalid_directives_matchers_and_limits() {
        let cases = [
            (
                "default = block-quic\ndefault = allow\n",
                2,
                RouteErrorKind::DuplicateDefault,
            ),
            ("default = bogus\n", 1, RouteErrorKind::InvalidDirective),
            ("unknown = foo\n", 1, RouteErrorKind::InvalidDirective),
            ("foo:bar allow\n", 1, RouteErrorKind::UnknownMatcher),
            (
                "domain:bad host.com allow\n",
                1,
                RouteErrorKind::MalformedLine,
            ),
            ("domain:127.0.0.1 allow\n", 1, RouteErrorKind::InvalidDomain),
            (
                "domain:youtube.com. allow\n",
                1,
                RouteErrorKind::InvalidDomain,
            ),
            (
                "exact:bad/host.com allow\n",
                1,
                RouteErrorKind::InvalidDomain,
            ),
            ("cidr:17.0.0.0/33 voip\n", 1, RouteErrorKind::InvalidCidr),
            ("cidr:2001:db8::/129 voip\n", 1, RouteErrorKind::InvalidCidr),
            ("cidr:not-an-ip/24 voip\n", 1, RouteErrorKind::InvalidCidr),
            ("port:0 allow\n", 1, RouteErrorKind::InvalidPort),
            ("udp:5000-4000 voip\n", 1, RouteErrorKind::InvalidPort),
            ("tcp:70000 allow\n", 1, RouteErrorKind::InvalidPort),
            (
                "domain:example.com mystery\n",
                1,
                RouteErrorKind::UnknownProfile,
            ),
            ("domain:example.com\n", 1, RouteErrorKind::MalformedLine),
            (
                "domain:example.com allow extra\n",
                1,
                RouteErrorKind::MalformedLine,
            ),
        ];

        for (src, expected_line, expected_kind) in cases {
            let err = RouteTable::parse(src);
            assert_eq!(
                err,
                Err(RouteError {
                    line: expected_line,
                    kind: expected_kind,
                }),
                "unexpected result for input: {src:?}"
            );
        }

        let mut too_many = String::new();
        for i in 0..=MAX_ROUTE_RULES {
            let port = u16::try_from(i % 60_000).unwrap_or(1).saturating_add(1);
            let _ = writeln!(too_many, "port:{port} allow");
        }
        assert_eq!(
            RouteTable::parse(&too_many),
            Err(RouteError {
                line: MAX_ROUTE_RULES.saturating_add(1),
                kind: RouteErrorKind::TooManyRules,
            })
        );
    }

    #[test]
    fn enforces_strict_domain_boundary_and_exact_matching() -> Result<(), RouteError> {
        let table = RouteTable::parse(
            "default = allow\n\
             exact:api.example.com tcp-only\n\
             domain:youtube.com streaming\n",
        )?;
        let pub_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

        // Exact matches exact only, not subdomains.
        let exact_hit = table.evaluate(
            Some("API.EXAMPLE.COM"),
            pub_ip,
            53,
            TransportProtocol::Udp,
            false,
        );
        assert_eq!(exact_hit.profile, RouteProfile::TcpOnly);
        assert_eq!(exact_hit.deny, Some(RouteDenyReason::RuleBlocked));

        let exact_sub = table.evaluate(
            Some("v2.api.example.com"),
            pub_ip,
            53,
            TransportProtocol::Udp,
            false,
        );
        assert_eq!(exact_sub.profile, RouteProfile::Allow);
        assert_eq!(exact_sub.deny, None);

        // Domain suffix matches apex and subdomains on dot boundary only.
        for host in ["youtube.com", "WWW.YOUTUBE.COM", "rr1.sn-abc.youtube.com"] {
            let d = table.evaluate(Some(host), pub_ip, 443, TransportProtocol::Udp, false);
            assert_eq!(d.profile, RouteProfile::Streaming);
            assert_eq!(d.deny, Some(RouteDenyReason::QuicBlocked));
        }

        let lookalike = table.evaluate(
            Some("notyoutube.com"),
            pub_ip,
            443,
            TransportProtocol::Udp,
            false,
        );
        assert_eq!(lookalike.profile, RouteProfile::Allow);
        assert_eq!(lookalike.deny, None);
        Ok(())
    }

    #[test]
    fn matches_ipv4_ipv6_and_v4_mapped_v6_cidrs() -> Result<(), Box<dyn core::error::Error>> {
        let table = RouteTable::parse(
            "default = block-quic\n\
             cidr:17.0.0.0/8 voip\n\
             cidr:2606:4700::/32 gaming\n",
        )?;

        let apple_v4: IpAddr = "17.253.144.10".parse::<IpAddr>()?;
        let apple_mapped: IpAddr = "::ffff:17.253.144.10".parse::<IpAddr>()?;
        let cf_v6: IpAddr = "2606:4700:4700::1111".parse::<IpAddr>()?;
        let other: IpAddr = "8.8.8.8".parse::<IpAddr>()?;

        assert_eq!(
            table.evaluate(None, apple_v4, 443, TransportProtocol::Udp, true),
            RouteDecision {
                profile: RouteProfile::Voip,
                deny: None,
            }
        );
        assert_eq!(
            table.evaluate(None, apple_mapped, 443, TransportProtocol::Udp, true),
            RouteDecision {
                profile: RouteProfile::Voip,
                deny: None,
            }
        );
        assert_eq!(
            table.evaluate(None, cf_v6, 443, TransportProtocol::Udp, true),
            RouteDecision {
                profile: RouteProfile::Gaming,
                deny: None,
            }
        );
        assert_eq!(
            table.evaluate(None, other, 443, TransportProtocol::Udp, true),
            RouteDecision {
                profile: RouteProfile::BlockQuic,
                deny: Some(RouteDenyReason::QuicBlocked),
            }
        );
        Ok(())
    }

    #[test]
    fn pre_dns_respects_cidr_ordering_and_fast_paths() -> Result<(), RouteError> {
        let table = RouteTable::parse(
            "default = block-quic\n\
             domain:youtube.com streaming\n\
             cidr:1.2.3.0/24 block\n\
             domain:whatsapp.net voip\n",
        )?;

        // Domain BEFORE any CIDR rule resolves pre-DNS immediately.
        assert_eq!(
            table.evaluate_pre_dns(
                Some("www.youtube.com"),
                None,
                443,
                TransportProtocol::Udp,
                false
            ),
            PreDnsDecision::Final(RouteDecision {
                profile: RouteProfile::Streaming,
                deny: Some(RouteDenyReason::QuicBlocked),
            })
        );

        // Domain AFTER a CIDR rule must wait for DNS so CIDR precedence is respected.
        assert_eq!(
            table.evaluate_pre_dns(
                Some("chat.whatsapp.net"),
                None,
                443,
                TransportProtocol::Udp,
                true
            ),
            PreDnsDecision::NeedDns
        );

        // Literal IP resolves pre-DNS immediately without DNS.
        assert_eq!(
            table.evaluate_pre_dns(
                None,
                Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                443,
                TransportProtocol::Tcp,
                false
            ),
            PreDnsDecision::Final(RouteDecision {
                profile: RouteProfile::Block,
                deny: Some(RouteDenyReason::RuleBlocked),
            })
        );

        // Table without CIDR rules resolves unmatched domain pre-DNS via default.
        let no_cidr = RouteTable::parse("default = inherit\ndomain:whatsapp.net voip\n")?;
        assert_eq!(
            no_cidr.evaluate_pre_dns(
                Some("unlisted.example"),
                None,
                443,
                TransportProtocol::Udp,
                true
            ),
            PreDnsDecision::Final(RouteDecision {
                profile: RouteProfile::BlockQuic,
                deny: Some(RouteDenyReason::QuicBlocked),
            })
        );
        assert_eq!(
            no_cidr.evaluate_pre_dns(
                Some("unlisted.example"),
                None,
                443,
                TransportProtocol::Udp,
                false
            ),
            PreDnsDecision::Final(RouteDecision {
                profile: RouteProfile::Allow,
                deny: None,
            })
        );
        Ok(())
    }

    #[test]
    fn transport_policies_apply_correctly_for_every_profile() -> Result<(), RouteError> {
        let table = RouteTable::parse(
            "domain:stream.test streaming\n\
             domain:voip.test voip\n\
             domain:game.test gaming\n\
             domain:allow.test allow\n\
             domain:bq.test block-quic\n\
             domain:tcp.test tcp-only\n\
             domain:udp.test udp-only\n\
             domain:blk.test block\n\
             domain:dir.test direct\n",
        )?;
        let ip = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));

        // streaming & block-quic deny UDP/443 only
        for host in ["stream.test", "bq.test"] {
            assert_eq!(
                table
                    .evaluate(Some(host), ip, 443, TransportProtocol::Udp, false)
                    .deny,
                Some(RouteDenyReason::QuicBlocked)
            );
            assert_eq!(
                table
                    .evaluate(Some(host), ip, 443, TransportProtocol::Tcp, false)
                    .deny,
                None
            );
            assert_eq!(
                table
                    .evaluate(Some(host), ip, 53, TransportProtocol::Udp, false)
                    .deny,
                None
            );
        }
        // voip, gaming, allow, direct allow everything even when fallback_block_quic=true
        for host in ["voip.test", "game.test", "allow.test", "dir.test"] {
            assert_eq!(
                table
                    .evaluate(Some(host), ip, 443, TransportProtocol::Udp, true)
                    .deny,
                None
            );
            assert_eq!(
                table
                    .evaluate(Some(host), ip, 443, TransportProtocol::Tcp, true)
                    .deny,
                None
            );
        }
        // tcp-only blocks all UDP, allows TCP
        assert_eq!(
            table
                .evaluate(Some("tcp.test"), ip, 53, TransportProtocol::Udp, false)
                .deny,
            Some(RouteDenyReason::RuleBlocked)
        );
        assert_eq!(
            table
                .evaluate(Some("tcp.test"), ip, 443, TransportProtocol::Tcp, false)
                .deny,
            None
        );
        // udp-only blocks all TCP, allows UDP
        assert_eq!(
            table
                .evaluate(Some("udp.test"), ip, 443, TransportProtocol::Tcp, false)
                .deny,
            Some(RouteDenyReason::RuleBlocked)
        );
        assert_eq!(
            table
                .evaluate(Some("udp.test"), ip, 443, TransportProtocol::Udp, true)
                .deny,
            None
        );
        // block denies both
        assert_eq!(
            table
                .evaluate(Some("blk.test"), ip, 443, TransportProtocol::Tcp, false)
                .deny,
            Some(RouteDenyReason::RuleBlocked)
        );
        assert_eq!(
            table
                .evaluate(Some("blk.test"), ip, 53, TransportProtocol::Udp, false)
                .deny,
            Some(RouteDenyReason::RuleBlocked)
        );
        Ok(())
    }

    #[test]
    fn exports_valid_clash_and_shadowrocket_rules() -> Result<(), RouteError> {
        let table = RouteTable::parse(
            "default = block-quic\n\
             domain:youtube.com streaming\n\
             domain:whatsapp.net voip\n\
             udp:3478-3497 voip\n\
             cidr:17.0.0.0/8 voip\n\
             exact:bank.example.com direct\n\
             domain:ads.example.com block\n\
             domain:notudp.example.com tcp-only\n",
        )?;

        let clash = table.export_clash_rules(false);
        let expected_clash = concat!(
            "  - AND,((DOMAIN-SUFFIX,youtube.com),(NETWORK,UDP),(DST-PORT,443)),REJECT\n",
            "  - DOMAIN-SUFFIX,youtube.com,PROXY\n",
            "  - DOMAIN-SUFFIX,whatsapp.net,PROXY\n",
            "  - AND,((NETWORK,UDP),(DST-PORT,3478-3497)),PROXY\n",
            "  - IP-CIDR,17.0.0.0/8,PROXY,no-resolve\n",
            "  - DOMAIN,bank.example.com,DIRECT\n",
            "  - DOMAIN-SUFFIX,ads.example.com,REJECT\n",
            "  - AND,((DOMAIN-SUFFIX,notudp.example.com),(NETWORK,UDP)),REJECT\n",
            "  - DOMAIN-SUFFIX,notudp.example.com,PROXY\n",
            "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n",
            "  - MATCH,PROXY\n",
        );
        assert_eq!(clash, expected_clash);

        // Verify IPv6 CIDR, protocol-scoped port rules, and `default = inherit`.
        let edge = RouteTable::parse(
            "default = inherit\n\
             cidr:2606:4700::/32 gaming\n\
             udp:443 streaming\n\
             tcp:80 tcp-only\n\
             domain:u.example udp-only\n",
        )?;
        let edge_clash_bq = edge.export_clash_rules(true);
        assert_eq!(
            edge_clash_bq,
            concat!(
                "  - IP-CIDR6,2606:4700::/32,PROXY,no-resolve\n",
                "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n",
                "  - AND,((NETWORK,TCP),(DST-PORT,80)),PROXY\n",
                "  - AND,((DOMAIN-SUFFIX,u.example),(NETWORK,TCP)),REJECT\n",
                "  - DOMAIN-SUFFIX,u.example,PROXY\n",
                "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n",
                "  - MATCH,PROXY\n",
            )
        );
        let edge_clash_allow = edge.export_clash_rules(false);
        assert!(edge_clash_allow.ends_with("  - DOMAIN-SUFFIX,u.example,PROXY\n  - MATCH,PROXY\n"));

        let sr = table.export_shadowrocket_conf(false);
        assert!(sr.starts_with("[Rule]\n"));
        assert!(sr
            .contains("AND,((DOMAIN-SUFFIX,youtube.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT\n"));
        assert!(sr.contains("DOMAIN-SUFFIX,youtube.com,PROXY\n"));
        assert!(sr.contains("DOMAIN-SUFFIX,whatsapp.net,PROXY\n"));
        assert!(sr.contains("AND,((PROTOCOL,UDP),(DEST-PORT,3478-3497)),PROXY\n"));
        assert!(sr.contains("IP-CIDR,17.0.0.0/8,PROXY,no-resolve\n"));
        assert!(sr.contains("DOMAIN,bank.example.com,DIRECT\n"));
        assert!(sr.contains("DOMAIN-SUFFIX,ads.example.com,REJECT\n"));
        assert!(sr.contains("AND,((DOMAIN-SUFFIX,notudp.example.com),(PROTOCOL,UDP)),REJECT\n"));
        assert!(sr.contains("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT\n"));
        assert!(sr.ends_with("FINAL,PROXY\n"));
        Ok(())
    }

    #[test]
    fn shipped_root_route_rules_conf_parses_cleanly() -> Result<(), RouteError> {
        let shipped = include_str!("../../../route-rules.conf");
        let table = RouteTable::parse(shipped)?;
        assert_eq!(
            table.default_policy(),
            DefaultPolicy::Profile(RouteProfile::BlockQuic)
        );
        assert!(table.len() >= 100);

        let pub_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 46));
        for host in [
            "rr1.googlevideo.com",
            "video.cdninstagram.com",
            "live.canalplus.com",
        ] {
            let d = table.evaluate(Some(host), pub_ip, 443, TransportProtocol::Udp, true);
            assert_eq!(d.profile, RouteProfile::Streaming, "host {host}");
            assert_eq!(d.deny, Some(RouteDenyReason::QuicBlocked), "host {host}");
        }

        for host in [
            "g.whatsapp.net",
            "edge.messenger.com",
            "global.livekit.cloud",
        ] {
            let d = table.evaluate(Some(host), pub_ip, 443, TransportProtocol::Udp, true);
            assert_eq!(d.profile, RouteProfile::Voip, "host {host}");
            assert_eq!(d.deny, None, "host {host}");
        }

        for port in [16384u16, 16393, 3478, 9987] {
            let d = table.evaluate(None, pub_ip, port, TransportProtocol::Udp, true);
            assert_eq!(d.profile, RouteProfile::Voip, "port {port}");
            assert_eq!(d.deny, None, "port {port}");
        }

        for host in [
            "store.steampowered.com",
            "eu.nvidiagrid.net",
            "play.riotgames.com",
        ] {
            let d = table.evaluate(Some(host), pub_ip, 443, TransportProtocol::Udp, true);
            assert_eq!(d.profile, RouteProfile::Gaming, "host {host}");
            assert_eq!(d.deny, None, "host {host}");
        }

        for port in [3074u16, 19132, 27015, 49004] {
            let d = table.evaluate(None, pub_ip, port, TransportProtocol::Udp, true);
            assert_eq!(d.profile, RouteProfile::Gaming, "port {port}");
            assert_eq!(d.deny, None, "port {port}");
        }
        Ok(())
    }

    #[test]
    fn route_error_display_contains_line_and_no_raw_input() -> Result<(), AddrParseError> {
        let _ip: IpAddr = "1.1.1.1".parse()?;
        let secret = "secret-internal-host.corp";
        let input = alloc::format!("domain:{secret} invalid_profile\n");
        let err = RouteTable::parse(&input);
        assert!(err.is_err());
        if let Err(e) = err {
            let rendered = alloc::format!("{e}");
            assert!(rendered.contains("line 1"));
            assert!(!rendered.contains(secret));
        }
        Ok(())
    }
}
