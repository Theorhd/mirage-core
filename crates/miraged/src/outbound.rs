//! Shared outbound target resolution, anti-SSRF validation, and RFC 8305
//! Happy Eyeballs TCP connection dialing with socket tuning.

use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use std::sync::Arc;

use mirage_core::egress::{normalize_ip, EgressPolicy, TransportProtocol};
use mirage_core::routing::{
    PreDnsDecision, RouteDecision, RouteDenyReason, RouteProfile, RouteTable,
};
use mirage_core::vless::VlessAddress;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::config::{Config, IpStrategy, VlessConfig};
use crate::dns::{CachedLookup, DnsResolver};
use crate::metrics::Metrics;
use crate::net_opt::tune_tcp_stream;

/// Maximum validated candidate IPs retained per outbound dial.
const MAX_CANDIDATE_TARGETS: usize = 8;

/// Default Happy Eyeballs delay before starting the next address-family attempt.
const DEFAULT_HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(75);

/// Default TCP keepalive idle duration applied to outbound sockets.
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Overall budget for establishing an outbound TCP connection.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated outbound socket addresses paired with the selected [`RouteProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTargets {
    pub addrs: Vec<SocketAddr>,
    pub profile: RouteProfile,
}

impl ResolvedTargets {
    /// Returns `true` when no permitted destination addresses remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }
}

/// Owned, `'static` egress policy context usable across spawned Mux tasks.
#[derive(Debug, Clone)]
pub struct EgressContext {
    pub listen_addr: SocketAddr,
    pub dest_addr: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub allow_private_egress: bool,
    pub allow_smtp_port_25: bool,
    pub block_quic: bool,
    pub ip_strategy: IpStrategy,
    pub happy_eyeballs_delay: Duration,
    pub tcp_keepalive: Duration,
    pub half_close_timeout: Duration,
    pub route_table: Arc<RouteTable>,
}

impl EgressContext {
    /// Captures egress policy bounds from active daemon config and socket local IP.
    #[must_use]
    pub fn from_config(config: &Config, vless_cfg: &VlessConfig, local_ip: Option<IpAddr>) -> Self {
        Self {
            listen_addr: config.listen_addr(),
            dest_addr: config.dest_addr(),
            local_ip,
            allow_private_egress: vless_cfg.allow_private_egress(),
            allow_smtp_port_25: vless_cfg.allow_smtp_port_25(),
            block_quic: vless_cfg.block_quic(),
            ip_strategy: vless_cfg.ip_strategy(),
            happy_eyeballs_delay: config.happy_eyeballs_delay(),
            tcp_keepalive: config.tcp_keepalive(),
            half_close_timeout: config.half_close_timeout(),
            route_table: Arc::clone(vless_cfg.route_table()),
        }
    }

    /// Builds the `EgressPolicy` snapshot for target/peer validation.
    #[must_use]
    pub fn build_policy(&self) -> EgressPolicy {
        let mut blocked_ips = Vec::with_capacity(3);
        // Always block all daemon/dest/local IPs in production (`allow_private_egress = false`).
        // When `allow_private_egress = true` (local dev/tests), skip loopback IPs from whole-IP
        // deny and instead enforce exact `SocketAddr` self-loop protection below.
        for ip in [
            Some(self.listen_addr.ip()),
            Some(self.dest_addr.ip()),
            self.local_ip,
        ]
        .into_iter()
        .flatten()
        {
            let canon = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
                IpAddr::V4(_) => ip,
            };
            if (!self.allow_private_egress || !canon.is_loopback()) && !canon.is_unspecified() {
                blocked_ips.push(canon);
            }
        }

        // Anti-SSRF only: `RouteTable` owns all QUIC/TCP/UDP transport routing decisions
        // (inheriting `self.block_quic` when no explicit rule or `default = ...` overrides it).
        EgressPolicy {
            allow_private_egress: self.allow_private_egress,
            allow_smtp_port_25: self.allow_smtp_port_25,
            block_quic: false,
            blocked_ips,
        }
    }

    /// Returns `true` if `addr` targets our own listening socket or pinned `dest_addr`,
    /// including multi-homed host IPs when `listen_addr` is wildcard (`0.0.0.0` / `::`).
    fn is_self_loop_socket(&self, validated: SocketAddr) -> bool {
        let norm_ip = normalize_ip(validated.ip());
        let listen_norm = normalize_ip(self.listen_addr.ip());
        let dest_norm = normalize_ip(self.dest_addr.ip());
        if validated.port() == self.listen_addr.port() {
            if norm_ip == listen_norm {
                return true;
            }
            if self.listen_addr.ip().is_unspecified() && is_local_interface_ip(validated.ip()) {
                return true;
            }
        }
        validated.port() == self.dest_addr.port() && norm_ip == dest_norm
    }

    fn record_route_deny(reason: RouteDenyReason, metrics: &Metrics) {
        match reason {
            RouteDenyReason::QuicBlocked => metrics.inc_quic_blocked(),
            RouteDenyReason::RuleBlocked => metrics.inc_route_blocked(),
        }
        metrics.inc_egress_blocked();
    }

    fn validate_candidates(
        &self,
        domain: Option<&str>,
        candidate_ips: &[IpAddr],
        port: u16,
        proto: TransportProtocol,
        pre_decision: Option<RouteDecision>,
        metrics: &Metrics,
    ) -> ResolvedTargets {
        let default_profile = pre_decision.map_or(RouteProfile::Allow, |d| d.profile);
        if candidate_ips.is_empty() {
            return ResolvedTargets {
                addrs: Vec::new(),
                profile: default_profile,
            };
        }

        let policy = self.build_policy();
        let mut v6 = Vec::new();
        let mut v4 = Vec::new();
        let mut chosen_profile: Option<RouteProfile> = None;
        let mut last_route_deny: Option<RouteDenyReason> = None;
        let mut last_denied_profile: Option<RouteProfile> = None;

        for &ip in candidate_ips {
            if self.ip_strategy == IpStrategy::V4Only && ip.is_ipv6() {
                continue;
            }
            // Anti-SSRF ALWAYS runs first and cannot be bypassed by `route-rules.conf`.
            let Ok(validated) = policy.validate_target(ip, port, proto) else {
                continue;
            };
            if self.is_self_loop_socket(validated) {
                continue;
            }

            let decision = pre_decision.unwrap_or_else(|| {
                self.route_table
                    .evaluate(domain, validated.ip(), port, proto, self.block_quic)
            });
            if let Some(reason) = decision.deny {
                last_route_deny = Some(reason);
                last_denied_profile = Some(decision.profile);
                continue;
            }

            let _ = chosen_profile.get_or_insert(decision.profile);
            match validated {
                SocketAddr::V6(_) => {
                    if !v6.contains(&validated) {
                        v6.push(validated);
                    }
                }
                SocketAddr::V4(_) => {
                    if !v4.contains(&validated) {
                        v4.push(validated);
                    }
                }
            }
        }

        let interleaved = interleave_happy_eyeballs(&v4, &v6, self.ip_strategy);
        if interleaved.is_empty() {
            if let Some(reason) = last_route_deny {
                Self::record_route_deny(reason, metrics);
            } else {
                metrics.inc_egress_blocked();
            }
            return ResolvedTargets {
                addrs: Vec::new(),
                profile: last_denied_profile.unwrap_or(default_profile),
            };
        }

        ResolvedTargets {
            addrs: interleaved,
            profile: chosen_profile.unwrap_or(default_profile),
        }
    }

    /// Synchronous cache-only lookup + `RouteTable` + `EgressPolicy` validation.
    ///
    /// Returns `Some(targets)` for literal IPs, pre-DNS route denials, or DNS cache/negative hits;
    /// returns `None` ONLY when a domain requires an asynchronous DNS network query.
    #[must_use]
    pub fn try_resolve_cached_and_validate(
        &self,
        addr: &VlessAddress,
        port: u16,
        proto: TransportProtocol,
        dns_resolver: Option<&DnsResolver>,
        metrics: &Metrics,
    ) -> Option<ResolvedTargets> {
        let (domain, literal_ip) = match addr {
            VlessAddress::Ipv4(v4) => (None, Some(IpAddr::V4(*v4))),
            VlessAddress::Ipv6(v6) => (None, Some(IpAddr::V6(*v6))),
            VlessAddress::Domain(d) => (Some(d.as_str()), None),
        };

        let pre_decision = match self.route_table.evaluate_pre_dns(
            domain,
            literal_ip,
            port,
            proto,
            self.block_quic,
        ) {
            PreDnsDecision::Final(decision) => {
                if let Some(reason) = decision.deny {
                    Self::record_route_deny(reason, metrics);
                    return Some(ResolvedTargets {
                        addrs: Vec::new(),
                        profile: decision.profile,
                    });
                }
                Some(decision)
            }
            PreDnsDecision::NeedDns => None,
        };

        let v4_only = self.ip_strategy == IpStrategy::V4Only;
        match addr {
            VlessAddress::Ipv4(v4) => Some(self.validate_candidates(
                None,
                &[IpAddr::V4(*v4)],
                port,
                proto,
                pre_decision,
                metrics,
            )),
            VlessAddress::Ipv6(v6) => Some(self.validate_candidates(
                None,
                &[IpAddr::V6(*v6)],
                port,
                proto,
                pre_decision,
                metrics,
            )),
            VlessAddress::Domain(d) => {
                let resolver = dns_resolver?;
                match resolver.lookup_cached(d, v4_only) {
                    CachedLookup::Hit(ips) => Some(self.validate_candidates(
                        Some(d.as_str()),
                        &ips,
                        port,
                        proto,
                        pre_decision,
                        metrics,
                    )),
                    CachedLookup::NegativeHit => Some(ResolvedTargets {
                        addrs: Vec::new(),
                        profile: pre_decision.map_or(RouteProfile::Allow, |dec| dec.profile),
                    }),
                    CachedLookup::Miss => None,
                }
            }
        }
    }

    /// Evaluates `RouteTable` and `EgressPolicy` over `(addr, port)` and returns
    /// permitted socket addresses interleaved for Happy Eyeballs dialing plus the
    /// selected [`RouteProfile`].
    pub async fn resolve_and_validate(
        &self,
        addr: &VlessAddress,
        port: u16,
        proto: TransportProtocol,
        dns_resolver: Option<&DnsResolver>,
        metrics: &Metrics,
    ) -> ResolvedTargets {
        let (domain, literal_ip) = match addr {
            VlessAddress::Ipv4(v4) => (None, Some(IpAddr::V4(*v4))),
            VlessAddress::Ipv6(v6) => (None, Some(IpAddr::V6(*v6))),
            VlessAddress::Domain(d) => (Some(d.as_str()), None),
        };

        let pre_decision = match self.route_table.evaluate_pre_dns(
            domain,
            literal_ip,
            port,
            proto,
            self.block_quic,
        ) {
            PreDnsDecision::Final(decision) => {
                if let Some(reason) = decision.deny {
                    Self::record_route_deny(reason, metrics);
                    return ResolvedTargets {
                        addrs: Vec::new(),
                        profile: decision.profile,
                    };
                }
                Some(decision)
            }
            PreDnsDecision::NeedDns => None,
        };

        let v4_only = self.ip_strategy == IpStrategy::V4Only;
        match addr {
            VlessAddress::Ipv4(v4) => self.validate_candidates(
                None,
                &[IpAddr::V4(*v4)],
                port,
                proto,
                pre_decision,
                metrics,
            ),
            VlessAddress::Ipv6(v6) => self.validate_candidates(
                None,
                &[IpAddr::V6(*v6)],
                port,
                proto,
                pre_decision,
                metrics,
            ),
            VlessAddress::Domain(d) => {
                let Some(resolver) = dns_resolver else {
                    return ResolvedTargets {
                        addrs: Vec::new(),
                        profile: pre_decision.map_or(RouteProfile::Allow, |dec| dec.profile),
                    };
                };
                let Some(ips) = resolver.resolve_for_strategy(d, v4_only).await else {
                    return ResolvedTargets {
                        addrs: Vec::new(),
                        profile: pre_decision.map_or(RouteProfile::Allow, |dec| dec.profile),
                    };
                };
                self.validate_candidates(Some(d.as_str()), &ips, port, proto, pre_decision, metrics)
            }
        }
    }
}

fn is_local_interface_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// Interleaves IPv4 and IPv6 candidates according to `strategy` so Happy Eyeballs
/// naturally falls back across families if one path is unreachable.
fn interleave_happy_eyeballs(
    v4: &[SocketAddr],
    v6: &[SocketAddr],
    strategy: IpStrategy,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(MAX_CANDIDATE_TARGETS);
    if strategy == IpStrategy::V4Only {
        for &addr4 in v4.iter().take(MAX_CANDIDATE_TARGETS) {
            out.push(addr4);
        }
        return out;
    }

    let (primary, secondary) = match strategy {
        IpStrategy::PreferV6 => (v6, v4),
        IpStrategy::PreferV4 | IpStrategy::V4Only => (v4, v6),
    };

    let max_len = primary.len().max(secondary.len());
    for i in 0..max_len {
        if out.len() >= MAX_CANDIDATE_TARGETS {
            break;
        }
        if let Some(&first) = primary.get(i) {
            out.push(first);
        }
        if out.len() >= MAX_CANDIDATE_TARGETS {
            break;
        }
        if let Some(&second) = secondary.get(i) {
            out.push(second);
        }
    }
    out
}

/// Connects to the first reachable `SocketAddr` using RFC 8305 Happy Eyeballs
/// pacing with default latency-optimized timings (`75 ms` head-start, `30s` keepalive).
pub async fn connect_happy_eyeballs(targets: &[SocketAddr]) -> Option<TcpStream> {
    connect_happy_eyeballs_with_options(
        targets,
        DEFAULT_HAPPY_EYEBALLS_DELAY,
        DEFAULT_TCP_KEEPALIVE,
    )
    .await
}

/// Connects to the first reachable `SocketAddr` using configurable Happy Eyeballs
/// pacing and TCP keepalive/nodelay socket tuning.
pub async fn connect_happy_eyeballs_with_options(
    targets: &[SocketAddr],
    head_start: Duration,
    tcp_keepalive: Duration,
) -> Option<TcpStream> {
    let first = *targets.first()?;
    if targets.len() == 1 {
        let stream = tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(first))
            .await
            .ok()?
            .ok()?;
        tune_tcp_stream(&stream, tcp_keepalive);
        return Some(stream);
    }

    let res = tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT, async {
        let mut join_set: JoinSet<Option<TcpStream>> = JoinSet::new();
        let mut next_idx = 1usize;
        join_set.spawn(async move { TcpStream::connect(first).await.ok() });

        loop {
            if next_idx < targets.len() {
                let timer = tokio::time::sleep(head_start);
                tokio::pin!(timer);

                tokio::select! {
                    joined = join_set.join_next() => {
                        match joined {
                            Some(Ok(Some(stream))) => {
                                tune_tcp_stream(&stream, tcp_keepalive);
                                return Some(stream);
                            }
                            Some(_) => {
                                if let Some(&addr) = targets.get(next_idx) {
                                    next_idx = next_idx.saturating_add(1);
                                    join_set.spawn(async move { TcpStream::connect(addr).await.ok() });
                                }
                            }
                            None => return None,
                        }
                    }
                    () = &mut timer => {
                        if let Some(&addr) = targets.get(next_idx) {
                            next_idx = next_idx.saturating_add(1);
                            join_set.spawn(async move { TcpStream::connect(addr).await.ok() });
                        }
                    }
                }
            } else {
                match join_set.join_next().await {
                    Some(Ok(Some(stream))) => {
                        tune_tcp_stream(&stream, tcp_keepalive);
                        return Some(stream);
                    }
                    Some(_) => {}
                    None => return None,
                }
            }
        }
    })
    .await;

    res.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn test_ctx(
        rules: &str,
        block_quic: bool,
        allow_private: bool,
    ) -> Result<EgressContext, Box<dyn std::error::Error>> {
        let table = Arc::new(RouteTable::parse(rules)?);
        Ok(EgressContext {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8443)),
            dest_addr: SocketAddr::from(([203, 0, 113, 10], 443)),
            local_ip: None,
            allow_private_egress: allow_private,
            allow_smtp_port_25: false,
            block_quic,
            ip_strategy: IpStrategy::PreferV4,
            happy_eyeballs_delay: Duration::from_millis(75),
            tcp_keepalive: Duration::from_secs(30),
            half_close_timeout: Duration::from_secs(10),
            route_table: table,
        })
    }

    #[test]
    fn voip_rule_overrides_global_block_quic_and_streaming_blocks_pre_dns(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ctx = test_ctx(
            "default = block-quic\n\
             domain:youtube.com streaming\n\
             cidr:17.0.0.0/8 voip\n\
             domain:tcp.example tcp-only\n",
            true,
            false,
        )?;
        let metrics = Metrics::new();

        // Streaming domain blocks UDP/443 pre-DNS (no DNS resolver needed!).
        let yt = ctx.try_resolve_cached_and_validate(
            &VlessAddress::Domain("rr1.youtube.com".to_owned()),
            443,
            TransportProtocol::Udp,
            None,
            &metrics,
        );
        let yt_res = yt.ok_or("expected pre-DNS denial for streaming UDP/443")?;
        assert!(yt_res.is_empty());
        assert_eq!(yt_res.profile, RouteProfile::Streaming);
        assert_eq!(metrics.quic_blocked(), 1);
        assert_eq!(metrics.egress_blocked(), 1);

        // VoIP CIDR allows UDP/443 even though global block_quic = true.
        let ft = ctx.try_resolve_cached_and_validate(
            &VlessAddress::Ipv4(Ipv4Addr::new(17, 253, 144, 10)),
            443,
            TransportProtocol::Udp,
            None,
            &metrics,
        );
        let ft_res = ft.ok_or("expected literal IP resolution")?;
        assert_eq!(
            ft_res.addrs,
            vec![SocketAddr::from(([17, 253, 144, 10], 443))]
        );
        assert_eq!(ft_res.profile, RouteProfile::Voip);

        // Unmatched public IP falls back to default = block-quic.
        let other = ctx.try_resolve_cached_and_validate(
            &VlessAddress::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
            TransportProtocol::Udp,
            None,
            &metrics,
        );
        let other_res = other.ok_or("expected literal IP denial")?;
        assert!(other_res.is_empty());
        assert_eq!(metrics.quic_blocked(), 2);

        // `tcp-only` blocks UDP on non-443 ports and increments `route_blocked`.
        let tcp_only_ctx = test_ctx("domain:tcp.example tcp-only\n", false, false)?;
        let m2 = Metrics::new();
        let denied = tcp_only_ctx.try_resolve_cached_and_validate(
            &VlessAddress::Domain("tcp.example".to_owned()),
            53,
            TransportProtocol::Udp,
            None,
            &m2,
        );
        let denied_res = denied.ok_or("expected pre-DNS denial for tcp-only")?;
        assert!(denied_res.is_empty());
        assert_eq!(m2.route_blocked(), 1);
        assert_eq!(m2.quic_blocked(), 0);
        assert_eq!(m2.egress_blocked(), 1);
        Ok(())
    }

    #[test]
    fn anti_ssrf_always_overrides_permissive_route_rules() -> Result<(), Box<dyn std::error::Error>>
    {
        let ctx = test_ctx(
            "cidr:127.0.0.0/8 allow\ncidr:10.0.0.0/8 voip\n",
            false,
            false,
        )?;
        let metrics = Metrics::new();

        let loopback = ctx.try_resolve_cached_and_validate(
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            443,
            TransportProtocol::Tcp,
            None,
            &metrics,
        );
        assert!(loopback.is_some_and(|r| r.is_empty()));

        let private = ctx.try_resolve_cached_and_validate(
            &VlessAddress::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            3478,
            TransportProtocol::Udp,
            None,
            &metrics,
        );
        assert!(private.is_some_and(|r| r.is_empty()));
        assert_eq!(metrics.egress_blocked(), 2);
        Ok(())
    }
}
