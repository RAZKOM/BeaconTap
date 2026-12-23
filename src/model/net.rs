//! Flow and name-hint types, plus the pure parsers the capture layer and engine share.

use super::{ProcessKey, Timestamp};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// What a Kernel-Network event reports. `src`/`dst` on the event follow the event's own
/// `saddr`/`daddr` fields; the engine decides which end is local.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetOp {
    Send,
    Recv,
    Connect,
    Accept,
    Disconnect,
}

/// Which end of the event's address pair is this machine. The provider's message templates
/// read like per-packet addresses ("received from %4 to %3"), but the live spike of
/// 2026-10-14 showed the socket's view on every event: `saddr` is the local end for sends,
/// receives, connects and disconnects alike. Accept was not exercised and is assumed to
/// follow suit; the engine's swapped lookup catches it if not.
impl NetOp {
    pub fn local_is_src(self) -> bool {
        true
    }
}

/// A flow is one socket conversation: protocol, local end, remote end, plus the owning process
/// (kept on the [`Flow`], not in the key, so a verdict can be added later without touching keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl FlowKey {
    pub fn swapped(self) -> FlowKey {
        FlowKey {
            proto: self.proto,
            local: self.remote,
            remote: self.local,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowState {
    Established,
    Closed,
    /// UDP: no connection state to speak of.
    Datagram,
}

impl FlowState {
    pub fn label(self) -> &'static str {
        match self {
            FlowState::Established => "open",
            FlowState::Closed => "closed",
            FlowState::Datagram => "datagram",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counter {
    /// Socket payload bytes, as Kernel-Network counts them. Not wire bytes.
    pub bytes: u64,
    pub events: u64,
    /// Bytes on the wire in this direction, headers included. Only counted while the packet
    /// layer is on.
    #[serde(default)]
    pub wire: u64,
    #[serde(default)]
    pub packets: u64,
}

/// How close to the flow's owner the DNS answer was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DnsScope {
    /// Some process on the machine resolved it.
    Machine,
    /// A tracked process resolved it.
    Tree,
    /// The flow's own process resolved it.
    Process,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NameHint {
    None,
    Dns { name: Arc<str>, scope: DnsScope },
    /// Server name from a TLS ClientHello on this flow (packet layer).
    Sni(Arc<str>),
    /// Server name from the ClientHello inside this UDP flow's QUIC Initial packets.
    Quic(Arc<str>),
    /// The ClientHello hid the real name with Encrypted Client Hello: this is the public outer
    /// name when there was one. See [`super::wire::ClientHello::hides_name`].
    Ech(Option<Arc<str>>),
}

/// Rank of an SNI hint, the best there is.
pub const RANK_SNI: u8 = 5;

impl NameHint {
    pub fn name(&self) -> Option<&str> {
        match self {
            NameHint::None => None,
            NameHint::Dns { name, .. } => Some(name),
            NameHint::Sni(n) | NameHint::Quic(n) => Some(n),
            NameHint::Ech(outer) => outer.as_deref(),
        }
    }
    pub fn source_label(&self) -> &'static str {
        match self {
            NameHint::None => "",
            NameHint::Ech(_) => "sni (ech, real name hidden)",
            NameHint::Dns {
                scope: DnsScope::Process,
                ..
            } => "dns",
            NameHint::Dns {
                scope: DnsScope::Tree,
                ..
            } => "dns (tree)",
            NameHint::Dns {
                scope: DnsScope::Machine,
                ..
            } => "dns (machine)",
            NameHint::Sni(_) => "sni",
            NameHint::Quic(_) => "sni (quic)",
        }
    }
    /// Rank for "is this hint better than the one we have". SNI beats DNS, closer DNS beats
    /// farther DNS, and an ECH outer name beats nothing but a raw address.
    pub fn rank(&self) -> u8 {
        match self {
            NameHint::None => 0,
            NameHint::Ech(_) => 1,
            NameHint::Dns {
                scope: DnsScope::Machine,
                ..
            } => 2,
            NameHint::Dns {
                scope: DnsScope::Tree,
                ..
            } => 3,
            NameHint::Dns {
                scope: DnsScope::Process,
                ..
            } => 4,
            NameHint::Sni(_) | NameHint::Quic(_) => RANK_SNI,
        }
    }
}

pub type FlowId = u64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    pub id: FlowId,
    pub key: FlowKey,
    pub owner: ProcessKey,
    pub state: FlowState,
    /// True when this end accepted the connection rather than opened it.
    pub inbound: bool,
    pub up: Counter,
    pub down: Counter,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub name: NameHint,
    /// Remote end is a loopback address. Hidden by default in the UI.
    pub loopback: bool,
    /// Already open when the capture began, so `first_seen` is when it was noticed and the
    /// counters miss whatever came before.
    #[serde(default)]
    pub pre_existing: bool,
}

impl Flow {
    pub fn bytes(&self) -> u64 {
        self.up.bytes + self.down.bytes
    }
}

/// Where a DNS hint came from, for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsSource {
    /// Event 3008, logged in the requesting process.
    QueryCompleted,
    /// Event 3020, logged by the DNS cache service with the client PID.
    WireResponse,
    /// Event 3018, cache hit logged by the DNS cache service with the client PID.
    CacheHit,
}

/// Is this a loopback conversation? Covers 127/8, ::1 and IPv4-mapped forms.
pub fn is_loopback(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) become plain IPv4 so the same host is one
/// destination whichever socket family wrote to it.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

pub fn normalize_addr(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(a.ip()), a.port())
}

/// Parse the `QueryResults` string of DNS-Client events. It looks like
/// `type: 5 cdn.example.net;type: 5 e123.a.akamaiedge.net;93.184.216.34;2606:2800::1;`.
/// Everything that is not an IP literal is skipped. Order is kept.
pub fn parse_query_results(s: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for part in s.split(';') {
        let p = part.trim();
        if p.is_empty() || p.starts_with("type:") {
            continue;
        }
        if let Ok(ip) = p.parse::<IpAddr>() {
            let ip = normalize_ip(ip);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Not every IP in a DNS answer is worth remembering.
pub fn is_resolvable_target(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4 != Ipv4Addr::UNSPECIFIED && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_results_keep_ips_and_skip_cnames() {
        let s = "type: 5 www.example.com.edgekey.net;type: 5 e1234.dscb.akamaiedge.net;93.184.216.34;23.1.2.3;";
        let ips = parse_query_results(s);
        assert_eq!(
            ips,
            vec![
                "93.184.216.34".parse::<IpAddr>().unwrap(),
                "23.1.2.3".parse().unwrap()
            ]
        );
        let v6 = parse_query_results("2606:2800:220:1:248:1893:25c8:1946;");
        assert_eq!(v6.len(), 1);
        assert!(parse_query_results("").is_empty());
        assert!(parse_query_results("type: 1 ;garbage;").is_empty());
    }

    #[test]
    fn mapped_v4_is_normalised_and_deduplicated() {
        let ips = parse_query_results("::ffff:10.0.0.1;10.0.0.1;");
        assert_eq!(ips, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(!is_loopback("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn hint_ranking() {
        let dns = |scope| NameHint::Dns {
            name: "a".into(),
            scope,
        };
        assert!(NameHint::Sni("a".into()).rank() > dns(DnsScope::Process).rank());
        assert!(dns(DnsScope::Process).rank() > dns(DnsScope::Tree).rank());
        assert!(dns(DnsScope::Tree).rank() > dns(DnsScope::Machine).rank());
        assert!(dns(DnsScope::Machine).rank() > NameHint::Ech(None).rank());
        assert!(NameHint::Ech(None).rank() > NameHint::None.rank());
        assert_eq!(NameHint::Ech(Some("outer.example".into())).name(), Some("outer.example"));
    }
}
