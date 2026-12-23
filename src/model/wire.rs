//! Pure packet parsing for the packet layer: frame to 5-tuple, Native 802.11 to Ethernet, TLS
//! ClientHello server name, DNS answers on the wire, and the small domain roll-up rule the
//! Destinations view uses. No I/O, no Windows types; everything is unit-tested on hand-built
//! bytes.

use super::{normalize_ip, Proto};
use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Which way a frame went, from the NDIS keywords. `Unknown` when the provider did not say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketDir {
    Send,
    Recv,
    Unknown,
}

/// Headers of one frame: enough to match it to a flow and find its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub proto: Proto,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// Offset of the transport payload within the frame.
    pub payload_off: usize,
    /// Transport payload bytes actually present in the frame (truncation shortens it).
    pub payload_len: usize,
    pub tcp_seq: Option<u32>,
    pub tcp_syn: bool,
}

/// Ethernet II frame with IPv4 or IPv6 and TCP or UDP. Anything else (ARP, ICMP, fragments
/// without a transport header) is `None`: the packet layer has no use for it.
pub fn parse_frame(frame: &[u8]) -> Option<PacketMeta> {
    let p = LaxSlicedPacket::from_ethernet(frame).ok()?;
    let (src_ip, dst_ip) = match p.net.as_ref()? {
        LaxNetSlice::Ipv4(v4) => (
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
        ),
        LaxNetSlice::Ipv6(v6) => (
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
        ),
        _ => return None,
    };
    let (proto, sport, dport, payload, tcp_seq, tcp_syn) = match p.transport.as_ref()? {
        TransportSlice::Tcp(t) => (
            Proto::Tcp,
            t.source_port(),
            t.destination_port(),
            t.payload(),
            Some(t.sequence_number()),
            t.syn(),
        ),
        TransportSlice::Udp(u) => (
            Proto::Udp,
            u.source_port(),
            u.destination_port(),
            u.payload(),
            None,
            false,
        ),
        _ => return None,
    };
    let payload_off = offset_within(frame, payload)?;
    Some(PacketMeta {
        proto,
        src: SocketAddr::new(normalize_ip(src_ip), sport),
        dst: SocketAddr::new(normalize_ip(dst_ip), dport),
        payload_off,
        payload_len: payload.len(),
        tcp_seq,
        tcp_syn,
    })
}

fn offset_within(outer: &[u8], inner: &[u8]) -> Option<usize> {
    let o = outer.as_ptr() as usize;
    let i = inner.as_ptr() as usize;
    if i < o || i + inner.len() > o + outer.len() {
        return None;
    }
    Some(i - o)
}

/// Rewrite a Native 802.11 data frame as an Ethernet II frame: the 802.11 header (24 or 30
/// bytes, plus 2 for QoS and 4 for HT control) and the LLC/SNAP header are replaced by
/// destination MAC, source MAC and ethertype. Management, control, null and protected
/// frames are `None`.
pub fn wifi_to_ethernet(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 24 {
        return None;
    }
    let fc0 = frame[0];
    let fc1 = frame[1];
    if fc0 & 0x03 != 0 {
        return None; // protocol version must be 0
    }
    let ftype = (fc0 >> 2) & 0x03;
    let subtype = fc0 >> 4;
    if ftype != 2 || subtype & 0x04 != 0 || fc1 & 0x40 != 0 {
        return None; // not data, or null data, or protected
    }
    let to_ds = fc1 & 0x01 != 0;
    let from_ds = fc1 & 0x02 != 0;
    let mut hdr = 24;
    if to_ds && from_ds {
        hdr += 6;
    }
    if subtype & 0x08 != 0 {
        hdr += 2; // QoS control
        if fc1 & 0x80 != 0 {
            hdr += 4; // HT control
        }
    }
    let a1 = &frame[4..10];
    let a2 = &frame[10..16];
    let a3 = &frame[16..22];
    let (da, sa) = match (to_ds, from_ds) {
        (false, false) => (a1, a2),
        (false, true) => (a1, a3),
        (true, false) => (a3, a2),
        (true, true) => (a3, frame.get(24..30)?),
    };
    let body = frame.get(hdr..)?;
    // LLC/SNAP: AA AA 03, OUI, ethertype.
    if body.len() < 8 || body[0] != 0xAA || body[1] != 0xAA || body[2] != 0x03 {
        return None;
    }
    let mut out = Vec::with_capacity(14 + body.len() - 8);
    out.extend_from_slice(da);
    out.extend_from_slice(sa);
    out.extend_from_slice(&body[6..8]);
    out.extend_from_slice(&body[8..]);
    Some(out)
}

// ---- TLS -------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// `server_name` extension, lowercased, trailing dot removed.
    pub sni: Option<String>,
    /// `encrypted_client_hello` extension present. That alone does not mean `sni` is a decoy,
    /// see [`ClientHello::hides_name`].
    pub ech: bool,
}

/// Outer names of Encrypted Client Hello deployments: what a client says in the clear when the
/// real name is inside the encrypted part. Every site behind Cloudflare shares this one.
const ECH_FRONTS: &[&str] = &["cloudflare-ech.com"];

impl ClientHello {
    /// Is the real server name hidden? Browsers put a dummy ECH extension in every hello so
    /// that the real ones do not stand out (GREASE, RFC 9849 section 6.2), and then `sni` is
    /// the true name. The two cannot be told apart by the extension, only by the outer name
    /// being a known front.
    pub fn hides_name(&self) -> bool {
        self.ech
            && self
                .sni
                .as_deref()
                .is_none_or(|n| ECH_FRONTS.contains(&n))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// The bytes are not the start of a TLS ClientHello; stop looking at this flow.
    NotTls,
    /// Looks like a ClientHello but more bytes are needed.
    Incomplete,
}

/// Parse the client's first bytes on a TCP connection. `buf` is contiguous payload from the
/// start of the stream; the ClientHello may span several TLS records and TCP segments.
pub fn client_hello(buf: &[u8]) -> Result<ClientHello, TlsError> {
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let rec = &buf[pos..];
        if rec.len() < 5 {
            if hs.is_empty() && !(rec[0] == 0x16 && (rec.len() < 2 || rec[1] == 0x03)) {
                return Err(TlsError::NotTls);
            }
            break;
        }
        if rec[0] != 0x16 || rec[1] != 0x03 {
            if hs.is_empty() {
                return Err(TlsError::NotTls);
            }
            break;
        }
        let len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        let avail = (rec.len() - 5).min(len);
        hs.extend_from_slice(&rec[5..5 + avail]);
        pos += 5 + avail;
        if avail < len {
            break;
        }
    }
    client_hello_handshake(&hs)
}

/// Parse a ClientHello from handshake bytes with the record layer already removed: the start
/// of a TCP stream's handshake messages, or a QUIC CRYPTO stream.
pub fn client_hello_handshake(hs: &[u8]) -> Result<ClientHello, TlsError> {
    if hs.len() < 4 {
        return Err(TlsError::Incomplete);
    }
    if hs[0] != 1 {
        return Err(TlsError::NotTls);
    }
    let msg_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    if hs.len() < 4 + msg_len {
        return Err(TlsError::Incomplete);
    }
    parse_hello_body(&hs[4..4 + msg_len]).ok_or(TlsError::NotTls)
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn remaining(&self) -> usize {
        self.b.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
}

fn parse_hello_body(body: &[u8]) -> Option<ClientHello> {
    let mut c = Cursor { b: body, pos: 0 };
    c.take(2)?; // client version
    c.take(32)?; // random
    let sid = c.u8()? as usize;
    c.take(sid)?;
    let cs = c.u16()? as usize;
    c.take(cs)?;
    let comp = c.u8()? as usize;
    c.take(comp)?;
    let mut hello = ClientHello {
        sni: None,
        ech: false,
    };
    if c.remaining() == 0 {
        return Some(hello); // no extensions at all
    }
    let ext_len = c.u16()? as usize;
    let mut exts = Cursor {
        b: c.take(ext_len)?,
        pos: 0,
    };
    while exts.remaining() >= 4 {
        let ty = exts.u16()?;
        let len = exts.u16()? as usize;
        let data = exts.take(len)?;
        match ty {
            0 => hello.sni = parse_sni(data),
            0xfe0d => hello.ech = true,
            _ => {}
        }
    }
    Some(hello)
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut c = Cursor { b: data, pos: 0 };
    let list_len = c.u16()? as usize;
    let mut l = Cursor {
        b: c.take(list_len)?,
        pos: 0,
    };
    while l.remaining() >= 3 {
        let t = l.u8()?;
        let n = l.u16()? as usize;
        let name = l.take(n)?;
        if t == 0 {
            let s = std::str::from_utf8(name).ok()?;
            if s.is_empty() || !s.chars().all(|ch| ch.is_ascii_graphic()) {
                return None;
            }
            return Some(s.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    None
}

// ---- DNS -------------------------------------------------------------------------------

/// A DNS response seen on the wire: the first question's name and every A/AAAA address in
/// the answer section (CNAME chains included, the way the DNS client reports them).
pub fn dns_response(payload: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    if payload.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None; // a query, or an error response
    }
    let qd = u16::from_be_bytes([payload[4], payload[5]]);
    let an = u16::from_be_bytes([payload[6], payload[7]]);
    if qd == 0 {
        return None;
    }
    let mut pos = 12;
    let (qname, p) = read_name(payload, pos)?;
    pos = p + 4;
    for _ in 1..qd {
        let (_, p) = read_name(payload, pos)?;
        pos = p + 4;
    }
    let mut addrs: Vec<IpAddr> = Vec::new();
    for _ in 0..an {
        let (_, p) = read_name(payload, pos)?;
        pos = p;
        let fixed = payload.get(pos..pos + 10)?;
        let ty = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        pos += 10;
        let rd = payload.get(pos..pos + rdlen)?;
        pos += rdlen;
        let ip = match (ty, rdlen) {
            (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]))),
            (28, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(rd);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        };
        if let Some(ip) = ip {
            let ip = normalize_ip(ip);
            if !addrs.contains(&ip) {
                addrs.push(ip);
            }
        }
    }
    if qname.is_empty() {
        return None;
    }
    Some((qname, addrs))
}

/// Read a possibly compressed name at `pos`. Returns the name and the position after it.
fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3f) << 8) | *buf.get(pos + 1)? as usize;
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 || ptr >= pos {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = buf.get(pos + 1..pos + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
        if out.len() > 253 {
            return None;
        }
    }
    Some((out, end.unwrap_or(pos)))
}

// ---- domains ---------------------------------------------------------------------------

/// Public suffixes with two labels. Enough for a roll-up that is right for the common cases;
/// a full public-suffix list is not worth a dependency here.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "com.au",
    "net.au", "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp",
    "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br", "gov.br", "co.za", "org.za",
    "co.in", "net.in", "org.in", "com.mx", "com.ar", "com.tr", "com.cn", "net.cn", "org.cn",
    "com.hk", "com.sg", "com.tw", "co.kr", "or.kr", "com.my", "com.ph", "com.vn", "com.pk",
    "com.eg", "com.sa", "com.ua", "co.il", "org.il", "com.co", "com.pe", "com.ve", "com.pl",
    "com.ru", "org.ru", "net.ru", "co.th", "co.id", "com.ng",
];

/// `cdn.static.example.co.uk` -> `example.co.uk`; `a.b.example.com` -> `example.com`; IP
/// literals and names with two labels or fewer come back unchanged.
pub fn registrable_domain(name: &str) -> &str {
    if name.parse::<IpAddr>().is_ok() {
        return name;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() <= 2 {
        return name;
    }
    let n = labels.len();
    let last2_len = labels[n - 2].len() + 1 + labels[n - 1].len();
    let last2 = &name[name.len() - last2_len..];
    let keep = if TWO_LEVEL_SUFFIXES.contains(&last2) {
        3
    } else {
        2
    };
    if n <= keep {
        return name;
    }
    let cut: usize = labels[..n - keep].iter().map(|l| l.len() + 1).sum();
    &name[cut..]
}

/// Frame builders shared by the tests of this module and the engine's.
#[cfg(test)]
pub mod testutil {
    pub fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02];
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    pub fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut h = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, proto, 0, 0];
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        h.extend_from_slice(payload);
        h
    }

    pub fn tcp(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&sport.to_be_bytes());
        h.extend_from_slice(&dport.to_be_bytes());
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&0u32.to_be_bytes());
        h.push(5 << 4);
        h.push(flags);
        h.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        h.extend_from_slice(payload);
        h
    }

    pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let len = 8 + payload.len();
        let mut h = Vec::new();
        h.extend_from_slice(&sport.to_be_bytes());
        h.extend_from_slice(&dport.to_be_bytes());
        h.extend_from_slice(&(len as u16).to_be_bytes());
        h.extend_from_slice(&[0, 0]);
        h.extend_from_slice(payload);
        h
    }

    /// A TLS 1.3-style ClientHello record with an optional server name and ECH extension.
    pub fn hello_bytes(sni: Option<&str>, ech: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(n) = sni {
            let mut e = Vec::new();
            e.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
            e.push(0);
            e.extend_from_slice(&(n.len() as u16).to_be_bytes());
            e.extend_from_slice(n.as_bytes());
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&(e.len() as u16).to_be_bytes());
            exts.extend_from_slice(&e);
        }
        // supported_versions, to have something else in the list
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        if ech {
            exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb]);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend_from_slice(&hs);
        rec
    }

    pub fn dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    /// A response for `qname` with one A record.
    pub fn dns_answer_a(qname: &str, ip: [u8; 4]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(&dns_name(qname));
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend_from_slice(&ip);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn ethernet_ipv4_tcp_gives_tuple_and_payload_offset() {
        let frame = eth(0x0800, &ipv4(6, [10, 0, 0, 2], [93, 184, 216, 34], &tcp(51000, 443, 1000, 0x18, b"hello")));
        let m = parse_frame(&frame).unwrap();
        assert_eq!(m.proto, Proto::Tcp);
        assert_eq!(m.src, "10.0.0.2:51000".parse().unwrap());
        assert_eq!(m.dst, "93.184.216.34:443".parse().unwrap());
        assert_eq!(m.payload_off, 14 + 20 + 20);
        assert_eq!(&frame[m.payload_off..m.payload_off + m.payload_len], b"hello");
        assert_eq!(m.tcp_seq, Some(1000));
        assert!(!m.tcp_syn);
    }

    #[test]
    fn ipv6_udp_and_rejects() {
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 12, 17, 64];
        ip6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ip6.extend_from_slice(&udp(5353, 53, b"abcd"));
        let m = parse_frame(&eth(0x86dd, &ip6)).unwrap();
        assert_eq!(m.proto, Proto::Udp);
        assert_eq!(m.src, "[2001:db8::1]:5353".parse().unwrap());
        assert_eq!(m.dst.port(), 53);
        assert_eq!(m.payload_len, 4);
        assert!(parse_frame(&eth(0x0806, &[0u8; 28])).is_none(), "ARP");
        assert!(parse_frame(&eth(0x0800, &ipv4(1, [1, 1, 1, 1], [2, 2, 2, 2], &[8, 0, 0, 0]))).is_none(), "ICMP");
        assert!(parse_frame(&[0u8; 10]).is_none(), "runt");
    }

    #[test]
    fn wifi_qos_data_frame_becomes_ethernet() {
        // QoS data (subtype 8), ToDS=0 FromDS=1: addr1 = DA, addr3 = SA.
        let mut f = vec![0x88, 0x02, 0x00, 0x00];
        f.extend_from_slice(&[0xd0, 0, 0, 0, 0, 0x01]); // addr1 DA
        f.extend_from_slice(&[0xb0, 0, 0, 0, 0, 0xaa]); // addr2 BSSID
        f.extend_from_slice(&[0x50, 0, 0, 0, 0, 0x02]); // addr3 SA
        f.extend_from_slice(&[0, 0]); // seq ctrl
        f.extend_from_slice(&[0, 0]); // QoS ctrl
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
        let ip = ipv4(6, [10, 0, 0, 2], [1, 1, 1, 1], &tcp(1, 80, 0, 0x02, b""));
        f.extend_from_slice(&ip);
        let e = wifi_to_ethernet(&f).unwrap();
        assert_eq!(&e[..6], &[0xd0, 0, 0, 0, 0, 0x01]);
        assert_eq!(&e[6..12], &[0x50, 0, 0, 0, 0, 0x02]);
        assert_eq!(&e[12..14], &[0x08, 0x00]);
        let m = parse_frame(&e).unwrap();
        assert!(m.tcp_syn);
        assert_eq!(m.dst, "1.1.1.1:80".parse().unwrap());
        // Management frame (beacon), protected data frame, runt: all rejected.
        assert!(wifi_to_ethernet(&[0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]).is_none());
        let mut prot = f.clone();
        prot[1] |= 0x40;
        assert!(wifi_to_ethernet(&prot).is_none());
        assert!(wifi_to_ethernet(&f[..20]).is_none());
    }

    #[test]
    fn client_hello_sni_complete_partial_and_split() {
        let full = hello_bytes(Some("Example.COM."), false);
        let h = client_hello(&full).unwrap();
        assert_eq!(h.sni.as_deref(), Some("example.com"));
        assert!(!h.ech);
        assert_eq!(client_hello(&full[..3]), Err(TlsError::Incomplete));
        assert_eq!(client_hello(&full[..40]), Err(TlsError::Incomplete));
        assert_eq!(client_hello(b"GET / HTTP/1.1\r\n"), Err(TlsError::NotTls));
        assert_eq!(client_hello(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 0, 0]), Err(TlsError::NotTls), "a ServerHello is not a ClientHello");
        // The same handshake split over two TLS records.
        let hs = &full[5..];
        let (a, b) = hs.split_at(hs.len() / 2);
        let mut split = vec![0x16, 0x03, 0x01, (a.len() >> 8) as u8, a.len() as u8];
        split.extend_from_slice(a);
        split.extend_from_slice(&[0x16, 0x03, 0x01, (b.len() >> 8) as u8, b.len() as u8]);
        split.extend_from_slice(b);
        assert_eq!(client_hello(&split).unwrap().sni.as_deref(), Some("example.com"));
        assert_eq!(client_hello(&split[..split.len() - 10]), Err(TlsError::Incomplete));
    }

    #[test]
    fn client_hello_ech_and_no_sni() {
        let h = client_hello(&hello_bytes(Some("public.example"), true)).unwrap();
        assert_eq!(h.sni.as_deref(), Some("public.example"));
        assert!(h.ech);
        let h = client_hello(&hello_bytes(None, false)).unwrap();
        assert_eq!(h.sni, None);
    }

    #[test]
    fn dns_response_collects_a_and_aaaa_through_cnames() {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        m.extend_from_slice(&dns_name("www.Example.com"));
        m.extend_from_slice(&[0, 1, 0, 1]);
        // CNAME www.example.com -> cdn.example.net (pointer to the question name)
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let target = dns_name("cdn.example.net");
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_pos = m.len();
        m.extend_from_slice(&target);
        // A for the CNAME target, by pointer
        m.extend_from_slice(&[0xc0, target_pos as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        // AAAA
        m.extend_from_slice(&[0xc0, target_pos as u8, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        m.extend_from_slice(&[0x26, 0x06, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let (name, addrs) = dns_response(&m).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap(), "2606:2800::1".parse().unwrap()]);
        // A query (QR = 0) and an NXDOMAIN are ignored.
        let mut q = m.clone();
        q[2] = 0x01;
        assert!(dns_response(&q).is_none());
        let mut nx = m.clone();
        nx[3] = 0x83;
        assert!(dns_response(&nx).is_none());
        assert!(dns_response(&m[..30]).is_none(), "truncated");
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("localhost"), "localhost");
        assert_eq!(registrable_domain("cdn.static.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("93.184.216.34"), "93.184.216.34");
        assert_eq!(registrable_domain("2606:2800::1"), "2606:2800::1");
    }
}
