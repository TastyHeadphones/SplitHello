//! DNS queries shaped so that the GFW's injectors do not recognise the name,
//! and encrypted DNS for networks where that fails.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};

use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout, timeout_at},
};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
pub const HTTPS: u16 = 65;
const CNAME: u16 = 5;
const TXT: u16 = 16;

/// How a query hides its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsMethod {
    /// A second, identical question that is a pointer to the first.
    PointerQuestion,
    /// A second question for another record type of the same name.
    MixedTypes,
    /// A second question for an unrelated, allowed name.
    DecoyQuestion,
}

impl DnsMethod {
    pub const ALL: [Self; 3] = [Self::PointerQuestion, Self::MixedTypes, Self::DecoyQuestion];

    pub fn name(self) -> &'static str {
        match self {
            Self::PointerQuestion => "dns-pointer",
            Self::MixedTypes => "dns-mixed",
            Self::DecoyQuestion => "dns-decoy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub addrs: Vec<IpAddr>,
    pub ttl: u32,
}

/// Where a site is: the other names its own leads through, and the addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Home {
    pub aliases: Vec<String>,
    pub addrs: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// Not a reply to this query, or not readable.
    Malformed,
    /// The resolver answered with this error code.
    Code(u8),
    /// A valid reply without addresses.
    Empty,
}

fn push_name(out: &mut Vec<u8>, host: &str) -> Option<()> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(())
}

fn header(id: u16, questions: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // recursion desired
    out.extend_from_slice(&questions.to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    out
}

fn push_type(out: &mut Vec<u8>, qtype: u16) {
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
}

/// An ordinary query, for encrypted DNS.
pub fn plain_query(id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = header(id, 1);
    push_name(&mut out, host)?;
    push_type(&mut out, qtype);
    Some(out)
}

/// A query for `host` shaped by `method`; `None` when it is not a DNS name.
///
/// With `near`, an IPv4 /24, it asks for the addresses used near there.
pub fn build_query(id: u16, host: &str, qtype: u16, method: DnsMethod, near: Option<[u8; 3]>) -> Option<Vec<u8>> {
    let mut out = header(id, 2);
    push_name(&mut out, host)?;
    push_type(&mut out, qtype);
    match method {
        DnsMethod::PointerQuestion => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            push_type(&mut out, qtype);
        }
        DnsMethod::MixedTypes => {
            out.extend_from_slice(&[0xc0, 0x0c]);
            push_type(&mut out, TXT);
        }
        DnsMethod::DecoyQuestion => {
            push_name(&mut out, "example.com")?;
            push_type(&mut out, qtype);
        }
    }
    // One additional record, EDNS: a resolver that gets it answers with its
    // own, and forged answers have none.
    out[11] = 1;
    out.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    match near {
        // The client subnet option.
        Some(net) => {
            out.extend_from_slice(&[0, 11, 0, 8, 0, 7, 0, 1, 24, 0]);
            out.extend_from_slice(&net);
        }
        None => out.extend_from_slice(&[0, 0]),
    }
    Some(out)
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, DnsError> {
    let b = data.get(at..at + 2).ok_or(DnsError::Malformed)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// The offset after the name at `at`. Pointers end a name, so none is followed.
fn skip_name(data: &[u8], mut at: usize) -> Result<usize, DnsError> {
    loop {
        let len = *data.get(at).ok_or(DnsError::Malformed)?;
        match len {
            0 => return Ok(at + 1),
            l if l & 0xc0 == 0xc0 => return Ok(at + 2),
            l if l & 0xc0 != 0 => return Err(DnsError::Malformed),
            l => at += 1 + l as usize,
        }
    }
}

/// Addresses that forged answers use and no public site has.
fn is_bogus(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback() || v4.is_broadcast(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified() || v6.is_loopback() || (s[0] == 0x2001 && s[1] == 0)
        }
    }
}

/// Type, TTL and body.
type Record<'a> = (u16, u32, &'a [u8]);

/// The records in an answer.
fn records(id: u16, data: &[u8]) -> Result<Vec<Record<'_>>, DnsError> {
    if u16_at(data, 0)? != id || u16_at(data, 2)? & 0x8000 == 0 {
        return Err(DnsError::Malformed);
    }
    let code = (u16_at(data, 2)? & 0x0f) as u8;
    if code != 0 {
        return Err(DnsError::Code(code));
    }
    let mut at = 12;
    for _ in 0..u16_at(data, 4)? {
        at = skip_name(data, at)? + 4;
    }
    let mut found = Vec::new();
    for _ in 0..u16_at(data, 6)? {
        at = skip_name(data, at)?;
        let ttl = (u32::from(u16_at(data, at + 4)?) << 16) | u32::from(u16_at(data, at + 6)?);
        let len = u16_at(data, at + 8)? as usize;
        let body = data.get(at + 10..at + 10 + len).ok_or(DnsError::Malformed)?;
        found.push((u16_at(data, at)?, ttl, body));
        at += 10 + len;
    }
    Ok(found)
}

pub fn parse_response(id: u16, data: &[u8]) -> Result<Answer, DnsError> {
    let mut answer = Answer { addrs: Vec::new(), ttl: u32::MAX };
    for (kind, ttl, body) in records(id, data)? {
        let addr = match (kind, body.len()) {
            (A, 4) => IpAddr::V4(Ipv4Addr::new(body[0], body[1], body[2], body[3])),
            (AAAA, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(body).unwrap())),
            _ => continue,
        };
        if !is_bogus(&addr) && !answer.addrs.contains(&addr) {
            answer.addrs.push(addr);
            answer.ttl = answer.ttl.min(ttl);
        }
    }
    if answer.addrs.is_empty() { Err(DnsError::Empty) } else { Ok(answer) }
}

/// The name at `at`, in lower case, following pointers.
fn read_name(data: &[u8], mut at: usize) -> Result<String, DnsError> {
    let mut labels: Vec<String> = Vec::new();
    // More steps than any name has: pointers may form a loop.
    for _ in 0..128 {
        match *data.get(at).ok_or(DnsError::Malformed)? {
            0 => return Ok(labels.join(".")),
            l if l & 0xc0 == 0xc0 => at = usize::from(u16_at(data, at)? & 0x3fff),
            l if l & 0xc0 != 0 => return Err(DnsError::Malformed),
            l => {
                let label = data.get(at + 1..at + 1 + usize::from(l)).ok_or(DnsError::Malformed)?;
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                at += 1 + usize::from(l);
            }
        }
    }
    Err(DnsError::Malformed)
}

pub fn parse_home(id: u16, data: &[u8]) -> Result<Home, DnsError> {
    let addrs = parse_response(id, data)?.addrs;
    let mut aliases = Vec::new();
    for (kind, _, body) in records(id, data)? {
        if kind == CNAME {
            aliases.push(read_name(data, body.as_ptr() as usize - data.as_ptr() as usize)?);
        }
    }
    Ok(Home { aliases, addrs })
}

/// The keys for Encrypted Client Hello in an answer about `HTTPS`.
pub fn parse_ech(id: u16, data: &[u8]) -> Result<Vec<u8>, DnsError> {
    const ECH: u16 = 5;
    for (kind, _, body) in records(id, data)? {
        if kind != HTTPS {
            continue;
        }
        let mut at = skip_name(body, 2)?;
        while at < body.len() {
            let len = u16_at(body, at + 2)? as usize;
            let value = body.get(at + 4..at + 4 + len).ok_or(DnsError::Malformed)?;
            if u16_at(body, at)? == ECH {
                return Ok(value.to_vec());
            }
            at += 4 + len;
        }
    }
    Err(DnsError::Empty)
}

/// Whether an answer to `build_query` lacks the EDNS record a resolver adds.
/// Censors answer first, without it.
fn is_forged(data: &[u8]) -> bool {
    u16_at(data, 10).unwrap_or(0) == 0
}

/// Unpredictable enough to tell replies apart, seeded by the OS.
pub fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u16
}

/// Asks every resolver in every shape at once; the first usable answer wins,
/// which is one with an address not in `known`.
pub async fn resolve_udp(
    host: &str,
    qtype: u16,
    resolvers: &[SocketAddr],
    near: Option<[u8; 3]>,
    known: &[IpAddr],
    wait: Duration,
) -> io::Result<(Answer, &'static str)> {
    let parse = |id, data: &[u8]| {
        let mut answer = parse_response(id, data)?;
        answer.addrs.retain(|a| !known.contains(a));
        if answer.addrs.is_empty() { Err(DnsError::Empty) } else { Ok(answer) }
    };
    ask(host, qtype, resolvers, near, wait, parse).await
}

/// As `resolve_udp`, for the keys for Encrypted Client Hello.
pub async fn resolve_ech(host: &str, resolvers: &[SocketAddr], wait: Duration) -> io::Result<Vec<u8>> {
    ask(host, HTTPS, resolvers, None, wait, parse_ech).await.map(|(keys, _)| keys)
}

async fn ask<T>(
    host: &str,
    qtype: u16,
    resolvers: &[SocketAddr],
    near: Option<[u8; 3]>,
    wait: Duration,
    parse: impl Fn(u16, &[u8]) -> Result<T, DnsError>,
) -> io::Result<(T, &'static str)> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let mut sent = Vec::new();
    for method in DnsMethod::ALL {
        for resolver in resolvers {
            let mut id = random_id();
            while sent.iter().any(|(other, _, _)| *other == id) {
                id = id.wrapping_add(1);
            }
            let query = build_query(id, host, qtype, method, near)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a DNS name"))?;
            if socket.send_to(&query, resolver).await.is_ok() {
                sent.push((id, *resolver, method));
            }
        }
    }
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 2048];
    let mut left = sent.len();
    while left > 0 {
        let (n, from) = timeout_at(deadline, socket.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no DNS answer"))??;
        let Ok(id) = u16_at(&buf[..n], 0) else { continue };
        let Some((_, _, method)) = sent.iter().find(|(i, r, _)| *i == id && *r == from) else {
            continue;
        };
        if is_forged(&buf[..n]) {
            // The real one comes later.
            continue;
        }
        match parse(id, &buf[..n]) {
            Ok(answer) => return Ok((answer, method.name())),
            Err(_) => left -= 1,
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no address in DNS answers"))
}

#[allow(deprecated)] // ring has no post-quantum key exchange; it keeps the extension small
pub(crate) fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .expect("ring supports the default versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// One DNS query over a connection to an HTTPS resolver; gives the DNS answer.
pub async fn post<S: AsyncRead + AsyncWrite + Unpin>(mut tls: S, server: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    let bad = |what: &'static str| io::Error::new(io::ErrorKind::InvalidData, what);
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {server}\r\nContent-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(&[head.as_bytes(), query].concat()).await?;
    tls.flush().await?;
    let mut reply = Vec::new();
    // A resolver may close without a TLS goodbye: judge what arrived.
    let _ = tls.take(16 * 1024).read_to_end(&mut reply).await;
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| bad("no HTTP reply"))?;
    if !reply.starts_with(b"HTTP/1.1 200") {
        return Err(bad("the DNS server refused"));
    }
    Ok(reply.split_off(end + 4))
}

/// DNS over HTTPS to a resolver named by address, so no name is on the wire.
pub async fn resolve_doh(host: &str, qtype: u16, resolver: IpAddr, wait: Duration) -> io::Result<Answer> {
    let bad = |what: &'static str| io::Error::new(io::ErrorKind::InvalidData, what);
    let query = plain_query(0, host, qtype).ok_or_else(|| bad("not a DNS name"))?;
    let exchange = async {
        let tcp = TcpStream::connect((resolver, 443)).await?;
        tcp.set_nodelay(true)?;
        let connector = tokio_rustls::TlsConnector::from(tls_config());
        let tls = connector.connect(ServerName::IpAddress(resolver.into()), tcp).await?;
        let host = match resolver {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let reply = post(tls, &host, &query).await?;
        parse_response(0, &reply).map_err(|_| bad("no address in the DNS answer"))
    };
    timeout(wait, exchange).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &[u8] = b"\x03www\x07example\x03org\x00";

    #[test]
    fn queries_have_the_exact_bytes() {
        let head = b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x01";
        let edns = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00";
        let first = [head.as_slice(), NAME, b"\x00\x01\x00\x01"].concat();
        let q = |m| build_query(0x1234, "www.example.org", A, m, None).unwrap();
        assert_eq!(q(DnsMethod::PointerQuestion), [&first[..], b"\xc0\x0c\x00\x01\x00\x01", edns].concat());
        assert_eq!(q(DnsMethod::MixedTypes), [&first[..], b"\xc0\x0c\x00\x10\x00\x01", edns].concat());
        assert_eq!(
            q(DnsMethod::DecoyQuestion),
            [&first[..], b"\x07example\x03com\x00\x00\x01\x00\x01", edns].concat()
        );
        let near = build_query(0x1234, "www.example.org", A, DnsMethod::PointerQuestion, Some([73, 1, 2])).unwrap();
        assert_eq!(near[..12], *b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x01");
        assert!(near.ends_with(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0b\x00\x08\x00\x07\x00\x01\x18\x00\x49\x01\x02"));
    }

    #[test]
    fn a_home_lists_the_names_on_the_way() {
        let mut data = reply(&[(CNAME, b"\x03cdn\xc0\x10"), (A, &[192, 0, 2, 1])]);
        let home = parse_home(7, &data).unwrap();
        assert_eq!(home.aliases, ["cdn.example.org"]);
        assert_eq!(home.addrs, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        // A pointer to itself is not followed for ever.
        let at = data.windows(2).position(|w| w == b"\xc0\x10").unwrap();
        data[at + 1] = at as u8;
        assert_eq!(parse_home(7, &data), Err(DnsError::Malformed));
    }

    #[tokio::test]
    async fn a_forged_answer_that_comes_first_is_ignored() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = resolver.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let (_, from) = resolver.recv_from(&mut buf).await.unwrap();
                for (addr, extra) in [([31, 13, 94, 37], 0), ([93, 184, 216, 34], 1)] {
                    let mut answer = reply(&[(A, &addr)]);
                    answer[..2].copy_from_slice(&buf[..2]);
                    answer[11] = extra;
                    resolver.send_to(&answer, from).await.unwrap();
                }
            }
        });
        let got = resolve_udp("www.example.org", A, &[at], None, &[], Duration::from_secs(2)).await.unwrap();
        assert_eq!(got.0.addrs, ["93.184.216.34".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn refuses_names_dns_cannot_carry() {
        for bad in ["", ".", "a..b", &"x".repeat(64), &"ab.".repeat(90)] {
            assert_eq!(build_query(1, bad, A, DnsMethod::PointerQuestion, None), None, "{bad}");
        }
    }

    fn reply(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = b"\x00\x07\x81\x80\x00\x02".to_vec();
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(NAME);
        out.extend_from_slice(b"\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01");
        for (kind, body) in records {
            out.extend_from_slice(b"\xc0\x0c");
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(b"\x00\x01\x00\x00\x01\x2c");
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(body);
        }
        out
    }

    #[test]
    fn reads_encryption_keys_and_survives_every_truncation() {
        // Priority 1, no name, HTTP/2, then the keys.
        let body = b"\x00\x01\x00\x00\x01\x00\x03\x02h2\x00\x05\x00\x04keys";
        let data = reply(&[(HTTPS, body)]);
        assert_eq!(parse_ech(7, &data).unwrap(), b"keys");
        for end in 0..data.len() {
            assert!(parse_ech(7, &data[..end]).is_err());
        }
        assert_eq!(parse_ech(7, &reply(&[(HTTPS, b"\x00\x01\x00")])), Err(DnsError::Empty));
    }

    #[test]
    fn reads_addresses_past_two_questions_and_a_cname() {
        let got = parse_response(7, &reply(&[(5, b"\xc0\x0c"), (A, &[93, 184, 216, 34])])).unwrap();
        assert_eq!(got, Answer { addrs: vec!["93.184.216.34".parse().unwrap()], ttl: 300 });
    }

    #[test]
    fn drops_addresses_only_forgeries_use() {
        assert_eq!(parse_response(7, &reply(&[(A, &[127, 0, 0, 1])])), Err(DnsError::Empty));
        let teredo = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
        assert_eq!(parse_response(7, &reply(&[(AAAA, &teredo)])), Err(DnsError::Empty));
    }

    #[test]
    fn survives_every_truncation_and_another_id() {
        let full = reply(&[(A, &[93, 184, 216, 34])]);
        for n in 0..full.len() {
            assert!(parse_response(7, &full[..n]).is_err(), "{n}");
        }
        assert_eq!(parse_response(8, &full), Err(DnsError::Malformed));
    }
}
