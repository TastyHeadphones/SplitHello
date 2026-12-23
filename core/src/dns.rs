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
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout, timeout_at},
};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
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
pub fn build_query(id: u16, host: &str, qtype: u16, method: DnsMethod) -> Option<Vec<u8>> {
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

pub fn parse_response(id: u16, data: &[u8]) -> Result<Answer, DnsError> {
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
    let mut answer = Answer { addrs: Vec::new(), ttl: u32::MAX };
    for _ in 0..u16_at(data, 6)? {
        at = skip_name(data, at)?;
        let kind = u16_at(data, at)?;
        let ttl = (u32::from(u16_at(data, at + 4)?) << 16) | u32::from(u16_at(data, at + 6)?);
        let len = u16_at(data, at + 8)? as usize;
        let body = data.get(at + 10..at + 10 + len).ok_or(DnsError::Malformed)?;
        at += 10 + len;
        let addr = match (kind, len) {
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

/// Unpredictable enough to tell replies apart, seeded by the OS.
pub fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u16
}

/// Asks every resolver in every shape at once; the first usable answer wins.
pub async fn resolve_udp(
    host: &str,
    qtype: u16,
    resolvers: &[SocketAddr],
    wait: Duration,
) -> io::Result<(Answer, &'static str)> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let mut sent = Vec::new();
    for method in DnsMethod::ALL {
        for resolver in resolvers {
            let mut id = random_id();
            while sent.iter().any(|(other, _, _)| *other == id) {
                id = id.wrapping_add(1);
            }
            let query = build_query(id, host, qtype, method)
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
        match parse_response(id, &buf[..n]) {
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

/// DNS over HTTPS to a resolver named by address, so no name is on the wire.
pub async fn resolve_doh(host: &str, qtype: u16, resolver: IpAddr, wait: Duration) -> io::Result<Answer> {
    let bad = |what: &'static str| io::Error::new(io::ErrorKind::InvalidData, what);
    let query = plain_query(0, host, qtype).ok_or_else(|| bad("not a DNS name"))?;
    let exchange = async {
        let tcp = TcpStream::connect((resolver, 443)).await?;
        tcp.set_nodelay(true)?;
        let connector = tokio_rustls::TlsConnector::from(tls_config());
        let mut tls = connector.connect(ServerName::IpAddress(resolver.into()), tcp).await?;
        let host = match resolver {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let head = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            query.len()
        );
        tls.write_all(&[head.as_bytes(), &query].concat()).await?;
        tls.flush().await?;
        let mut reply = Vec::new();
        // A resolver may close without a TLS goodbye: judge what arrived.
        let _ = tls.take(16 * 1024).read_to_end(&mut reply).await;
        let end = reply.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| bad("no HTTP reply"))?;
        if !reply.starts_with(b"HTTP/1.1 200") {
            return Err(bad("the DNS server refused"));
        }
        parse_response(0, &reply[end + 4..]).map_err(|_| bad("no address in the DNS answer"))
    };
    timeout(wait, exchange).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &[u8] = b"\x03www\x07example\x03org\x00";

    #[test]
    fn queries_have_the_exact_bytes() {
        let head = b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00";
        let first = [head.as_slice(), NAME, b"\x00\x01\x00\x01"].concat();
        let q = |m| build_query(0x1234, "www.example.org", A, m).unwrap();
        assert_eq!(q(DnsMethod::PointerQuestion), [&first[..], b"\xc0\x0c\x00\x01\x00\x01"].concat());
        assert_eq!(q(DnsMethod::MixedTypes), [&first[..], b"\xc0\x0c\x00\x10\x00\x01"].concat());
        assert_eq!(
            q(DnsMethod::DecoyQuestion),
            [&first[..], b"\x07example\x03com\x00\x00\x01\x00\x01"].concat()
        );
    }

    #[test]
    fn refuses_names_dns_cannot_carry() {
        for bad in ["", ".", "a..b", &"x".repeat(64), &"ab.".repeat(90)] {
            assert_eq!(build_query(1, bad, A, DnsMethod::PointerQuestion), None, "{bad}");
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
