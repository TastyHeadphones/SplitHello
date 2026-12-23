//! The local proxy: for each connection it tries addresses and evasions until
//! a server answers, and remembers what worked for the host.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
    time::{sleep, timeout},
};

use crate::{
    dns::{self, A, AAAA},
    http::{self, HttpMethod, Request, Target},
    log::Log,
    tls::{self, TlsMethod},
};

const MAX_HEAD: usize = 64 * 1024;
const MAX_REMEMBERED: usize = 1024;
/// Between the TCP segments of a split write, so they leave apart.
const SEGMENT_GAP: Duration = Duration::from_millis(15);

#[derive(Debug, Clone)]
pub struct Config {
    pub resolvers: Vec<SocketAddr>,
    pub doh: Vec<IpAddr>,
    /// Fixed addresses, asked before any resolver.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub dns_wait: Duration,
    pub connect_wait: Duration,
    pub reply_wait: Duration,
    pub total_wait: Duration,
}

impl Default for Config {
    fn default() -> Self {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        Self {
            resolvers: vec![(ip("8.8.8.8"), 53).into(), (ip("1.1.1.1"), 53).into()],
            doh: vec![ip("1.1.1.1"), ip("8.8.8.8"), ip("9.9.9.9")],
            hosts: HashMap::new(),
            dns_wait: Duration::from_millis(2500),
            connect_wait: Duration::from_secs(4),
            reply_wait: Duration::from_secs(4),
            total_wait: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Tls(TlsMethod),
    Http(HttpMethod),
    Plain,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Tls(m) => m.name(),
            Self::Http(m) => m.name(),
            Self::Plain => "plain",
        }
    }
}

/// What the client sent first, kept so it can be sent again.
enum Opening {
    /// A ClientHello record, and what followed it.
    Hello(Vec<u8>, Vec<u8>),
    /// A request, and the start of its body.
    Request(Request, Vec<u8>),
    Other(Vec<u8>),
}

impl Opening {
    fn methods(&self) -> Vec<Method> {
        match self {
            Self::Hello(..) => TlsMethod::ALL.map(Method::Tls).to_vec(),
            Self::Request(r, _) if r.is_repeatable() => HttpMethod::ALL.map(Method::Http).to_vec(),
            // The server may have acted on it: it goes out once.
            Self::Request(..) => vec![Method::Http(HttpMethod::HostSplit)],
            Self::Other(_) => vec![Method::Plain],
        }
    }

    fn writes(&self, method: Method) -> Vec<Vec<u8>> {
        let (mut writes, rest) = match (self, method) {
            (Self::Hello(record, rest), Method::Tls(m)) => (tls::split(record, m), rest.clone()),
            (Self::Request(request, rest), Method::Http(m)) => (request.encode(m), rest.clone()),
            (Self::Hello(first, rest), _) => (vec![first.clone()], rest.clone()),
            (Self::Request(request, rest), _) => (request.encode(HttpMethod::Plain), rest.clone()),
            (Self::Other(data), _) => (vec![data.clone()], Vec::new()),
        };
        if let Some(last) = writes.last_mut() {
            last.extend(rest);
        }
        writes
    }

    /// A server's answer that means "I do not take this form".
    fn is_refusal(&self, reply: &[u8]) -> bool {
        match self {
            Self::Hello(..) => reply.first() == Some(&0x15),
            Self::Request(r, _) => {
                r.is_repeatable() && reply.starts_with(b"HTTP/1.") && reply.get(8..12) == Some(b" 400")
            }
            Self::Other(_) => false,
        }
    }
}

enum Attempt {
    Open(TcpStream, Vec<u8>),
    Unreachable(io::Error),
    NoReply(io::Error),
    Refused(TcpStream, Vec<u8>),
}

struct Cached {
    addrs: Vec<IpAddr>,
    until: Instant,
}

pub struct Proxy {
    config: Config,
    log: Arc<Log>,
    port: u16,
    worked: Mutex<HashMap<String, Method>>,
    cache: Mutex<HashMap<String, Cached>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn remember<T>(map: &Mutex<HashMap<String, T>>, host: &str, value: T) {
    let mut map = lock(map);
    if map.len() >= MAX_REMEMBERED && !map.contains_key(host) {
        map.clear();
    }
    map.insert(host.to_owned(), value);
}

fn reason(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe => "reset",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::UnexpectedEof => "closed",
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => "unreachable",
        _ => "error",
    }
}

fn is_local_name(host: &str) -> bool {
    !host.contains('.') || host.ends_with(".local") || host.ends_with(".lan")
}

/// Serves until dropped. The listener must be on a loopback address.
pub async fn serve(listener: TcpListener, config: Config, log: Arc<Log>) {
    let port = listener.local_addr().map_or(0, |a| a.port());
    let proxy = Arc::new(Proxy {
        config,
        log,
        port,
        worked: Mutex::default(),
        cache: Mutex::default(),
    });
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let proxy = proxy.clone();
                tokio::spawn(async move {
                    let _ = proxy.client(client).await;
                });
            }
            // Out of descriptors, usually: connections closing free some.
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

impl Proxy {
    async fn client(&self, mut client: TcpStream) -> io::Result<()> {
        client.set_nodelay(true)?;
        let mut data = Vec::new();
        let end = loop {
            if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            if data.len() > MAX_HEAD || client.read_buf(&mut data).await? == 0 {
                return Ok(());
            }
        };
        let rest = data.split_off(end);
        let Some((host, port, target)) = http::parse(&data) else {
            return client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        };
        let own = host.parse::<IpAddr>().map_or(host == "localhost", |ip| ip.is_loopback());
        if own && port == self.port {
            return client.write_all(b"HTTP/1.1 508 Loop Detected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
        let is_request = matches!(target, Target::Forward(_));
        let opening = match target {
            Target::Forward(request) => Opening::Request(request, rest),
            Target::Tunnel => {
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                Self::opening(&mut client, rest).await?
            }
        };
        let started = Instant::now();
        let found = match timeout(self.config.total_wait, self.reach(&host, port, &opening)).await {
            Ok(found) => found,
            Err(_) => Err("took too long".to_owned()),
        };
        match found {
            Ok((server, reply, method)) => {
                self.log.line(&format!(
                    "OK {host}:{port} {} {}ms",
                    method.name(),
                    started.elapsed().as_millis()
                ));
                self.relay(&host, client, server, reply).await
            }
            Err(why) => {
                self.log.line(&format!("FAIL {host}:{port} {why}"));
                lock(&self.cache).remove(&host);
                if is_request {
                    client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                }
                Ok(())
            }
        }
    }

    /// Reads what a tunnel's client says first, a ClientHello to its end.
    async fn opening(client: &mut TcpStream, mut data: Vec<u8>) -> io::Result<Opening> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let need = match (data.first(), data.len()) {
                (None, _) => 1,
                (Some(0x16), 1..=4) => 5,
                (Some(0x16), have) => match tls::record_len(&data) {
                    Some(len) if have >= len => {
                        let rest = data.split_off(len);
                        return Ok(Opening::Hello(data, rest));
                    }
                    Some(len) => len,
                    None => 0,
                },
                _ => 0,
            };
            if need == 0 {
                return Ok(Opening::Other(data));
            }
            match tokio::time::timeout_at(deadline, client.read_buf(&mut data)).await {
                Ok(Ok(0)) if data.is_empty() => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(Ok(0)) | Err(_) => return Ok(Opening::Other(data)),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
            }
        }
    }

    async fn reach(
        &self,
        host: &str,
        port: u16,
        opening: &Opening,
    ) -> Result<(TcpStream, Vec<u8>, Method), String> {
        let mut methods = opening.methods();
        if let Some(known) = lock(&self.worked).get(host).copied()
            && let Some(at) = methods.iter().position(|m| *m == known)
        {
            methods.remove(at);
            methods.insert(0, known);
        }
        let mut seen: Vec<IpAddr> = Vec::new();
        let mut refusal = None;
        let mut why = "no address found".to_owned();
        for stage in 0..4 {
            let mut live = self.lookup(host, stage).await;
            live.retain(|a| !seen.contains(a));
            seen.extend(&live);
            let mut turn = 0;
            for method in &methods {
                // A fresh address each time: the last one may be under a
                // residual block.
                while !live.is_empty() {
                    let at = turn % live.len();
                    let addr = SocketAddr::new(live[at], port);
                    let failed = match self.attempt(addr, opening, *method).await {
                        Attempt::Open(server, reply) => {
                            if *method != Method::Plain {
                                remember(&self.worked, host, *method);
                            }
                            return Ok((server, reply, *method));
                        }
                        Attempt::Unreachable(e) => {
                            self.log.line(&format!("TRY {host}:{port} connect {}: {}", addr.ip(), reason(&e)));
                            why = format!("connect: {}", reason(&e));
                            live.remove(at);
                            continue;
                        }
                        Attempt::NoReply(e) => reason(&e),
                        Attempt::Refused(server, reply) => {
                            refusal = Some((server, reply, *method));
                            "rejected by server"
                        }
                    };
                    self.log.line(&format!("TRY {host}:{port} {} {}: {failed}", method.name(), addr.ip()));
                    why = format!("all methods failed, last: {failed}");
                    turn += 1;
                    // An unrepeatable request has gone out: that was the one try.
                    if methods.len() == 1 && matches!(opening, Opening::Request(..)) {
                        return Err(format!("{failed}, not sent again"));
                    }
                    break;
                }
            }
        }
        // The server's own error says more than a closed connection.
        refusal.ok_or(why)
    }

    async fn attempt(&self, addr: SocketAddr, opening: &Opening, method: Method) -> Attempt {
        let mut server = match timeout(self.config.connect_wait, TcpStream::connect(addr)).await {
            Ok(Ok(server)) => server,
            Ok(Err(e)) => return Attempt::Unreachable(e),
            Err(_) => return Attempt::Unreachable(io::ErrorKind::TimedOut.into()),
        };
        let waits_for_server = matches!(opening, Opening::Other(_));
        let exchange = async {
            server.set_nodelay(true)?;
            for (i, write) in opening.writes(method).iter().enumerate() {
                if i > 0 {
                    sleep(SEGMENT_GAP).await;
                }
                server.write_all(write).await?;
            }
            let mut reply = Vec::with_capacity(4096);
            // An unknown protocol sets its own pace: relay from here. So does
            // a request whose body may still be coming.
            let unfinished = matches!(opening, Opening::Request(r, _) if !r.is_repeatable());
            if waits_for_server || unfinished {
                return Ok(reply);
            }
            match timeout(self.config.reply_wait, server.read_buf(&mut reply)).await {
                Ok(Ok(0)) => Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(Ok(_)) => Ok(reply),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::ErrorKind::TimedOut.into()),
            }
        };
        match exchange.await {
            Ok(reply) if opening.is_refusal(&reply) => Attempt::Refused(server, reply),
            Ok(reply) => Attempt::Open(server, reply),
            Err(e) => Attempt::NoReply(e),
        }
    }

    /// The addresses one source gives: shaped DNS, encrypted DNS, then the
    /// network's own resolver.
    async fn lookup(&self, host: &str, stage: u8) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return if stage == 0 { vec![ip] } else { Vec::new() };
        }
        if let Some(fixed) = self.config.hosts.get(host) {
            return if stage == 0 { fixed.clone() } else { Vec::new() };
        }
        let local = is_local_name(host);
        let (found, source) = match stage {
            0 => {
                let cache = lock(&self.cache);
                return cache
                    .get(host)
                    .filter(|c| c.until > Instant::now())
                    .map_or_else(Vec::new, |c| c.addrs.clone());
            }
            1 if !local => {
                let ask = |qtype| {
                    let (host, resolvers) = (host.to_owned(), self.config.resolvers.clone());
                    let wait = self.config.dns_wait;
                    async move { dns::resolve_udp(&host, qtype, &resolvers, wait).await }
                };
                let v6 = tokio::spawn(ask(AAAA));
                let v4 = ask(A).await;
                // IPv6 is a bonus: it does not hold a found address up.
                let patience = if v4.is_ok() { Duration::from_millis(150) } else { self.config.dns_wait };
                let v6 = timeout(patience, v6).await.ok().and_then(Result::ok).and_then(Result::ok);
                let source = v4.as_ref().ok().or(v6.as_ref()).map_or("dns-shaped", |(_, name)| *name);
                (merge(v4.ok().map(|f| f.0), v6.map(|f| f.0)), source)
            }
            2 if !local => (self.doh(host).await, "dns-https"),
            3 => {
                let found = timeout(self.config.dns_wait, lookup_host((host, 0))).await;
                let addrs: Vec<IpAddr> =
                    found.ok().and_then(Result::ok).map_or_else(Vec::new, |f| f.map(|a| a.ip()).collect());
                (merge(Some(dns::Answer { addrs, ttl: 60 }), None), "dns-system")
            }
            _ => return Vec::new(),
        };
        let Some((addrs, ttl)) = found else {
            self.log.line(&format!("TRY {host} {source}: no answer"));
            return Vec::new();
        };
        self.log.line(&format!("DNS {host} {source} {}", addrs[0]));
        let until = Instant::now() + Duration::from_secs(u64::from(ttl.clamp(60, 600)));
        remember(&self.cache, host, Cached { addrs: addrs.clone(), until });
        addrs
    }

    /// Asks every encrypted resolver at once; the first answer wins.
    async fn doh(&self, host: &str) -> Option<(Vec<IpAddr>, u32)> {
        let mut asks = tokio::task::JoinSet::new();
        for resolver in self.config.doh.clone() {
            let (host, wait) = (host.to_owned(), self.config.dns_wait * 2);
            asks.spawn(async move { dns::resolve_doh(&host, A, resolver, wait).await });
        }
        while let Some(done) = asks.join_next().await {
            if let Ok(Ok(answer)) = done {
                return merge(Some(answer), None);
            }
        }
        None
    }

    async fn relay(&self, host: &str, client: TcpStream, server: TcpStream, reply: Vec<u8>) -> io::Result<()> {
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        to_client.write_all(&reply).await?;
        let mut received = reply.len();
        let down = async {
            let mut buf = vec![0; 16 * 1024];
            loop {
                let n = match from_server.read(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        // Cut before a page could load: this method lost.
                        if received < 8 * 1024 {
                            self.log.line(&format!("CUT {host} after {received} bytes: {}", reason(&e)));
                            lock(&self.worked).remove(host);
                        }
                        return Err(e);
                    }
                };
                if n == 0 {
                    return to_client.shutdown().await;
                }
                received += n;
                to_client.write_all(&buf[..n]).await?;
            }
        };
        tokio::try_join!(down, copy(&mut from_client, &mut to_server)).map(|_| ())
    }
}

async fn copy(from: &mut (impl AsyncRead + Unpin), to: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    tokio::io::copy(from, to).await?;
    to.shutdown().await
}

/// Two IPv4 addresses, then one IPv6: enough to route around a block without
/// spending the whole wait on dead ones.
fn merge(a: Option<dns::Answer>, b: Option<dns::Answer>) -> Option<(Vec<IpAddr>, u32)> {
    let all: Vec<_> = [a, b].into_iter().flatten().collect();
    let ttl = all.iter().map(|x| x.ttl).min()?;
    let pick = |v4: bool, n: usize| {
        let addrs: Vec<_> = all.iter().flat_map(|x| &x.addrs).filter(|a| a.is_ipv4() == v4).copied().collect();
        addrs.into_iter().take(n).collect::<Vec<_>>()
    };
    let addrs = [pick(true, 2), pick(false, 1)].concat();
    (!addrs.is_empty()).then_some((addrs, ttl))
}
