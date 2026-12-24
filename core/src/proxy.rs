//! The local proxy: for each connection it tries addresses and evasions until
//! a server answers, and remembers what worked for the host.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use futures_util::{
    future::BoxFuture,
    stream::{FuturesUnordered, StreamExt},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
    sync::Notify,
    time::{sleep, timeout},
};
use tokio_rustls::{client, server};

use crate::{
    dns::{self, A, AAAA, Home},
    http::{self, HttpMethod, Request, Target},
    log::Log,
    networks::{self, Front, Shared},
    quic,
    renamed::{self, Authority, Connector, Name, Replay},
    tls::{self, TlsMethod},
};

const MAX_HEAD: usize = 64 * 1024;
const MAX_REMEMBERED: usize = 1024;
/// Where a browser that uses the proxy gets this device's certificate.
pub const CERTIFICATE_HOST: &str = "splithello.internal";
const CONFIRMED: &str = "<!doctype html><meta name=viewport content=\"width=device-width\"><title>SplitHello</title>\
    <body style=\"font:20px/1.5 system-ui;margin:20vh auto;max-width:20em;padding:0 1em\">\
    <h1>Setup is done</h1><p>You can open blocked sites now.";
/// How long what opened a host is trusted to be needed: networks change.
const WORKED_FOR: Duration = Duration::from_secs(1800);
/// How long an address that swallowed a request is tried last.
const SILENT_FOR: Duration = Duration::from_secs(600);
/// Publishes the keys every Cloudflare server takes, for any site it serves.
const KEYS_HOST: &str = "cloudflare-ech.com";
const KEYS_FOR: Duration = Duration::from_secs(600);
/// How long one address has to answer a ClientHello before the next is tried too.
const HEAD_START: Duration = Duration::from_millis(1000);
/// A resolver at Cloudflare, so its name can be encrypted, and addresses there.
const RESOLVER_HOST: &str = "cloudflare-dns.com";
const RESOLVER_ADDRS: [[u8; 4]; 3] = [[104, 16, 132, 229], [104, 18, 32, 47], [162, 159, 153, 4]];
/// How long a found home is used.
const HOME_FOR: Duration = Duration::from_secs(1800);
/// Between the starts of two detours.
const DETOUR_GAP: Duration = Duration::from_millis(250);
/// How long a site's own name has to work after all, once a detour is found.
const RECHECK_WAIT: Duration = Duration::from_millis(1500);
/// Between the TCP segments of a split write, so they leave apart.
const SEGMENT_GAP: Duration = Duration::from_millis(15);

#[derive(Clone)]
pub struct Config {
    pub resolvers: Vec<SocketAddr>,
    pub doh: Vec<IpAddr>,
    /// Fixed addresses, asked before any resolver.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// Fixed homes, for tests: known without asking.
    pub homes: HashMap<String, Home>,
    /// Fixed fronts, for tests: besides the known ones.
    pub fronts: HashMap<String, Front>,
    /// Networks to ask for addresses near, when the closest are blocked.
    pub far: Vec<[u8; 3]>,
    /// Resolvers that answer for the network a query names.
    pub far_resolvers: Vec<SocketAddr>,
    /// Signs for sites reached under another name; without it none are.
    pub authority: Option<Arc<Authority>>,
    /// Who may vouch for those sites.
    pub roots: Arc<rustls::RootCertStore>,
    pub dns_wait: Duration,
    pub connect_wait: Duration,
    /// For a ClientHello's answer, which servers give at once.
    pub hello_wait: Duration,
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
            homes: HashMap::new(),
            fronts: HashMap::new(),
            // Germany, France, Texas, Brazil, and the coasts of the United States.
            far: vec![[91, 10, 20], [90, 1, 10], [128, 83, 40], [200, 147, 3], [99, 100, 10], [73, 162, 10]],
            far_resolvers: vec![(ip("8.8.8.8"), 53).into(), (ip("8.8.4.4"), 53).into()],
            authority: None,
            roots: Arc::new(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }),
            dns_wait: Duration::from_millis(2500),
            connect_wait: Duration::from_secs(4),
            hello_wait: Duration::from_millis(2500),
            reply_wait: Duration::from_secs(8),
            total_wait: Duration::from_secs(30),
        }
    }
}

struct Failure {
    why: String,
    /// A connection was reset, as censors do.
    reset: bool,
}

/// Where addresses come from, in the order they are asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Cache,
    Shaped,
    /// What users in other countries get, and the same network's other servers.
    Elsewhere,
    /// The addresses so far that never replied, once more.
    Silent,
    Https,
    System,
}

impl Source {
    const ALL: [Self; 7] =
        [Self::Cache, Self::Shaped, Self::Elsewhere, Self::Silent, Self::Https, Self::System, Self::Silent];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Tls(TlsMethod),
    Renamed(Name),
    Quic,
    Shared,
    Http(HttpMethod),
    Plain,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Tls(m) => m.name(),
            Self::Renamed(Name::Encrypted) => "tls-encrypted-name",
            Self::Renamed(Name::Dotted) => "tls-dotted-name",
            Self::Renamed(Name::Missing) => "tls-no-name",
            Self::Quic => "http3",
            Self::Shared => "tls-shared-address",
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

enum Server {
    /// The server, and the start of its answer to the client.
    Direct(TcpStream, Vec<u8>),
    /// A connection of the proxy's own, for the site it says.
    Renamed(Box<client::TlsStream<TcpStream>>, String),
    /// The same over HTTP/3, and whether the browser can speak HTTP/2.
    Quic(Box<quic::Site>, String, bool),
}

/// A way to a blocked site that does not start from its TLS address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Detour {
    Quic(IpAddr),
    Shared(Shared),
}

impl Detour {
    fn method(&self) -> Method {
        match self {
            Self::Quic(_) => Method::Quic,
            Self::Shared(_) => Method::Shared,
        }
    }

    fn addr(&self) -> IpAddr {
        match self {
            Self::Quic(addr) => *addr,
            Self::Shared(way) => way.addr,
        }
    }
}

/// What the search by address tells the search for a detour.
#[derive(Default)]
struct Scout {
    addrs: Mutex<Vec<IpAddr>>,
    /// Something went wrong, so a detour may be needed.
    trouble: Notify,
}

/// What a browser's ClientHello asks for: the site, and the protocols.
type Hello = (String, Vec<Vec<u8>>);

enum Attempt {
    Open(Server),
    Unreachable(io::Error),
    NoReply(io::Error),
    Refused(TcpStream, Vec<u8>),
    /// It answered a renamed ClientHello, but not as the site.
    Declined,
}

impl Attempt {
    /// Whether nothing at all came back.
    fn is_silence(&self) -> bool {
        matches!(self, Self::Unreachable(_))
            || matches!(self, Self::NoReply(e) if e.kind() == io::ErrorKind::TimedOut)
    }
}

struct Cached {
    addrs: Vec<IpAddr>,
    until: Instant,
}

pub struct Proxy {
    config: Config,
    log: Arc<Log>,
    port: u16,
    /// What opened a host, and since when.
    worked: Mutex<HashMap<String, (Method, Instant)>>,
    cache: Mutex<HashMap<String, Cached>>,
    /// Addresses that took a request and never answered, and when.
    silent: Mutex<HashMap<String, Instant>>,
    connector: Connector,
    dialer: Option<quic::Dialer>,
    detours: Mutex<HashMap<String, (Detour, Instant)>>,
    homes: Mutex<HashMap<String, (Home, Instant)>>,
    /// The address that last worked for each front.
    front_worked: Mutex<HashMap<String, IpAddr>>,
    /// Cloudflare's keys for encrypted names, and when they were fetched.
    keys: tokio::sync::Mutex<Option<(Vec<u8>, Instant)>>,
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
        connector: Connector::new(config.roots.clone()),
        dialer: quic::Dialer::new(&config.roots).ok(),
        detours: Mutex::default(),
        homes: Mutex::default(),
        front_worked: Mutex::default(),
        silent: Mutex::default(),
        keys: Default::default(),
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
        if host == CERTIFICATE_HOST {
            return match target {
                Target::Forward(_) => self.give_certificate(client).await,
                Target::Tunnel => self.confirm_certificate(client, rest).await,
            };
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
            Err(_) => Err(Failure { why: "took too long".to_owned(), reset: false }),
        };
        match found {
            Ok((server, method)) => {
                self.log.line(&format!(
                    "OK {host}:{port} {} {}ms",
                    method.name(),
                    started.elapsed().as_millis()
                ));
                match server {
                    Server::Direct(server, reply) => self.relay(&host, client, server, reply).await,
                    Server::Renamed(mut server, site) => {
                        let protocol = server.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                        let mut browser = self.stand_in(&site, client, opening, protocol).await?;
                        let size = 16 * 1024;
                        tokio::io::copy_bidirectional_with_sizes(&mut browser, &mut server, size, size).await.map(|_| ())
                    }
                    Server::Quic(server, site, h2) => {
                        let protocol = if h2 { &b"h2"[..] } else { b"http/1.1" };
                        let browser = self.stand_in(&site, client, opening, Some(protocol.to_vec())).await?;
                        quic::stand_in(*server, &site, port, browser).await
                    }
                }
            }
            Err(Failure { why, reset }) => {
                self.log.line(&format!("FAIL {host}:{port} {why}"));
                lock(&self.cache).remove(&host);
                if let Opening::Request(request, _) = &opening
                    && port == 80
                    && reset
                {
                    // HTTPS has one more way through.
                    let head = format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nCache-Control: no-store\r\n\
                         Content-Length: 0\r\nConnection: close\r\n\r\n",
                        request.https_url()
                    );
                    return client.write_all(head.as_bytes()).await;
                }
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

    /// The ways to try, the likeliest first. Every site gets a ClientHello of
    /// the browser's own before a renamed one: only blocked sites are renamed.
    /// Also says whether the first is known to work.
    fn methods(&self, host: &str, opening: &Opening, renamable: bool) -> (Vec<Method>, bool) {
        let mut methods = opening.methods();
        if renamable {
            // Once two splits lost, more of them rarely win, and each reset
            // brings a block of the whole address nearer.
            methods.pop();
            let renamed = [Name::Encrypted, Name::Dotted, Name::Missing].map(Method::Renamed);
            methods.splice(2..2, [Method::Tls(TlsMethod::Plain)].into_iter().chain(renamed));
        }
        if let Some((known, since)) = lock(&self.worked).get(host).copied()
            && since.elapsed() < WORKED_FOR
            && let Some(at) = methods.iter().position(|m| *m == known)
        {
            methods.remove(at);
            methods.insert(0, known);
            return (methods, true);
        }
        (methods, false)
    }

    fn is_silent(&self, addr: IpAddr) -> bool {
        lock(&self.silent).get(&addr.to_string()).is_some_and(|since| since.elapsed() < SILENT_FOR)
    }

    /// Tries the site's addresses and, once one gives trouble, detours too.
    async fn reach(&self, host: &str, port: u16, opening: &Opening) -> Result<(Server, Method), Failure> {
        let hello = match opening {
            Opening::Hello(record, _) if self.config.authority.is_some() => renamed::read_hello(record),
            _ => None,
        };
        let scout = Scout::default();
        let Some(hello) = hello else { return self.by_address(host, port, opening, None, &scout).await };
        let known = lock(&self.detours).get(host).filter(|(_, since)| since.elapsed() < WORKED_FOR).cloned();
        if let Some((detour, _)) = known {
            match self.take(&detour, port, &hello).await {
                Ok(server) => return Ok((server, detour.method())),
                Err(_) => lock(&self.detours).remove(host),
            };
        }
        let mut direct = std::pin::pin!(self.by_address(host, port, opening, Some(&hello), &scout));
        let mut detour = std::pin::pin!(async {
            // A site with a front is likely blocked: silence for a moment is
            // reason enough to look for a detour.
            let patience = if self.front(host).is_some() { HEAD_START } else { self.config.total_wait };
            let _ = timeout(patience, scout.trouble.notified()).await;
            self.detour(host, port, opening, &hello, &scout).await
        });
        tokio::select! {
            found = &mut direct => match found {
                Ok(found) => Ok(found),
                Err(failure) => {
                    scout.trouble.notify_one();
                    detour.await.ok_or(failure)
                }
            },
            found = &mut detour => match found {
                Some(found) => Ok(found),
                None => direct.await,
            },
        }
    }

    /// A way that needs neither the site's name in a TLS hello nor, for some,
    /// its addresses.
    async fn detour(
        &self,
        host: &str,
        port: u16,
        opening: &Opening,
        hello: &Hello,
        scout: &Scout,
    ) -> Option<(Server, Method)> {
        // Only a blocked site is intercepted, so its own name gets one more
        // chance: the trouble may have been a bad moment of the network.
        let recheck = async {
            sleep(DETOUR_GAP).await;
            let addr = SocketAddr::new(lock(&scout.addrs).first().copied()?, port);
            let plain = Method::Tls(TlsMethod::Plain);
            match timeout(RECHECK_WAIT, self.attempt(addr, opening, plain, None)).await {
                Ok(Attempt::Open(server)) => Some((server, plain)),
                _ => None,
            }
        };
        let (own, found) = tokio::join!(recheck, self.search(host, port, hello, scout));
        if own.is_some() {
            return own;
        }
        let (detour, server) = found?;
        let method = detour.method();
        remember(&self.detours, host, (detour, Instant::now()));
        Some((server, method))
    }

    /// Tries detours, each a little after the last; the first to work wins.
    async fn search(&self, host: &str, port: u16, hello: &Hello, scout: &Scout) -> Option<(Detour, Server)> {
        enum Step {
            Home(Option<Home>),
            Edges(Option<Home>),
            Front(Front, Vec<IpAddr>),
            Done(Detour, io::Result<Server>),
        }
        let start = |detour: Detour, after: Duration| -> BoxFuture<'_, Step> {
            Box::pin(async move {
                sleep(after).await;
                let done = self.take(&detour, port, hello).await;
                Step::Done(detour, done)
            })
        };
        let mut steps: FuturesUnordered<BoxFuture<'_, Step>> = FuturesUnordered::new();
        let mut dialled: Vec<IpAddr> = lock(&scout.addrs).iter().copied().take(3).collect();
        for (i, addr) in (0..).zip(&dialled) {
            steps.push(start(Detour::Quic(*addr), DETOUR_GAP * i));
        }
        steps.push(Box::pin(async { Step::Home(self.home(host).await) }));
        if let Some(front) = self.front(host) {
            steps.push(Box::pin(async {
                let addrs = self.front_addrs(host, &front).await;
                Step::Front(front, addrs)
            }));
        }
        while let Some(step) = steps.next().await {
            match step {
                Step::Front(front, addrs) => {
                    for (i, addr) in (0..).zip(addrs) {
                        let way = Shared { addr, name: Some(front.name.clone()), proofs: front.proofs.clone() };
                        steps.push(start(Detour::Shared(way), DETOUR_GAP * i));
                    }
                }
                Step::Home(None) => self.log.line(&format!("TRY {host} dns-verified: no answer")),
                Step::Home(Some(home)) => {
                    let mut fresh: Vec<IpAddr> = home.addrs.iter().copied().take(3).collect();
                    fresh.extend(home.addrs.iter().take(1).flat_map(|a| siblings(*a)));
                    fresh.retain(|a| !dialled.contains(a));
                    for (i, addr) in (0..).zip(&fresh) {
                        steps.push(start(Detour::Quic(*addr), DETOUR_GAP * i));
                    }
                    dialled.extend(fresh);
                    // HTTP/3 shows the site's own certificate: it goes first.
                    for (i, way) in (1..).zip(networks::ways(host, &home)) {
                        steps.push(start(Detour::Shared(way), DETOUR_GAP * i));
                    }
                    if networks::is_akamai(&home) {
                        steps.push(Box::pin(async { Step::Edges(self.home(networks::AKAMAI_EDGES).await) }));
                    }
                }
                Step::Edges(edges) => {
                    for addr in edges.into_iter().flat_map(|e| e.addrs).take(2) {
                        steps.push(start(Detour::Shared(networks::akamai_way(addr)), Duration::ZERO));
                    }
                }
                Step::Done(detour, Ok(server)) => {
                    if let Detour::Shared(Shared { addr, name: Some(name), .. }) = &detour
                        && self.front(host).is_some_and(|front| front.name == *name && front.main.is_some())
                    {
                        remember(&self.front_worked, name, *addr);
                    }
                    return Some((detour, server));
                }
                Step::Done(detour, Err(e)) => {
                    let failed = if e.kind() == io::ErrorKind::InvalidData { "not accepted by server" } else { reason(&e) };
                    self.log.line(&format!("TRY {host}:{port} {} {}: {failed}", detour.method().name(), detour.addr()));
                }
            }
        }
        None
    }

    async fn take(&self, detour: &Detour, port: u16, hello: &Hello) -> io::Result<Server> {
        let (site, protocols) = hello;
        let connect = async {
            match detour {
                Detour::Quic(addr) => {
                    let dialer = self.dialer.as_ref().ok_or(io::ErrorKind::Unsupported)?;
                    let server = dialer.connect(SocketAddr::new(*addr, port), site).await?;
                    // A browser that names no protocol speaks HTTP/1.1.
                    let h2 = protocols.iter().any(|p| p == b"h2");
                    Ok(Server::Quic(Box::new(server), site.clone(), h2))
                }
                Detour::Shared(way) => {
                    let server = TcpStream::connect((way.addr, port)).await?;
                    server.set_nodelay(true)?;
                    let server = self.connector.connect_shared(server, way, protocols).await?;
                    Ok(Server::Renamed(Box::new(server), site.clone()))
                }
            }
        };
        timeout(self.config.connect_wait, connect).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    fn front(&self, host: &str) -> Option<Front> {
        self.config.fronts.get(host).cloned().or_else(|| networks::front(host))
    }

    /// Where to try a front: the address that last worked for it, the site's
    /// IPv6 addresses, then those of its owner's main site. A forged one is
    /// harmless: whoever answers still has to show the right certificate.
    async fn front_addrs(&self, host: &str, front: &Front) -> Vec<IpAddr> {
        let Some(main) = &front.main else { return self.ipv6(host).await };
        let (own, main) = tokio::join!(self.ipv6(host), self.ipv6(main));
        let last = lock(&self.front_worked).get(&front.name).copied();
        let mut addrs: Vec<IpAddr> = Vec::new();
        for addr in last.into_iter().chain(own).chain(main) {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        addrs
    }

    async fn ipv6(&self, host: &str) -> Vec<IpAddr> {
        let mut addrs = match self.config.hosts.get(host) {
            Some(fixed) => fixed.clone(),
            None => dns::resolve_udp(host, AAAA, &self.config.resolvers, None, &[], self.config.dns_wait)
                .await
                .map_or_else(|_| Vec::new(), |(answer, _)| answer.addrs),
        };
        addrs.retain(IpAddr::is_ipv6);
        addrs.truncate(8);
        addrs
    }

    /// Where the site is, from a resolver that proved who it is, over a
    /// connection that does not show which one: nobody on the way can forge it.
    async fn home(&self, host: &str) -> Option<Home> {
        if let Some(home) = self.config.homes.get(host) {
            return Some(home.clone());
        }
        if self.config.hosts.contains_key(host) || host.parse::<IpAddr>().is_ok() || is_local_name(host) {
            return None;
        }
        let known = lock(&self.homes).get(host).filter(|(_, since)| since.elapsed() < HOME_FOR).cloned();
        if let Some((home, _)) = known {
            return Some(home);
        }
        let keys = self.keys().await?;
        let query = dns::plain_query(0, host, A)?;
        let mut asks: FuturesUnordered<_> = (0..)
            .zip(RESOLVER_ADDRS)
            .map(|(i, addr)| {
                let (keys, query) = (&keys, &query);
                async move {
                    sleep(DETOUR_GAP * 2 * i).await;
                    let server = TcpStream::connect((IpAddr::from(addr), 443)).await?;
                    server.set_nodelay(true)?;
                    let protocols = [b"http/1.1".to_vec()];
                    let server =
                        self.connector.connect(server, RESOLVER_HOST, Name::Encrypted, &protocols, keys).await?;
                    dns::post(server, RESOLVER_HOST, query).await
                }
            })
            .collect();
        let first = async {
            while let Some(reply) = asks.next().await {
                if let Ok(reply) = reply {
                    return dns::parse_home(0, &reply).ok();
                }
            }
            None
        };
        let home = timeout(self.config.connect_wait, first).await.ok()??;
        remember(&self.homes, host, (home.clone(), Instant::now()));
        Some(home)
    }

    async fn by_address(
        &self,
        host: &str,
        port: u16,
        opening: &Opening,
        hello: Option<&Hello>,
        scout: &Scout,
    ) -> Result<(Server, Method), Failure> {
        let (methods, known) = self.methods(host, opening, hello.is_some());
        let has_front = hello.is_some() && self.front(host).is_some();
        let once = matches!(opening, Opening::Request(r, _) if !r.is_repeatable());
        let mut seen: Vec<IpAddr> = Vec::new();
        let mut silent: Vec<IpAddr> = Vec::new();
        let mut refusal = None;
        let (mut blocked, mut reset) = (false, false);
        let mut why = "no address found".to_owned();
        for source in Source::ALL {
            let again = source == Source::Silent;
            let mut live =
                if again { std::mem::take(&mut silent) } else { self.lookup(host, source, &seen).await };
            live.retain(|a| again || !seen.contains(a));
            // Kept for the front: the site's own name would block them.
            if has_front && live.iter().chain(&seen).any(IpAddr::is_ipv4) {
                live.retain(IpAddr::is_ipv4);
            }
            seen.extend(&live);
            lock(&scout.addrs).extend(&live);
            if !again {
                let (known, rest) = live.into_iter().partition(|a| self.is_silent(*a));
                live = rest;
                silent.extend::<Vec<_>>(known);
            }
            for (at_method, method) in methods.iter().enumerate() {
                let renames = matches!(method, Method::Renamed(_));
                // What stayed silent gets few tries: each takes long.
                let first = at_method == 0;
                if !first && (again && !renames || renames && !blocked && !again) {
                    continue;
                }
                if live.is_empty() {
                    break;
                }
                let encrypts = *method == Method::Renamed(Name::Encrypted);
                let mut waiting: VecDeque<IpAddr> =
                    live.iter().copied().filter(|a| !encrypts || is_cloudflare(*a)).collect();
                if waiting.is_empty() || encrypts && self.keys().await.is_none() {
                    continue;
                }
                let mut tries = FuturesUnordered::new();
                let mut started: Vec<IpAddr> = Vec::new();
                loop {
                    if let Some(ip) = waiting.pop_front() {
                        started.push(ip);
                        tries.push(async move {
                            (ip, self.attempt(SocketAddr::new(ip, port), opening, *method, hello).await)
                        });
                    }
                    // Addresses that swallow a ClientHello are common: start
                    // on the next one while waiting. A request goes to one.
                    let patience = if waiting.is_empty() || !matches!(opening, Opening::Hello(..)) {
                        self.config.total_wait
                    } else {
                        HEAD_START
                    };
                    let (ip, attempt) = match timeout(patience, tries.next()).await {
                        Err(_) => {
                            scout.trouble.notify_one();
                            continue;
                        }
                        Ok(None) => break,
                        Ok(Some(done)) => done,
                    };
                    let at = started.iter().position(|a| *a == ip).unwrap_or(0);
                    started.remove(at);
                    if matches!(attempt, Attempt::Open(_)) || !renames && !attempt.is_silence() {
                        // Overtaken in spite of a head start.
                        for slow in started.drain(..at) {
                            remember(&self.silent, &slow.to_string(), Instant::now());
                            if !again {
                                live.retain(|a| *a != slow);
                                silent.push(slow);
                            }
                        }
                    }
                    if !matches!(attempt, Attempt::Open(_)) {
                        scout.trouble.notify_one();
                    }
                    let failed = match attempt {
                        Attempt::Open(server) => {
                            // The resets may have been a bad moment of the
                            // network. Only a site whose own name still fails
                            // now is blocked, and only a blocked one is renamed.
                            if renames && !(known && first) {
                                let plain = Method::Tls(TlsMethod::Plain);
                                let addr = SocketAddr::new(ip, port);
                                if let Attempt::Open(direct) = self.attempt(addr, opening, plain, None).await {
                                    self.prefer(host, ip);
                                    return Ok((direct, plain));
                                }
                            }
                            // Silence alone may be a bad moment of the
                            // network, and is no reason to rename for good.
                            if *method != Method::Plain && (reset || !renames) {
                                remember(&self.worked, host, (*method, Instant::now()));
                            }
                            lock(&self.silent).remove(&ip.to_string());
                            self.prefer(host, ip);
                            return Ok((server, *method));
                        }
                        Attempt::Unreachable(e) => {
                            self.log.line(&format!("TRY {host}:{port} connect {ip}: {}", reason(&e)));
                            why = format!("connect: {}", reason(&e));
                            if e.kind() == io::ErrorKind::TimedOut {
                                remember(&self.silent, &ip.to_string(), Instant::now());
                            }
                            live.retain(|a| *a != ip);
                            continue;
                        }
                        Attempt::NoReply(e) => {
                            blocked = true;
                            if e.kind() == io::ErrorKind::TimedOut {
                                remember(&self.silent, &ip.to_string(), Instant::now());
                                if !again {
                                    live.retain(|a| *a != ip);
                                    silent.push(ip);
                                }
                            } else {
                                reset = true;
                            }
                            reason(&e)
                        }
                        Attempt::Refused(server, reply) => {
                            refusal = Some((Server::Direct(server, reply), *method));
                            "rejected by server"
                        }
                        Attempt::Declined => "not accepted by server",
                    };
                    self.log.line(&format!("TRY {host}:{port} {} {ip}: {failed}", method.name()));
                    why = format!("all methods failed, last: {failed}");
                    // An unrepeatable request has gone out: that was the one try.
                    if once {
                        return Err(Failure { why: format!("{failed}, not sent again"), reset: false });
                    }
                    // A name is blocked at every address alike. Whether a
                    // server takes another name differs.
                    if failed != "timeout" && failed != "not accepted by server" {
                        break;
                    }
                }
                // Not the same address twice in a row: it may be under a
                // residual block.
                if live.len() > 1 {
                    live.rotate_left(1);
                }
            }
            // The page's HTTPS form has more ways through than are left here.
            if reset && port == 80 && matches!(opening, Opening::Request(..)) {
                break;
            }
        }
        // The server's own error says more than a closed connection.
        refusal.ok_or(Failure { why, reset })
    }

    async fn keys(&self) -> Option<Vec<u8>> {
        // Held while asking, so that one question serves all.
        let mut keys = self.keys.lock().await;
        if !keys.as_ref().is_some_and(|(_, since)| since.elapsed() < KEYS_FOR) {
            let found = dns::resolve_ech(KEYS_HOST, &self.config.resolvers, self.config.dns_wait).await;
            *keys = found.ok().map(|found| (found, Instant::now()));
        }
        keys.as_ref().map(|(keys, _)| keys.clone())
    }

    /// Puts the address that answered first for the next connection.
    fn prefer(&self, host: &str, addr: IpAddr) {
        if host.parse::<IpAddr>().is_ok() || self.config.hosts.contains_key(host) {
            return;
        }
        let mut cache = lock(&self.cache);
        if let Some(cached) = cache.get_mut(host) {
            cached.addrs.retain(|a| *a != addr);
            cached.addrs.insert(0, addr);
        }
    }

    async fn attempt(
        &self,
        addr: SocketAddr,
        opening: &Opening,
        method: Method,
        hello: Option<&Hello>,
    ) -> Attempt {
        let mut server = match timeout(self.config.connect_wait, TcpStream::connect(addr)).await {
            Ok(Ok(server)) => server,
            Ok(Err(e)) => return Attempt::Unreachable(e),
            Err(_) => return Attempt::Unreachable(io::ErrorKind::TimedOut.into()),
        };
        if let (Method::Renamed(name), Some((site, protocols))) = (method, hello) {
            let _ = server.set_nodelay(true);
            let keys = if name == Name::Encrypted { self.keys().await.unwrap_or_default() } else { Vec::new() };
            let connect = self.connector.connect(server, site, name, protocols, &keys);
            // Two round trips where the browser's own hello takes one.
            return match timeout(self.config.hello_wait * 2, connect).await {
                Ok(Ok(server)) => Attempt::Open(Server::Renamed(Box::new(server), site.clone())),
                Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                    if name == Name::Encrypted {
                        // They may have been replaced.
                        *self.keys.lock().await = None;
                    }
                    Attempt::Declined
                }
                Ok(Err(e)) => Attempt::NoReply(e),
                Err(_) => Attempt::NoReply(io::ErrorKind::TimedOut.into()),
            };
        }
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
            let wait =
                if matches!(opening, Opening::Hello(..)) { self.config.hello_wait } else { self.config.reply_wait };
            match timeout(wait, server.read_buf(&mut reply)).await {
                Ok(Ok(0)) => Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(Ok(_)) => Ok(reply),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::ErrorKind::TimedOut.into()),
            }
        };
        match exchange.await {
            Ok(reply) if opening.is_refusal(&reply) => Attempt::Refused(server, reply),
            Ok(reply) => Attempt::Open(Server::Direct(server, reply)),
            Err(e) => Attempt::NoReply(e),
        }
    }

    /// The addresses one source gives: shaped DNS, the same for users far
    /// away, encrypted DNS, then the network's own resolver.
    async fn lookup(&self, host: &str, source: Source, seen: &[IpAddr]) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return if source == Source::Cache { vec![ip] } else { Vec::new() };
        }
        if let Some(fixed) = self.config.hosts.get(host) {
            return if source == Source::Cache { fixed.clone() } else { Vec::new() };
        }
        let local = is_local_name(host);
        let (found, name) = match source {
            Source::Cache => {
                let cache = lock(&self.cache);
                return cache
                    .get(host)
                    .filter(|c| c.until > Instant::now())
                    .map_or_else(Vec::new, |c| c.addrs.clone());
            }
            Source::Shaped if !local => {
                let ask = |qtype| {
                    let (host, resolvers) = (host.to_owned(), self.config.resolvers.clone());
                    let wait = self.config.dns_wait;
                    async move { dns::resolve_udp(&host, qtype, &resolvers, None, &[], wait).await }
                };
                let v6 = tokio::spawn(ask(AAAA));
                let v4 = ask(A).await;
                // IPv6 is a bonus: it does not hold a found address up.
                let patience = if v4.is_ok() { Duration::from_millis(150) } else { self.config.dns_wait };
                let v6 = timeout(patience, v6).await.ok().and_then(Result::ok).and_then(Result::ok);
                let name = v4.as_ref().ok().or(v6.as_ref()).map_or("dns-shaped", |(_, name)| *name);
                (merge(v4.ok().map(|f| f.0), v6.map(|f| f.0)), name)
            }
            Source::Elsewhere if !local => (self.elsewhere(host, seen).await, "elsewhere"),
            Source::Https if !local => {
                let home = self.home(host).await;
                let vouched = home.and_then(|home| merge(Some(dns::Answer { addrs: home.addrs, ttl: 300 }), None));
                match vouched {
                    Some(found) => (Some(found), "dns-verified"),
                    None => (self.doh(host).await, "dns-https"),
                }
            }
            Source::System => {
                let found = timeout(self.config.dns_wait, lookup_host((host, 0))).await;
                let addrs: Vec<IpAddr> =
                    found.ok().and_then(Result::ok).map_or_else(Vec::new, |f| f.map(|a| a.ip()).collect());
                (merge(Some(dns::Answer { addrs, ttl: 60 }), None), "dns-system")
            }
            _ => return Vec::new(),
        };
        let Some((addrs, ttl)) = found else {
            self.log.line(&format!("TRY {host} {name}: no answer"));
            return Vec::new();
        };
        self.log.line(&format!("DNS {host} {name} {}", addrs[0]));
        let until = Instant::now() + Duration::from_secs(u64::from(ttl.clamp(60, 600)));
        remember(&self.cache, host, Cached { addrs: addrs.clone(), until });
        addrs
    }

    /// The addresses users in other countries get, one from each, and other
    /// servers of the networks that hold the addresses seen so far.
    async fn elsewhere(&self, host: &str, seen: &[IpAddr]) -> Option<(Vec<IpAddr>, u32)> {
        let mut asks = tokio::task::JoinSet::new();
        for near in self.config.far.clone() {
            let (host, resolvers) = (host.to_owned(), self.config.far_resolvers.clone());
            let (known, wait) = (seen.to_vec(), self.config.dns_wait);
            asks.spawn(async move { dns::resolve_udp(&host, A, &resolvers, Some(near), &known, wait).await });
        }
        let found: Vec<_> = asks.join_all().await.into_iter().flatten().collect();
        let ttl = found.iter().map(|(answer, _)| answer.ttl).min().unwrap_or(300);
        let far: Vec<IpAddr> = found.iter().filter_map(|(answer, _)| answer.addrs.first().copied()).collect();
        let mut addrs: Vec<IpAddr> = Vec::new();
        // Siblings first: a far address on their network is likely one of the
        // usual ones too.
        for addr in seen.iter().chain(&far).flat_map(|a| siblings(*a)).chain(far.iter().copied()) {
            if !addrs.contains(&addr) && !seen.contains(&addr) {
                addrs.push(addr);
            }
        }
        (!addrs.is_empty()).then_some((addrs, ttl))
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

    async fn give_certificate(&self, mut client: TcpStream) -> io::Result<()> {
        let Some(authority) = &self.config.authority else {
            return client.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        };
        let body = authority.certificate();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\n\
             Content-Disposition: attachment; filename=SplitHello.cer\r\nCache-Control: no-store\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        self.log.line("CERT given to a browser: it works once installed and trusted");
        client.write_all(&[head.as_bytes(), body].concat()).await?;
        client.shutdown().await
    }

    /// A page that only opens where the certificate is trusted.
    async fn confirm_certificate(&self, mut client: TcpStream, rest: Vec<u8>) -> io::Result<()> {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        let opening = Self::opening(&mut client, rest).await?;
        let mut browser = self.stand_in(CERTIFICATE_HOST, client, opening, None).await?;
        let mut head: Vec<u8> = Vec::new();
        while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < MAX_HEAD {
            let mut buf = [0; 4096];
            match timeout(self.config.total_wait, browser.read(&mut buf)).await?? {
                0 => break,
                n => head.extend_from_slice(&buf[..n]),
            }
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            CONFIRMED.len()
        );
        browser.write_all(&[head.as_bytes(), CONFIRMED.as_bytes()].concat()).await?;
        browser.shutdown().await
    }

    /// Answers the browser in the place of `site`.
    async fn stand_in(
        &self,
        site: &str,
        client: TcpStream,
        opening: Opening,
        protocol: Option<Vec<u8>>,
    ) -> io::Result<server::TlsStream<Replay<TcpStream>>> {
        let (Some(authority), Opening::Hello(mut first, rest)) = (&self.config.authority, opening) else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        first.extend(rest);
        let browser = Replay { first, at: 0, rest: client };
        let accept = authority.accept(site, protocol.as_deref(), browser);
        match timeout(self.config.total_wait, accept).await {
            Ok(Ok(browser)) => Ok(browser),
            Ok(Err(e)) => {
                self.log.line(&format!(
                    "CERT {site}: not trusted by the app that asked. To open blocked sites, \
                     get the certificate at http://{CERTIFICATE_HOST}/"
                ));
                Err(e)
            }
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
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

fn is_cloudflare(addr: IpAddr) -> bool {
    match addr {
        // Its public resolver's addresses, the first that censors block.
        IpAddr::V4(v4) if matches!(v4.octets()[..3], [1, 0, 0] | [1, 1, 1]) => true,
        IpAddr::V4(v4) => matches!(
            v4.octets()[..2],
            [104, 16..=27] | [172, 64..=71] | [162, 158..=159] | [188, 114] | [141, 101] | [108, 162] | [198, 41]
        ),
        IpAddr::V6(v6) => matches!(v6.segments()[..2], [0x2606, 0x4700] | [0x2a06, 0x98c0..=0x98c7]),
    }
}

/// Other servers of the content network at `addr`, which hold the same sites
/// and certificates. A censor that silences a site's usual addresses rarely
/// silences these.
fn siblings(addr: IpAddr) -> Vec<IpAddr> {
    let IpAddr::V4(v4) = addr else { return Vec::new() };
    let [a, b, _, d] = v4.octets();
    match (a, b) {
        // Fastly: the last number stands for the site's certificate.
        (151, 101) => vec![[199, 232, 44, d].into(), [146, 75, 28, d].into(), [199, 232, 148, d].into()],
        // Cloudflare: every server holds every site.
        _ if is_cloudflare(addr) => {
            vec![[104, 18, 32, 47].into(), [162, 159, 153, 4].into(), [104, 16, 132, 229].into()]
        }
        _ => Vec::new(),
    }
}

/// Three IPv4 addresses, then one IPv6: enough to route around a block without
/// spending the whole wait on dead ones.
fn merge(a: Option<dns::Answer>, b: Option<dns::Answer>) -> Option<(Vec<IpAddr>, u32)> {
    let all: Vec<_> = [a, b].into_iter().flatten().collect();
    let ttl = all.iter().map(|x| x.ttl).min()?;
    let pick = |v4: bool, n: usize| {
        let addrs: Vec<_> = all.iter().flat_map(|x| &x.addrs).filter(|a| a.is_ipv4() == v4).copied().collect();
        addrs.into_iter().take(n).collect::<Vec<_>>()
    };
    let addrs = [pick(true, 3), pick(false, 1)].concat();
    (!addrs.is_empty()).then_some((addrs, ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocked_cloudflare_resolver_has_other_servers() {
        for addr in ["1.1.1.1", "1.0.0.1"] {
            assert!(siblings(addr.parse().unwrap()).contains(&"104.18.32.47".parse().unwrap()));
        }
        assert!(siblings("1.2.3.4".parse().unwrap()).is_empty());
    }
}
