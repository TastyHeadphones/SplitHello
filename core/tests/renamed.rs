//! The proxy against a censor that puts a split ClientHello back together and
//! resets on the exact name, as the one in China was measured to do.

use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bypass_core::{
    dns::Home,
    log::Log,
    networks::Front,
    proxy::{CERTIFICATE_HOST, Config, serve},
    renamed::{Authority, Replay, was_trusted},
    tls,
};
use bytes::{Buf, Bytes};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::{CertificateDer, PrivateKeyDer, ServerName}};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "blocked.example.org";

struct Setup {
    port: u16,
    server: u16,
    log: PathBuf,
    /// The names in the hellos that passed.
    passed: Arc<Mutex<Vec<Option<String>>>>,
    connections: Arc<AtomicUsize>,
    device: CertificateDer<'static>,
    site: CertificateDer<'static>,
    site_key: Vec<u8>,
    _dir: tempfile::TempDir,
}

/// The handshake message in the records of `data`, once it is whole.
fn reassemble(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    while let Some(len) = tls::record_len(data).filter(|len| data.len() >= *len) {
        message.extend_from_slice(&data[5..len]);
        data = &data[len..];
    }
    let len = message.get(1..4).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))?;
    (message.len() >= 4 + len).then_some(message)
}

fn sni(message: &[u8]) -> Option<String> {
    let record = [&[0x16, 3, 1], &(message.len() as u16).to_be_bytes()[..], message].concat();
    tls::sni(&record).map(|at| String::from_utf8(record[at].to_vec()).unwrap())
}

#[allow(deprecated)] // ring has no post-quantum key exchange; these tests need none
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Clone, Copy, PartialEq)]
enum Censor {
    Absent,
    /// Resets on the exact name.
    Exact,
    /// Resets on the name with a dot too.
    Dotted,
    /// No censor, but a server that resets on a split ClientHello.
    PickyServer,
    /// No censor, but a network that resets the first connections.
    Hiccup,
    /// Resets on any ClientHello that names a site.
    Named,
    /// Resets every connection.
    Every,
}

/// `certified`: the name on the site's certificate.
async fn setup(certified: &str, censor: Censor) -> Setup {
    setup_at(certified, censor, "127.0.0.1:0", &["127.0.0.1"]).await
}

async fn setup_at(certified: &str, censor: Censor, listen: &str, addrs: &[&str]) -> Setup {
    setup_with(certified, censor, listen, addrs, |_| ()).await
}

/// `home`: what verified DNS says about the site.
async fn setup_homed(certified: &str, censor: Censor, listen: &str, addrs: &[&str], home: Option<Home>) -> Setup {
    setup_with(certified, censor, listen, addrs, |config| {
        config.homes = home.map(|home| (HOST.to_owned(), home)).into_iter().collect();
    })
    .await
}

/// A site whose owner's servers also answer to `front.example`.
async fn setup_fronted(certified: &str, censor: Censor, listen: &str, addrs: &[&str]) -> Setup {
    setup_with(certified, censor, listen, addrs, |config| {
        let front =
            Front { name: "front.example".into(), proofs: vec!["front.example".into()], main: Some("main.example".into()) };
        config.hosts.insert("main.example".into(), vec!["::1".parse().unwrap()]);
        config.fronts = [(HOST.to_owned(), front)].into();
    })
    .await
}

async fn setup_with(
    certified: &str,
    censor: Censor,
    listen: &str,
    addrs: &[&str],
    change: impl FnOnce(&mut Config),
) -> Setup {
    let key = rcgen::KeyPair::generate().unwrap();
    let site = rcgen::CertificateParams::new(vec![certified.to_owned()]).unwrap().self_signed(&key).unwrap();
    let site = site.der().clone();
    let site_key = key.serialize_der();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![site.clone()], PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind(listen).await.unwrap();
    let server = listener.local_addr().unwrap().port();
    let passed = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (names, count) = (passed.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let nth = count.load(Ordering::SeqCst);
            let (acceptor, names) = (acceptor.clone(), names.clone());
            tokio::spawn(async move {
                let mut first = Vec::new();
                let message = loop {
                    if let Some(message) = reassemble(&first) {
                        break message;
                    }
                    if stream.read_buf(&mut first).await.unwrap_or(0) == 0 {
                        return;
                    }
                };
                let name = sni(&message);
                let is_reset = match (censor, name.as_deref()) {
                    (Censor::Exact, Some(name)) => name == HOST,
                    (Censor::Dotted, Some(name)) => name.trim_end_matches('.') == HOST,
                    (Censor::PickyServer, _) => tls::record_len(&first) != Some(first.len()),
                    (Censor::Hiccup, _) => nth <= 3,
                    (Censor::Named, Some(_)) | (Censor::Every, _) => true,
                    _ => false,
                };
                if is_reset {
                    return stream.set_zero_linger().unwrap();
                }
                names.lock().unwrap().push(name);
                let Ok(mut tls) = acceptor.accept(Replay { first, at: 0, rest: stream }).await else { return };
                let mut asked = [0; 4];
                if tls.read_exact(&mut asked).await.is_ok() {
                    let _ = tls.write_all(&[b"got ", &asked[..]].concat()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let authority = Authority::open(dir.path()).unwrap();
    let device = CertificateDer::from(authority.certificate().to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(site.clone()).unwrap();
    let mut config = Config {
        hosts: [(HOST.to_owned(), addrs.iter().map(|a| a.parse::<IpAddr>().unwrap()).collect())].into(),
        authority: Some(Arc::new(authority)),
        roots: Arc::new(roots),
        ..Config::default()
    };
    change(&mut config);
    let log = dir.path().join("bypass.log");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, config, Arc::new(Log::new(&log))));
    Setup { port, server, log, passed, connections, device, site, site_key, _dir: dir }
}

impl Setup {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// Serves the site over HTTP/3 at the same port: answers with what it got.
    #[allow(deprecated)] // ring has no post-quantum key exchange; this test needs none
    fn serve_http3(&self) {
        let provider = Arc::new(rustls_quic::crypto::ring::default_provider());
        let mut tls = rustls_quic::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls_quic::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.site.clone()], PrivateKeyDer::Pkcs8(self.site_key.clone().into()))
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], self.server).into()).unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let connection = h3_quinn::Connection::new(incoming.await.unwrap());
                    let mut connection = h3::server::Connection::<_, Bytes>::new(connection).await.unwrap();
                    while let Ok(Some(resolver)) = connection.accept().await {
                        let (request, mut stream) = resolver.resolve_request().await.unwrap();
                        let mut body = Vec::new();
                        while let Some(data) = stream.recv_data().await.unwrap() {
                            body.extend_from_slice(data.chunk());
                        }
                        let hints = http::Response::builder().status(103).header("link", "</a.css>").body(()).unwrap();
                        stream.send_response(hints).await.unwrap();
                        let answer = http::Response::builder().header("alt-svc", "h3=\":443\"").body(()).unwrap();
                        stream.send_response(answer).await.unwrap();
                        let text = format!("{} {} got {}", request.method(), request.uri(), body.len());
                        stream.send_data(text.into()).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                });
            }
        });
    }

    /// Sends one HTTP/1.1 request as a browser that trusts this device.
    async fn fetch(&self, request: &str) -> std::io::Result<String> {
        let mut tls = self.open(&self.device, vec![b"http/1.1".to_vec()]).await?;
        tls.write_all(request.as_bytes()).await?;
        // What the socket did not take at once waits for this.
        tls.flush().await?;
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer).await;
        Ok(String::from_utf8(answer).unwrap())
    }

    /// Opens the site as a browser that trusts `root`; gives the answer and
    /// the protocol.
    async fn browse(&self, root: &CertificateDer<'static>) -> std::io::Result<(String, Option<Vec<u8>>)> {
        let mut tls = self.open(root, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).await?;
        tls.write_all(b"ping").await?;
        tls.flush().await?;
        let mut answer = String::new();
        let _ = tls.read_to_string(&mut answer).await;
        Ok((answer, tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)))
    }

    async fn open(
        &self,
        root: &CertificateDer<'static>,
        protocols: Vec<Vec<u8>>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        self.open_host(HOST, self.server, root, protocols).await
    }

    async fn open_host(
        &self,
        host: &'static str,
        port: u16,
        root: &CertificateDer<'static>,
        protocols: Vec<Vec<u8>>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await?;
        stream.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes()).await?;
        let mut ok = [0; 39];
        stream.read_exact(&mut ok).await?;
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = protocols;
        let name = ServerName::try_from(host).unwrap();
        TlsConnector::from(Arc::new(config)).connect(name, stream).await
    }
}

#[tokio::test]
async fn a_site_behind_a_reassembling_censor_opens_under_a_dotted_name() {
    let s = setup(HOST, Censor::Exact).await;
    assert_eq!(s.browse(&s.device).await.unwrap(), ("got ping".into(), Some(b"h2".to_vec())), "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some(format!("{HOST}."))]);
    assert!(s.log().contains("tls-dotted-name"), "{}", s.log());
    // What worked is remembered: one more connection, not five.
    let before = s.connections.load(Ordering::SeqCst);
    s.browse(&s.device).await.unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), before + 1, "{}", s.log());
}

#[tokio::test]
async fn a_site_that_is_not_blocked_is_never_intercepted() {
    let s = setup(HOST, Censor::Absent).await;
    // The browser trusts the site alone, so only its own certificate passes.
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some(HOST.to_owned())]);
}

#[tokio::test]
async fn a_server_that_only_dislikes_splits_is_never_intercepted() {
    let s = setup(HOST, Censor::PickyServer).await;
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some(HOST.to_owned())]);
}

#[tokio::test]
async fn a_bad_moment_of_the_network_does_not_start_interception() {
    let s = setup(HOST, Censor::Hiccup).await;
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
}

#[tokio::test]
async fn a_site_whose_dotted_name_is_blocked_opens_without_a_name() {
    let s = setup(HOST, Censor::Dotted).await;
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [None]);
}

/// Verified DNS says the site is at this address, and maybe also called so.
fn home(aliases: &[&str]) -> Option<Home> {
    let aliases = aliases.iter().map(|a| (*a).to_owned()).collect();
    Some(Home { aliases, addrs: vec!["127.0.0.1".parse().unwrap()] })
}

#[tokio::test]
async fn a_site_whose_tls_is_always_reset_opens_over_http3() {
    let s = setup(HOST, Censor::Every).await;
    s.serve_http3();
    let big = "x".repeat(300_000);
    let request =
        format!("POST /a?b=c HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}", big.len());
    let answer = s.fetch(&request).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}\n{}", s.log());
    assert!(answer.contains(&format!("POST https://{HOST}:{}/a?b=c got 300000", s.server)), "{answer}");
    assert!(!answer.contains("alt-svc"), "{answer}");
    // Remembered: the reset address is left alone.
    let before = s.connections.load(Ordering::SeqCst);
    s.fetch(&format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n")).await.unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), before, "{}", s.log());
}

#[tokio::test]
async fn a_site_on_a_network_opens_under_the_networks_certificate() {
    let s = setup_homed("a248.e.akamai.net", Censor::Named, "127.0.0.1:0", &["127.0.0.1"], home(&[])).await;
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    // Other ways without a name get there too, and are refused.
    assert!(s.passed.lock().unwrap().iter().all(Option::is_none), "{}", s.log());
    assert!(s.log().contains("tls-shared-address"), "{}", s.log());
}

#[tokio::test]
async fn a_networks_certificate_is_no_proof_without_verified_dns() {
    let s = setup("a248.e.akamai.net", Censor::Named).await;
    assert!(s.browse(&s.device).await.is_err(), "{}", s.log());
}

#[tokio::test]
async fn a_certificate_of_nobody_the_site_belongs_to_is_refused() {
    let s = setup_homed("evil.example.org", Censor::Named, "127.0.0.1:0", &["127.0.0.1"], home(&["d1.cdn.example"])).await;
    assert!(s.browse(&s.device).await.is_err(), "{}", s.log());
    assert!(s.log().contains("tls-shared-address 127.0.0.1: not accepted by server"), "{}", s.log());
}

#[tokio::test]
async fn a_site_that_is_an_alias_opens_under_it() {
    let s = setup_homed("*.cdn.example", Censor::Exact, "127.0.0.1:0", &["127.0.0.1"], home(&["d1.cdn.example"])).await;
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    assert!(s.passed.lock().unwrap().contains(&Some("d1.cdn.example".to_owned())), "{}", s.log());
}

#[tokio::test]
async fn a_fronted_site_never_shows_its_name_over_ipv6() {
    let s = setup_fronted("front.example", Censor::Exact, "[::1]:0", &["127.0.0.1", "::1"]).await;
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    // One hello with the real name would block the address for minutes.
    assert_eq!(s.connections.load(Ordering::SeqCst), 1, "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some("front.example".to_owned())]);
}

#[tokio::test]
async fn a_fronted_site_with_no_address_that_works_opens_at_its_owners_main_site() {
    let s = setup_fronted("front.example", Censor::Exact, "[::1]:0", &["127.0.0.1"]).await;
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some("front.example".to_owned())]);
}

#[tokio::test]
async fn a_fronted_site_that_opens_over_ipv4_is_never_intercepted() {
    let s = setup_fronted(HOST, Censor::Absent, "127.0.0.1:0", &["127.0.0.1", "::1"]).await;
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
    assert_eq!(*s.passed.lock().unwrap(), [Some(HOST.to_owned())]);
}

#[tokio::test]
async fn a_fronted_site_with_only_ipv6_is_never_intercepted_unless_blocked() {
    let s = setup_fronted(HOST, Censor::Absent, "[::1]:0", &["::1"]).await;
    assert_eq!(s.browse(&s.site).await.unwrap().0, "got ping", "{}", s.log());
}

#[tokio::test]
async fn a_front_with_another_owners_certificate_is_refused() {
    let s = setup_fronted("evil.example", Censor::Exact, "[::1]:0", &["127.0.0.1", "::1"]).await;
    assert!(s.browse(&s.device).await.is_err(), "{}", s.log());
    assert!(s.log().contains("tls-shared-address ::1: not accepted by server"), "{}", s.log());
}

#[tokio::test]
async fn an_address_that_never_answers_is_passed_over() {
    let s = setup_at(HOST, Censor::Exact, "[::1]:0", &["127.0.0.1", "::1"]).await;
    let silent = TcpListener::bind(("127.0.0.1", s.server)).await.unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let started = Instant::now();
    assert_eq!(s.browse(&s.device).await.unwrap().0, "got ping", "{}", s.log());
    assert!(started.elapsed() < Duration::from_secs(12), "{:?}\n{}", started.elapsed(), s.log());
    let again = Instant::now();
    s.browse(&s.device).await.unwrap();
    assert!(again.elapsed() < Duration::from_millis(500), "{:?}\n{}", again.elapsed(), s.log());
}

#[tokio::test]
async fn a_server_with_another_sites_certificate_is_refused() {
    let s = setup("other.example.org", Censor::Exact).await;
    assert!(s.browse(&s.device).await.is_err(), "{}", s.log());
    assert!(s.log().contains("tls-dotted-name 127.0.0.1: not accepted by server"), "{}", s.log());
    assert!(s.log().contains("FAIL"), "{}", s.log());
}

#[tokio::test]
async fn a_browser_without_the_certificate_is_told_where_to_get_it() {
    let s = setup(HOST, Censor::Exact).await;
    assert!(s.browse(&s.site).await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(s.log().contains(&format!("http://{CERTIFICATE_HOST}/")), "{}", s.log());
}

#[tokio::test]
async fn the_proxy_gives_the_certificate_and_never_the_key() {
    let s = setup(HOST, Censor::Exact).await;
    let mut stream = TcpStream::connect(("127.0.0.1", s.port)).await.unwrap();
    stream.write_all(format!("GET http://{CERTIFICATE_HOST}/ HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    let body = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&reply[body..], &s.device[..]);
}

#[tokio::test]
async fn the_confirmation_page_opens_only_where_the_certificate_is_trusted() {
    let s = setup(HOST, Censor::Exact).await;
    let trusted = || was_trusted(s.log.parent().unwrap());
    for (root, opens) in [(&s.site, false), (&s.device, true)] {
        assert!(!trusted());
        let page = async {
            let mut tls = s.open_host(CERTIFICATE_HOST, 443, root, vec![]).await?;
            tls.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
            tls.flush().await?;
            let mut page = String::new();
            let _ = tls.read_to_string(&mut page).await;
            Ok::<_, std::io::Error>(page)
        };
        assert_eq!(page.await.is_ok_and(|page| page.contains("Setup is done")), opens, "{}", s.log());
    }
    assert!(trusted());
}

#[test]
fn the_certificate_is_made_once_and_its_key_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let first = Authority::open(dir.path()).unwrap().certificate().to_vec();
    assert_eq!(Authority::open(dir.path()).unwrap().certificate(), first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("authority.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let other = tempfile::tempdir().unwrap();
    assert_ne!(Authority::open(other.path()).unwrap().certificate(), first);
}
