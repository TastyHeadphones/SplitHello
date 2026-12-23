//! The proxy against a censor that resets a connection when a TCP read holds
//! a blocked name, as a filter without reassembly does.

use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bypass_core::{
    http::{self, HttpMethod, Target},
    log::Log,
    proxy::{Config, serve},
    tls,
};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const HOST: &str = "blocked.example.org";

#[derive(Clone, Copy, PartialEq)]
enum Server {
    /// Resets when the whole name is visible, else answers.
    Censored,
    /// Answers only an unsplit ClientHello, with a TLS alert to others.
    Strict,
    /// Always resets.
    Dead,
}

fn reset(stream: TcpStream) {
    let stream = stream.into_std().unwrap();
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&stream),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as u32,
        );
    }
}

/// Starts the server and the proxy; gives the proxy's port, the server's, the
/// log and how many connections the server saw.
async fn setup(kind: Server) -> (u16, u16, PathBuf, Arc<AtomicUsize>) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = server.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut all = Vec::new();
                loop {
                    let mut buf = vec![0; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let read = &buf[..n];
                    all.extend_from_slice(read);
                    let visible = read.windows(HOST.len()).any(|w| w == HOST.as_bytes());
                    if kind == Server::Dead || (kind == Server::Censored && visible) {
                        return reset(stream);
                    }
                    let is_tls = all[0] == 0x16;
                    let whole = if is_tls { all.len() >= hello().len() } else { all.ends_with(b"\r\n\r\n") };
                    if !whole {
                        continue;
                    }
                    let reply: &[u8] = match (is_tls, kind) {
                        (true, Server::Strict) if tls::record_len(&all) != Some(all.len()) => b"\x15\x03\x03\x00\x02\x02\x32",
                        (true, _) => b"\x16\x03\x03hello",
                        (false, _) => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    };
                    stream.write_all(reply).await.unwrap();
                    return;
                }
            });
        }
    });
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("bypass-censor-{}-{n}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let config = Config {
        hosts: [(HOST.to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])].into(),
        ..Config::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, config, Arc::new(Log::new(&path))));
    (port, server_port, path, seen)
}

#[allow(deprecated)] // ring has no post-quantum key exchange; this hello needs none
fn hello() -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = ServerName::try_from(HOST).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

async fn tunnel(port: u16, server_port: u16, pieces: &[&[u8]]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("CONNECT {HOST}:{server_port} HTTP/1.1\r\n\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut ok = [0; 39];
    stream.read_exact(&mut ok).await.unwrap();
    assert!(ok.starts_with(b"HTTP/1.1 200"));
    for piece in pieces {
        stream.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    reply
}

fn log(path: &PathBuf) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[tokio::test]
async fn a_censored_site_opens_and_the_hello_may_arrive_in_pieces() {
    let (port, server, path, _) = setup(Server::Censored).await;
    let hello = hello();
    let reply = tunnel(port, server, &[&hello[..3], &hello[3..90], &hello[90..]]).await;
    assert_eq!(reply, b"\x16\x03\x03hello");
    assert!(log(&path).contains("tls-sni-split "), "{}", log(&path));
}

#[tokio::test]
async fn a_server_that_rejects_splits_gets_a_plain_hello_and_is_remembered() {
    let (port, server, path, seen) = setup(Server::Strict).await;
    let hello = hello();
    assert_eq!(tunnel(port, server, &[&hello]).await, b"\x16\x03\x03hello");
    assert!(log(&path).contains("rejected by server"));
    let first = seen.load(Ordering::SeqCst);
    assert_eq!(tunnel(port, server, &[&hello]).await, b"\x16\x03\x03hello");
    assert_eq!(seen.load(Ordering::SeqCst), first + 1, "{}", log(&path));
}

#[tokio::test]
async fn a_dead_site_fails_soon_and_says_so() {
    let (port, server, path, seen) = setup(Server::Dead).await;
    let started = Instant::now();
    assert!(tunnel(port, server, &[&hello()]).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(seen.load(Ordering::SeqCst), tls::TlsMethod::ALL.len());
    assert!(log(&path).contains(&format!("FAIL {HOST}:{server} all methods failed")), "{}", log(&path));
}

async fn request(port: u16, head: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply).await;
    reply
}

#[tokio::test]
async fn a_censored_http_page_opens_and_the_log_has_no_path() {
    let (port, server, path, _) = setup(Server::Censored).await;
    let reply = request(port, &format!("GET http://{HOST}:{server}/secret HTTP/1.1\r\n\r\n")).await;
    assert!(reply.ends_with("ok"), "{reply}");
    assert!(log(&path).contains("http-host-split"));
    assert!(!log(&path).contains("secret"));
}

#[tokio::test]
async fn a_post_is_sent_once() {
    let (port, server, _, seen) = setup(Server::Dead).await;
    let _ = request(port, &format!("POST http://{HOST}:{server}/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n")).await;
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn it_does_not_call_itself() {
    let (port, ..) = setup(Server::Dead).await;
    let reply = request(port, &format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n")).await;
    assert!(reply.starts_with("HTTP/1.1 508"));
}

#[test]
fn a_split_host_is_whole_again_for_the_server() {
    let head = format!("GET http://{HOST}/ HTTP/1.1\r\n\r\n");
    let Some((_, _, Target::Forward(r))) = http::parse(head.as_bytes()) else { panic!() };
    assert_eq!(r.encode(HttpMethod::HostSplit).concat(), r.encode(HttpMethod::Plain).concat());
}
