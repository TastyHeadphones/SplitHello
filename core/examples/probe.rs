//! Checks from this network that real resolvers and sites accept each method:
//! `cargo run --example probe [host ...]`. Shows acceptance, not evasion.

use std::{net::IpAddr, time::Duration};

use bypass_core::{
    dns::{self, A, DnsMethod},
    http::{self, HttpMethod, Target},
    tls::{self, TlsMethod},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(5);

async fn ask(resolver: &str, host: &str, method: DnsMethod) -> String {
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let id = dns::random_id();
    let query = dns::build_query(id, host, A, method, None).unwrap();
    socket.send_to(&query, (resolver, 53)).await.unwrap();
    let mut buf = [0; 2048];
    match timeout(WAIT, socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => format!("{:?}", dns::parse_response(id, &buf[..n]).map(|a| a.addrs)),
        _ => "no reply".into(),
    }
}

async fn send(addr: IpAddr, port: u16, writes: Vec<Vec<u8>>) -> Vec<u8> {
    let exchange = async {
        let mut stream = TcpStream::connect((addr, port)).await?;
        stream.set_nodelay(true)?;
        for write in writes {
            stream.write_all(&write).await?;
            sleep(Duration::from_millis(15)).await;
        }
        let mut reply = Vec::new();
        stream.read_buf(&mut reply).await?;
        std::io::Result::Ok(reply)
    };
    timeout(WAIT, exchange).await.ok().and_then(Result::ok).unwrap_or_default()
}

fn hello(host: &str) -> Vec<u8> {
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
    let mut conn = rustls::ClientConnection::new(config.into(), name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

async fn probe(host: String) -> String {
    let doh = dns::resolve_doh(&host, A, "1.1.1.1".parse().unwrap(), WAIT).await;
    let Ok(answer) = doh else { return format!("{host}: DNS over HTTPS failed: {doh:?}\n") };
    let addr = answer.addrs[0];
    let mut out = format!("{host} {addr}\n");
    for method in TlsMethod::ALL {
        let reply = send(addr, 443, tls::split(&hello(&host), method)).await;
        let verdict = match reply.first() {
            Some(0x16) => "ServerHello".to_owned(),
            Some(0x15) => format!("alert {:?}", reply.last()),
            other => format!("no answer {other:?}"),
        };
        out += &format!("  {:22} {verdict}\n", method.name());
    }
    let head = format!("GET http://{host}/ HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\n\r\n");
    let Some((_, _, Target::Forward(request))) = http::parse(head.as_bytes()) else { unreachable!() };
    for method in HttpMethod::ALL {
        let reply = send(addr, 80, request.encode(method)).await;
        let line = String::from_utf8_lossy(&reply).lines().next().unwrap_or("no answer").to_owned();
        out += &format!("  {:22} {line}\n", method.name());
    }
    out
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut hosts: Vec<String> = std::env::args().skip(1).collect();
    if hosts.is_empty() {
        hosts = ["www.wikipedia.org", "www.cloudflare.com", "www.google.com", "github.com", "www.bbc.com"]
            .map(str::to_owned)
            .to_vec();
    }
    for resolver in ["8.8.8.8", "1.1.1.1", "9.9.9.9"] {
        for method in DnsMethod::ALL {
            println!("{resolver:9} {:12} {}", method.name(), ask(resolver, "www.wikipedia.org", method).await);
        }
    }
    let mut tasks = tokio::task::JoinSet::new();
    for host in hosts {
        tasks.spawn(probe(host));
    }
    while let Some(done) = tasks.join_next().await {
        print!("{}", done.unwrap());
    }
}
