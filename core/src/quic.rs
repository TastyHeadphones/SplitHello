//! HTTP/3, which goes over UDP: censors that stop a site's TLS connections
//! often let it through. The browser speaks HTTP/1.1 or HTTP/2 to the proxy,
//! which passes each request on.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::stream;
use http::{HeaderMap, HeaderName, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Body = UnsyncBoxBody<Bytes, io::Error>;

/// Sent ahead of a connection. The censor in China judges a flow by its first
/// packet, and servers drop what they cannot read.
const NOISE: [u8; 40] = [0x17; 40];

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

/// An HTTP/3 connection to a site that proved to be it.
pub struct Site {
    connection: quinn::Connection,
    sender: Sender,
    // The connection ends with it.
    _endpoint: quinn::Endpoint,
}

pub struct Dialer {
    config: quinn::ClientConfig,
}

impl Dialer {
    #[allow(deprecated)] // ring builds everywhere the app does
    pub fn new(roots: &rustls::RootCertStore) -> io::Result<Self> {
        let roots = rustls_quic::RootCertStore { roots: roots.roots.clone() };
        let provider = Arc::new(rustls_quic::crypto::ring::default_provider());
        let mut tls = rustls_quic::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls_quic::version::TLS13])
            .map_err(invalid)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(invalid)?));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(Duration::from_secs(60).try_into().map_err(invalid)?))
            .keep_alive_interval(Some(Duration::from_secs(20)))
            // What an iPhone extension's memory allows.
            .stream_receive_window((1u32 << 20).into())
            .receive_window((4u32 << 20).into());
        config.transport_config(Arc::new(transport));
        Ok(Self { config })
    }

    /// Fails with `InvalidData` when the server answered but not acceptably.
    pub async fn connect(&self, addr: SocketAddr, host: &str) -> io::Result<Site> {
        let any: SocketAddr =
            if addr.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
        let socket = UdpSocket::bind(any)?;
        socket.set_nonblocking(true)?;
        socket.send_to(&NOISE, addr)?;
        let runtime = Arc::new(quinn::TokioRuntime);
        let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)?;
        let connecting = endpoint.connect_with(self.config.clone(), addr, host).map_err(invalid)?;
        let connection = connecting.await.map_err(|e| match e {
            quinn::ConnectionError::TimedOut => io::ErrorKind::TimedOut.into(),
            quinn::ConnectionError::Reset => io::ErrorKind::ConnectionReset.into(),
            e => invalid(e),
        })?;
        let (mut driver, sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone())).await.map_err(invalid)?;
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Ok(Site { connection, sender, _endpoint: endpoint })
    }
}

/// Headers about one connection, which do not go to the next.
fn strip(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "upgrade", "http2-settings"] {
        headers.remove(name);
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let body = http_body_util::Empty::new().map_err(|e| match e {}).boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

/// Passes one request on, and its answer back.
async fn pass(mut sender: Sender, site: &str, request: Request<Incoming>) -> io::Result<Response<Body>> {
    let (mut head, mut body) = request.into_parts();
    if head.method == http::Method::CONNECT || head.headers.contains_key(header::UPGRADE) {
        // WebSockets do not fit through.
        return Ok(empty(StatusCode::NOT_IMPLEMENTED));
    }
    let path = head.uri.path_and_query().map_or("/", |p| p.as_str());
    head.uri = Uri::builder().scheme("https").authority(site).path_and_query(path).build().map_err(invalid)?;
    head.version = http::Version::HTTP_3;
    head.headers.remove(header::HOST);
    strip(&mut head.headers);
    let stream = sender.send_request(Request::from_parts(head, ())).await.map_err(invalid)?;
    let (mut up, mut down) = stream.split();
    // The answer may come before the request's body has all gone.
    tokio::spawn(async move {
        while let Some(Ok(frame)) = body.frame().await {
            if let Ok(data) = frame.into_data()
                && up.send_data(data).await.is_err()
            {
                return;
            }
        }
        let _ = up.finish().await;
    });
    // Early hints and the like come first: the answer is what follows them.
    let response = loop {
        let response = down.recv_response().await.map_err(invalid)?;
        if !response.status().is_informational() {
            break response;
        }
    };
    let (mut head, ()) = response.into_parts();
    strip(&mut head.headers);
    // It would send later connections around the proxy.
    head.headers.remove(header::ALT_SVC);
    head.version = http::Version::HTTP_11;
    let body = stream::try_unfold(down, |mut down| async move {
        let data = down.recv_data().await.map_err(invalid)?;
        Ok::<_, io::Error>(data.map(|mut data| (Frame::data(data.copy_to_bytes(data.remaining())), down)))
    });
    Ok(Response::from_parts(head, StreamBody::new(body).boxed_unsync()))
}

/// Answers a browser as `host` until either side is done.
pub async fn stand_in<S>(site: Site, host: &str, port: u16, browser: S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let authority = if port == 443 { host.to_owned() } else { format!("{host}:{port}") };
    let service = service_fn(|request| {
        let (sender, authority) = (site.sender.clone(), authority.clone());
        async move {
            let answer = pass(sender, &authority, request).await;
            Ok::<_, io::Error>(answer.unwrap_or_else(|_| empty(StatusCode::BAD_GATEWAY)))
        }
    });
    let builder = auto::Builder::new(TokioExecutor::new());
    let mut serving = std::pin::pin!(builder.serve_connection(TokioIo::new(browser), service));
    tokio::select! {
        done = &mut serving => return done.map_err(io::Error::other),
        _ = site.connection.closed() => serving.as_mut().graceful_shutdown(),
    }
    serving.await.map_err(io::Error::other)
}
