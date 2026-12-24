//! For censors that put a split ClientHello back together: the proxy makes the
//! TLS connection itself, with a name the censor does not recognize, and
//! checks the site's certificate for the real one. The browser then talks to
//! the proxy under a certificate this device made, which its owner has to
//! install and trust.

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    DigitallySignedStruct, SignatureScheme,
    client::{
        EchConfig, EchMode, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::Acceptor,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use crate::{
    hpke::SENDER,
    networks::{Shared, is_under},
};

const MAX_LEAVES: usize = 256;
const DAY: Duration = Duration::from_secs(86_400);

/// How the ClientHello names the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Name {
    /// `example.com.`: censors compare names exactly, servers mostly do not.
    Dotted,
    /// Encrypted, under the public name of the network that serves the site.
    Encrypted,
    /// None: servers with one certificate answer with it.
    Missing,
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

/// This device's certificate authority.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<String, Leaf>>,
    trusted: PathBuf,
}

/// Whether a browser has accepted the certificate kept in `dir`.
pub fn was_trusted(dir: &Path) -> bool {
    dir.join("authority.trusted").exists()
}

#[derive(Clone)]
struct Leaf {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivatePkcs8KeyDer<'static>>,
}

fn authority_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, "SplitHello (this device only)");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// Writes a file only its owner can read.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(path)?, data)
}

impl Authority {
    /// The authority kept in `dir`, made on first use. Its key never leaves it.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let (key_path, certificate_path) = (dir.join("authority.key"), dir.join("authority.cer"));
        let saved = fs::read(&key_path).ok().zip(fs::read(&certificate_path).ok()).and_then(|(key, certificate)| {
            let key = KeyPair::try_from(key).ok()?;
            Some((key, CertificateDer::from(certificate)))
        });
        let (key, certificate) = match saved {
            Some(saved) => saved,
            None => {
                let key = KeyPair::generate().map_err(invalid)?;
                let mut params = authority_params();
                let now = OffsetDateTime::now_utc();
                params.not_before = now - DAY;
                params.not_after = now + DAY * 3650;
                let certificate = params.self_signed(&key).map_err(invalid)?.der().clone();
                fs::create_dir_all(dir)?;
                write_private(&key_path, &key.serialize_der())?;
                write_private(&certificate_path, &certificate)?;
                let _ = fs::remove_file(dir.join("authority.trusted"));
                (key, certificate)
            }
        };
        Ok(Self {
            issuer: Issuer::new(authority_params(), key),
            certificate,
            leaves: Mutex::default(),
            trusted: dir.join("authority.trusted"),
        })
    }

    /// What the owner installs.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    fn leaf(&self, host: &str) -> io::Result<Leaf> {
        let mut leaves = self.leaves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(leaf) = leaves.get(host) {
            return Ok(leaf.clone());
        }
        let key = KeyPair::generate().map_err(invalid)?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(invalid)?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "SplitHello");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - DAY;
        // Apple refuses certificates valid for more than 825 days.
        params.not_after = now + DAY * 365;
        let certificate = params.signed_by(&key, &self.issuer).map_err(invalid)?.der().clone();
        let leaf = Leaf {
            chain: vec![certificate, self.certificate.clone()],
            key: Arc::new(PrivatePkcs8KeyDer::from(key.serialize_der())),
        };
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        leaves.insert(host.to_owned(), leaf.clone());
        Ok(leaf)
    }

    /// Answers the browser as `host`, on the application protocol the site chose.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        host: &str,
        protocol: Option<&[u8]>,
        browser: S,
    ) -> io::Result<server::TlsStream<S>> {
        let leaf = self.leaf(host)?;
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(invalid)?
            .with_no_client_auth()
            .with_single_cert(leaf.chain, PrivateKeyDer::Pkcs8(leaf.key.clone_key()))
            .map_err(invalid)?;
        config.alpn_protocols = protocol.map(<[u8]>::to_vec).into_iter().collect();
        let browser = TlsAcceptor::from(Arc::new(config)).accept(browser).await?;
        // The app reads this to know that the setup is done.
        if !self.trusted.exists() {
            let _ = fs::write(&self.trusted, "");
        }
        Ok(browser)
    }
}

#[allow(deprecated)] // ring builds everywhere the app does
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

/// The name and the application protocols a ClientHello asks for.
pub fn read_hello(record: &[u8]) -> Option<(String, Vec<Vec<u8>>)> {
    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut &record[..]).ok()?;
    let accepted = acceptor.accept().ok()??;
    let hello = accepted.client_hello();
    let protocols = hello.alpn().map_or_else(Vec::new, |all| {
        all.filter(|p| matches!(*p, b"h2" | b"http/1.1")).map(<[u8]>::to_vec).collect()
    });
    Some((hello.server_name()?.to_owned(), protocols))
}

/// Accepts a certificate for any of some names instead of the server's.
#[derive(Debug)]
struct Proofs {
    chain: Arc<WebPkiServerVerifier>,
    names: Vec<String>,
}

impl ServerCertVerifier for Proofs {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let other = rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName);
        let parsed = webpki::EndEntityCert::try_from(end_entity).map_err(|_| other.clone())?;
        let held = parsed.valid_dns_names().find_map(|held| {
            let bare = held.strip_prefix("*.").unwrap_or(held).to_ascii_lowercase();
            // A wildcard also stands for the names it covers.
            let covers = |name: &String| held.starts_with("*.") && name.split_once('.').is_some_and(|(_, up)| up == bare);
            self.names.iter().any(|name| is_under(&bare, name) || covers(name)).then(|| held.replacen('*', "x", 1))
        });
        let name = ServerName::try_from(held.ok_or_else(|| other.clone())?).map_err(|_| other)?;
        self.chain.verify_server_cert(end_entity, intermediates, &name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls12_signature(message, certificate, signed)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls13_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

type Configs = HashMap<(Name, Vec<Vec<u8>>), Arc<ClientConfig>>;

/// Connects to sites under another name and checks them under their own.
pub struct Connector {
    roots: Arc<RootCertStore>,
    /// By name and protocols, so that sessions resume.
    configs: Mutex<Configs>,
}

impl Connector {
    pub fn new(roots: Arc<RootCertStore>) -> Self {
        Self { roots, configs: Mutex::default() }
    }

    fn config(&self, name: Name, protocols: &[Vec<u8>]) -> io::Result<Arc<ClientConfig>> {
        let mut configs = self.configs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(config) = configs.get(&(name, protocols.to_vec())) {
            return Ok(config.clone());
        }
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(invalid)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = protocols.to_vec();
        config.sni_trailing_dot = name == Name::Dotted;
        config.enable_sni = name != Name::Missing;
        let config = Arc::new(config);
        configs.insert((name, protocols.to_vec()), config.clone());
        Ok(config)
    }

    /// Without the name anywhere in the clear: `keys` are the network's.
    fn encrypted(&self, keys: &[u8], protocols: &[Vec<u8>]) -> io::Result<Arc<ClientConfig>> {
        let keys = EchConfig::new(EchConfigListBytes::from(keys), &[&SENDER]).map_err(invalid)?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_ech(EchMode::Enable(keys))
            .map_err(invalid)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = protocols.to_vec();
        Ok(Arc::new(config))
    }

    /// To a server that proves to be one of `way`'s instead of the site.
    pub async fn connect_shared(
        &self,
        server: TcpStream,
        way: &Shared,
        protocols: &[Vec<u8>],
    ) -> io::Result<client::TlsStream<TcpStream>> {
        let chain =
            WebPkiServerVerifier::builder_with_provider(self.roots.clone(), provider()).build().map_err(invalid)?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(invalid)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Proofs { chain, names: way.proofs.clone() }))
            .with_no_client_auth();
        config.alpn_protocols = protocols.to_vec();
        config.enable_sni = way.name.is_some();
        let name = way.name.clone().unwrap_or_else(|| "example.com".to_owned());
        TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(name).map_err(invalid)?, server).await
    }

    /// `keys` are for an encrypted name. Fails with `InvalidData` when the server answered but not acceptably.
    pub async fn connect(
        &self,
        server: TcpStream,
        host: &str,
        name: Name,
        protocols: &[Vec<u8>],
        keys: &[u8],
    ) -> io::Result<client::TlsStream<TcpStream>> {
        let host = ServerName::try_from(host.to_owned()).map_err(invalid)?;
        let config = match name {
            Name::Encrypted => self.encrypted(keys, protocols)?,
            _ => self.config(name, protocols)?,
        };
        TlsConnector::from(config).connect(host, server).await
    }
}

/// A stream whose first bytes were already read.
pub struct Replay<S> {
    pub first: Vec<u8>,
    pub at: usize,
    pub rest: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.at < self.first.len() {
            let n = buf.remaining().min(self.first.len() - self.at);
            let at = self.at;
            buf.put_slice(&self.first[at..at + n]);
            self.at += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.rest).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.rest).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.rest).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.rest).poll_shutdown(cx)
    }
}
