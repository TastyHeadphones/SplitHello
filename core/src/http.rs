//! Plain HTTP requests rewritten so that a Host filter misses them.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET http://host/path HTTP/1.1`.
    AbsoluteUrl,
    /// A normal request, cut inside the host name into two TCP segments.
    HostSplit,
    /// `GET http://host/path HTTP/1.0` with no Host header.
    AbsoluteHttp10,
    Plain,
}

impl HttpMethod {
    pub const ALL: [Self; 4] = [Self::AbsoluteUrl, Self::HostSplit, Self::AbsoluteHttp10, Self::Plain];

    pub fn name(self) -> &'static str {
        match self {
            Self::AbsoluteUrl => "http-absolute",
            Self::HostSplit => "http-host-split",
            Self::AbsoluteHttp10 => "http-1.0",
            Self::Plain => "plain",
        }
    }
}

/// A request to the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `CONNECT host:port`.
    Tunnel,
    /// A request for an `http://` URL.
    Forward(Request),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    verb: String,
    /// Host and port as the URL wrote them.
    authority: String,
    path: String,
    /// Without Host and what only concerns the proxy.
    headers: Vec<String>,
}

fn split_authority(authority: &str, default: u16) -> Option<(String, u16)> {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        (host, rest.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = port.map_or(Some(default), |p| p.parse().ok())?;
    let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_graphic());
    (ok && port != 0).then(|| (host.to_ascii_lowercase(), port))
}

/// Reads a request head (through the blank line): host, port and what to do.
pub fn parse(head: &[u8]) -> Option<(String, u16, Target)> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.trim_end_matches("\r\n").split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (verb, url, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if verb == "CONNECT" {
        let (host, port) = split_authority(url, 443)?;
        return Some((host, port, Target::Tunnel));
    }
    let rest = url.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &url[7..])?;
    let slash = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    let (host, port) = split_authority(authority, 80)?;
    let path = if path.starts_with('/') { path.to_owned() } else { format!("/{path}") };
    let headers = lines
        .filter(|line| {
            let name = line.split(':').next().unwrap_or("").trim();
            !["host", "connection", "proxy-connection", "proxy-authorization", "keep-alive"]
                .iter()
                .any(|own| name.eq_ignore_ascii_case(own))
        })
        .map(str::to_owned)
        .collect();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a).to_owned();
    Some((host, port, Target::Forward(Request { verb: verb.to_owned(), authority, path, headers })))
}

impl Request {
    /// Whether sending it twice does no more than sending it once.
    pub fn is_repeatable(&self) -> bool {
        matches!(self.verb.as_str(), "GET" | "HEAD" | "OPTIONS")
    }

    /// The same page over HTTPS.
    pub fn https_url(&self) -> String {
        format!("https://{}{}", self.authority, self.path)
    }

    /// The head to send: each item is one TCP write.
    pub fn encode(&self, method: HttpMethod) -> Vec<Vec<u8>> {
        let Self { verb, authority, path, headers } = self;
        let mut out = match method {
            HttpMethod::AbsoluteUrl => {
                format!("{verb} http://{authority}{path} HTTP/1.1\r\nHost: {authority}\r\n")
            }
            HttpMethod::AbsoluteHttp10 => format!("{verb} http://{authority}{path} HTTP/1.0\r\n"),
            HttpMethod::HostSplit | HttpMethod::Plain => {
                format!("{verb} {path} HTTP/1.1\r\nHost: {authority}\r\n")
            }
        };
        let host_end = out.len() - 2;
        for header in headers {
            out.push_str(header);
            out.push_str("\r\n");
        }
        // One request per connection, so a reply's end is the connection's.
        out.push_str("Connection: close\r\n\r\n");
        let out = out.into_bytes();
        if method == HttpMethod::HostSplit {
            let cut = host_end - authority.len() / 2;
            return vec![out[..cut].to_vec(), out[cut..].to_vec()];
        }
        vec![out]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"GET http://Blocked.example.org:8080/a?b=1 HTTP/1.1\r\nHost: x\r\n\
        Proxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n";

    fn request() -> Request {
        match parse(HEAD) {
            Some((host, 8080, Target::Forward(r))) if host == "blocked.example.org" => r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rewrites_each_way() {
        let text = |m| String::from_utf8(request().encode(m).concat()).unwrap();
        let tail = "Accept: */*\r\nConnection: close\r\n\r\n";
        let normal = format!("GET /a?b=1 HTTP/1.1\r\nHost: Blocked.example.org:8080\r\n{tail}");
        assert_eq!(text(HttpMethod::Plain), normal);
        assert_eq!(text(HttpMethod::HostSplit), normal);
        assert_eq!(
            text(HttpMethod::AbsoluteUrl),
            format!("GET http://Blocked.example.org:8080/a?b=1 HTTP/1.1\r\nHost: Blocked.example.org:8080\r\n{tail}")
        );
        assert_eq!(
            text(HttpMethod::AbsoluteHttp10),
            format!("GET http://Blocked.example.org:8080/a?b=1 HTTP/1.0\r\n{tail}")
        );
        let parts = request().encode(HttpMethod::HostSplit);
        assert_eq!(parts.len(), 2);
        assert!(!parts.iter().any(|p| String::from_utf8_lossy(p).contains("Blocked.example.org")));
    }

    #[test]
    fn reads_connect_and_refuses_nonsense() {
        let ok = |t: &str| parse(format!("CONNECT {t} HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(ok("a.org:443"), Some(("a.org".into(), 443, Target::Tunnel)));
        assert_eq!(ok("[2606:4700::1]:853"), Some(("2606:4700::1".into(), 853, Target::Tunnel)));
        for bad in ["", ":443", "a.org:0", "a.org:99999", "[::1"] {
            assert_eq!(ok(bad), None, "{bad}");
        }
        assert_eq!(parse(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse(b"\xff\xfe\r\n\r\n"), None);
    }

    #[test]
    fn url_without_a_path_gets_one() {
        let Some((_, 80, Target::Forward(r))) = parse(b"GET http://a.org?q HTTP/1.1\r\n\r\n") else {
            panic!()
        };
        assert!(r.encode(HttpMethod::Plain)[0].starts_with(b"GET /?q HTTP/1.1\r\n"));
    }
}
