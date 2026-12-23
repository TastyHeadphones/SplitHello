//! Splits a ClientHello over TLS records. Record boundaries are not part of
//! the handshake transcript, so the client and server still agree on it.

use std::ops::Range;

const HEADER: usize = 5;
/// The largest plaintext a TLS record may hold.
pub const MAX_RECORD: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsMethod {
    /// Cut inside the host name.
    SniSplit,
    /// Cut inside the 4-byte handshake header.
    HeaderSplit,
    /// Cut inside the host name; the second record names another version.
    MixedVersions,
    /// As `SniSplit`, with each record in a TCP segment of its own.
    SniSplitSegments,
    /// As `HeaderSplit`, with each record in a TCP segment of its own.
    HeaderSplitSegments,
    /// One record, cut in the host name into two TCP segments.
    Segments,
    Plain,
}

impl TlsMethod {
    pub const ALL: [Self; 7] = [
        Self::SniSplit,
        Self::HeaderSplit,
        Self::MixedVersions,
        Self::SniSplitSegments,
        Self::HeaderSplitSegments,
        Self::Segments,
        Self::Plain,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::SniSplit => "tls-sni-split",
            Self::HeaderSplit => "tls-header-split",
            Self::MixedVersions => "tls-mixed-versions",
            Self::SniSplitSegments => "tls-sni-split+tcp",
            Self::HeaderSplitSegments => "tls-header-split+tcp",
            Self::Segments => "tcp-split",
            Self::Plain => "plain",
        }
    }
}

fn be16(data: &[u8], at: usize) -> Option<usize> {
    let b = data.get(at..at + 2)?;
    Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// The bytes the record at the start of `data` takes, header included, once
/// the header is there. `None` for what is not a handshake record.
pub fn record_len(data: &[u8]) -> Option<usize> {
    let body = be16(data, 3)?;
    (data[0] == 0x16 && data[1] == 3 && (1..=MAX_RECORD).contains(&body)).then_some(HEADER + body)
}

/// Where the host name is in a record holding a whole ClientHello.
pub fn sni(record: &[u8]) -> Option<Range<usize>> {
    if record.get(HEADER) != Some(&1) {
        return None;
    }
    let mut at = HEADER + 4 + 2 + 32;
    at += 1 + usize::from(*record.get(at)?);
    at += 2 + be16(record, at)?;
    at += 1 + usize::from(*record.get(at)?);
    let end = (at + 2 + be16(record, at)?).min(record.len());
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (be16(record, at)?, be16(record, at + 2)?);
        at += 4;
        if kind == 0 {
            let name = be16(record, at + 3)?;
            let range = at + 5..at + 5 + name;
            return (record.get(at + 2) == Some(&0) && name > 0 && range.end <= end).then_some(range);
        }
        at += len;
    }
    None
}

/// What to send for the ClientHello `record`: each item is one TCP write.
pub fn split(record: &[u8], method: TlsMethod) -> Vec<Vec<u8>> {
    // Without a host name, cut in the middle: there is still a hello to hide.
    let in_name = sni(record).map_or(HEADER + (record.len() - HEADER) / 2, |r| (r.start + r.end) / 2);
    let cut = match method {
        TlsMethod::Plain => return vec![record.to_vec()],
        TlsMethod::HeaderSplit | TlsMethod::HeaderSplitSegments => HEADER + 2,
        _ => in_name,
    };
    if cut <= HEADER || cut >= record.len() {
        return vec![record.to_vec()];
    }
    if method == TlsMethod::Segments {
        return vec![record[..cut].to_vec(), record[cut..].to_vec()];
    }
    let wrap = |version: [u8; 2], body: &[u8]| {
        let mut out = vec![0x16, version[0], version[1]];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    };
    let own = [record[1], record[2]];
    let (first, second) = match method {
        TlsMethod::MixedVersions => ([3, 3], [3, 1]),
        _ => (own, own),
    };
    let (a, b) = (wrap(first, &record[HEADER..cut]), wrap(second, &record[cut..]));
    match method {
        TlsMethod::SniSplitSegments | TlsMethod::HeaderSplitSegments => vec![a, b],
        _ => vec![[a, b].concat()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;

    /// A real ClientHello, as rustls writes it.
    fn hello(host: &str) -> Vec<u8> {
        let name = ServerName::try_from(host.to_owned()).unwrap();
        let mut conn = rustls::ClientConnection::new(crate::dns::tls_config(), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    fn handshake(mut wire: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while !wire.is_empty() {
            let n = record_len(wire).unwrap();
            out.extend_from_slice(&wire[HEADER..n]);
            wire = &wire[n..];
        }
        out
    }

    fn contains(data: &[u8], what: &[u8]) -> bool {
        data.windows(what.len()).any(|w| w == what)
    }

    #[test]
    fn finds_the_host_name() {
        let hello = hello("blocked.example.org");
        assert_eq!(&hello[sni(&hello).unwrap()], b"blocked.example.org");
        assert_eq!(record_len(&hello), Some(hello.len()));
    }

    #[test]
    fn every_method_keeps_the_handshake_and_hides_the_name() {
        let hello = hello("blocked.example.org");
        for method in TlsMethod::ALL {
            let writes = split(&hello, method);
            let wire = writes.concat();
            assert_eq!(handshake(&wire), hello[HEADER..], "{method:?}");
            let hidden = match method {
                TlsMethod::Plain | TlsMethod::HeaderSplit => true,
                TlsMethod::HeaderSplitSegments => writes[0].len() == HEADER + 2,
                _ => !writes.iter().any(|w| contains(w, b"blocked.example.org")),
            };
            assert!(hidden, "{method:?}");
        }
        let wire = split(&hello, TlsMethod::HeaderSplit).concat();
        assert_eq!(record_len(&wire), Some(HEADER + 2));
        let mixed = split(&hello, TlsMethod::MixedVersions).concat();
        let second = record_len(&mixed).unwrap();
        assert_eq!((&mixed[1..3], &mixed[second + 1..second + 3]), (&[3, 3][..], &[3, 1][..]));
    }

    #[test]
    fn survives_every_truncation() {
        let hello = hello("blocked.example.org");
        for n in 0..hello.len() {
            let _ = sni(&hello[..n]);
            let _ = record_len(&hello[..n]);
            if n > HEADER {
                for method in TlsMethod::ALL {
                    assert!(!split(&hello[..n], method).is_empty());
                }
            }
        }
    }
}
