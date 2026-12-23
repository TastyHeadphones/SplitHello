//! Content networks answer for any site they hold at any of their addresses,
//! even to a ClientHello that names none. They then show a certificate of
//! their own, which is proof only when it is certain that the site is theirs:
//! `Home` has to come from a DNS answer nobody on the way could forge.

use std::net::{IpAddr, Ipv4Addr};

use crate::dns::Home;

struct Network {
    /// What the names it gives its sites end in.
    aliases: &'static [&'static str],
    /// Its IPv4 ranges, as far as they tell its sites.
    ranges: &'static [([u8; 4], u8)],
    /// What the names in its own certificate end in.
    certificates: &'static [&'static str],
    /// Addresses that answer without a name.
    edges: &'static [[u8; 4]],
}

const AKAMAI: Network = Network {
    aliases: &["edgekey.net", "edgesuite.net", "akamaiedge.net", "akamai.net", "akamaized.net"],
    ranges: &[
        ([2, 16, 0, 0], 13),
        ([23, 0, 0, 0], 12),
        ([23, 32, 0, 0], 11),
        ([23, 64, 0, 0], 14),
        ([23, 72, 0, 0], 13),
        ([23, 192, 0, 0], 11),
        ([72, 246, 0, 0], 15),
        ([88, 221, 0, 0], 16),
        ([92, 122, 0, 0], 15),
        ([95, 100, 0, 0], 15),
        ([96, 16, 0, 0], 15),
        ([104, 64, 0, 0], 10),
        ([173, 222, 0, 0], 15),
        ([184, 24, 0, 0], 13),
        ([184, 50, 0, 0], 15),
        ([184, 84, 0, 0], 14),
    ],
    certificates: &["a248.e.akamai.net"],
    edges: &[[23, 46, 230, 150], [23, 209, 45, 43], [23, 210, 7, 173], [23, 217, 11, 98]],
};

const NETWORKS: [Network; 6] = [
    AKAMAI,
    // Fastly
    Network {
        aliases: &["fastly.net", "fastlylb.net"],
        ranges: &[([151, 101, 0, 0], 16), ([199, 232, 0, 0], 16), ([146, 75, 0, 0], 16)],
        certificates: &["ssl.fastly.net"],
        edges: &[[151, 101, 1, 91], [151, 101, 67, 52], [146, 75, 28, 55], [199, 232, 44, 55]],
    },
    // WordPress VIP
    Network {
        aliases: &["go-vip.co", "go-vip.net"],
        ranges: &[([192, 0, 66, 0], 24)],
        certificates: &["go-vip.co", "go-vip.net"],
        edges: &[[192, 0, 66, 2], [192, 0, 66, 199]],
    },
    // Vercel
    Network {
        aliases: &["vercel-dns.com"],
        ranges: &[([76, 76, 21, 0], 24), ([64, 239, 109, 0], 24), ([216, 198, 79, 0], 24), ([66, 33, 60, 0], 24)],
        certificates: &["no-sni.vercel-infra.com"],
        edges: &[[64, 239, 109, 1], [216, 198, 79, 1], [66, 33, 60, 35]],
    },
    // Bunny
    Network { aliases: &["b-cdn.net"], ranges: &[], certificates: &["b-cdn.net"], edges: &[] },
    // Imperva
    Network { aliases: &["impervadns.net", "incapdns.net"], ranges: &[], certificates: &["imperva.com"], edges: &[] },
];

/// Resolves to Akamai addresses that answer without a name, near the asker.
pub const AKAMAI_EDGES: &str = "a390.dscr.akamai.net";

/// Sites whose server also answers to a sister name censors do not know, and
/// then shows a certificate for this one: the site, the sister, the name to
/// find in the certificate.
const SISTERS: [(&str, Option<&str>, &str); 4] = [
    ("flickr.com", Some("flic.kr"), "flickr.com"),
    ("istockphoto.com", Some("www.istock.com"), "istockphoto.com"),
    // Their owners' other sites.
    ("openedition.org", None, "calenda.org"),
    ("vatican.va", None, "spc.va"),
];

/// A connection that does not name the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared {
    pub addr: IpAddr,
    /// The name to give instead.
    pub name: Option<String>,
    /// The certificate has to hold one of these, or a name under one.
    pub proofs: Vec<String>,
}

/// Whether `name` is `parent` or under it.
pub fn is_under(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn is_in(addr: IpAddr, ranges: &[([u8; 4], u8)]) -> bool {
    let IpAddr::V4(addr) = addr else { return false };
    ranges.iter().any(|(net, bits)| {
        let mask = u32::MAX << (32 - u32::from(*bits));
        u32::from(addr) & mask == u32::from(Ipv4Addr::from(*net)) & mask
    })
}

impl Network {
    fn holds(&self, home: &Home) -> bool {
        home.aliases.iter().any(|a| self.aliases.iter().any(|n| is_under(a, n)))
            || home.addrs.iter().any(|a| is_in(*a, self.ranges))
    }
}

pub fn is_akamai(home: &Home) -> bool {
    AKAMAI.holds(home)
}

pub fn akamai_way(addr: IpAddr) -> Shared {
    Shared { addr, name: None, proofs: owned(AKAMAI.certificates) }
}

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// The ways to `host` without its name, the likeliest first.
pub fn ways(host: &str, home: &Home) -> Vec<Shared> {
    let own: Vec<IpAddr> = home.addrs.iter().copied().take(2).collect();
    let mut ways = Vec::new();
    for (site, name, proof) in SISTERS {
        if is_under(host, site) {
            ways.extend(own.iter().map(|addr| Shared {
                addr: *addr,
                name: name.map(str::to_owned),
                proofs: vec![proof.to_owned()],
            }));
        }
    }
    if let Some(network) = NETWORKS.iter().find(|n| n.holds(home)) {
        let edges = network.edges.iter().map(|e| IpAddr::from(*e));
        // The site's own addresses last: they may be the blocked ones.
        ways.extend(edges.chain(own.iter().copied()).map(|addr| Shared {
            addr,
            name: None,
            proofs: owned(network.certificates),
        }));
        return ways;
    }
    // The site is another name for these: whoever proves to be one is it.
    for alias in home.aliases.iter().rev() {
        ways.extend(own.iter().map(|addr| Shared {
            addr: *addr,
            name: Some(alias.clone()),
            proofs: vec![alias.clone()],
        }));
    }
    // A network that only its certificate gives away.
    let all: Vec<String> = NETWORKS.iter().flat_map(|n| owned(n.certificates)).collect();
    ways.extend(own.iter().map(|addr| Shared { addr: *addr, name: None, proofs: all.clone() }));
    ways
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(aliases: &[&str], addrs: &[&str]) -> Home {
        Home { aliases: owned(aliases), addrs: addrs.iter().map(|a| a.parse().unwrap()).collect() }
    }

    #[test]
    fn names_are_compared_by_label() {
        assert!(is_under("a.b-cdn.net", "b-cdn.net") && is_under("b-cdn.net", "b-cdn.net"));
        assert!(!is_under("evilb-cdn.net", "b-cdn.net") && !is_under("net", "b-cdn.net"));
    }

    #[test]
    fn a_site_on_a_network_goes_to_its_edges_and_proves_that_network_only() {
        for home in [home(&["www.example.org.edgekey.net"], &["9.9.9.9"]), home(&[], &["23.209.46.148"])] {
            let ways = ways("www.example.org", &home);
            assert_eq!(ways[0], akamai_way("23.46.230.150".parse().unwrap()));
            assert!(ways.iter().all(|w| w.proofs == ["a248.e.akamai.net"] && w.name.is_none()));
            assert_eq!(ways.last().unwrap().addr, home.addrs[0]);
        }
    }

    #[test]
    fn a_site_that_is_an_alias_is_asked_for_under_it() {
        let ways = ways("www.example.org", &home(&["d1.cloudfront.net"], &["13.32.54.3"]));
        assert_eq!((ways[0].name.as_deref(), &ways[0].proofs[0][..]), (Some("d1.cloudfront.net"), "d1.cloudfront.net"));
    }

    #[test]
    fn an_unknown_site_is_only_asked_for_at_its_own_addresses() {
        let ways = ways("www.example.org", &home(&[], &["192.0.2.7"]));
        assert_eq!(ways.iter().map(|w| w.addr).collect::<Vec<_>>(), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
    }
}
