# Patched libraries

`rustls` 0.23.49 and `tokio-rustls` 0.26.6 from crates.io, under their own
licences. The only change to the code is `ClientConfig::sni_trailing_dot`, which
sends the server name with a trailing dot; search for `DottedDnsName` and
`sni_trailing_dot`. The manifests have other package names and no tests or
benches, and `tokio-rustls` points at the copy of `rustls`.
