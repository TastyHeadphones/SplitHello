# Bypass App Implementation Plan

**Goal:** A one-switch iPhone app that applies CircumVolve's client-side evasions, with an exportable log.

**Architecture:** A Rust engine (`core/`) is a local HTTP proxy that tries evasions in order. A Swift
`NEPacketTunnelProvider` runs it and points the system proxy at it. An NSH (TSX) screen controls it
through an NSH Rust module (`ext/bypass-native/`).

**Tech stack:** Rust 1.100.1, tokio, rustls, NSH 0.10.1, Swift, NetworkExtension.

**Spec:** `docs/superpowers/specs/2026-12-23-bypass-app-design.md`

## Global constraints

- iOS 15.0 or later. The proxy listens on 127.0.0.1 only.
- Retry only while no server bytes have reached the client. Never replay a request that is not GET, HEAD or OPTIONS.
- The log holds host names, never paths, queries or contents.
- The screen has a switch, a log and an export button, nothing else.

## Review focus

1. A server that rejects a split handshake: the next method runs, plain last (Task 3).
2. A ClientHello arriving in several TCP reads: it is reassembled first (Task 3).
3. A site whose addresses are all blocked: fails within 30 s with a clear log line (Task 3).
4. A POST over plain HTTP that is reset: not sent twice (Task 3).
5. VPN permission refused: the switch returns to off and the log says why (Task 5).

## Tasks

- [x] **1. DNS** (`core/src/dns.rs`): `build_query(id, host, qtype, DnsMethod) -> Option<Vec<u8>>`,
  `parse_response(id, &[u8]) -> Result<Answer, DnsError>`, `resolve(host)`. Test exact bytes of each
  variant, hostile compression pointers and truncated replies.
- [x] **2. TLS and HTTP rewriting** (`core/src/tls.rs`, `core/src/http.rs`): `sni(&[u8])`,
  `split(&[u8], TlsMethod) -> Vec<Vec<u8>>`, `Request::parse`, `Request::encode(HttpMethod)`. Test that the
  records rejoin to the original handshake and that no record holds the whole host name.
- [x] **3. Proxy** (`core/src/proxy.rs`, `core/src/log.rs`): method order, retries, per-host memory, capped
  log. Integration tests against a local fake censor that resets on a visible SNI or Host.
- [x] **4. Live check** (`core/examples/probe.rs`): real resolvers and sites accept each method.
- [x] **5. iOS extension** (`core/src/ffi.rs`, `ios/Tunnel/`, `ios/build.sh`): `bypass_start(log_path) -> port`
  (0 on failure) and `bypass_stop()`; the `.appex` builds for device and simulator.
- [x] **6. Screen** (`ext/bypass-native/`, `App.tsx`): `Bypass.snapshot()`, `Bypass.setOn(on)`, export through
  `nsh-extra` share. Headless UI tests, then the iOS Simulator in light and dark.
