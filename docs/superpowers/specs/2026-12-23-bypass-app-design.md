# Bypass app: design

Status: approved and built. Not yet run on an iPhone or from China.
The app was renamed SplitHello afterwards.

## Intent

An iPhone app with one switch that gets past the GFW using the evasion ideas in
CircumVolve (CCS 2026), trying each method that can work, with a log the user can export.

## Goals

- One screen: a switch, a live log and an export button. Nothing else.
- No server: everything runs on the device.
- Built with Native Shell (NSH, https://nsh.dev), so other platforms can follow.

## Non-goals and limits

- IP-blocked sites. Without a server abroad these stay unreachable, which includes
  much of Google, YouTube, Telegram, X and Facebook.
- Anonymity. The network still sees the IP addresses the phone connects to.
- Apps that ignore the system proxy. Covering them needs a userspace TCP/IP stack.
- Only the iOS VPN is built now. Other platforms each need their own VPN or proxy glue.

## Approaches

| | Trade-off |
|---|---|
| **NSH screen (TSX) + Rust engine + small Swift VPN extension (chosen)** | Screen and engine are portable; needs a Rust toolchain |
| All Swift | Simplest iOS build, but iOS only; the user asked for NSH |
| NSH + full packet tunnel | Covers every app, but much larger and tight on extension memory |

## Parts

1. `core/`: Rust engine. A local HTTP proxy (CONNECT and plain HTTP), DNS, method
   selection and logging. No UI or Apple code. Exposes a small C interface.
2. `ios/Tunnel/`: Swift `NEPacketTunnelProvider`. Links the engine, starts it on
   127.0.0.1 and points the system proxy at it. NSH packages the built `.appex`
   through `ios.extensions` in `nsh.json`.
3. `ext/bypass-native/`: NSH Rust module. Starts and stops the VPN, reports its state,
   reads the log and opens the export sheet.
4. `App.tsx`: the screen.

App and extension share the log through an app group.

## Methods

Evasive methods go first. Trying a plain request first could trigger residual blocking.

- **DNS:** second question pointing at the first; A plus AAAA/TXT second question; a
  decoy second question. Sent to 1.1.1.1 and 8.8.8.8. Then DNS over HTTPS by IP address.
  IPv4 and IPv6 answers are both tried.
- **HTTPS:** TLS record split inside the SNI; split inside the 4-byte handshake header;
  split with mixed record versions; each also combined with TCP splitting; plain last.
- **HTTP:** absolute URL; absolute URL with HTTP/1.0; Host split across TCP segments.
- **QUIC:** not offered, so clients fall back to HTTPS.

Left out: trailing-dot, no-SNI and padding (they change the ClientHello, so the real
handshake fails), and forged packets (iOS has no raw sockets).

**Switching:** the engine moves to the next method, then the next address, only while no
server bytes have reached the client. That makes a retry safe. The winning method is
remembered per host.

## Log

Time, host, method, result and duration. No page contents or full URLs. Hosts visited do
appear, so the export contains browsing history. The log is size-capped and stays on the
device until the user exports it.

## Licensing

The CircumVolve scenario code has no licence file, so the ideas are reimplemented, not copied.

## Testing

- Rust unit tests: byte-exact DNS packets, ClientHello splitting, HTTP rewriting.
- Local fake censor that resets on a visible SNI or Host, to prove method switching.
- The engine against real sites and resolvers, to prove servers accept the methods.
- The screen in the iOS Simulator. The VPN itself needs a real iPhone and a paid Apple
  Developer team. Only a test inside China can show that it beats the GFW.
