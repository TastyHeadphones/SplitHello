# SplitHello

An iPhone app with one switch that tries to get past web censorship without a
server. It has a live log you can export, and nothing else.

SplitHello runs a small proxy on the phone. For each site it tries the
lightest way first and remembers what worked.

A site that is not blocked gets your browser's own connection, at most split
into pieces. A blocked one usually needs more: the proxy connects to the site
itself, checks the site's certificate, and shows your browser a certificate
made on your phone.

## The certificate

Most blocked sites open only after you install and trust this phone's own
certificate. With the switch on, open `http://splithello.internal/` and follow
the log's instructions.

Know what that means: for those sites SplitHello can read your traffic on the
phone. The certificate's key is made on the phone and never sent anywhere.
Remove the certificate if you stop using the app. Apps that pin their own
certificates will not accept it.

## What was measured

The engine was run on cloud servers in Guangzhou and Beijing against 500 of the
most popular sites blocked in China (December 2026).

| | Guangzhou | Beijing |
|---|---|---|
| Normal page | 351 | 359 |
| Error page, mostly 403 | 129 | 123 |
| No answer | 20 | 18 |

480 sites answered in both cities. The median time to the first byte was 1.7 s
on a first visit and 0.8 s after that. Most error pages also appear without any
censorship; about 33 appeared only through the engine.

A data centre is not a phone network, and censorship changes. Treat the numbers
as one snapshot.

**Status: experimental.** It runs in the iOS Simulator. The VPN has not run on a
real iPhone.

## Limits

- Google and YouTube are blocked by address over IPv4, so they need a connection
  with IPv6 and the certificate installed. From one server in Guangzhou the
  engine opened Search, Gmail, Maps and YouTube's pages, on one evening. Videos
  have not been seen to play there. Google sends iPhones in China from
  `google.com` to a page that does not exist: use `google.com.hk`.
- Other sites blocked by address, such as Telegram, stay unreachable without a
  server abroad.
- A few sites blocked by name, such as Wattpad and OK.ru, found no way through.
- It does not hide you. The network still sees which addresses you connect to.
- Apps that ignore the system proxy are not covered.
- WebSockets do not work on sites reached over HTTP/3.
- The log, and any export of it, lists the sites visited. Remove what is private
  before posting one in an issue.

## Methods

| | Tried |
|---|---|
| HTTPS | TLS records split in several ways, with and without TCP splitting; an encrypted, dotted or missing site name; a content network's shared address; an unblocked name of Google's, over IPv6; HTTP/3 |
| HTTP | Absolute URL; `Host` split across TCP segments; absolute URL with HTTP/1.0; unchanged; redirect to HTTPS |
| DNS | Three kinds of second question that hide the first; other regions' answers; DNS over HTTPS with an encrypted name; the system resolver |

## Build

Needs Xcode, [NSH](https://nsh.dev) 0.10.1, and Rust with `rustfmt` and the
targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`. Without `rustfmt` the
iOS build fails with undefined `qjsjit_…` symbols; after adding it, delete
`target/` and build again.

```sh
ios/build.sh                                 # the VPN extension: run it first, and after changing core/ or the app id
nsh package --target ios-simulator --run     # simulator
cargo test --manifest-path core/Cargo.toml   # engine, against a fake censor
nsh check && nsh test                        # app
```

The simulator cannot run the VPN. There the switch only starts the proxy, on the
port the log shows.

GitHub Actions builds the app for iOS (unsigned), the simulator, macOS (Apple
silicon), Linux, Windows and Android: Actions > Build > Run workflow, or push a
`v*` tag. The apps are at the bottom of the run's page (sign in to GitHub to
download them). Outside the iPhone, the
switch only starts the proxy, as in the simulator.

## On an iPhone

Needs a paid Apple Developer account.

1. In `nsh.json`, replace `com.example.bypass` with your own id everywhere,
   including both `group.` entries. Run `ios/build.sh`.
2. In the developer portal, register `<id>` and `<id>.Tunnel`, both with Network
   Extensions and the app group `group.<id>`, and make a provisioning profile
   for each.
3. Build a signed `.ipa`:

```sh
nsh package --target ios --sign "Apple Development: …" --profile app.mobileprovision --profile tunnel.mobileprovision
```

## Where things are

- `core/`: the proxy and the evasion methods (Rust)
- `core/vendor/`: rustls with one option added, see its README
- `ios/`: the VPN extension (Swift)
- `ext/bypass-native/`: what the screen calls to switch the VPN and read the log
- `App.tsx`, `src/ui.tsx`: the screen

## Credits

The evasion ideas come from the paper
[CircumVolve](https://gfw.report/publications/ccs26/en/) (ACM CCS 2026) and its
[repository](https://github.com/SPIN-UMass/ccs26-circumvolve).
They are reimplemented here; no code was copied, and the
authors are not involved in this project. The app is built with
[NSH](https://nsh.dev).

## License

[MIT](LICENSE)
