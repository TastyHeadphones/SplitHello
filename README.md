# SplitHello

An iPhone app with one switch that tries to get past web censorship without a
server. It has a live log you can export, and nothing else.

A censor often decides what to block by reading the site's name in the first
message of a connection, the TLS ClientHello. SplitHello runs a small proxy on
the phone that splits that message, so the name never appears in one piece, and
rewrites HTTP and DNS requests in similar ways. It tries each method in turn and
remembers what works for each site.

**Status: experimental.** It works in the iOS Simulator and against a simulated
censor. The VPN has not run on a real iPhone yet, and nothing has been tested
from inside China.

## Limits

- Sites blocked by IP address stay unreachable. In China that includes much of
  Google, YouTube, Telegram, X and Facebook.
- It does not hide you. The network still sees which IP addresses you connect
  to, and may notice the unusual packets.
- Apps that ignore the system proxy are not covered.
- The log, and any export of it, lists the sites visited. Remove what is private
  before posting one in an issue.

## Methods

| | Tried in this order |
|---|---|
| HTTPS | TLS records split inside the site name, inside the handshake header, or with mixed versions; the first two again with TCP splitting; TCP splitting alone; unchanged |
| HTTP | Absolute URL; `Host` split across TCP segments; absolute URL with HTTP/1.0; unchanged |
| DNS | Three kinds of second question that hide the first; DNS over HTTPS; the system resolver |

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
