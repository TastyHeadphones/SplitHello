# bypass-c

An iPhone app with one switch, a live log and an export button. When on, it
sends web traffic through a proxy on the phone that tries the
[CircumVolve](https://github.com/SPIN-UMass/ccs26-circumvolve) evasion ideas in
turn and remembers what works for each site. There is no server.

## Limits

- Sites blocked by IP address stay unreachable: much of Google, YouTube,
  Telegram, X and Facebook.
- Apps that ignore the system proxy are not covered.
- Whether it beats the GFW has to be tested from inside China.
- An exported log lists the sites visited.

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
`v*` tag. The apps are at the bottom of the run's page. Outside the iPhone, the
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
