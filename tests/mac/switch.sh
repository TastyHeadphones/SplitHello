#!/bin/bash
# Uses the Mac app as a person would and checks what it does to the Mac.
# It changes network settings, /etc/hosts and what the Mac trusts: run it only
# on a Mac that is thrown away afterwards (.github/workflows/mac-switch.yml).
#   tests/mac/switch.sh <SplitHello.app> <folder for screenshots and logs>
[ -n "$GITHUB_ACTIONS" ] || { echo "Only for a GitHub Actions Mac." >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
app=$1 out=$2 failed=0
name=SplitHello
mkdir -p "$out"
swiftc -O "$here/ui.swift" -o "$out/ui" && swiftc -O "$here/fetch.swift" -o "$out/fetch" || exit 1

check() { # <what> <command...>
  local what=$1; shift
  if "$@"; then echo "PASS $what"; else echo "FAIL $what"; failed=1; fi
}
fails() { ! "$@"; }
within() { # <seconds> <command...>
  local end=$((SECONDS + $1)); shift
  until "$@" > /dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.5; done
}
shows() { "$out/ui" has $name "$1"; }
click() { "$out/ui" click $name "$1"; }
photo() { screencapture -x "$out/$1.png" || echo "no screenshot"; }
chrome() { # <url> <text>
  perl -e 'alarm 40; exec @ARGV' "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    --headless=new --no-first-run --user-data-dir="$(mktemp -d)" --dump-dom "$1" 2> /dev/null | grep -q "$2"
}
# The proxy settings in use; the address of a proxy that is off does not count.
settings() {
  scutil --proxy | python3 -c '
import re, sys
text = sys.stdin.read()
for kind in ("HTTP", "HTTPS"):
    if not re.search(rf"^\s*{kind}Enable : 1$", text, re.M):
        text = re.sub(rf"^\s*{kind}(Enable|Proxy|Port) : .*\n", "", text, flags=re.M)
print(text)'
}
same() { [ "$(settings)" = "$before" ]; }
proxied() { settings | grep -q 'HTTPSEnable : 1' && settings | grep -q 'HTTPSProxy : 127.0.0.1'; }

echo "== A Mac with an office proxy file, where Wikipedia's address is a lie"
service=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $(route -n get default | awk '/interface:/{print $2}'))" | sed -nE 's/^\([0-9]+\) //p')
echo "service: $service"
mkdir -p "$out/pac" && echo 'function FindProxyForURL(url, host) { return "DIRECT"; }' > "$out/pac/proxy.pac"
python3 -m http.server 8099 --bind 127.0.0.1 --directory "$out/pac" > /dev/null 2>&1 &
pac=$!
networksetup -setautoproxyurl "$service" http://127.0.0.1:8099/proxy.pac
networksetup -setproxybypassdomains "$service" '*.local' 169.254/16
echo '192.0.2.1 www.wikipedia.org' | sudo tee -a /etc/hosts > /dev/null
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
# No one is there to enter a password.
sudo security authorizationdb write com.apple.trust-settings.user allow
sleep 2
before=$(settings); echo "$before"
check "Wikipedia does not open without SplitHello" fails "$out/fetch" https://www.wikipedia.org/ Wikipedia

echo "== Open the app"
open "$app"
check "the window opens" within 30 shows Off
sleep 1; photo 1-off; "$out/ui" dump $name
check "opening it changes no setting" same

echo "== Switch on"
click "Open blocked sites"
check "the proxy is set" within 30 proxied
check "the app says On" within 10 shows On
settings; photo 2-on

echo "== Set up"
click "Finish setup"; sleep 1; photo 3-setup
click "Set up this Mac"
check "the app says the setup is done" within 30 shows "Setup is done"
photo 4-setup-done
click OK; sleep 1; photo 5-ready

echo "== Browse"
check "Wikipedia opens in a Mac app" "$out/fetch" https://www.wikipedia.org/ Wikipedia
check "Wikipedia opens in Chrome" chrome https://www.wikipedia.org/ Wikipedia
check "YouTube opens in Chrome" chrome https://www.youtube.com/ YouTube
check "Google opens in Chrome" chrome https://www.google.com/ Google
click "Activity log"; sleep 1; photo 6-log
click Back; sleep 1

echo "== Switch off"
click "Open blocked sites"
check "the settings are back" within 30 same
check "the app says Off" within 10 shows Off
check "Wikipedia is blocked again" fails "$out/fetch" https://www.wikipedia.org/ Wikipedia
photo 7-off

echo "== Quit while on"
click "Open blocked sites"
check "the proxy is set" within 30 proxied
osascript -e "quit app \"$name\""
check "the app quits" within 20 fails pgrep -x $name
check "the settings are back" within 30 same

echo "== Crash while on"
open "$app"
check "the window opens" within 30 shows Off
click "Open blocked sites"
check "the proxy is set" within 30 proxied
pkill -KILL -x $name
check "the settings are back" within 30 same
settings

find ~/Library/Caches ~/Library/Logs "$HOME/Library/Application Support" -name bypass.log -exec cp {} "$out/" \; 2> /dev/null
kill $pac; rm -rf "$out/ui" "$out/fetch" "$out/pac"
exit $failed
