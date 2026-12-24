#!/bin/bash
# Uses the Android app in an emulator: the switch, the status notification, and
# what happens when the app is swept away, killed or loses the network.
#   tests/android/status.sh <SplitHello.apk> <folder for screenshots and logs>
adb=${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb
[ "$("$adb" shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ] || { echo "Only for an emulator." >&2; exit 2; }
apk=$1 out=$2 failed=0 app=com.example.bypass
mkdir -p "$out"
sh() { "$adb" shell "$@" | tr -d '\r'; }
check() { # <what> <command...>
  local what=$1; shift
  if "$@"; then echo "PASS $what"; else echo "FAIL $what"; failed=1; fi
}
fails() { ! "$@"; }
within() { # <seconds> <command...>
  local end=$((SECONDS + $1)); shift
  until "$@" > /dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.5; done
}
photo() { "$adb" exec-out screencap -p > "$out/$1.png"; }
screen() { sh 'uiautomator dump /sdcard/u.xml > /dev/null; cat /sdcard/u.xml' | sed 's/<node/\n<node/g'; }
shows() { screen | grep -qF "\"$1\""; }
tap() { # <text or label>
  local at
  at=$(screen | grep -F "\"$1\"" | tail -1 | sed -E 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/')
  set -- $at
  [ -n "$4" ] && sh input tap $((($1 + $3) / 2)) $((($2 + $4) / 2)) && sleep 1
}
vpn() { sh dumpsys connectivity | grep -qE 'NetworkAgentInfo.*VPN.*CONNECTED|ni\{VPN CONNECTED'; }
notified() { sh dumpsys notification --noredact | grep -q 'SplitHello is on'; }
foreground() { sh dumpsys activity services $app | grep -q 'isForeground=true'; }
running() { [ -n "$(sh pidof $app)" ]; }
start() { sh am start -W -n "$(sh cmd package resolve-activity --brief $app | tail -1)" > /dev/null; }
port() { sh dumpsys connectivity | grep -oE '127\.0\.0\.1\] ?[0-9]+|127\.0\.0\.1:[0-9]+' | grep -oE '[0-9]+$' | tail -1; }
answers() { # The proxy opens a site from the emulator itself.
  local p; p=$(port); [ -n "$p" ] || return 1
  "$adb" forward tcp:18099 "tcp:$p" > /dev/null && curl -s -m 20 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18099 https://www.wikipedia.org/ | grep -q 200
}

online() { sh ping -c 1 -W 5 1.1.1.1 | grep -q "1 received"; }

echo "== Install and switch on"
"$adb" logcat -c
sh pm uninstall $app > /dev/null; "$adb" install -r "$apk" > /dev/null || exit 1
start; check "the app opens" within 30 shows Off
tap "Open blocked sites"
check "Android asks about the VPN" within 15 shows "Connection request"
tap OK
check "Android asks about notifications" within 15 shows "Allow"
photo 1-asks; tap Allow
check "the app says On" within 20 shows On
check "the VPN is up" within 10 vpn
check "the notification says it is on" within 10 notified
check "the service is a foreground one" foreground
check "the proxy opens a site" within 30 answers
photo 2-on
sh cmd statusbar expand-notifications; sleep 2; photo 3-notification
# Its button shows once it is unfolded.
row=$(screen | grep -F '"SplitHello is on"' | sed -E 's/.*bounds="\[[0-9]+,([0-9]+)\]\[[0-9]+,([0-9]+)\]".*/\1 \2/'); set -- $row
sh input tap 964 $((($1 + $2) / 2 + 28)); sleep 2; photo 3-unfolded
check "the notification has its button" shows "Turn off"

echo "== Turn off from the notification"
tap "Turn off"
check "the VPN is down" within 15 fails vpn
check "the notification is gone" within 10 fails notified
sh cmd statusbar collapse; sleep 1
check "the app says Off" within 10 shows Off

echo "== The app is swept away"
tap "Open blocked sites"; check "it is on again without asking" within 20 vpn
sh input keyevent KEYCODE_HOME; sleep 1
task=$(sh dumpsys activity recents | grep -oE "#[0-9]+ [^ ]*:$app|taskId=[0-9]+.*$app|Task\{[^}]*#[0-9]+[^}]*$app" | grep -oE '#[0-9]+' | head -1 | tr -d '#')
[ -n "$task" ] && sh am task remove "$task" > /dev/null 2>&1
sleep 5
check "the VPN stays up" vpn
check "the notification stays" notified
check "the proxy still opens a site" within 30 answers
start; check "the app opens and says On" within 20 shows On

echo "== The process is killed"
sh input keyevent KEYCODE_HOME; sleep 1
"$adb" root > /dev/null 2>&1; "$adb" wait-for-device; sleep 2
if [ "$(sh id -u)" = 0 ]; then
  sh kill -9 "$(sh pidof $app)"
  check "Android starts it again" within 60 running
  check "the VPN is back" within 30 vpn
  check "the notification is back" within 10 notified
  check "the proxy opens a site again" within 30 answers

  echo "== The process is killed and stays away"
  # As some phones do to save the battery.
  sh am force-stop $app
  check "the VPN goes with it" within 10 fails vpn
  check "so does the notification" within 10 fails notified
  check "the phone is online without it" within 30 online
  start; check "the app says what happened" within 20 shows "Android stopped SplitHello. Turn it on again."
  photo 4-stopped
  tap "Open blocked sites"; check "it turns on again" within 20 vpn
  check "the notification is back" within 10 notified
else
  echo "SKIP no root in this emulator"
fi

echo "== The network goes and comes back"
sh svc wifi disable; sh svc data disable; sleep 5
check "it stays on without a network" vpn
sh svc wifi enable; sh svc data enable
check "the proxy opens a site again" within 90 answers

echo "== Many quick presses"
start; within 20 shows On
at=$(screen | grep -F '"Open blocked sites"' | tail -1 | sed -E 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/'); set -- $at
x=$((($1 + $3) / 2)) y=$((($2 + $4) / 2))
sh "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do input tap $x $y; done"
sleep 6
if shows On; then check "the VPN agrees: on" vpn; check "the notification agrees: on" notified; tap "Open blocked sites"
else check "the app says Off" shows Off; check "the VPN agrees: off" fails vpn; check "the notification agrees: off" fails notified; fi
check "it ends up off" within 15 fails vpn
check "the app never crashed" fails grep -qE "FATAL EXCEPTION|Fatal signal|ANR in $app" <("$adb" logcat -d)
photo 5-off
"$adb" logcat -d > "$out/logcat.txt"
exit $failed
