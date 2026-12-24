#!/usr/bin/python3
"""Uses the Linux app on a throwaway machine: the icon in the panel, its menu,
the proxy and closing. This script plays the panel.
    xvfb-run dbus-run-session python3 tests/linux/app.py <command> <folder>"""
import os
import re
import subprocess
import sys
import time

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

if not os.environ.get("GITHUB_ACTIONS"):
    sys.exit("Only for a GitHub Actions machine.")
command, out = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
os.makedirs(out, exist_ok=True)
failed = False
items = []
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
WATCHER = Gio.DBusNodeInfo.new_for_xml(
    """<node><interface name="org.kde.StatusNotifierWatcher">
    <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
    <method name="RegisterStatusNotifierHost"><arg type="s" direction="in"/></method>
    <property name="RegisteredStatusNotifierItems" type="as" access="read"/>
    <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
    <property name="ProtocolVersion" type="i" access="read"/>
    <signal name="StatusNotifierItemRegistered"><arg type="s"/></signal>
    <signal name="StatusNotifierHostRegistered"/>
    </interface></node>"""
).interfaces[0]


def called(_bus, sender, _path, _interface, method, args, call):
    if method == "RegisterStatusNotifierItem":
        name = args.unpack()[0]
        items.append((sender, name if name.startswith("/") else "/StatusNotifierItem"))
    call.return_value(None)


def asked(_bus, _sender, _path, _interface, name):
    return {
        "RegisteredStatusNotifierItems": GLib.Variant("as", [s + p for s, p in items]),
        "IsStatusNotifierHostRegistered": GLib.Variant("b", True),
        "ProtocolVersion": GLib.Variant("i", 0),
    }[name]


bus.register_object("/StatusNotifierWatcher", WATCHER, called, asked, None)
Gio.bus_own_name_on_connection(bus, "org.kde.StatusNotifierWatcher", Gio.BusNameOwnerFlags.NONE, None, None)


def wait(seconds, test):
    """Runs the panel until `test` holds."""
    end = time.monotonic() + seconds
    while True:
        while GLib.MainContext.default().iteration(False):
            pass
        try:
            if test():
                return True
        except (GLib.Error, IndexError, subprocess.SubprocessError):
            pass
        if time.monotonic() > end:
            return False
        time.sleep(0.05)


def check(what, good):
    global failed
    print("PASS" if good else "FAIL", what, flush=True)
    failed |= not good


def call(path, interface, method, args, kind=None):
    reply = GLib.VariantType(kind) if kind else None
    return bus.call_sync(items[-1][0], path, interface, method, args, reply, 0, 5000, None).unpack()


def get(name):
    args = GLib.Variant("(ss)", ("org.kde.StatusNotifierItem", name))
    return call(items[-1][1], "org.freedesktop.DBus.Properties", "Get", args)[0]


def tooltip():
    _, _, title, text = get("ToolTip")
    return f"{title} {text}"


def says(text):
    return lambda: text in tooltip()


def menu():
    args = GLib.Variant("(iias)", (0, -1, []))
    _, (_, _, entries) = call(get("Menu"), "com.canonical.dbusmenu", "GetLayout", args)
    return {entry[1].get("label", "-").replace("_", ""): entry[0] for entry in entries}


def pick(label):
    args = GLib.Variant("(isvu)", (menu()[label], "clicked", GLib.Variant("s", ""), 0))
    call(get("Menu"), "com.canonical.dbusmenu", "Event", args)


def colour():
    """The middle of the icon's left edge."""
    side, _, data = max(get("IconPixmap"))
    at = (side * (side // 2) + side // 10) * 4
    return tuple(data[at + 1 : at + 4])


def run(*words):
    return subprocess.run(words, capture_output=True, text=True, timeout=60)


def windows():
    return run("xdotool", "search", "--onlyvisible", "--name", "^SplitHello$").stdout.split()


def photo(name):
    run("import", "-window", "root", f"{out}/{name}.png")


def port():
    found = re.search(r"127\.0\.0\.1:(\d+)", tooltip())
    return found and found[1]


def opens(url, text):
    return text in run("curl", "-sL", "-m", "30", "-x", f"http://127.0.0.1:{port()}", url).stdout


def size():
    with open(f"/proc/{app.pid}/statm") as statm:
        return int(statm.read().split()[1]) * 4, len(os.listdir(f"/proc/{app.pid}/fd"))


def start():
    items.clear()
    return subprocess.Popen([command], stdout=log, stderr=log)


log = open(f"{out}/app.txt", "w")
print("== Open the app")
app = start()
check("the window opens", wait(40, windows))
check("the icon is in the panel", wait(20, lambda: items and get("IconPixmap")))
check("it says Off", wait(10, says("SplitHello: Off")))
print(tooltip(), menu(), colour())
grey = colour()
photo("1-off")

print("== Switch on from the panel")
pick("Turn On")
check("it says On", wait(20, says("SplitHello: On")))
check("the icon changes", wait(10, lambda: colour() != grey))
print(tooltip().replace("\n", " | "), colour())
photo("2-on")
check("Wikipedia opens", opens("https://www.wikipedia.org/", "Wikipedia"))
check("3000 requests get through", run("python3", f"{here}/../load.py", port()).returncode == 0)
memory, files = size()
for _ in range(4):
    load = run("python3", f"{here}/../load.py", port())
    print(load.stdout.strip())
    check("so do 3000 more", load.returncode == 0)
wait(3, lambda: False)
print("memory, open files:", (memory, files), "then", size())
check("it does not grow", size()[0] - memory < 20000)
check("it leaves nothing open", size()[1] - files < 20)

print("== Many quick changes")
for _ in range(20):
    pick("Turn Off" if "Turn Off" in menu() else "Turn On")
    wait(0.15, lambda: False)
check("it settles", wait(20, lambda: "…" not in tooltip()))
if "Off" in tooltip():
    pick("Turn On")
check("it is on", wait(20, says("SplitHello: On")))
check("Wikipedia opens", opens("https://www.wikipedia.org/", "Wikipedia"))

print("== Open it a second time")
second = subprocess.Popen([command], stdout=log, stderr=log)
check("the second one leaves", wait(20, lambda: second.poll() is not None))
check("the first one stays", app.poll() is None and says("SplitHello: On")())

print("== Close the window")
used = port()
run("xdotool", "windowquit", windows()[-1])
check("the app ends", wait(20, lambda: app.poll() is not None))
check("so does the proxy", run("curl", "-s", "-x", f"http://127.0.0.1:{used}", "http://example.com/").returncode != 0)

print("== Quit from the panel, and crash")
app = start()
check("it opens again", wait(40, lambda: items and says("SplitHello: Off")()))
pick("Turn On")
check("it says On", wait(20, says("SplitHello: On")))
app.kill()
app.wait()
app = start()
check("it opens after a crash", wait(40, lambda: items and says("SplitHello: Off")()))
pick("Turn On")
check("it says On", wait(20, says("SplitHello: On")))
pick("Quit SplitHello")
check("it quits", wait(20, lambda: app.poll() is not None))
if app.poll() is None:
    app.kill()
sys.exit(failed)
