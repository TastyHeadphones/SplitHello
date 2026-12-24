//! The Mac's own proxy settings, which browsers and most apps follow.
//!
//! What the settings were is written to a script before they change. A shell
//! makes the change, and runs the script once this process lets go of the
//! shell's input. That also happens when the app quits or crashes, even halfway
//! through the change, so the Mac never keeps a proxy that is gone.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const TOOL: &str = "/usr/sbin/networksetup";
/// `$0` undoes the change `$1`. No signal may come between the two.
const KEEPER: &str = r#"trap '' HUP INT TERM PIPE
/bin/sh -c "$1" < /dev/null > /dev/null
echo
read -r _
exec /bin/sh "$0" > /dev/null"#;
const DIRECT: [&str; 6] = ["localhost", "127.0.0.1", "*.local", "10/8", "172.16/12", "192.168/16"];

pub struct SystemProxy {
    keeper: Child,
}

impl SystemProxy {
    /// Sends the Mac's web traffic to the proxy on `port`, keeping the way
    /// back in `dir`.
    pub fn set(port: u16, dir: &Path) -> Result<Self, String> {
        Self::set_with(TOOL, port, dir)
    }

    fn set_with(tool: &str, port: u16, dir: &Path) -> Result<Self, String> {
        let services = services(&ask(tool, &["-listallnetworkservices"])?);
        let mut proxy = Self::begin(tool, &services, port, dir)?;
        if let Some(changed) = &mut proxy.keeper.stdout {
            let _ = changed.read_exact(&mut [0]);
        }
        let set = services.iter().all(|service| {
            ask(tool, &["-getsecurewebproxy", service])
                .is_ok_and(|now| field(&now, "Enabled") == "Yes" && field(&now, "Port") == port.to_string())
        });
        if set {
            return Ok(proxy);
        }
        proxy.restore();
        Err("macOS did not let SplitHello change the network settings. Use an administrator account.".to_owned())
    }

    /// Starts the change without waiting for it.
    fn begin(tool: &str, services: &[String], port: u16, dir: &Path) -> Result<Self, String> {
        if services.is_empty() {
            return Err("this Mac has no network to set up".to_owned());
        }
        let (mut change, mut undo) = (String::new(), String::new());
        for service in services {
            change += &changed(tool, service, port, &ask(tool, &["-getproxybypassdomains", service])?);
            undo += &as_it_was(tool, service)?;
        }
        let script = script(dir);
        undo += "rm -f \"$0\"\n";
        fs::create_dir_all(dir).and_then(|()| fs::write(&script, undo)).map_err(|e| e.to_string())?;
        let keeper = Command::new("/bin/sh")
            .args(["-c", KEEPER])
            .arg(&script)
            .arg(change)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(Self { keeper })
    }

    /// Puts the settings back as they were.
    pub fn restore(mut self) {
        drop(self.keeper.stdin.take());
        let _ = self.keeper.wait();
    }
}

/// Finishes what a shutdown may have cut short.
pub fn recover(dir: &Path) {
    let script = script(dir);
    if script.exists() {
        let _ = Command::new("/bin/sh").arg(script).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

fn script(dir: &Path) -> PathBuf {
    dir.join("restore-proxy.sh")
}

fn ask(tool: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(tool).args(args).output().map_err(|e| format!("cannot read the network settings: {e}"))?;
    if !out.status.success() {
        return Err("cannot read the network settings".to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The services that are on: the list's first line explains the `*` of the others.
fn services(list: &str) -> Vec<String> {
    list.lines().skip(1).filter(|s| !s.is_empty() && !s.starts_with('*')).map(str::to_owned).collect()
}

/// The value of a `name: value` line.
fn field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':')).map_or("", str::trim)
}

fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

fn line(tool: &str, action: &str, service: &str, values: &[&str]) -> String {
    let words: Vec<_> = [tool, action, service].iter().chain(values).map(|word| quote(word)).collect();
    words.join(" ") + "\n"
}

/// The sites the settings send around the proxy.
fn around(text: &str) -> Vec<&str> {
    // Without any the tool answers a sentence.
    text.lines().map(str::trim).filter(|site| !site.is_empty() && !site.contains(' ')).collect()
}

fn changed(tool: &str, service: &str, port: u16, direct: &str) -> String {
    let mut sites = around(direct);
    sites.extend(DIRECT.iter().filter(|site| !direct.lines().any(|line| line.trim() == **site)));
    let port = port.to_string();
    [
        line(tool, "-setwebproxy", service, &["127.0.0.1", &port]),
        line(tool, "-setsecurewebproxy", service, &["127.0.0.1", &port]),
        // Either would go before the proxy.
        line(tool, "-setautoproxystate", service, &["off"]),
        line(tool, "-setproxyautodiscovery", service, &["off"]),
        line(tool, "-setproxybypassdomains", service, &sites),
    ]
    .concat()
}

/// The commands that put the settings of `service` back.
fn as_it_was(tool: &str, service: &str) -> Result<String, String> {
    let state = |text: &str, name: &str| if ["Yes", "On"].contains(&field(text, name)) { "on" } else { "off" };
    let mut undo = String::new();
    for kind in ["webproxy", "securewebproxy"] {
        let was = ask(tool, &[&format!("-get{kind}"), service])?;
        let server = field(&was, "Server");
        if !server.is_empty() {
            undo += &line(tool, &format!("-set{kind}"), service, &[server, field(&was, "Port")]);
        }
        undo += &line(tool, &format!("-set{kind}state"), service, &[state(&was, "Enabled")]);
    }
    let was = ask(tool, &["-getautoproxyurl", service])?;
    let url = field(&was, "URL");
    if !url.is_empty() && url != "(null)" {
        undo += &line(tool, "-setautoproxyurl", service, &[url]);
        undo += &line(tool, "-setautoproxystate", service, &[state(&was, "Enabled")]);
    }
    let was = ask(tool, &["-getproxyautodiscovery", service])?;
    undo += &line(tool, "-setproxyautodiscovery", service, &[state(&was, "Auto Proxy Discovery")]);
    let was = ask(tool, &["-getproxybypassdomains", service])?;
    let sites = around(&was);
    undo += &line(tool, "-setproxybypassdomains", service, if sites.is_empty() { &["Empty"] } else { &sites });
    Ok(undo)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Stands in for `networksetup`, with a file per setting.
    const FAKE: &str = r#"#!/bin/sh
cd "$(dirname "$0")/state" || exit 1
case $1 in
  -listallnetworkservices) printf 'An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Old\nBob'"'"'s Dock\n' ;;
  -getwebproxy|-getsecurewebproxy)
    k="$2.${1#-get}"; printf 'Enabled: %s\nServer: %s\nPort: %s\nAuthenticated Proxy Enabled: 0\n' "$(cat "$k.on" 2>/dev/null || echo No)" "$(cat "$k.host" 2>/dev/null)" "$(cat "$k.port" 2>/dev/null || echo 0)" ;;
  -setwebproxy|-setsecurewebproxy) [ -e ../locked ] && exit 14
    k="$2.${1#-set}"; echo "$3" > "$k.host"; echo "$4" > "$k.port"; echo Yes > "$k.on" ;;
  -setwebproxystate|-setsecurewebproxystate)
    k="${1#-set}"; k="$2.${k%state}"; [ "$3" = on ] && echo Yes > "$k.on" || echo No > "$k.on" ;;
  -getautoproxyurl) printf 'URL: %s\nEnabled: %s\n' "$(cat "$2.pac" 2>/dev/null || echo '(null)')" "$(cat "$2.pac.on" 2>/dev/null || echo No)" ;;
  -setautoproxyurl) echo "$3" > "$2.pac"; echo Yes > "$2.pac.on" ;;
  -setautoproxystate) [ -e ../slow ] && [ "$3" = off ] && sleep 0.3
    [ "$3" = on ] && echo Yes > "$2.pac.on" || echo No > "$2.pac.on" ;;
  -getproxyautodiscovery) echo "Auto Proxy Discovery: $(cat "$2.wpad" 2>/dev/null || echo Off)" ;;
  -setproxyautodiscovery) [ "$3" = on ] && echo On > "$2.wpad" || echo Off > "$2.wpad" ;;
  -getproxybypassdomains) cat "$2.direct" 2>/dev/null || echo "There aren't any bypass domains set on $2." ;;
  -setproxybypassdomains) s=$2; shift 2; [ "$1" = Empty ] && rm -f "$s.direct" || printf '%s\n' "$@" > "$s.direct" ;;
esac
"#;

    fn fake(name: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("bypass-{name}-{}", std::process::id()));
        fs::create_dir_all(dir.join("state")).unwrap();
        let tool = dir.join("networksetup");
        fs::write(&tool, FAKE).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let tool = tool.to_str().unwrap().to_owned();
        ask(&tool, &["-setautoproxyurl", "Wi-Fi", "https://office.example/proxy.pac"]).unwrap();
        ask(&tool, &["-setproxybypassdomains", "Wi-Fi", "*.local", "169.254/16"]).unwrap();
        ask(&tool, &["-setwebproxy", "Bob's Dock", "10.0.0.1", "3128"]).unwrap();
        (dir, tool)
    }

    fn settings(tool: &str) -> String {
        let gets =
            ["-getwebproxy", "-getsecurewebproxy", "-getautoproxyurl", "-getproxyautodiscovery", "-getproxybypassdomains"];
        ["Wi-Fi", "Bob's Dock"]
            .iter()
            .flat_map(|service| gets.iter().map(move |get| ask(tool, &[get, service]).unwrap()))
            .collect()
    }

    /// Without the address of a proxy that is off, which no one uses.
    fn in_use(tool: &str) -> String {
        settings(tool).replace("Enabled: No\nServer: 127.0.0.1\nPort: 4321\n", "Enabled: No\nServer: \nPort: 0\n")
    }

    #[test]
    fn the_settings_change_and_come_back() {
        let (dir, tool) = fake("proxy");
        let before = settings(&tool);
        let proxy = SystemProxy::set_with(&tool, 4321, &dir).unwrap();
        for service in ["Wi-Fi", "Bob's Dock"] {
            let web = ask(&tool, &["-getwebproxy", service]).unwrap();
            assert_eq!((field(&web, "Server"), field(&web, "Port")), ("127.0.0.1", "4321"));
            assert_eq!(field(&ask(&tool, &["-getautoproxyurl", service]).unwrap(), "Enabled"), "No");
        }
        let direct = ask(&tool, &["-getproxybypassdomains", "Wi-Fi"]).unwrap();
        assert!(direct.contains("169.254/16") && direct.contains("localhost"), "{direct}");
        assert_eq!(direct.matches("*.local").count(), 1);
        proxy.restore();
        assert_eq!(in_use(&tool), before);
        assert!(!script(&dir).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_crash_halfway_through_the_change_is_undone() {
        let (dir, tool) = fake("halfway");
        let before = settings(&tool);
        fs::write(dir.join("slow"), "").unwrap();
        let services = services(&ask(&tool, &["-listallnetworkservices"]).unwrap());
        // Lets go at once, as a crash does.
        SystemProxy::begin(&tool, &services, 4321, &dir).unwrap().restore();
        assert_eq!(in_use(&tool), before);
        assert!(!script(&dir).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_shutdown_in_between_is_made_good_at_the_next_start() {
        let (dir, tool) = fake("cut");
        let before = settings(&tool);
        let mut proxy = SystemProxy::set_with(&tool, 4321, &dir).unwrap();
        proxy.keeper.kill().unwrap();
        proxy.keeper.wait().unwrap();
        assert_ne!(in_use(&tool), before);
        recover(&dir);
        assert_eq!(in_use(&tool), before);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_refused_change_is_an_error_and_leaves_nothing_behind() {
        let (dir, tool) = fake("locked");
        let before = settings(&tool);
        fs::write(dir.join("locked"), "").unwrap();
        assert!(SystemProxy::set_with(&tool, 4321, &dir).is_err());
        fs::remove_file(dir.join("locked")).unwrap();
        assert_eq!(in_use(&tool), before);
        fs::remove_dir_all(dir).unwrap();
    }
}
