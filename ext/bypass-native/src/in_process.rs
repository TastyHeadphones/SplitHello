//! The proxy inside this process, where there is no VPN. A Mac's own settings
//! send its traffic here; elsewhere an app has to be set to use the proxy.

use std::{
    path::PathBuf,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};

#[cfg(target_os = "macos")]
use crate::{
    awake::Awake,
    system_proxy::{self, SystemProxy},
};
use crate::{State, fail, write_log};

/// What the switch last asked for.
static WANTED: AtomicBool = AtomicBool::new(false);
/// The proxy's port, 0 while it is off.
static PORT: AtomicU16 = AtomicU16::new(0);
/// Held through a change: they take a second on a Mac.
static CHANGE: Mutex<()> = Mutex::new(());
#[cfg(target_os = "macos")]
static SYSTEM: Mutex<Option<(SystemProxy, Awake)>> = Mutex::new(None);

struct Folders {
    log: PathBuf,
    data: PathBuf,
    /// Tests have no folders of their own, and leave the Mac as it is.
    own: bool,
}

/// Only NSH's thread can ask for them, and does so first.
fn folders() -> &'static Folders {
    static FOLDERS: OnceLock<Folders> = OnceLock::new();
    FOLDERS.get_or_init(|| {
        let (log, data) = (nsh_core::cache_dir(), nsh_core::data_dir());
        let own = data.is_some();
        let temp = std::env::temp_dir().join(format!("bypass-{}", std::process::id()));
        let folders = Folders { log: log.unwrap_or_else(|| temp.clone()), data: data.unwrap_or(temp), own };
        let _ = std::fs::create_dir_all(&folders.log);
        #[cfg(target_os = "macos")]
        if own {
            std::thread::spawn(|| {
                let _change = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
                system_proxy::recover(&self::folders().data);
            });
        }
        folders
    })
}

pub fn log_path() -> PathBuf {
    folders().log.join("bypass.log")
}

/// Where the certificate is kept, so that it is installed only once.
pub fn data_path() -> PathBuf {
    folders().data.clone()
}

pub fn state() -> State {
    match (WANTED.load(Ordering::SeqCst), PORT.load(Ordering::SeqCst) != 0) {
        (true, true) => State::On,
        (true, false) => State::Starting,
        (false, true) => State::Stopping,
        (false, false) => State::Off,
    }
}

/// The proxy to set in a browser by hand, where nothing else does.
pub fn by_hand() -> Option<String> {
    let port = PORT.load(Ordering::SeqCst);
    (port != 0 && !cfg!(target_os = "macos")).then(|| format!("127.0.0.1:{port}"))
}

pub fn set_on(on: bool) {
    let folders = folders();
    WANTED.store(on, Ordering::SeqCst);
    std::thread::spawn(move || {
        let _change = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        // The switch may have moved on while this waited.
        let on = WANTED.load(Ordering::SeqCst);
        if on == (PORT.load(Ordering::SeqCst) != 0) {
            return;
        }
        if !on {
            turn_off();
        } else if let Err(why) = turn_on(folders) {
            WANTED.store(false, Ordering::SeqCst);
            bypass_core::ffi::stop();
            fail(&why);
        }
    });
}

fn turn_on(folders: &Folders) -> Result<(), String> {
    let port = bypass_core::ffi::start(&log_path(), &folders.data).ok_or("The proxy did not start.")?;
    #[cfg(target_os = "macos")]
    if folders.own {
        *SYSTEM.lock().unwrap_or_else(|e| e.into_inner()) = Some((SystemProxy::set(port, &folders.data)?, Awake::start()));
        write_log("NOTE this Mac's web traffic goes through the proxy until it is turned off");
    }
    if !cfg!(target_os = "macos") || !folders.own {
        write_log("NOTE no VPN here: only apps set to use this proxy go through it");
    }
    PORT.store(port, Ordering::SeqCst);
    Ok(())
}

fn turn_off() {
    #[cfg(target_os = "macos")]
    if let Some((system, _awake)) = SYSTEM.lock().unwrap_or_else(|e| e.into_inner()).take() {
        system.restore();
    }
    bypass_core::ffi::stop();
    PORT.store(0, Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
pub use certificate::{set_up, trusted};
#[cfg(not(target_os = "macos"))]
pub use crate::by_marker::{set_up, trusted};

#[cfg(target_os = "macos")]
mod certificate {
    use std::process::{Command, Stdio};

    use super::*;

    static TRUSTED: AtomicBool = AtomicBool::new(false);

    fn check() -> bool {
        let checked = Command::new("/usr/bin/security")
            .args(["verify-cert", "-l", "-L", "-c"])
            .arg(data_path().join("authority.cer"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        checked.is_ok_and(|status| status.success())
    }

    /// As last looked up, which the first call starts.
    pub fn trusted() -> bool {
        static LOOKED: AtomicBool = AtomicBool::new(false);
        if !LOOKED.swap(true, Ordering::SeqCst) && folders().own {
            std::thread::spawn(|| TRUSTED.store(check(), Ordering::SeqCst));
        }
        TRUSTED.load(Ordering::SeqCst)
    }

    /// Has macOS ask the owner to trust the certificate for websites.
    pub fn set_up() {
        if !folders().own {
            return;
        }
        std::thread::spawn(|| {
            let data = data_path();
            if bypass_core::ffi::certificate(&data).is_none() {
                return fail("The certificate could not be made.");
            }
            // Without a password if it already is.
            let done = check() || Command::new("/usr/bin/security")
                .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-p", "basic"])
                .arg(data.join("authority.cer"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
                && check();
            if done {
                TRUSTED.store(true, Ordering::SeqCst);
                write_log("CERT trusted on this Mac");
            } else {
                fail("The certificate was not added. Try again and enter your Mac password when asked.");
            }
        });
    }
}
