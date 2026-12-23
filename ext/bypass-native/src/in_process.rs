//! The proxy inside this process, where there is no VPN extension.

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{State, write_log};

static ON: AtomicBool = AtomicBool::new(false);

/// In the app's own cache folder; headless tests have none and get a new log
/// per run.
pub fn log_path() -> PathBuf {
    if let Some(dir) = nsh_core::cache_dir()
        && std::fs::create_dir_all(&dir).is_ok()
    {
        return dir.join("bypass.log");
    }
    std::env::temp_dir().join(format!("bypass-{}.log", std::process::id()))
}

/// Where the certificate is kept, so that it is installed only once.
fn data_path() -> PathBuf {
    nsh_core::data_dir()
        .unwrap_or_else(|| std::env::temp_dir().join(format!("bypass-{}", std::process::id())))
}

pub fn state() -> State {
    if ON.load(Ordering::SeqCst) { State::On } else { State::Off }
}

pub fn set_on(on: bool) {
    if on {
        let started = bypass_core::ffi::start(&log_path(), &data_path());
        write_log(match started {
            Some(_) => "NOTE no VPN here: only apps set to use this proxy go through it",
            None => "ERROR the proxy did not start",
        });
        ON.store(started.is_some(), Ordering::SeqCst);
    } else {
        bypass_core::ffi::stop();
        ON.store(false, Ordering::SeqCst);
    }
}
