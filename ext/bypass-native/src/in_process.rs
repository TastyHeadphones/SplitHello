//! The proxy inside this process, where there is no VPN extension.

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{State, write_log};

static ON: AtomicBool = AtomicBool::new(false);

/// Kept in the simulator app's own folder; elsewhere a new log per run.
pub fn log_path() -> PathBuf {
    #[cfg(target_os = "ios")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Library/Caches/bypass.log");
    }
    std::env::temp_dir().join(format!("bypass-{}.log", std::process::id()))
}

pub fn state() -> State {
    if ON.load(Ordering::SeqCst) { State::On } else { State::Off }
}

pub fn set_on(on: bool) {
    if on {
        let started = bypass_core::ffi::start(&log_path());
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
