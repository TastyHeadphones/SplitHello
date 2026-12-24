//! The C interface the iOS extension links, and its Rust twin for the app.

use std::{
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
};

use tokio::{net::TcpListener, sync::oneshot};

use crate::{
    log::Log,
    proxy::{Config, serve},
    renamed::Authority,
};

struct Running {
    port: u16,
    stop: oneshot::Sender<()>,
    thread: JoinHandle<()>,
}

/// How to trust the certificate. A browser gets it through this proxy.
const INSTALL: &str = if cfg!(target_os = "ios") {
    "open http://splithello.internal/ in Safari, install it in Settings > General > VPN & Device Management, \
     then turn it on in Settings > General > About > Certificate Trust Settings"
} else if cfg!(target_os = "android") {
    "open http://splithello.internal/ in Chrome, then search for CA certificate in Settings and install the \
     downloaded file there"
} else {
    "open http://splithello.internal/ in a browser that uses this proxy, then add the file to the trusted roots"
};

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Each connection takes two descriptors; the default allows 256 in all.
fn raise_descriptor_limit() {
    #[cfg(unix)]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max.min(4096).max(limit.rlim_cur);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// Starts the proxy on a free loopback port, or gives the running one's.
/// This device's certificate is kept in `data`.
pub fn start(log_path: &Path, data: &Path) -> Option<u16> {
    let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(running) = running.as_ref() {
        return Some(running.port);
    }
    raise_descriptor_limit();
    let log = Arc::new(Log::new(log_path));
    let authority = match Authority::open(data) {
        Ok(authority) => Some(Arc::new(authority)),
        Err(e) => {
            log.line(&format!("ERROR no certificate, so fewer sites open: {e}"));
            None
        }
    };
    let has_certificate = authority.is_some();
    let config = Config { authority, ..Config::default() };
    let (stop, stopped) = oneshot::channel();
    let (ready, port) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("bypass-proxy".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                return;
            };
            runtime.block_on(async {
                let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await else { return };
                let Ok(addr) = listener.local_addr() else { return };
                log.line(&format!("START proxy on {addr}"));
                if has_certificate {
                    log.line(&format!("NOTE most blocked sites need this device's certificate, once: {INSTALL}"));
                }
                let _ = ready.send(addr.port());
                tokio::select! {
                    () = serve(listener, config, log.clone()) => {}
                    _ = stopped => {}
                }
                log.line("STOP proxy");
            });
            runtime.shutdown_background();
        })
        .ok()?;
    let port = port.recv().ok()?;
    *running = Some(Running { port, stop, thread });
    Some(port)
}

/// This device's certificate, made on first use.
pub fn certificate(data: &Path) -> Option<Vec<u8>> {
    Some(Authority::open(data).ok()?.certificate().to_vec())
}

pub fn stop() {
    let running = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(running) = running {
        let _ = running.stop.send(());
        let _ = running.thread.join();
    }
}

/// What `ios/Tunnel/bypass_core.h` declares.
#[cfg(target_os = "ios")]
mod c {
    use std::{
        ffi::{CStr, OsStr, c_char},
        os::unix::ffi::OsStrExt,
        path::Path,
    };

    /// The port the proxy listens on, 0 when it could not start.
    ///
    /// # Safety
    /// `log_path` is a NUL-terminated string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn bypass_start(log_path: *const c_char) -> u16 {
        if log_path.is_null() {
            return 0;
        }
        let path = unsafe { CStr::from_ptr(log_path) };
        let log = Path::new(OsStr::from_bytes(path.to_bytes()));
        // The app's shared folder, which outlives both processes.
        log.parent().and_then(|data| super::start(log, data)).unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn bypass_stop() {
        super::stop();
    }
}
