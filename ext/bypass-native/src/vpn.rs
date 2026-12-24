//! The VPN extension, through `NETunnelProviderManager` on the main thread.

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSBundle, NSError, NSFileManager, NSString};
use objc2_network_extension::{NETunnelProviderManager, NETunnelProviderProtocol, NEVPNStatus};

pub use crate::by_marker::{set_up, trusted};
use crate::{State, fail};

type Manager = Retained<NETunnelProviderManager>;

thread_local! {
    static MANAGER: RefCell<Option<Manager>> = const { RefCell::new(None) };
    static LOADED: Cell<bool> = const { Cell::new(false) };
}

/// The VPN's status as last read on the main thread.
static STATUS: AtomicU8 = AtomicU8::new(0);
/// Between the switch and the system taking the start over.
static ASKING: AtomicBool = AtomicBool::new(false);
/// What the switch last asked for, so that a late permission answer after
/// the switch went off starts nothing.
static WANTED: AtomicBool = AtomicBool::new(false);

fn app_id() -> String {
    NSBundle::mainBundle().bundleIdentifier().map_or_else(String::new, |id| id.to_string())
}

/// In the app group, which the extension writes to.
pub fn log_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let group = NSString::from_str(&format!("group.{}", app_id()));
        NSFileManager::defaultManager()
            .containerURLForSecurityApplicationGroupIdentifier(&group)
            .and_then(|url| url.path())
            .map_or_else(std::env::temp_dir, |path| PathBuf::from(path.to_string()))
            .join("bypass.log")
    })
    .clone()
}

/// The app group, which has the certificate too.
pub fn data_path() -> PathBuf {
    log_path().parent().map_or_else(std::env::temp_dir, PathBuf::from)
}

pub fn by_hand() -> Option<String> {
    None
}

pub fn state() -> State {
    DispatchQueue::main().exec_async(refresh);
    if ASKING.load(Ordering::SeqCst) {
        return State::Starting;
    }
    match NEVPNStatus(isize::from(STATUS.load(Ordering::SeqCst))) {
        NEVPNStatus::Connecting | NEVPNStatus::Reasserting => State::Starting,
        NEVPNStatus::Connected => State::On,
        NEVPNStatus::Disconnecting => State::Stopping,
        _ => State::Off,
    }
}

pub fn set_on(on: bool) {
    WANTED.store(on, Ordering::SeqCst);
    ASKING.store(on, Ordering::SeqCst);
    DispatchQueue::main().exec_async(move || {
        if on {
            load(start);
        } else if let Some(manager) = current() {
            unsafe { manager.connection().stopVPNTunnel() };
        }
    });
}

fn current() -> Option<Manager> {
    MANAGER.with_borrow(Clone::clone)
}

/// Follows the VPN, which may already run from before the app opened.
fn refresh() {
    if !LOADED.replace(true) {
        load(|_| {});
    }
    let Some(manager) = current() else { return };
    let status = unsafe { manager.connection().status() };
    let before = STATUS.swap(status.0 as u8, Ordering::SeqCst);
    let was_up = [NEVPNStatus::Connecting.0, NEVPNStatus::Connected.0].contains(&isize::from(before));
    if status == NEVPNStatus::Disconnected && was_up && WANTED.swap(false, Ordering::SeqCst) {
        fail("The VPN stopped by itself.");
    }
}

fn message(error: *mut NSError) -> Option<String> {
    unsafe { error.as_ref() }.map(|e| e.localizedDescription().to_string())
}

fn failed(what: &str, why: &str) {
    ASKING.store(false, Ordering::SeqCst);
    WANTED.store(false, Ordering::SeqCst);
    fail(&format!("{what}: {why}"));
}

/// Finds the app's VPN configuration, or makes one that is not saved yet.
fn load(then: fn(Manager)) {
    let done = RcBlock::new(move |found: *mut NSArray<NETunnelProviderManager>, error: *mut NSError| {
        if let Some(why) = message(error) {
            return failed("cannot read the VPN settings", &why);
        }
        let manager = unsafe { found.as_ref() }
            .and_then(|all| all.firstObject())
            .unwrap_or_else(|| unsafe { NETunnelProviderManager::new() });
        DispatchQueue::main().exec_async({
            let manager = MainOnly(manager);
            move || {
                let manager = manager.take();
                MANAGER.set(Some(manager.clone()));
                then(manager);
            }
        });
    });
    unsafe { NETunnelProviderManager::loadAllFromPreferencesWithCompletionHandler(&done) };
}

/// Carries a manager to the main queue, the only place that uses it.
struct MainOnly(Manager);
unsafe impl Send for MainOnly {}
impl MainOnly {
    fn take(self) -> Manager {
        self.0
    }
}

/// Saves the configuration, for which iOS asks the user the first time, and
/// starts it. It must be loaded again after a save before it can start.
fn start(manager: Manager) {
    unsafe {
        let protocol = NETunnelProviderProtocol::new();
        protocol.setProviderBundleIdentifier(Some(&NSString::from_str(&format!("{}.Tunnel", app_id()))));
        protocol.setServerAddress(Some(&NSString::from_str("On this iPhone")));
        manager.setProtocolConfiguration(Some(&protocol));
        manager.setLocalizedDescription(Some(&NSString::from_str("SplitHello")));
        manager.setEnabled(true);
    }
    let saved = {
        let manager = manager.clone();
        RcBlock::new(move |error: *mut NSError| {
            if let Some(why) = message(error) {
                return failed("the VPN was not allowed", &why);
            }
            let loaded = {
                let manager = manager.clone();
                RcBlock::new(move |error: *mut NSError| {
                    if let Some(why) = message(error) {
                        return failed("cannot read the VPN settings", &why);
                    }
                    if WANTED.load(Ordering::SeqCst)
                        && let Err(e) = unsafe { manager.connection().startVPNTunnelAndReturnError() }
                    {
                        return failed("the VPN did not start", &e.localizedDescription().to_string());
                    }
                    STATUS.store(unsafe { manager.connection().status() }.0 as u8, Ordering::SeqCst);
                    ASKING.store(false, Ordering::SeqCst);
                })
            };
            unsafe { manager.loadFromPreferencesWithCompletionHandler(&loaded) };
        })
    };
    unsafe { manager.saveToPreferencesWithCompletionHandler(Some(&saved)) };
}
