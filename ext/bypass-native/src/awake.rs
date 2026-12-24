//! Keeps macOS from slowing this app down (App Nap) while its window is hidden:
//! the Mac's web traffic goes through it.

use objc2::{
    rc::Retained,
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};

/// Until dropped. The Mac may still go to sleep.
pub struct Awake(Retained<ProtocolObject<dyn NSObjectProtocol>>);

// NSProcessInfo may be used from any thread, and the token is only given back.
unsafe impl Send for Awake {}

impl Awake {
    pub fn start() -> Self {
        Self(NSProcessInfo::processInfo().beginActivityWithOptions_reason(
            NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
            &NSString::from_str("web traffic goes through SplitHello"),
        ))
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // The token `start` was given, ended once.
        unsafe { NSProcessInfo::processInfo().endActivity(&self.0) };
    }
}
