//! The VPN service (`android/src/app/splithello/Tunnel.java`), which runs in
//! this process and may outlive the screen.

use std::{
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use nsh::{
    activity::{self, ActivityError, ActivityResult, RESULT_OK},
    jni::{
        JNIEnv,
        errors::Result,
        objects::{JClass, JObject, JString, JValue},
        sys::{jboolean, jint},
    },
};

use crate::{State, fail, set_problem};

const OFF: u8 = 0;
/// Between the switch and the service's answer.
const ASKING: u8 = 1;
const ON: u8 = 2;

static STATE: AtomicU8 = AtomicU8::new(OFF);

/// The application's `Context`.
fn context() -> JObject<'static> {
    // NSH sets it before any of the app's code runs and never frees it.
    unsafe { JObject::from_raw(ndk_context::android_context().context().cast()) }
}

/// Where the log and the certificate are: out of backups, as its key has to be.
/// The service tells it, as it may run without the screen's `Context`.
static FOLDER: OnceLock<PathBuf> = OnceLock::new();

fn folder() -> PathBuf {
    FOLDER
        .get_or_init(|| {
            nsh::with_env(|env| {
                let dir = env.call_method(context(), "getNoBackupFilesDir", "()Ljava/io/File;", &[])?.l()?;
                let path = JString::from(env.call_method(dir, "getPath", "()Ljava/lang/String;", &[])?.l()?);
                Ok(PathBuf::from(String::from(env.get_string(&path)?)))
            })
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("splithello")
        })
        .clone()
}

fn log_in(folder: &Path) -> PathBuf {
    let _ = std::fs::create_dir_all(folder);
    folder.join("bypass.log")
}

pub fn log_path() -> PathBuf {
    log_in(&folder())
}

pub fn by_hand() -> Option<String> {
    None
}

/// Whether Android lists the certificate among those it trusts.
pub fn trusted() -> bool {
    static TRUSTED: AtomicBool = AtomicBool::new(false);
    if !TRUSTED.load(Ordering::SeqCst)
        && let Ok(certificate) = std::fs::read(folder().join("authority.cer"))
    {
        let found = setup(&certificate, "trusted");
        TRUSTED.store(found.unwrap_or(false), Ordering::SeqCst);
    }
    TRUSTED.load(Ordering::SeqCst)
}

/// Saves the certificate to Downloads and opens the settings that install it:
/// Android lets no app do more.
pub fn set_up() {
    std::thread::spawn(|| {
        let saved = bypass_core::ffi::certificate(&folder())
            .is_some_and(|der| setup(&der, "open").unwrap_or(false));
        if !saved {
            fail("The certificate could not be saved to Downloads.");
        }
    });
}

/// Calls `Setup.java`, which only the app's own class loader finds.
fn setup(certificate: &[u8], method: &str) -> Result<bool> {
    nsh::with_env(|env| {
        let context = context();
        let loader = env.call_method(&context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?.l()?;
        let name = env.new_string("app.splithello.Setup")?;
        let class = env
            .call_method(&loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;", &[JValue::Object(&name)])?
            .l()?;
        let certificate = env.byte_array_from_slice(certificate)?;
        let answer = env.call_static_method(
            JClass::from(class),
            method,
            "(Landroid/content/Context;[B)Z",
            &[JValue::Object(&context), JValue::Object(&certificate)],
        )?;
        answer.z()
    })
}

/// There while the VPN is on. One left over tells that Android ended it, or the
/// phone was turned off, and it did not come back.
fn mark() -> PathBuf {
    folder().join("on")
}

pub fn state() -> State {
    static LOOKED: AtomicBool = AtomicBool::new(false);
    if !LOOKED.swap(true, Ordering::SeqCst)
        && STATE.load(Ordering::SeqCst) == OFF
        && std::fs::remove_file(mark()).is_ok()
    {
        fail("Android stopped SplitHello. Turn it on again.");
    }
    match STATE.load(Ordering::SeqCst) {
        ON => State::On,
        ASKING => State::Starting,
        _ => State::Off,
    }
}

pub fn set_on(on: bool) {
    if !on {
        STATE.store(OFF, Ordering::SeqCst);
        if let Err(e) = nsh::with_env(|env| command(env, Some("app.splithello.STOP"))) {
            fail(&format!("The VPN did not stop: {e}"));
        }
        return;
    }
    if STATE.compare_exchange(OFF, ASKING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    // The system may ask the user first, which takes as long as they like.
    std::thread::spawn(|| {
        let allowed = allow();
        if allowed.is_ok() {
            // For the status in the notifications: the VPN runs without it too.
            let _ = futures_executor::block_on(nsh::permissions::request(&["android.permission.POST_NOTIFICATIONS"]));
        }
        // The switch may have gone off meanwhile.
        if STATE.load(Ordering::SeqCst) != ASKING {
            return;
        }
        let started = allowed.and_then(|()| nsh::with_env(|env| command(env, None)).map_err(|e| e.to_string()));
        if let Err(why) = started {
            STATE.store(OFF, Ordering::SeqCst);
            fail(&why);
        }
    });
}

/// What an activity will answer.
type Answer = Pin<Box<dyn Future<Output = std::result::Result<ActivityResult, ActivityError>> + Send>>;

/// Gets the user's consent to a VPN, which the system remembers.
fn allow() -> std::result::Result<(), String> {
    let asked = nsh::with_env(|env| {
        let ask = env
            .call_static_method(
                "android/net/VpnService",
                "prepare",
                "(Landroid/content/Context;)Landroid/content/Intent;",
                &[JValue::Object(&context())],
            )?
            .l()?;
        if ask.is_null() {
            return Ok(None);
        }
        Ok(Some(Box::pin(activity::start_for_result(env, &ask)) as Answer))
    })
    .map_err(|e| format!("Android could not ask about the VPN: {e}"))?;
    let Some(answer) = asked else { return Ok(()) };
    match futures_executor::block_on(answer) {
        Ok(answer) if answer.code == RESULT_OK => Ok(()),
        Ok(_) => Err("Android needs your OK for the VPN. Turn the switch on again and tap OK.".to_owned()),
        Err(e) => Err(format!("Android could not ask about the VPN: {e}")),
    }
}

/// Starts the service, or tells it to stop.
fn command(env: &mut JNIEnv<'_>, action: Option<&str>) -> Result<()> {
    let context = context();
    let intent = env.new_object("android/content/Intent", "()V", &[])?;
    let service = env.new_string("app.splithello.Tunnel")?;
    env.call_method(
        &intent,
        "setClassName",
        "(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;",
        &[JValue::Object(&context), JValue::Object(&service)],
    )?;
    if let Some(action) = action {
        let action = env.new_string(action)?;
        env.call_method(
            &intent,
            "setAction",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&action)],
        )?;
    }
    env.call_method(
        &context,
        "startService",
        "(Landroid/content/Intent;)Landroid/content/ComponentName;",
        &[JValue::Object(&intent)],
    )?;
    Ok(())
}

fn text(env: &mut JNIEnv<'_>, text: &JString<'_>) -> String {
    env.get_string(text).map(String::from).unwrap_or_default()
}

#[unsafe(no_mangle)]
extern "system" fn Java_app_splithello_Tunnel_start(mut env: JNIEnv<'_>, _: JClass<'_>, dir: JString<'_>) -> jint {
    let folder = PathBuf::from(text(&mut env, &dir));
    let _ = FOLDER.set(folder.clone());
    bypass_core::ffi::start(&log_in(&folder), &folder).map_or(0, jint::from)
}

#[unsafe(no_mangle)]
extern "system" fn Java_app_splithello_Tunnel_started(_: JNIEnv<'_>, _: JClass<'_>, up: jboolean) {
    if up != 0 {
        STATE.store(ON, Ordering::SeqCst);
        set_problem(None);
        let _ = std::fs::write(mark(), "");
    } else {
        STATE.store(OFF, Ordering::SeqCst);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_app_splithello_Tunnel_stop(mut env: JNIEnv<'_>, _: JClass<'_>, why: JString<'_>) {
    STATE.store(OFF, Ordering::SeqCst);
    let _ = std::fs::remove_file(mark());
    let why = text(&mut env, &why);
    if !why.is_empty() {
        fail(&why);
    }
    bypass_core::ffi::stop();
}
