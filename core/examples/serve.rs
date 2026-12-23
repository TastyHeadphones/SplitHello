//! Runs the proxy on this machine: `cargo run --example serve [log]`, then
//! `curl -x http://127.0.0.1:PORT https://...`.

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "bypass.log".into());
    let port = bypass_core::ffi::start(path.as_ref()).expect("the proxy did not start");
    println!("{port}");
    std::thread::park();
}
