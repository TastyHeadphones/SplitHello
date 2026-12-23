//! Runs the proxy on this machine: `cargo run --example serve [log [folder]]`, then
//! `curl -x http://127.0.0.1:PORT https://...`.

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "bypass.log".into());
    let data = std::env::args().nth(2).unwrap_or_else(|| ".".into());
    let port = bypass_core::ffi::start(path.as_ref(), data.as_ref()).expect("the proxy did not start");
    println!("{port}");
    std::thread::park();
}
