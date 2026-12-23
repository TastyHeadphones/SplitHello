//! A local HTTP proxy that gets past DNS, SNI and Host filtering by trying
//! client-side evasions in order. The ideas come from CircumVolve (CCS 2026).

pub mod dns;
pub mod ffi;
pub mod http;
pub mod log;
pub mod proxy;
pub mod tls;
