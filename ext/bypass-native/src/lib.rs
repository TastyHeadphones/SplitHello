//! What `App.tsx` imports from `bypass-native`: the switch's state, the log
//! and its export.
//!
//! On an iPhone the switch drives the VPN extension. Elsewhere (the iOS
//! simulator, which has no VPN extensions, other platforms and headless tests) it runs
//! the same proxy inside the app, which other apps do not use by themselves.

#[cfg_attr(all(target_os = "ios", not(target_abi = "sim")), path = "vpn.rs")]
#[cfg_attr(not(all(target_os = "ios", not(target_abi = "sim"))), path = "in_process.rs")]
mod backend;

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use bypass_core::log::{MAX_BYTES, Log, tail_at};
use nsh_core::prelude::*;

/// How much of the log the screen shows; the export has all of it.
const SHOWN_BYTES: u64 = 64 * 1024;

#[native_module("bypass-native")]
fn native(registry: &mut Registry) {
    registry.module::<Bypass>();
}

/// Whether traffic goes through the proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PropEnum)]
pub enum State {
    #[default]
    Off,
    Starting,
    On,
    Stopping,
}

/// A line of the log.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct Line {
    /// The same for the same line, however the log grows.
    pub id: f64,
    pub text: String,
}

/// The state and, when it changed, the log.
#[derive(Debug, Clone, Default, PartialEq, JsObject)]
pub struct Snapshot {
    pub state: State,
    /// Names this content of the log: pass it to the next `snapshot`.
    pub revision: String,
    /// The newest lines, newest first; left out when `revision` is still current.
    pub lines: Option<Vec<Line>>,
}

fn write_log(text: &str) {
    Log::new(&backend::log_path()).line(text);
}

fn revision() -> String {
    let Ok(meta) = fs::metadata(backend::log_path()) else { return "none".to_owned() };
    let changed = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    format!("{}-{}", meta.len(), changed.map_or(0, |d| d.as_nanos()))
}

/// The bypass, its log and the log's export.
#[module]
pub struct Bypass;

#[module]
impl Bypass {
    /// The state now, and the log unless it still is at `seen`.
    pub fn snapshot(seen: String) -> Snapshot {
        let revision = revision();
        let lines = (revision != seen).then(|| {
            let (mut at, text) = tail_at(&backend::log_path(), SHOWN_BYTES).unwrap_or_default();
            let mut lines = Vec::new();
            for line in text.split_inclusive('\n') {
                lines.push(Line { id: at as f64, text: line.trim_end().to_owned() });
                at += line.len() as u64;
            }
            lines.reverse();
            lines
        });
        Snapshot { state: backend::state(), revision, lines }
    }

    /// Asks for the bypass to be on or off; `snapshot` tells how it goes.
    pub fn set_on(on: bool) {
        backend::set_on(on);
    }

    /// Writes the whole log to a text file to share, and gives its path.
    pub fn export_log(sys: System) -> Result<String, JsError> {
        // The only folder whose files the app may hand to the share sheet.
        let dir = sys.data_dir.ok_or_else(|| JsError::Type("there is no folder to export to".to_owned()))?;
        let path = export_to(&dir).map_err(|e| JsError::Type(format!("cannot write the file: {e}")))?;
        Ok(path.to_string_lossy().into_owned())
    }
}

/// One file, written over each time: exports do not pile up.
fn export_to(dir: &Path) -> io::Result<PathBuf> {
    let text = match tail_at(&backend::log_path(), MAX_BYTES * 2) {
        Ok((_, text)) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let path = dir.join("splithello-log.txt");
    fs::create_dir_all(dir)?;
    fs::write(&path, text)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_export_has_the_log_and_the_snapshot_its_newest_line_first() {
        write_log("first");
        write_log("second");
        let shot = Bypass::snapshot(String::new());
        let lines = shot.lines.unwrap();
        assert!(lines[0].text.ends_with(" second") && lines[1].text.ends_with(" first"));
        assert_ne!(lines[0].id, lines[1].id);
        assert_eq!(Bypass::snapshot(shot.revision).lines, None);

        let dir = std::env::temp_dir().join(format!("bypass-export-{}", std::process::id()));
        let text = fs::read_to_string(export_to(&dir).unwrap()).unwrap();
        assert_eq!(text, fs::read_to_string(backend::log_path()).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }
}
