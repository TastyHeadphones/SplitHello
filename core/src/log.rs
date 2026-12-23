//! The log the app shows and exports: one line per event, size-capped.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_BYTES: u64 = 512 * 1024;

pub struct Log {
    path: PathBuf,
    file: Mutex<Option<File>>,
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// The end of the file, from the start of a line, at most `max` bytes, and
/// where in the file it starts.
pub fn tail_at(path: &Path, max: u64) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max);
    file.seek(SeekFrom::Start(start))?;
    let mut data = Vec::new();
    file.take(max).read_to_end(&mut data)?;
    let text = String::from_utf8_lossy(&data);
    Ok(match (start, text.split_once('\n')) {
        (0, _) | (_, None) => (start, text.into_owned()),
        (_, Some((cut, whole))) => (start + cut.len() as u64 + 1, whole.to_owned()),
    })
}

pub fn tail(path: &Path, max: u64) -> io::Result<String> {
    tail_at(path, max).map(|(_, text)| text)
}

/// Local time, `2026-12-23 11:02:40`.
pub fn now() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    #[allow(deprecated)] // its width is the platform's
    let clock = seconds as libc::time_t;
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    unsafe {
        libc::localtime_r(&clock, &mut t)
    };
    #[cfg(windows)]
    unsafe {
        libc::localtime_s(&mut t, &clock)
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    )
}

impl Log {
    /// A log in `path`. One that cannot be opened drops its lines: logging
    /// never stops the proxy.
    pub fn new(path: &Path) -> Self {
        Self { path: path.to_owned(), file: Mutex::new(open(path).ok()) }
    }

    pub fn line(&self, text: &str) {
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let Some(file) = guard.as_mut() else { return };
        // Host names come from other apps: they may not add lines.
        let clean: String = text.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
        let _ = file.write_all(format!("{} {clean}\n", now()).as_bytes());
        if file.metadata().is_ok_and(|m| m.len() > MAX_BYTES) {
            let _ = self.shrink();
            *guard = open(&self.path).ok();
        }
    }

    fn shrink(&self) -> io::Result<()> {
        let kept = tail(&self.path, MAX_BYTES / 2)?;
        let next = self.path.with_extension("tmp");
        fs::write(&next, kept)?;
        fs::rename(&next, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("bypass-{name}-{}.log", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn stays_capped_and_keeps_the_newest_whole_lines() {
        let path = temp("cap");
        let log = Log::new(&path);
        for i in 0..9000 {
            log.line(&format!("line {i} {}", "x".repeat(80)));
        }
        assert!(fs::metadata(&path).unwrap().len() <= MAX_BYTES);
        let text = tail(&path, 1000).unwrap();
        assert!(text.contains("line 8999 "));
        assert!(text.lines().all(|l| l.starts_with("20")), "{text}");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_host_cannot_forge_lines() {
        let path = temp("forge");
        Log::new(&path).line("evil\nhost");
        assert_eq!(tail(&path, 1000).unwrap().lines().count(), 1);
        fs::remove_file(path).unwrap();
    }
}
