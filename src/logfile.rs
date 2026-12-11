use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

static LOG: OnceLock<Mutex<File>> = OnceLock::new();
static TIMESTAMPS: AtomicBool = AtomicBool::new(false);

pub fn open(path: &Path) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed to open log file '{}': {e}", path.display()))?;
    let has_content = file.metadata().is_ok_and(|m| m.len() > 0);
    let started = local_now().map_or_else(String::new, |t| format!(" {t}"));
    let command = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let gap = if has_content { "\n" } else { "" };
    let _ = writeln!(file, "{gap}===== meowping{started} | {command} =====");
    let _ = LOG.set(Mutex::new(file));
    Ok(())
}

pub fn enable_timestamps() {
    TIMESTAMPS.store(true, Ordering::Relaxed);
}

pub fn emit(line: &str) {
    std::println!("{line}");
    if let Some(file) = LOG.get()
        && let Ok(mut file) = file.lock()
    {
        let _ = writeln!(file, "{}", strip_ansi(line));
    }
}

pub fn timestamp() -> Option<String> {
    TIMESTAMPS
        .load(Ordering::Relaxed)
        .then(local_now)
        .flatten()
        .map(|t| t.to_string())
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for c in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

struct LocalTime {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millis: u32,
}

impl std::fmt::Display for LocalTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }
}

#[cfg(unix)]
fn local_now() -> Option<LocalTime> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let secs = libc::time_t::try_from(now.as_secs()).ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw const secs, &raw mut tm) }.is_null() {
        return None;
    }
    Some(LocalTime {
        year: u32::try_from(tm.tm_year + 1900).ok()?,
        month: u32::try_from(tm.tm_mon + 1).ok()?,
        day: u32::try_from(tm.tm_mday).ok()?,
        hour: u32::try_from(tm.tm_hour).ok()?,
        minute: u32::try_from(tm.tm_min).ok()?,
        second: u32::try_from(tm.tm_sec).ok()?,
        millis: now.subsec_millis(),
    })
}

#[cfg(windows)]
fn local_now() -> Option<LocalTime> {
    let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&raw mut st) };
    if st.wYear == 0 {
        return None;
    }
    Some(LocalTime {
        year: u32::from(st.wYear),
        month: u32::from(st.wMonth),
        day: u32::from(st.wDay),
        hour: u32::from(st.wHour),
        minute: u32::from(st.wMinute),
        second: u32::from(st.wSecond),
        millis: u32::from(st.wMilliseconds),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_colors_and_hyperlinks() {
        assert_eq!(
            strip_ansi("\x1b[38;2;80;250;123m1.1.1.1\x1b[0m: 2.00ms"),
            "1.1.1.1: 2.00ms"
        );
        assert_eq!(
            strip_ansi("\x1b]8;;https://example.com\x1b\\meowping\x1b]8;;\x1b\\!"),
            "meowping!"
        );
        assert_eq!(strip_ansi("\x1b]8;;x\x07a\x1b]8;;\x07"), "a");
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn formats_timestamp_with_padding() {
        let t = LocalTime {
            year: 2026,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
            millis: 7,
        };
        assert_eq!(t.to_string(), "2026-01-02 03:04:05.007");
    }

    #[test]
    fn local_time_is_available() {
        let t = local_now().expect("local time");
        assert!(t.year >= 2024 && (1..=12).contains(&t.month));
    }
}
