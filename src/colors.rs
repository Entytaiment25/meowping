use std::io::IsTerminal;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn init_colors() {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let enabled = !no_color && std::io::stdout().is_terminal();
    COLOR_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn colors_enabled() -> bool {
    COLOR_ENABLED.load(Ordering::Relaxed)
}

#[cfg(target_os = "windows")]
pub mod fix_ansicolor {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleMode,
    };

    pub fn enable_ansi_support() {
        unsafe {
            let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if stdout_handle.is_null() {
                eprintln!("Failed to get standard output handle.");
                return;
            }
            let mut mode = 0u32;
            if GetConsoleMode(stdout_handle, &raw mut mode) == 0 {
                eprintln!("Failed to get current console mode.");
                return;
            }
            if SetConsoleMode(stdout_handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 {
                eprintln!("Failed to enable virtual terminal processing.");
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Role {
    Success,
    Error,
    Warning,
    Caution,
    Highlight,
    Prefix,
}

const ROLE_COUNT: usize = 6;

impl Role {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "success" => Some(Self::Success),
            "error" => Some(Self::Error),
            "warning" => Some(Self::Warning),
            "caution" => Some(Self::Caution),
            "highlight" => Some(Self::Highlight),
            "prefix" => Some(Self::Prefix),
            _ => None,
        }
    }

    const fn default_code(self) -> &'static str {
        match self {
            Self::Success => "32",
            Self::Error => "31",
            Self::Warning => "38;5;208",
            Self::Caution => "33",
            Self::Highlight => "94",
            Self::Prefix => "35",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Rgb(u8, u8, u8);

impl Rgb {
    pub fn from_hex(value: &str) -> Option<Self> {
        let hex = value.strip_prefix('#')?;
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let channel = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
        Some(Self(channel(0)?, channel(2)?, channel(4)?))
    }
}

static OVERRIDES: OnceLock<[Option<Rgb>; ROLE_COUNT]> = OnceLock::new();

pub fn set_overrides(overrides: &[(Role, Rgb)]) {
    let mut table = [None; ROLE_COUNT];
    for &(role, rgb) in overrides {
        table[role as usize] = Some(rgb);
    }
    let _ = OVERRIDES.set(table);
}

pub trait Colorize {
    fn paint(&self, role: Role) -> String;
    fn success(&self) -> String {
        self.paint(Role::Success)
    }
    fn error(&self) -> String {
        self.paint(Role::Error)
    }
    fn warning(&self) -> String {
        self.paint(Role::Warning)
    }
    fn caution(&self) -> String {
        self.paint(Role::Caution)
    }
    fn highlight(&self) -> String {
        self.paint(Role::Highlight)
    }
    fn prefix(&self) -> String {
        self.paint(Role::Prefix)
    }
}

impl Colorize for str {
    fn paint(&self, role: Role) -> String {
        if !colors_enabled() {
            return self.to_string();
        }
        match OVERRIDES.get().and_then(|table| table[role as usize]) {
            Some(Rgb(r, g, b)) => format!("\x1b[38;2;{r};{g};{b}m{self}\x1b[0m"),
            None => format!("\x1b[{}m{self}\x1b[0m", role.default_code()),
        }
    }
}
