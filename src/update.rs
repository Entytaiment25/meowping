use crate::colors::Colorize;
use crate::output::print_with_prefix;
use crate::{asn_cache, https, tcp};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Entytaiment25/meowping/releases/latest";
const RELEASES_PAGE: &str = "https://github.com/Entytaiment25/meowping/releases/latest";

pub fn check() {
    let cached = read_cache();
    let current = env!("CARGO_PKG_VERSION");
    if let Some((_, latest)) = &cached
        && is_newer(latest, current)
    {
        let message = format!(
            "Update available: {} -> {} ({RELEASES_PAGE})",
            current.warning(),
            latest.success()
        );
        print_with_prefix(false, &message);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if cached.is_some_and(|(checked, _)| now.saturating_sub(checked) < CHECK_INTERVAL_SECS) {
        return;
    }
    thread::spawn(move || {
        let Ok(body) = https::get(LATEST_RELEASE_API, 3000) else {
            return;
        };
        let Some(tag) = tcp::json_string(&body, "tag_name") else {
            return;
        };
        let version = tag.trim_start_matches('v');
        if version_parts(version).is_some()
            && let Some(path) = cache_path()
        {
            if let Some(dir) = path.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let _ = fs::write(path, format!("{now}\t{version}\n"));
        }
    });
}

fn cache_path() -> Option<PathBuf> {
    asn_cache::cache_dir().map(|dir| dir.join("meowping").join("update.cache"))
}

fn read_cache() -> Option<(u64, String)> {
    let content = fs::read_to_string(cache_path()?).ok()?;
    let (checked, version) = content.trim().split_once('\t')?;
    version_parts(version)?;
    Some((checked.parse().ok()?, version.to_string()))
}

fn version_parts(version: &str) -> Option<Vec<u64>> {
    version.split('.').map(|part| part.parse().ok()).collect()
}

fn is_newer(latest: &str, current: &str) -> bool {
    match (version_parts(latest), version_parts(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("2.0.26", "2.0.25"));
        assert!(is_newer("2.0.100", "2.0.25"));
        assert!(is_newer("3.0.0", "2.9.9"));
        assert!(!is_newer("2.0.25", "2.0.25"));
        assert!(!is_newer("2.0.24", "2.0.25"));
        assert!(!is_newer("2.0.26-beta", "2.0.25"));
        assert!(!is_newer("\x1b[31m9.9.9", "2.0.25"));
    }
}
