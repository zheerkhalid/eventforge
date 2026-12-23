//! Settings: one small JSON file in `%LOCALAPPDATA%\EventForge`, written
//! atomically. EventForge stores nothing else about your PC.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    #[default]
    Dark,
    Light,
    System,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemeChoice,
    /// How many days of history to read: 7, 30 or 90.
    pub days: u32,
    /// Mask user names, the computer name and personal folders in reports.
    pub mask_reports: bool,
    /// Include "minor" (green) items in lists and the timeline.
    pub show_minor: bool,
    /// Watch for new serious problems in the background and notify.
    pub notify: bool,
    /// The newest event time the background watcher has already told about.
    pub notified_until: i64,
    /// Problems the user chose to ignore, by group key.
    pub ignored: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: ThemeChoice::Dark,
            days: 30,
            mask_reports: true,
            show_minor: false,
            notify: false,
            notified_until: 0,
            ignored: Vec::new(),
        }
    }
}

impl Settings {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("settings.json")
    }

    /// Loads the settings; a missing or damaged file gives the defaults.
    pub fn load(dir: &Path) -> Settings {
        let mut s: Settings = std::fs::read(Self::path(dir))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        s.repair();
        s
    }

    /// Writes the settings (temporary file, then rename).
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let tmp = dir.join("settings.json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, Self::path(dir))
    }

    pub fn repair(&mut self) {
        self.days = match self.days {
            0..=7 => 7,
            8..=30 => 30,
            _ => 90,
        };
    }
}

/// `%LOCALAPPDATA%\EventForge`, or the folder named by `EVENTFORGE_DATA`.
pub fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("EVENTFORGE_DATA") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("EventForge")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_repair() {
        let dir = std::env::temp_dir().join(format!("eventforge-settings-{}", std::process::id()));
        let s = Settings {
            days: 12,
            notify: true,
            ..Default::default()
        };
        s.save(&dir).unwrap();
        let back = Settings::load(&dir);
        assert_eq!(back.days, 30);
        assert!(back.notify);
        assert!(back.mask_reports);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(Settings::load(&dir), Settings::default());
    }
}
