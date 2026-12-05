//! The egui user interface.
mod app;
mod apps;
pub mod bidi;
mod charts;
mod crashes;
mod home;
mod issue;
mod problems;
mod report_view;
mod settings_view;
mod startup;
mod theme;
mod timeline;
mod widgets;

pub use app::{run, Options};
