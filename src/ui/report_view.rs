//! Report: a summary for whoever helps with the PC, previewed, copied or
//! saved as HTML or text.

use super::app::{page_header, App, Data};
use super::theme::{pal, semibold, Icon};
use super::widgets;
use crate::report::{self, ReportOptions};
use eframe::egui::{self, vec2, Frame, Margin, RichText, Ui};

pub struct ReportState {
    pub days: i32,
    pub mask: bool,
    pub minor: bool,
    pub technical: bool,
    preview: Option<(i32, bool, bool, bool, String)>,
    /// Let the user change the text before copying or saving it.
    pub editing: bool,
    /// The edited text (starts as the preview).
    edited: Option<String>,
}

impl ReportState {
    pub fn new(mask: bool) -> ReportState {
        ReportState {
            days: 30,
            mask,
            minor: false,
            technical: true,
            preview: None,
            editing: false,
            edited: None,
        }
    }

    pub fn invalidate(&mut self) {
        self.preview = None;
        self.edited = None;
    }

    /// The text that will be copied or saved.
    fn final_text(&self) -> String {
        match (&self.edited, self.editing) {
            (Some(t), true) => t.clone(),
            _ => self
                .preview
                .as_ref()
                .map(|x| x.4.clone())
                .unwrap_or_default(),
        }
    }

    fn options(&self, read_days: i32) -> ReportOptions {
        ReportOptions {
            days: self.days.min(read_days).max(1),
            mask: self.mask,
            include_minor: self.minor,
            technical: self.technical,
        }
    }
}

/// A switch with a title and an explanation under it.
fn option_row(ui: &mut Ui, on: &mut bool, title: &str, hint: &str) {
    let p = pal(ui);
    ui.horizontal_top(|ui| {
        if widgets::toggle(ui, *on, true).clicked() {
            *on = !*on;
        }
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).size(14.0));
            if !hint.is_empty() {
                ui.add(egui::Label::new(RichText::new(hint).size(12.0).color(p.muted)).wrap());
            }
        });
    });
    ui.add_space(6.0);
}

impl App {
    pub(super) fn report_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let read_days = self.settings.days as i32;
        page_header(
            ui,
            "Report for support",
            "A summary to give to whoever helps you with your PC. It is made on this PC and never sent anywhere.",
            |_| {},
        );
        let opts = self.report.options(read_days);
        let key = (opts.days, opts.mask, opts.include_minor, opts.technical);
        let fresh =
            matches!(&self.report.preview, Some((d, m, n, t, _)) if (*d, *m, *n, *t) == key);
        if !fresh {
            let text = report::text(&data.a, &self.tz, &opts);
            self.report.preview = Some((key.0, key.1, key.2, key.3, text));
            self.report.edited = None;
        }
        if self.report.editing && self.report.edited.is_none() {
            self.report.edited = self.report.preview.as_ref().map(|x| x.4.clone());
        }
        let mut copy = false;
        let mut save_html = false;
        let mut save_text = false;
        let height = ui.available_height();
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            let left_w = 340.0;
            ui.allocate_ui_with_layout(vec2(left_w, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(left_w);
                widgets::card(ui, |ui| {
                    let st = &mut self.report;
                    widgets::section(ui, "Period");
                    let current = match st.days {
                        7 => 0,
                        30 => 1,
                        _ => 2,
                    };
                    if let Some(i) = widgets::segmented(ui, &["7 days", "30 days", "90 days"], current) {
                        st.days = [7, 30, 90][i];
                    }
                    if st.days > read_days {
                        ui.label(
                            RichText::new(format!(
                                "Only the last {read_days} days were read. Read more in Settings."
                            ))
                            .size(12.0)
                            .color(p.warn),
                        );
                    }
                    ui.add_space(8.0);
                    widgets::section(ui, "What to include");
                    ui.add_space(2.0);
                    option_row(
                        ui,
                        &mut st.mask,
                        "Hide private details",
                        "Replaces your user name, the computer name, account IDs, e-mail addresses and personal folders with placeholders.",
                    );
                    option_row(
                        ui,
                        &mut st.minor,
                        "Include minor items",
                        "Things Windows noted that need nothing from you.",
                    );
                    option_row(
                        ui,
                        &mut st.technical,
                        "Include technical details",
                        "Codes and Windows' own values and the crash dump analysis, useful for a technician.",
                    );
                    option_row(
                        ui,
                        &mut st.editing,
                        "Edit before sending",
                        "Change or remove anything in the text yourself. Changing the options above starts again from the generated text.",
                    );
                });
                widgets::card(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    if widgets::primary_button(ui, &Icon::COPY.with("Copy for support"), true)
                        .on_hover_text("Copies the report as text, ready to paste into an e-mail or a chat")
                        .clicked()
                    {
                        copy = true;
                    }
                    ui.horizontal(|ui| {
                        if widgets::ghost_button(ui, &Icon::SAVE.with("Save as HTML…")).clicked() {
                            save_html = true;
                        }
                        if widgets::ghost_button(ui, &Icon::DOCUMENT.with("Save as text…")).clicked() {
                            save_text = true;
                        }
                    });
                    ui.label(
                        RichText::new(Icon::LOCK.with("Nothing is uploaded: you decide where the report goes."))
                            .size(12.0)
                            .color(p.good),
                    );
                });
            });
            let right_w = ui.available_width();
            ui.allocate_ui_with_layout(vec2(right_w, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                widgets::card(ui, |ui| {
                    let editing = self.report.editing;
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(if editing { "Your text" } else { "Preview" }).font(semibold(15.0)));
                        ui.label(
                            RichText::new(if editing {
                                "type to change it; this is what will be copied or saved"
                            } else {
                                "exactly what will be copied or saved as text"
                            })
                            .size(12.5)
                            .color(p.faint),
                        );
                    });
                    let st = &mut self.report;
                    let preview = st.preview.as_ref().map(|x| x.4.as_str()).unwrap_or("");
                    Frame::new()
                        .fill(p.bg)
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::both()
                                .id_salt("report-preview")
                                .auto_shrink([false, false])
                                .max_height((height - 96.0).max(160.0))
                                .show(ui, |ui| {
                                    match (editing, st.edited.as_mut()) {
                                        (true, Some(text)) => {
                                            ui.add(
                                                egui::TextEdit::multiline(text)
                                                    .font(egui::FontId::monospace(12.0))
                                                    .desired_width(f32::INFINITY)
                                                    .frame(false)
                                                    .code_editor(),
                                            );
                                        }
                                        _ => {
                                            let mut view = preview;
                                            ui.add(
                                                egui::TextEdit::multiline(&mut view)
                                                    .font(egui::FontId::monospace(12.0))
                                                    .desired_width(f32::INFINITY)
                                                    .frame(false)
                                                    .code_editor(),
                                            );
                                        }
                                    }
                                });
                        });
                });
            });
        });

        let opts = self.report.options(read_days);
        if copy {
            let text = self.report.final_text();
            ui.ctx().copy_text(text);
            self.toast(
                "The report was copied. Paste it into an e-mail or a chat.",
                false,
            );
        }
        if save_html || save_text {
            let (name, filter, ext) = if save_html {
                ("EventForge report.html", "Web page", "html")
            } else {
                ("EventForge report.txt", "Text", "txt")
            };
            let picked = rfd::FileDialog::new()
                .set_title("Save the report")
                .set_file_name(name)
                .add_filter(filter, &[ext])
                .save_file();
            if let Some(path) = picked {
                let edited = self.report.editing && self.report.edited.is_some();
                let body = match (save_html, edited) {
                    (true, false) => report::html(&data.a, &self.tz, &opts),
                    (true, true) => report::html_of_text(&self.report.final_text()),
                    (false, true) => self.report.final_text(),
                    (false, false) => report::text(&data.a, &self.tz, &opts),
                };
                match std::fs::write(&path, body) {
                    Ok(()) => self.toast(format!("Saved to {}", path.display()), false),
                    Err(e) => self.toast(format!("Could not save the report: {e}"), true),
                }
            }
        }
    }
}
