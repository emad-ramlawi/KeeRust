//! Password Generator widget (Password / Passphrase tabs), like KeePassXC's PasswordGeneratorWidget.

use egui::{Align, Layout, RichText, Ui};
use zeroize::Zeroizing;

use super::icons::Icons;
use super::widgets::{icon_button, quality_color, secret_edit};
use keerust::config::Config;
use keerust::core::generator::{PassphraseOptions, PasswordOptions, WordCase};
use keerust::core::health::{self, Quality};

pub struct GeneratorState {
    pub passphrase: bool,
    pub pw: PasswordOptions,
    pub pp: PassphraseOptions,
    pub value: Zeroizing<String>,
    pub show: bool,
    entropy: f64,
}

#[derive(PartialEq, Eq)]
pub enum GenResult {
    None,
    Apply(Zeroizing<String>),
    Close,
    Copy(Zeroizing<String>),
}

impl GeneratorState {
    pub fn from_config(cfg: &Config) -> GeneratorState {
        let mut s = GeneratorState {
            passphrase: cfg.generator_mode_passphrase,
            pw: cfg.password.clone(),
            pp: cfg.passphrase.clone(),
            value: Zeroizing::default(),
            show: true,
            entropy: 0.0,
        };
        s.regenerate();
        s
    }

    pub fn store(&self, cfg: &mut Config) {
        cfg.generator_mode_passphrase = self.passphrase;
        cfg.password = self.pw.clone();
        cfg.passphrase = self.pp.clone();
    }

    pub fn regenerate(&mut self) {
        self.value = Zeroizing::new(if self.passphrase { self.pp.generate() } else { self.pw.generate() });
        self.update_entropy();
    }

    fn update_entropy(&mut self) {
        self.entropy = if self.passphrase { self.pp.entropy() } else { health::entropy(&self.value) };
    }

    /// Draw the generator. `apply_label`: Some("Apply Password") when used from an editor.
    pub fn ui(&mut self, ui: &mut Ui, icons: &mut Icons, apply_label: Option<&str>) -> GenResult {
        let mut result = GenResult::None;
        let mut changed = false;
        // Generated value + buttons
        ui.horizontal(|ui| {
            let w = ui.available_width() - 76.0;
            let te = egui::TextEdit::singleline(&mut *self.value).password(!self.show).font(egui::FontId::monospace(15.0)).desired_width(w);
            let r = secret_edit(ui, te);
            if r.changed() {
                self.update_entropy();
            }
            if icon_button(
                ui,
                icons,
                if self.show { "password-show-off" } else { "password-show-on" },
                18.0,
                "Toggle password visibility",
                true,
            )
            .clicked()
            {
                self.show = !self.show;
            }
            if icon_button(ui, icons, "refresh", 18.0, "Regenerate password (Ctrl+R)", true).clicked() {
                changed = true;
            }
            if icon_button(ui, icons, "password-copy", 18.0, "Copy password (Ctrl+C)", !self.value.is_empty()).clicked() {
                result = GenResult::Copy(self.value.clone());
            }
        });
        // Strength
        let q = Quality::from_score(self.entropy);
        let dark = ui.visuals().dark_mode;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 6.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 3.0, ui.visuals().widgets.noninteractive.bg_stroke.color);
        let mut fill = rect;
        fill.set_width(rect.width() * (self.entropy / 200.0).clamp(0.02, 1.0) as f32);
        ui.painter().rect_filled(fill, 3.0, quality_color(q, dark));
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Password Quality: {}", q.label())).color(quality_color(q, dark)));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(format!("Entropy: {:.2} bit", self.entropy));
            });
        });
        ui.add_space(4.0);
        // Tabs
        ui.horizontal(|ui| {
            if ui.selectable_label(!self.passphrase, "  Password  ").clicked() && self.passphrase {
                self.passphrase = false;
                changed = true;
            }
            if ui.selectable_label(self.passphrase, "  Passphrase  ").clicked() && !self.passphrase {
                self.passphrase = true;
                changed = true;
            }
        });
        ui.separator();
        if !self.passphrase {
            changed |= self.password_options(ui);
        } else {
            changed |= self.passphrase_options(ui);
        }
        if changed {
            self.regenerate();
        }
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::R)) {
            self.regenerate();
        }
        ui.add_space(6.0);
        ui.separator();
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if let Some(label) = apply_label {
                if ui.add_enabled(!self.value.is_empty(), egui::Button::new(label)).clicked() {
                    result = GenResult::Apply(self.value.clone());
                }
            }
            if ui.button("Close").clicked() {
                result = GenResult::Close;
            }
            if apply_label.is_none() && ui.add_enabled(!self.value.is_empty(), egui::Button::new("Copy")).clicked() {
                result = GenResult::Copy(self.value.clone());
            }
        });
        result
    }

    fn password_options(&mut self, ui: &mut Ui) -> bool {
        let o = &mut self.pw;
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.label("Length:");
            let mut len = o.length as u32;
            if ui.add(egui::Slider::new(&mut len, 1..=128).show_value(false)).changed() {
                changed = true;
            }
            if ui.add(egui::DragValue::new(&mut len).range(1..=999)).changed() {
                changed = true;
            }
            o.length = len as usize;
        });
        ui.add_space(4.0);
        ui.label("Character Types");
        ui.horizontal_wrapped(|ui| {
            let mut toggle = |ui: &mut Ui, v: &mut bool, label: &str, tip: &str| {
                if ui
                    .add(egui::Button::new(RichText::new(label).monospace()).selected(*v).min_size(egui::vec2(52.0, 26.0)))
                    .on_hover_text(tip)
                    .clicked()
                {
                    *v = !*v;
                    changed = true;
                }
            };
            toggle(ui, &mut o.upper, "A-Z", "Upper-case letters");
            toggle(ui, &mut o.lower, "a-z", "Lower-case letters");
            toggle(ui, &mut o.numbers, "0-9", "Numbers");
            if o.advanced {
                toggle(ui, &mut o.braces, "{[(", "Braces");
                toggle(ui, &mut o.punctuation, ".,:;", "Punctuation");
                toggle(ui, &mut o.quotes, "\" '", "Quotes");
                toggle(ui, &mut o.dashes, "\\_|-/", "Dashes and Slashes");
                toggle(ui, &mut o.math, "<*+!?=", "Math Symbols");
                toggle(ui, &mut o.logograms, "#$%&&@^`~", "Logograms");
            } else {
                toggle(ui, &mut o.special, "/*+&…", "Special Characters");
            }
            toggle(ui, &mut o.extended_ascii, "ExtendedASCII", "Extended ASCII");
        });
        ui.add_space(4.0);
        if o.advanced {
            egui::Grid::new("gen-adv").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("Also choose from:");
                changed |= ui.add(egui::TextEdit::singleline(&mut o.additional).desired_width(f32::INFINITY)).changed();
                ui.end_row();
                ui.label("Do not include:");
                changed |= ui.add(egui::TextEdit::singleline(&mut o.excluded).desired_width(f32::INFINITY)).changed();
                ui.end_row();
            });
        }
        ui.horizontal(|ui| {
            changed |= ui.checkbox(&mut o.exclude_lookalike, "Exclude look-alike characters").changed();
            changed |= ui.checkbox(&mut o.every_group, "Pick characters from every group").changed();
        });
        ui.horizontal(|ui| {
            if ui.selectable_label(o.advanced, "Advanced").clicked() {
                o.advanced = !o.advanced;
                if o.advanced && o.special {
                    o.braces = true;
                    o.punctuation = true;
                    o.quotes = true;
                    o.dashes = true;
                    o.math = true;
                    o.logograms = true;
                }
                changed = true;
            }
        });
        if !o.is_valid() {
            ui.colored_label(
                ui.visuals().error_fg_color,
                "Invalid generator settings: select at least one character group, and a length ≥ the number of groups.",
            );
        }
        changed
    }

    fn passphrase_options(&mut self, ui: &mut Ui) -> bool {
        let o = &mut self.pp;
        let mut changed = false;
        egui::Grid::new("gen-pp").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
            ui.label("Word Count:");
            ui.horizontal(|ui| {
                let mut wc = o.word_count as u32;
                changed |= ui.add(egui::Slider::new(&mut wc, 1..=40).show_value(false)).changed();
                changed |= ui.add(egui::DragValue::new(&mut wc).range(1..=100)).changed();
                o.word_count = wc as usize;
            });
            ui.end_row();
            ui.label("Word Separator:");
            changed |= ui.add(egui::TextEdit::singleline(&mut o.separator).desired_width(80.0)).changed();
            ui.end_row();
            ui.label("Word Case:");
            let label = match o.case {
                WordCase::Lower => "lower case",
                WordCase::Upper => "UPPER CASE",
                WordCase::Title => "Title Case",
            };
            egui::ComboBox::from_id_salt("gen-case").selected_text(label).show_ui(ui, |ui| {
                changed |= ui.selectable_value(&mut o.case, WordCase::Lower, "lower case").changed();
                changed |= ui.selectable_value(&mut o.case, WordCase::Upper, "UPPER CASE").changed();
                changed |= ui.selectable_value(&mut o.case, WordCase::Title, "Title Case").changed();
            });
            ui.end_row();
            ui.label("Wordlist:");
            ui.label("eff_large.wordlist (7772 words, built-in)");
            ui.end_row();
        });
        changed
    }
}
