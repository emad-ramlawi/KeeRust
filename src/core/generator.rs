//! Password and passphrase generators (same character groups and options as KeePassXC).

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

pub const WORDLIST: &str = include_str!("../../assets/wordlists/eff_large.wordlist");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub numbers: bool,
    /// Simple mode "Special characters" toggles all six special groups.
    pub special: bool,
    pub braces: bool,
    pub punctuation: bool,
    pub quotes: bool,
    pub dashes: bool,
    pub math: bool,
    pub logograms: bool,
    pub extended_ascii: bool,
    pub exclude_lookalike: bool,
    pub every_group: bool,
    pub additional: String,
    pub excluded: String,
    pub advanced: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions {
            length: 32,
            lower: true,
            upper: true,
            numbers: true,
            special: false,
            braces: false,
            punctuation: false,
            quotes: false,
            dashes: false,
            math: false,
            logograms: false,
            extended_ascii: false,
            exclude_lookalike: true,
            every_group: true,
            additional: String::new(),
            excluded: String::new(),
            advanced: false,
        }
    }
}

impl PasswordOptions {
    pub fn groups(&self) -> Vec<Vec<char>> {
        let la = self.exclude_lookalike;
        let mut groups: Vec<Vec<char>> = vec![];
        if self.lower {
            groups.push(('a'..='z').filter(|c| !(la && *c == 'l')).collect());
        }
        if self.upper {
            groups.push(('A'..='Z').filter(|c| !(la && "BGIO".contains(*c))).collect());
        }
        if self.numbers {
            groups.push(('0'..='9').filter(|c| !(la && "0168".contains(*c))).collect());
        }
        let adv = self.advanced;
        let sp = self.special && !adv;
        if sp || (adv && self.braces) {
            groups.push("()[]{}".chars().collect());
        }
        if sp || (adv && self.punctuation) {
            groups.push(".,:;".chars().collect());
        }
        if sp || (adv && self.quotes) {
            groups.push("\"'".chars().collect());
        }
        if sp || (adv && self.dashes) {
            groups.push(if la { "-/\\_".chars().collect() } else { "-/\\_|".chars().collect() });
        }
        if sp || (adv && self.math) {
            groups.push("!*+<=>?".chars().collect());
        }
        if sp || (adv && self.logograms) {
            groups.push("#$%&@^`~".chars().collect());
        }
        if self.extended_ascii {
            let mut g: Vec<char> = (161u32..=172).filter_map(char::from_u32).collect();
            g.extend((174u32..=255).filter(|i| !(la && *i == 249)).filter_map(char::from_u32));
            groups.push(g);
        }
        if adv && !self.additional.is_empty() {
            let mut g: Vec<char> = vec![];
            for c in self.additional.chars() {
                if !g.contains(&c) {
                    g.push(c);
                }
            }
            groups.push(g);
        }
        // Remove excluded characters
        if adv && !self.excluded.is_empty() {
            for g in &mut groups {
                g.retain(|c| !self.excluded.contains(*c));
            }
        }
        groups.retain(|g| !g.is_empty());
        groups
    }

    pub fn is_valid(&self) -> bool {
        let groups = self.groups();
        if groups.is_empty() || self.length == 0 {
            return false;
        }
        !(self.every_group && groups.len() > self.length)
    }

    pub fn generate(&self) -> String {
        let groups = self.groups();
        if groups.is_empty() || self.length == 0 {
            return String::new();
        }
        let mut rng = OsRng;
        let all: Vec<char> = groups.iter().flatten().copied().collect();
        let mut pw: Vec<char> = Vec::with_capacity(self.length);
        if self.every_group {
            for g in &groups {
                if pw.len() < self.length {
                    pw.push(g[rng.gen_range(0..g.len())]);
                }
            }
        }
        while pw.len() < self.length {
            pw.push(all[rng.gen_range(0..all.len())]);
        }
        pw.shuffle(&mut rng);
        pw.into_iter().collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WordCase {
    Lower,
    Upper,
    Title,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub case: WordCase,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions { word_count: 7, separator: " ".into(), case: WordCase::Lower }
    }
}

pub fn wordlist() -> Vec<&'static str> {
    WORDLIST
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            // EFF format: "11111\tword"
            Some(l.split_whitespace().last().unwrap_or(l))
        })
        .collect()
}

impl PassphraseOptions {
    pub fn generate(&self) -> String {
        let words = wordlist();
        let mut rng = OsRng;
        (0..self.word_count)
            .map(|_| {
                let w = words[rng.gen_range(0..words.len())];
                match self.case {
                    WordCase::Lower => w.to_lowercase(),
                    WordCase::Upper => w.to_uppercase(),
                    WordCase::Title => {
                        let mut c = w.chars();
                        match c.next() {
                            Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                            None => String::new(),
                        }
                    }
                }
            })
            .collect::<Vec<_>>()
            .join(&self.separator)
    }
    pub fn entropy(&self) -> f64 {
        self.word_count as f64 * (wordlist().len() as f64).log2()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_respects_options() {
        let o = PasswordOptions { length: 50, ..Default::default() };
        let p = o.generate();
        assert_eq!(p.chars().count(), 50);
        assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(!p.contains('l') && !p.contains('O') && !p.contains('0'));
    }
    #[test]
    fn wordlist_size() {
        assert_eq!(wordlist().len(), 7772);
    }
}
