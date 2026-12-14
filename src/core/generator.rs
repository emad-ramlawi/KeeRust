//! Password and passphrase generators (same character groups and options as KeePassXC).

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// The EFF large wordlist used for passphrases: 7,772 words, one per line.
pub const WORDLIST: &str = include_str!("../../assets/wordlists/eff_large.wordlist");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
/// Password generator options (the *Password* tab of KeePassXC's generator).
pub struct PasswordOptions {
    /// Number of characters.
    pub length: usize,
    /// Include lower-case letters `a-z`.
    pub lower: bool,
    /// Include upper-case letters `A-Z`.
    pub upper: bool,
    /// Include digits `0-9`.
    pub numbers: bool,
    /// Simple mode "Special characters" toggles all six special groups.
    pub special: bool,
    /// Include braces `()[]{}` (advanced mode).
    pub braces: bool,
    /// Include punctuation `.,:;` (advanced mode).
    pub punctuation: bool,
    /// Include quotes `"'` (advanced mode).
    pub quotes: bool,
    /// Include dashes and slashes `-/\_|` (advanced mode).
    pub dashes: bool,
    /// Include math symbols `!*+<=>?` (advanced mode).
    pub math: bool,
    /// Include logograms `#$%&@^`~` (advanced mode).
    pub logograms: bool,
    /// Include extended ASCII characters (code points 174-255).
    pub extended_ascii: bool,
    /// Leave out characters that are easy to confuse (`l`, `B G I O`, `0 1 6 8`, `|`, ...).
    pub exclude_lookalike: bool,
    /// Use at least one character from every selected group.
    pub every_group: bool,
    /// Extra characters to include (advanced mode); they form their own group.
    pub additional: String,
    /// Characters never to use.
    pub excluded: String,
    /// Advanced mode: the special groups are chosen one by one instead of with `special`.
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
    /// The selected character groups after applying exclusions (empty groups are dropped).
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

    /// True if the options can produce a password (some characters selected, length > 0).
    pub fn is_valid(&self) -> bool {
        let groups = self.groups();
        if groups.is_empty() || self.length == 0 {
            return false;
        }
        !(self.every_group && groups.len() > self.length)
    }

    /// Generate a password using the OS CSPRNG. Returns an empty string if the options are invalid.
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
/// Letter case of passphrase words.
pub enum WordCase {
    /// all lower case
    Lower,
    /// ALL UPPER CASE
    Upper,
    /// Title Case
    Title,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
/// Passphrase generator options (the *Passphrase* tab).
pub struct PassphraseOptions {
    /// Number of words.
    pub word_count: usize,
    /// Text between words.
    pub separator: String,
    /// Letter case of the words.
    pub case: WordCase,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions { word_count: 7, separator: " ".into(), case: WordCase::Lower }
    }
}

/// The words of the EFF wordlist.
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
    /// Generate a passphrase using the OS CSPRNG.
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
    /// Entropy in bits: `word_count × log2(wordlist size)` (about 12.9 bits per word).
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
