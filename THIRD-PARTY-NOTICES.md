# Third-party notices

The program code in this repository is original Rust code, licensed under
**GPL-3.0-or-later** (see [`LICENSE`](LICENSE)). It re-implements the behaviour and interface of
[KeePassXC](https://keepassxc.org), which is licensed under GPL-2.0 or GPL-3.0.

The artwork and data files below were copied from the KeePassXC source tree, unchanged unless
marked as modified. They keep their original licenses; the full texts are in
[`LICENSES/`](LICENSES), and KeePassXC's own per-file copyright listing is included as
[`LICENSES/KEEPASSXC-COPYING.txt`](LICENSES/KEEPASSXC-COPYING.txt).

| Files in this repository | Origin | Copyright | License |
|---|---|---|---|
| `assets/icons/apps/keerust*.svg`, `assets/icons/apps/application-x-keerust.svg` (upstream `keepassxc*.svg`) | KeePassXC application icons, **modified**: renamed, and the green recoloured to rust orange (`#e2742f` / `#8e3b12`) | 2016 Lorenzo Stella | LGPL-2 ([text](LICENSES/LGPL-2.0-or-later.txt)) |
| `assets/icons/actions/*.svg` (except the three below) | [Material Design Icons](https://pictogrammers.com/library/mdi/), some modified by the KeePassXC Team | 2023 Pictogrammers | Apache-2.0 ([text](LICENSES/Apache-2.0.txt)) |
| `assets/icons/actions/badge-expired.svg` (upstream `badges/2_Expired.svg`) | KeePassXC | 2022 KeePassXC Team | MIT ([text](LICENSES/MIT.txt)) |
| `assets/icons/actions/preferences-desktop-icons.svg`, `assets/icons/actions/preferences-other.svg` | KeePassXC | KeePassXC Team | GPL-2.0 or GPL-3.0 (KeePassXC's general license) |
| `assets/icons/database/C*.svg` (51 icons) | [icons8 flat-color-icons](https://github.com/icons8/flat-color-icons) | — | MIT ([text](LICENSES/MIT.txt)) |
| `assets/icons/database/C07, C17, C18, C26, C27, C35, C38, C44, C51, C52, C54, C66` | [paomedia small-n-flat](https://github.com/paomedia/small-n-flat) | — | CC0-1.0 ([text](LICENSES/CC0-1.0.txt)) |
| `assets/icons/database/C37, C45, C46, C53, C61` | KeePassXC | 2022 KeePassXC Team | MIT ([text](LICENSES/MIT.txt)) |
| `assets/icons/database/C64_Apple.svg` | [Simple Icons](https://github.com/simple-icons/simple-icons) | — | GPL-2.0-or-later ([text](LICENSES/GPL-2.0-or-later.txt)) |
| `assets/wordlists/eff_large.wordlist` | [EFF Dice-Generated Passphrases](https://www.eff.org/dice), Electronic Frontier Foundation | EFF | CC-BY-3.0-US ([text](LICENSES/CC-BY-3.0-US.txt)) |

Brand logos among the database icons (for example Apple or BlackBerry) are trademarks of their
owners and are included only as entry icons, exactly as in KeePassXC.

## Rust crates

The program links against the Rust crates listed in [`Cargo.lock`](Cargo.lock) (egui/eframe,
the RustCrypto crates, quick-xml, and others). Each crate is distributed under its own license,
mostly MIT and/or Apache-2.0. `cargo tree` lists them, and each crate's license file is in its
source package.

## Trademarks

"KeePassXC" and the KeePassXC logo belong to the KeePassXC Team. KeeRust is **not affiliated
with, endorsed by, or supported by** the KeePassXC Team. Please don't report problems with this
program to the KeePassXC project.
