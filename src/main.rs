//! keepassxc-rs: KeePassXC-compatible password manager (pure Rust, offline).

#![forbid(unsafe_code)]

mod gui;

use std::path::PathBuf;

fn usage() {
    println!(
        "KeePassXC (Rust edition) {}\n\n\
Usage: keepassxc-rs [options] [database files...]\n\n\
Options:\n\
  --install          Install for the current user (~/.local): binaries, menu entry, icons, .kdbx file type\n\
  --install --system Install system-wide into /usr/local (run as root)\n\
  --uninstall        Remove the installed files (add --system for a system-wide install)\n\
  -v, --version      Show version\n\
  -h, --help         Show this help\n\n\
This application never accesses the network.",
        kpxc::VERSION
    );
}

fn main() {
    kpxc::hardening::harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let system = args.iter().any(|a| a == "--system");
    let mut files = vec![];
    for a in &args {
        match a.as_str() {
            "-h" | "--help" => return usage(),
            "-v" | "--version" => {
                println!("keepassxc-rs {}", kpxc::VERSION);
                return;
            }
            "--install" => {
                if let Err(e) = kpxc::install::install(system) {
                    eprintln!("Installation failed: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--uninstall" => {
                if let Err(e) = kpxc::install::uninstall(system) {
                    eprintln!("Uninstall failed: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--system" => {}
            s if s.starts_with('-') => {
                eprintln!("Unknown option: {s}\n");
                usage();
                std::process::exit(2);
            }
            s => files.push(PathBuf::from(s)),
        }
    }
    if let Err(e) = gui::run(files) {
        eprintln!("Failed to start the user interface: {e}");
        std::process::exit(1);
    }
}
