mod logger;
mod hooks;

use std::path::Path;
use std::thread;
use std::time::Duration;

const TRIGGER_FILE: &str = "sd:/atmosphere/contents/01006A800016E000/call_sniffer.enable";

#[skyline::main(name = "ssbu-call-sniffer")]
pub fn main() {
    println!("[call-sniffer] init");
    logger::start();
    thread::spawn(install_when_enabled);
    println!("[call-sniffer] waiting for {}", TRIGGER_FILE);
}

fn install_when_enabled() {
    while !Path::new(TRIGGER_FILE).exists() {
        thread::sleep(Duration::from_millis(500));
    }
    println!("[call-sniffer] trigger detected, installing hooks");
    hooks::install();
    println!("[call-sniffer] hooks installed");
}
