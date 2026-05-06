mod logger;
mod hooks;

use std::path::Path;
use std::thread;
use std::time::Duration;

const ENABLE_FLAG: &str = "sd:/atmosphere/contents/01006A800016E000/call_sniffer.enable";

#[skyline::main(name = "ssbu-call-sniffer")]
pub fn main() {
    println!("[call-sniffer] init");
    logger::start();
    thread::spawn(install_when_enabled);
    println!("[call-sniffer] waiting for {}", ENABLE_FLAG);
}

fn install_when_enabled() {
    while !Path::new(ENABLE_FLAG).exists() {
        thread::sleep(Duration::from_millis(500));
    }
    println!("[call-sniffer] flag detected, installing hooks");
    hooks::install();
    println!("[call-sniffer] hooks installed");
}
