// lock-free ring + background drain thread to keep hook overhead off the frame thread

use rtrb::{Consumer, Producer, RingBuffer};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime};

const RING_CAP: usize = 65536;
const LOG_DIR: &str = "sd:/atmosphere/contents/01006A800016E000";
const LOG_PREFIX: &str = "call_sniffer";
const ROTATE_BYTES: u64 = 32 * 1024 * 1024;
const STACK_DEPTH: usize = 32;

// text base. subtracted from absolute LR to get module-relative offset matching atamol-research funcs CSV
static TEXT_BASE: AtomicU64 = AtomicU64::new(0);

// hit counter, prints milestones to listen so hook firing is visible
static HIT_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Copy, Clone)]
pub struct Entry {
    pub ts_us: u64,
    pub func_id: u64,
    pub lr: u64,          // X30 at entry. 0 for exit / when caller is unknown
    pub stack: [u64; STACK_DEPTH],   // FP-walked return addresses (offset relative to text base)
    pub tid: u32,
    pub kind: u8,         // 0 = enter, 1 = exit
    pub args: [u64; 8],
}

static PRODUCER: OnceLock<Mutex<Producer<Entry>>> = OnceLock::new();

pub fn start() {
    unsafe {
        let base = skyline::hooks::getRegionAddress(skyline::hooks::Region::Text) as u64;
        TEXT_BASE.store(base, Ordering::Relaxed);
        println!("[call-sniffer] text base: {:#x}", base);
    }
    let (p, mut c) = RingBuffer::<Entry>::new(RING_CAP);
    let _ = PRODUCER.set(Mutex::new(p));
    thread::spawn(move || drain_loop(&mut c));
}

// open + write + close per batch so FTP clients can read the file while the game is running,
// since a long-lived write handle blocks reads on the Switch's FAT/exFAT + sys-ftpd combo
fn drain_loop(c: &mut Consumer<Entry>) {
    let mut seq = 0u32;
    let mut written = 0u64;
    let mut buf = String::with_capacity(4096);
    let mut warned_open = false;
    loop {
        while let Ok(e) = c.pop() {
            format_entry_into(&mut buf, &e);
            if buf.len() >= 3500 {
                let n = flush_segment(seq, &buf, &mut warned_open);
                buf.clear();
                written += n;
                if written >= ROTATE_BYTES {
                    seq += 1;
                    written = 0;
                    warned_open = false;
                }
            }
        }
        if !buf.is_empty() {
            let n = flush_segment(seq, &buf, &mut warned_open);
            buf.clear();
            written += n;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn flush_segment(seq: u32, buf: &str, warned: &mut bool) -> u64 {
    let path = format!("{}/{}_{:03}.log", LOG_DIR, LOG_PREFIX, seq);
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(mut f) => {
            let _ = f.write_all(buf.as_bytes());
            // file closes on drop, freeing the FAT lock for FTP reads
            buf.len() as u64
        }
        Err(e) => {
            if !*warned {
                println!("[call-sniffer] log open failed ({}): {:?}, dropping writes for this segment", path, e);
                *warned = true;
            }
            0
        }
    }
}

#[allow(dead_code)]
#[inline(always)]
pub fn log_enter(func_id: u64, lr_abs: u64, args: [u64; 8]) {
    let base = TEXT_BASE.load(Ordering::Relaxed);
    let lr = if lr_abs > base { lr_abs - base } else { lr_abs };
    let n = HIT_COUNT.fetch_add(1, Ordering::Relaxed);
    if n == 0 || n == 99 || n == 999 || (n + 1) % 10000 == 0 {
        println!("[call-sniffer] hooks fired: {}", n + 1);
    }
    push(Entry { ts_us: now_us(), func_id, lr, stack: [0; STACK_DEPTH], tid: thread_id(), kind: 0, args });
}

// like log_enter but also walks the FP chain to capture the call stack at this moment.
// FP arg = X29 at hook entry. cheap (~1us extra) and gives a snapshot of every active frame
#[inline(always)]
pub fn log_enter_walk(func_id: u64, lr_abs: u64, fp_abs: u64, args: [u64; 8]) {
    let base = TEXT_BASE.load(Ordering::Relaxed);
    let lr = if lr_abs > base { lr_abs - base } else { lr_abs };
    let n = HIT_COUNT.fetch_add(1, Ordering::Relaxed);
    if n == 0 || n == 99 || n == 999 || (n + 1) % 10000 == 0 {
        println!("[call-sniffer] hooks fired: {}", n + 1);
    }
    let stack = walk_stack(fp_abs, base);
    push(Entry { ts_us: now_us(), func_id, lr, stack, tid: thread_id(), kind: 0, args });
}

#[allow(dead_code)]
#[inline(always)]
pub fn log_exit(func_id: u64, ret: u64) {
    let mut a = [0u64; 8];
    a[0] = ret;
    push(Entry { ts_us: now_us(), func_id, lr: 0, stack: [0; STACK_DEPTH], tid: thread_id(), kind: 1, args: a });
}

// walk the AAPCS64 FP chain. each frame stores prev FP at [fp] and saved LR at [fp+8].
// returns offsets relative to text_base. bails on null / misaligned / out-of-range entries
#[inline]
fn walk_stack(fp_start: u64, base: u64) -> [u64; STACK_DEPTH] {
    let mut out = [0u64; STACK_DEPTH];
    let mut fp = fp_start;
    // loose upper bound for cross2 text. real size is ~58MB, this leaves headroom for any module
    let text_end = base.saturating_add(0x1_0000_0000);
    for slot in out.iter_mut() {
        if fp == 0 || fp & 7 != 0 { break; }
        let saved_lr = unsafe { *((fp + 8) as *const u64) };
        if saved_lr < base || saved_lr >= text_end { break; }
        *slot = saved_lr - base;
        let next = unsafe { *(fp as *const u64) };
        if next <= fp { break; }   // FP must move toward higher addresses, otherwise corrupt
        fp = next;
    }
    out
}

fn push(e: Entry) {
    if let Some(prod) = PRODUCER.get() {
        if let Ok(mut p) = prod.lock() {
            let _ = p.push(e);
        }
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

// per-thread sequential id assigned on first hit. cached in TLS to keep cost flat
use std::cell::Cell;
use std::sync::atomic::AtomicU32;
static NEXT_TID: AtomicU32 = AtomicU32::new(1);
thread_local! { static TID: Cell<u32> = const { Cell::new(0) }; }

#[inline(always)]
fn thread_id() -> u32 {
    TID.with(|c| {
        let v = c.get();
        if v != 0 { return v; }
        let n = NEXT_TID.fetch_add(1, Ordering::Relaxed);
        c.set(n);
        n
    })
}

fn format_entry_into(buf: &mut String, e: &Entry) {
    use std::fmt::Write;
    if e.kind == 0 {
        let _ = write!(
            buf,
            "{},{},{:#x},{:#x},E,{:#x},{:#x},{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}",
            e.ts_us, e.tid, e.func_id, e.lr,
            e.args[0], e.args[1], e.args[2], e.args[3],
            e.args[4], e.args[5], e.args[6], e.args[7]
        );
        // append stack frames as additional comma fields. trailing zeros mean "end"
        for f in e.stack.iter() {
            let _ = write!(buf, ",{:#x}", f);
        }
        buf.push('\n');
    } else {
        let _ = write!(buf, "{},{},{:#x},0,X,{:#x}\n", e.ts_us, e.tid, e.func_id, e.args[0]);
    }
}
