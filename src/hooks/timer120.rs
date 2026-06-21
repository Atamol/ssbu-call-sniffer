// probe: what gates the ~120s masq empty-room re-search wait
// candidates from ssbu-socket-sniffer/docs/gdb_120s_trace_runbook.md
// non-intrusive: log fire + key regs, game keeps running. intervals between fires
// tell the mechanism (10s WaitNotification loop vs 60s mesh-retry x2 vs RMC expiry)
//
// hook offset = ghidra file_offset - 0x100, func_id = ghidra file_offset
// run alongside socket-sniffer (avaru-guard, TRY=None) which creates the masq wait

use crate::logger;

// (a) NexMatchRandomMatchmakeJob WaitNotification ENTER, arms the 10s deadline. x19 = job
#[skyline::hook(offset = 0x1081d8, inline)]
unsafe fn wait_notif_enter(ctx: &skyline::hooks::InlineCtx) {
    logger::log_enter_walk(0x1082d8, ctx.registers[30].x(), ctx.registers[29].x(), [
        ctx.registers[19].x(), ctx.registers[0].x(), ctx.registers[1].x(), ctx.registers[2].x(),
        0, 0, 0, 0,
    ]);
}

// (b) WaitNotification TIMEOUT taken (the 0xac5a result path). x8 = 0xac5a, x19 = job
// fires once per timeout. interval from (a) = the actual wait length
#[skyline::hook(offset = 0x108adc, inline)]
unsafe fn wait_notif_timeout(ctx: &skyline::hooks::InlineCtx) {
    logger::log_enter_walk(0x108bdc, ctx.registers[30].x(), ctx.registers[29].x(), [
        ctx.registers[19].x(), ctx.registers[8].x(), 0, 0, 0, 0, 0, 0,
    ]);
}

// (e1) WaitForRetryJoinMesh arm, RandomMatchmake variant. x21 = csel input (0 -> 60s arm)
#[skyline::hook(offset = 0x1097ac, inline)]
unsafe fn mesh_retry_arm_rmm(ctx: &skyline::hooks::InlineCtx) {
    logger::log_enter_walk(0x1098ac, ctx.registers[30].x(), ctx.registers[29].x(), [
        ctx.registers[21].x(), ctx.registers[19].x(), 0, 0, 0, 0, 0, 0,
    ]);
}

// (e2) WaitForRetryJoinMesh arm, JoinSession variant. x21 = csel input (0 -> 60s arm)
#[skyline::hook(offset = 0xf42c4, inline)]
unsafe fn mesh_retry_arm_join(ctx: &skyline::hooks::InlineCtx) {
    logger::log_enter_walk(0xf43c4, ctx.registers[30].x(), ctx.registers[29].x(), [
        ctx.registers[21].x(), ctx.registers[19].x(), 0, 0, 0, 0, 0, 0,
    ]);
}

// (d) RMC expiry worker, ldrsw x9,[x20,#0x44]. x20 = CallContext, +0x44 = per-call timeout ms
// static analysis says this is 0 on the matchmake path, so only log non-zero: a 120000 here
// would be the single-timer smoking gun
#[skyline::hook(offset = 0x1d8820, inline)]
unsafe fn rmc_expiry_timeout(ctx: &skyline::hooks::InlineCtx) {
    let cc = ctx.registers[20].x();
    if cc == 0 {
        return;
    }
    let timeout_ms = *((cc + 0x44) as *const u32);
    if timeout_ms == 0 {
        return;
    }
    logger::log_enter_walk(0x1d8920, ctx.registers[30].x(), ctx.registers[29].x(), [
        timeout_ms as u64, cc, 0, 0, 0, 0, 0, 0,
    ]);
}

pub fn install() {
    skyline::install_hooks!(
        wait_notif_enter,
        wait_notif_timeout,
        mesh_retry_arm_rmm,
        mesh_retry_arm_join,
        rmc_expiry_timeout,
    );
}
