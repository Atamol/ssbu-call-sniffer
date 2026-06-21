// baseline network observation hooks
// curated NEX / connection choke points, seeded from
// ssbu-atamol-research/scripts/generate_hooks.py then hand-tuned
// re-enable in mod.rs for broad coverage, pair with a targeted module per campaign
//
// offset = text-relative (ghidra file_offset). func_id logged == offset

use crate::logger;

// log-on-enter with FP-chain walk + x0..x7. one line per hook so the baseline is easy to extend or trim
macro_rules! net_hook {
    ($name:ident, $off:expr) => {
        #[skyline::hook(offset = $off, inline)]
        unsafe fn $name(ctx: &skyline::hooks::InlineCtx) {
            logger::log_enter_walk($off, ctx.registers[30].x(), ctx.registers[29].x(), [
                ctx.registers[0].x(), ctx.registers[1].x(), ctx.registers[2].x(), ctx.registers[3].x(),
                ctx.registers[4].x(), ctx.registers[5].x(), ctx.registers[6].x(), ctx.registers[7].x(),
            ]);
        }
    };
}

// RMC / RPC layer
net_hook!(hook_send_rmc_message, 0x22a8f0);
net_hook!(hook_initiate_call, 0x1cce00);
net_hook!(hook_client_protocol, 0x22a620);

// connection setup
net_hook!(hook_connect, 0x1d0b10);
net_hook!(hook_connect_1d0830, 0x1d0830);
net_hook!(hook_connect_1cf8a0, 0x1cf8a0);
net_hook!(hook_connect_22ea20, 0x22ea20);
net_hook!(hook_connect_235260, 0x235260);
net_hook!(hook_host, 0x1d0580);

// state machine / timing
net_hook!(hook_set_state_impl, 0x1d1000);
net_hook!(hook_signal_completion_delay, 0x1d0d90);
net_hook!(hook_convert_timeout_to_deadline, 0x1b77e0);

// friend layer
net_hook!(hook_friend, 0x1d5ab30);

pub fn install() {
    skyline::install_hooks!(
        hook_send_rmc_message,
        hook_initiate_call,
        hook_client_protocol,
        hook_connect,
        hook_connect_1d0830,
        hook_connect_1cf8a0,
        hook_connect_22ea20,
        hook_connect_235260,
        hook_host,
        hook_set_state_impl,
        hook_signal_completion_delay,
        hook_convert_timeout_to_deadline,
        hook_friend,
    );
}
