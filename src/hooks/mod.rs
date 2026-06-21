// all:      baseline network observation (RMC / connect / state / friend)
// timer120: 120s masq re-search wait probe (current investigation)
//
// total 18 hooks, well under the ~28 icache-stale crash threshold
mod all;
mod timer120;

pub fn install() {
    all::install();
    timer120::install();
}
