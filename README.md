## [日本語版はこちら / Japanese here](README.jp.md)

# ssbu-call-sniffer

A Skyline mod that hooks SSBU functions at runtime and logs every call.

Related projects:
- [ssbu-atamol-research](https://github.com/Atamol/ssbu-atamol-research): static analysis DB. the hook list is auto-generated from this
- [ssbu-socket-sniffer](https://github.com/Atamol/ssbu-socket-sniffer): socket sniffer / anti-cheat mod. that one peeks at sockets, this one peeks at any function

## Operations

Reads connection info from `~/.switch/{ip_addr,ftp_auth}.txt`.

```powershell
.\deploy.ps1                # build + upload + wipe old logs and trigger
.\deploy.ps1 -Keep          # keep old logs (catalog change shifts func_id, not recommended)

.\fetch.ps1                 # pull call_sniffer_*.log + delete from Switch
.\fetch.ps1 -Keep           # leave them on Switch

.\clean.ps1                 # delete logs (trigger kept)

.\enable.ps1                # touch trigger, triggers hook install
.\disable.ps1               # delete trigger
```

Other latency / rollback mods hook the same network functions. Installing call-sniffer on top of them hangs the game during install. Toggle conflicting mods off (e.g. via a Switch-side mod manager) before research sessions and turn them back on for normal play. To minimize ban risk, test on a low-rate account with self-destructs or with friends.

deferred install: hooks aren't installed when the NRO loads, the plugin waits for `call_sniffer.enable` instead. this avoids racing early threads (NetSystem etc) that would otherwise read mid-patch and die with undefined instruction. trigger from a stable state like the title screen.

Cycle:

```powershell
.\deploy.ps1     # build + deploy
                 # restart the game (check text base in listen)
.\enable.ps1     # listen shows trigger detected + hook install
                 # play
.\fetch.ps1      # collect between matches
.\enable.ps1     # rearm
                 # repeat
.\disable.ps1    # done
```

## Log format

`sd:/atmosphere/contents/01006A800016E000/call_sniffer_NNN.log`, rotated every 32MB.

CSV: `ts_us, tid, func_id, lr, kind (E/X), x0..x7 or ret`

`lr` = X30 at function entry = **caller address**. catches indirect calls (vtable, function pointer, hash40 dispatch) that Ghidra can't follow statically. exit entries have `lr=0`.

Decode:

```bash
python scripts/decode_log.py call_sniffer_*.log > decoded.csv
```

If `../ssbu-atamol-research/` is present, funcs_all.csv (449 functions) and hash40_loads.csv (10K+ labels) are pulled in automatically. Output columns:

- `name` function name
- `called_from` resolved caller as "function+offset" (the dynamic xref)
- `arg_hints` if any X reg looks like a hash40, the identifier. e.g. `x0=color_correction;x1=wait_shield_data`
- `callers_static`/`callees_static`/`strings` from atamol-research

## Feed dynamic xrefs back to atamol-research

```bash
cd ../ssbu-atamol-research
python scripts/ingest_call_log.py
```

Output: `tables/runtime_xrefs.csv`

```csv
callee_offset, callee_name, caller_offset, caller_name, runtime_count, kind
0x1d0b10, Connect, 0x22a8f0, SendRMCMessage, 142, indirect_likely
0x1d0b10, Connect, 0x1d8830, FUN_001d8830, 87, direct
```

`kind`:
- `direct`: caller already in static Callers
- `indirect_likely`: **xref Ghidra missed**, the actual goal of dynamic analysis
- `out_of_module`: outside cross2 (mostly system code)

## Adding/updating hooks

```bash
cd ../ssbu-atamol-research
python scripts/generate_hooks.py all --top=13 --max-size=2000
# multiple categories: connect session nex (offset is dedup'd globally)
```

Default is inline hook (4-byte atomic, race-safe). Captures X0..X7 + LR via InlineCtx at entry. No return value.

Options:
- `--max-size=N`: byte size cap
- `--min-refs=N`: incoming refs floor (default 0)
- `--replace`: prologue replace mode (20-byte rewrite, full enter+exit+ret, dies on hot paths, no LR). for digging into known-good functions

`src/hooks/<category>.rs` is generated. Add `<category>::install();` to `src/hooks/mod.rs` install() manually. Function names come from atamol-research's `Suggested Name`/`External Names`, producing idents like `hook_sendrmcmessage`.

## hash40 mode

```bash
python scripts/generate_hooks.py hash40 --top=20
# heavy logging: add sampling to keep volume / overhead down
python scripts/generate_hooks.py hash40 --top=20 --sample-after=32 --sample-every=64
```

Picks heavy hash40 loaders from `hash40_loads.csv` (1,915 functions, 10,765 loads). Mostly Lua bind dispatchers and state machines, which fire constantly during in-match Lua.

These don't run during NEX auth, so online play works. Two patterns:
- defer install until after auth: keep trigger absent through login + matchmaking, then `.\enable.ps1` once in the match
- install at boot with sampling: `--sample-every=N` cuts per-hook log/CPU cost by Nx (still records every distinct hash40 value over a few minutes of play)

## Limits

- Skyline hook ceiling is around 200-500
- ~16μs overhead per hook. hot paths cause frame drops
- Ring full means oldest entries drop (CAP=65536)
- prologue replace crashes on hot paths or functions with SIMD/float args
- 30+ hooks may make online auth time out (NEX error 2306-0502)
