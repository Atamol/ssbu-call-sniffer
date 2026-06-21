import csv
import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATAMOL_RESEARCH_FUNCS = os.path.normpath(os.path.join(ROOT, "..", "ssbu-atamol-research", "funcs", "funcs_all.csv"))
ATAMOL_RESEARCH_HASH40 = os.path.normpath(os.path.join(ROOT, "..", "ssbu-atamol-research", "tables", "hash40_loads.csv"))
ATAMOL_RESEARCH_SYMBOLS = os.path.normpath(os.path.join(ROOT, "..", "ssbu-atamol-research", "tables", "symbols.csv"))


def norm_offset(s):
    s = (s or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def to_int(s):
    try:
        return int((s or "").strip())
    except ValueError:
        return 0


def pick_name(row):
    en = (row.get("External Names") or "").strip()
    if en and "@ssbu-decomp" in en:
        return en.split("@", 1)[0]
    sn = (row.get("Suggested Name") or "").strip()
    if sn:
        return sn
    dm = (row.get("Function Demangled") or "").strip()
    if dm:
        return dm
    fn = (row.get("Function Name") or "").strip()
    if fn and not fn.startswith("FUN_"):
        return fn
    return ""


def load_catalogs():
    by_off = {}
    for path in glob.glob(os.path.join(ROOT, "call_sniffer_funcs_*.csv")):
        with open(path, "r", encoding="utf-8") as f:
            r = csv.DictReader(f)
            for row in r:
                off = norm_offset(row.get("Function Offset") or row.get("Function Address"))
                if off is None:
                    continue
                name = (row.get("Hint Name") or row.get("Function Demangled")
                        or row.get("Function Symbol") or row.get("Function Name") or "")
                by_off[off] = {
                    "name": name,
                    "ident": row.get("Ident") or "",
                    "sig": row.get("Function Signature") or "",
                    "callers": "",
                    "callees": "",
                    "strings": "",
                    "src": "sniffer",
                    "size": 0,
                }
    if os.path.isfile(ATAMOL_RESEARCH_FUNCS):
        with open(ATAMOL_RESEARCH_FUNCS, "r", encoding="utf-8") as f:
            r = csv.DictReader(f)
            for row in r:
                off = norm_offset(row.get("Function Offset") or row.get("Function Address"))
                if off is None:
                    continue
                size = to_int(row.get("Function Size"))
                if off in by_off:
                    rec = by_off[off]
                    if not rec.get("callers"):
                        rec["callers"] = (row.get("Callers") or "")[:200]
                    if not rec.get("callees"):
                        rec["callees"] = (row.get("Callees") or "")[:200]
                    if not rec.get("strings"):
                        rec["strings"] = (row.get("Strings In Body") or "")[:200]
                    if not rec.get("size"):
                        rec["size"] = size
                    continue
                by_off[off] = {
                    "name": pick_name(row),
                    "ident": "",
                    "sig": row.get("Function Signature") or "",
                    "callers": (row.get("Callers") or "")[:200],
                    "callees": (row.get("Callees") or "")[:200],
                    "strings": (row.get("Strings In Body") or "")[:200],
                    "src": "atamol-research",
                    "size": size,
                }
    return by_off


def load_hash40_labels():
    if not os.path.isfile(ATAMOL_RESEARCH_HASH40):
        return {}
    labels = {}
    with open(ATAMOL_RESEARCH_HASH40, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            h = norm_offset(row.get("Hash40 Hex"))
            label = (row.get("Label") or "").strip()
            if h is None or not label:
                continue
            if h not in labels:
                labels[h] = label
    return labels


def build_range_index(catalog):
    items = []
    for off, rec in catalog.items():
        size = rec.get("size", 0)
        if size <= 0:
            continue
        items.append((off, off + size, rec.get("name") or ""))
    items.sort()
    return items


def load_symbol_offsets():
    # full symbol catalog for approximate range lookup. funcs_all only covers ~449 xref-walked
    # functions so most LRs miss it. symbols.csv has 87k entries but no size, so each offset is
    # treated as a boundary and ranges are approximated as (offset[i], offset[i+1])
    if not os.path.isfile(ATAMOL_RESEARCH_SYMBOLS):
        return []
    items = []
    with open(ATAMOL_RESEARCH_SYMBOLS, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row.get("Is Function") or "").strip() != "1":
                continue
            off = norm_offset(row.get("Offset") or row.get("Address"))
            if off is None:
                continue
            name = (row.get("Demangled") or row.get("Name") or "").strip()
            items.append((off, name))
    items.sort()
    uniq = []
    last = -1
    for off, name in items:
        if off != last:
            uniq.append((off, name))
            last = off
    return uniq


def find_enclosing(ranges, sym_offsets, addr):
    lo, hi = 0, len(ranges)
    while lo < hi:
        mid = (lo + hi) // 2
        start, end, name = ranges[mid]
        if addr < start:
            hi = mid
        elif addr >= end:
            lo = mid + 1
        else:
            offset = addr - start
            return "{}+0x{:x}".format(name or "FUN_{:x}".format(start), offset)
    # fallback: find largest symbol offset <= addr
    if not sym_offsets:
        return ""
    lo, hi = 0, len(sym_offsets)
    while lo < hi:
        mid = (lo + hi) // 2
        if sym_offsets[mid][0] <= addr:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return ""
    base, name = sym_offsets[lo - 1]
    return "{}+0x{:x}".format(name or "FUN_{:x}".format(base), addr - base)


def could_be_hash40(v):
    # smash hash40 layout: bits 32..39 = length (1..0xff), bits 0..31 = crc32, high 24 bits zero
    if v == 0:
        return False
    if v >> 40:
        return False
    length = (v >> 32) & 0xff
    return 1 <= length <= 100


def annotate_args(args_hex, hash40_labels):
    hints = []
    for i, a in enumerate(args_hex[:8]):
        v = norm_offset(a)
        if v is None:
            continue
        if could_be_hash40(v) and v in hash40_labels:
            hints.append("x{}={}".format(i, hash40_labels[v]))
    return ";".join(hints)


def main():
    if len(sys.argv) < 2:
        print("usage: decode_log.py <call_sniffer_NNN.log> [more.log ...]")
        sys.exit(1)

    catalog = load_catalogs()
    ranges = build_range_index(catalog)
    sym_offsets = load_symbol_offsets()
    hash40_labels = load_hash40_labels()
    print("# catalog={} entries, ranges={} intervals, sym fallback={}, hash40 labels={}".format(
        len(catalog), len(ranges), len(sym_offsets), len(hash40_labels)), file=sys.stderr)

    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(["ts_us", "tid", "func_id", "kind", "name", "src", "called_from", "arg_hints",
                "x0_or_ret", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
                "stack_chain",
                "callers_static", "callees_static", "strings"])

    # expand glob patterns ourselves so PowerShell users don't need to
    paths = []
    for arg in sys.argv[1:]:
        if any(c in arg for c in "*?["):
            paths.extend(sorted(glob.glob(arg)))
        else:
            paths.append(arg)
    if not paths:
        print("no logs matched", file=sys.stderr)
        sys.exit(1)

    for path in paths:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split(",")
                if len(parts) < 5:
                    continue
                ts, tid, fid_str, lr_str, kind = parts[0], parts[1], parts[2], parts[3], parts[4]
                tail = parts[5:]
                fid = norm_offset(fid_str)
                meta = catalog.get(fid, {}) if fid is not None else {}
                name = meta.get("name", "")
                src = meta.get("src", "")
                callers = meta.get("callers", "")
                callees = meta.get("callees", "")
                strings = meta.get("strings", "")
                lr_val = norm_offset(lr_str) or 0
                caller_pc = lr_val - 4 if lr_val > 0 else 0
                called_from = find_enclosing(ranges, sym_offsets, caller_pc) if caller_pc else ""
                if kind == "E":
                    args = tail[:8]
                    stack = tail[8:16]   # up to 8 frames after the args
                    arg_hints = annotate_args(args, hash40_labels)
                    # resolve each non-zero frame to "name+offset", join with ' < '
                    resolved = []
                    for s in stack:
                        v = norm_offset(s)
                        if v is None or v == 0:
                            continue
                        loc = find_enclosing(ranges, sym_offsets, v - 4)
                        if loc:
                            resolved.append(loc)
                    chain_str = " < ".join(resolved)
                    w.writerow([ts, tid, fid_str, kind, name, src, called_from, arg_hints] + args + [chain_str, callers, callees, strings])
                else:
                    w.writerow([ts, tid, fid_str, kind, name, src, "", "", tail[0], "", "", "", "", "", "", "", "", callers, callees, strings])


if __name__ == "__main__":
    main()
