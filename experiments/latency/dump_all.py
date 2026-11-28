#!/usr/bin/env python3
"""Wszystkie próbki L (pierwszy alert na przebieg) dla każdej techniki + CSV pod wykresy.

  python3 dump_all.py alerts.jsonl --warmup 2 --csv samples_long.csv
"""
import sys, json, csv, argparse, statistics
from collections import defaultdict

SPECS = [
    ("T1611 escape",      "kernel",        "falco",    "rule",      "Escape to Host - setns"),
    ("T1611 escape",      "kernel",        "tetragon", "rule",      "t1611-escape-to-host"),
    ("T1552 token",       "kernel",        "falco",    "rule",      "Read SA Token"),
    ("T1552 token",       "kernel",        "tetragon", "rule",      "t1552-token-sa"),
    ("T1496 connect",     "kernel",        "falco",    "rule",      "Outbound Connection from Temp Binary"),
    ("T1496 MSR",         "kernel",        "falco",    "rule",      "MSR Access Attempt"),
    ("T1496 chain",       "kernel",        "tetragon", "rule",      "t1496-cryptojacking-chain"),
    ("T1610 deploy",      "control-plane", "k8saudit", "technique", "T1610"),
    ("T1098 CRB",         "control-plane", "k8saudit", "technique", "T1098"),
    ("T1053 cronjob",     "control-plane", "k8saudit", "technique", "T1053"),
]


def pctile(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def first_per_run(pairs, gap_ns):
    pairs = sorted(pairs)
    out, prev = [], None
    for evt, lat in pairs:
        if prev is None or evt - prev > gap_ns:
            out.append(lat)
        prev = evt
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("infile", nargs="?", default="alerts.jsonl")
    ap.add_argument("--warmup", type=int, default=2, help="odrzuc pierwsze N przebiegow w kazdej grupie")
    ap.add_argument("--run-gap", type=float, default=5.0, help="luka evt_ns [s] rozdzielajaca przebiegi")
    ap.add_argument("--csv", default="samples_long.csv", help="dlugi CSV pod wykresy")
    args = ap.parse_args()
    gap_ns = int(args.run_gap * 1e9)

    rows = [json.loads(l) for l in open(args.infile) if l.strip()]

    long_rows = []
    print(f"{'technika':22} {'narz.':9} {'N':>3}  {'med':>7} {'p95':>7}  wszystkie L [ms]")
    print("-" * 100)
    for label, plane, tool, kind, val in SPECS:
        pairs = []
        for r in rows:
            if r.get("tool") != tool:
                continue
            if kind == "rule" and val not in (r.get("rule") or ""):
                continue
            if kind == "technique" and (r.get("technique") or "") != val:
                continue
            pairs.append((r["evt_ns"], r["latency_ms"]))

        xs = first_per_run(pairs, gap_ns)[args.warmup:]
        if not xs:
            print(f"{label:22} {tool:9} {0:>3}  {'—':>7} {'—':>7}  (brak — sprawdz filtr)")
            continue

        med = round(statistics.median(xs), 3)
        p95 = round(pctile(xs, 0.95), 3)
        vals = " ".join(f"{x:.3f}" for x in sorted(xs))
        print(f"{label:22} {tool:9} {len(xs):>3}  {med:>7} {p95:>7}  {vals}")

        for i, x in enumerate(sorted(xs), 1):
            long_rows.append({"technique": label, "plane": plane, "tool": tool,
                              "run": i, "latency_ms": round(x, 3)})

    with open(args.csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["technique", "plane", "tool", "run", "latency_ms"])
        w.writeheader()
        w.writerows(long_rows)
    print("-" * 100)
    print(f"[i] zapisano {len(long_rows)} probek do {args.csv}")


if __name__ == "__main__":
    main()

