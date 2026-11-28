#!/usr/bin/env python3
"""Mediana i p95 opóźnień z pliku JSONL kolektora.

  python3 analyze.py alerts.jsonl --pod cryptojacking --proc .cjminer --group proc --warmup 3
  python3 analyze.py alerts.jsonl --pair-delete
"""
import sys, json, csv, argparse, statistics
from collections import defaultdict


def pctile(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("infile")
    ap.add_argument("--pod", default="", help="zostaw tylko alerty, ktorych pod zawiera ten tekst (odrzuca warmup)")
    ap.add_argument("--proc", default="", help="filtr po proc (np. stress-ng); podlancuch")
    ap.add_argument("--rule", default="", help="filtr po rule/policy; podlancuch")
    ap.add_argument("--technique", default="", help="filtr po tagu techniki, np. T1496")
    ap.add_argument("--group", choices=["proc", "rule", "technique"], default="proc",
                    help="klucz grupowania sygnalu (proc jest najporownywalniejsze miedzy Falco a Tetragonem dla execve)")
    ap.add_argument("--warmup", type=int, default=0, help="odrzuc pierwsze N probek (przebiegow) w kazdej grupie")
    ap.add_argument("--first-per-run", action="store_true",
                    help="bierz tylko PIERWSZY alert z kazdego przebiegu (eliminuje serializacje: nsenter xN, token xN)")
    ap.add_argument("--run-gap", type=float, default=5.0,
                    help="luka w evt_ns [s] rozdzielajaca przebiegi dla --first-per-run (domyslnie 5 s)")
    ap.add_argument("--pair-delete", action="store_true",
                    help="reakcja Talona: paruj create<->delete audytu po (resource,nazwa), "
                         "L = t_delete - t_create (stageTimestamp); ignoruje filtry --rule/--proc")
    ap.add_argument("--csv", default="latency.csv")
    args = ap.parse_args()

    def keep(r):
        return (args.pod in (r.get("pod") or "")
                and args.proc in (r.get("proc") or "")
                and args.rule in (r.get("rule") or "")
                and args.technique in (r.get("technique") or ""))

    def samples(pairs):
        pairs = sorted(pairs)
        if not args.first_per_run:
            return pairs
        gap = int(args.run_gap * 1e9)
        out, prev = [], None
        for evt, lat in pairs:
            if prev is None or evt - prev > gap:
                out.append((evt, lat))
            prev = evt
        return out

    rows_in = [json.loads(l) for l in open(args.infile) if l.strip()]
    series = defaultdict(list)
    kept = 0

    if args.pair_delete:
        objs = defaultdict(list)
        for r in rows_in:
            if r.get("tool") != "k8saudit":
                continue
            res = r.get("resource")
            if not res:
                continue
            verb = "delete" if r.get("verb") == "delete" else "create"
            kept += 1
            objs[(res, r.get("pod") or "?")].append(
                (r["evt_ns"], verb, r.get("technique") or ""))
        for (res, name), evs in objs.items():
            evs.sort()
            pending = None
            for evt, verb, tech in evs:
                if verb == "create":
                    pending = (evt, tech)
                elif verb == "delete" and pending is not None:
                    label = pending[1] or res
                    series[(label, "talon")].append((pending[0], (evt - pending[0]) / 1e6))
                    pending = None
    else:
        groups = defaultdict(list)
        for r in rows_in:
            if not keep(r):
                continue
            kept += 1
            groups[(r.get(args.group) or "?", r["tool"])].append((r["evt_ns"], r["latency_ms"]))
        for key, pairs in groups.items():
            series[key] = samples(pairs)

    cols = ["signal", "tool", "N", "median_ms", "p95_ms", "min_ms", "max_ms"]
    rows = []
    for (sig, tool), evpairs in sorted(series.items()):
        xs = [v for _, v in sorted(evpairs)][args.warmup:]
        if not xs:
            continue
        rows.append({"signal": sig, "tool": tool, "N": len(xs),
                     "median_ms": round(statistics.median(xs), 3),
                     "p95_ms": round(pctile(xs, 0.95), 3),
                     "min_ms": round(min(xs), 3), "max_ms": round(max(xs), 3)})

    w = csv.DictWriter(sys.stdout, fieldnames=cols)
    w.writeheader()
    for r in rows:
        w.writerow(r)
    with open(args.csv, "w", newline="") as f:
        w2 = csv.DictWriter(f, fieldnames=cols); w2.writeheader()
        for r in rows:
            w2.writerow(r)

    print(f"\n[i] dopasowanych alertow: {kept}", file=sys.stderr)
    if any(r["min_ms"] < 0 for r in rows):
        print("[!] Ujemne L -> zegar przeskoczyl (wylacz stepowanie NTP) "
              "albo kolektor nie byl na wezle ataku.", file=sys.stderr)


if __name__ == "__main__":
    main()

