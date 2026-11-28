#!/usr/bin/env python3
"""Kolektor opóźnień detekcji (WN2): L = czas odczytu alertu - czas zdarzenia.

Uruchom na węźle, na którym działa pod ataku (ten sam zegar co evt.time).

  python3 collector.py --out alerts.jsonl \
    --source falco:"kubectl -n falco logs ds/falco -f --since=1s" \
    --source tetragon:"kubectl -n kube-system logs ds/tetragon -c export-stdout -f --since=1s"
"""
import sys, json, time, argparse, subprocess, threading, re, os
from datetime import datetime

TECH_RE = re.compile(r't1\d{3}', re.I)


def tetragon_time_to_ns(s):
    s = s.strip()
    if s.endswith('Z'):
        s = s[:-1] + '+00:00'
    s = re.sub(r'\.(\d+)', lambda m: '.' + m.group(1)[:6].ljust(6, '0'), s)
    try:
        return int(datetime.fromisoformat(s).timestamp() * 1_000_000_000)
    except ValueError:
        return None


def tech_from(*fields):
    for f in fields:
        if not f:
            continue
        m = TECH_RE.search(f if isinstance(f, str) else " ".join(map(str, f)))
        if m:
            return m.group(0).upper()
    return ""


def parse(tool, line):
    line = line.strip()
    if not line:
        return None
    if not line.startswith("{"):
        i = line.find("{")
        if i < 0:
            return None
        line = line[i:]
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None

    if tool in ("falco", "k8saudit"):
        of = rec.get("output_fields", {})
        evt = of.get("evt.time")
        if evt is not None:
            evt_ns = int(evt)
        else:
            t = rec.get("time")
            evt_ns = tetragon_time_to_ns(t) if t else None
            if evt_ns is None:
                return None
        tags = rec.get("tags", [])
        if rec.get("source") == "k8s_audit":
            return {
                "tool": tool,
                "evt_ns": evt_ns,
                "pod": of.get("ka.target.name", ""),
                "proc": "",
                "rule": rec.get("rule", ""),
                "technique": tech_from(tags),
                "rport": None,
                "resource": of.get("ka.target.resource"),
                "verb": of.get("ka.verb"),
            }
        return {
            "tool": tool,
            "evt_ns": evt_ns,
            "pod": of.get("k8s.pod.name", ""),
            "proc": of.get("proc.name", ""),
            "rule": rec.get("rule", ""),
            "technique": tech_from(tags),
            "rport": of.get("fd.rport"),
            "resource": None,
            "verb": None,
        }

    if tool == "tetragon":
        t = rec.get("time")
        evt_ns = tetragon_time_to_ns(t) if t else None
        if evt_ns is None:
            return None
        block = {}
        for k in ("process_kprobe", "process_exec", "process_tracepoint", "process_exit"):
            if k in rec:
                block = rec[k]
                break
        proc = block.get("process", {})
        pod = proc.get("pod", {}).get("name", "")
        binary = os.path.basename(proc.get("binary", "")) if proc.get("binary") else ""
        rule = block.get("policy_name", "") or block.get("function_name", "")
        return {
            "tool": "tetragon",
            "evt_ns": evt_ns,
            "pod": pod,
            "proc": binary,
            "rule": rule,
            "technique": tech_from(rule),
            "rport": None,
        }

    return None


def reader(tool, cmd, out, lock):
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, text=True, bufsize=1)
    for line in proc.stdout:
        arr_ns = time.time_ns()
        rec = parse(tool, line)
        if rec is None:
            continue
        rec["arr_ns"] = arr_ns
        rec["latency_ms"] = round((arr_ns - rec["evt_ns"]) / 1e6, 3)
        s = json.dumps(rec, ensure_ascii=False)
        with lock:
            print(s, flush=True)
            if out:
                out.write(s + "\n")
                out.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", action="append", required=True,
                    help='tool:komenda, np. falco:"tail -n0 -F /var/log/falco/events.log"')
    ap.add_argument("--out", help="plik JSONL do zapisu (dopisywanie)")
    args = ap.parse_args()

    out = open(args.out, "a") if args.out else None
    lock = threading.Lock()
    for src in args.source:
        tool, cmd = src.split(":", 1)
        threading.Thread(target=reader, args=(tool.strip(), cmd, out, lock),
                         daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

