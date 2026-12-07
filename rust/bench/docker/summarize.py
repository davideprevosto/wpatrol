"""Summarizes a results directory written by bench.sh as Markdown tables.

Usage: python3 summarize.py DIR
Wall time: median of the hyperfine runs (min-max in brackets). CPU time:
mean of user + system over the same runs (what hyperfine exports). Peak RSS: median of the
"Maximum resident set size" of the three GNU time runs.
"""
import json
import os
import re
import statistics
import sys

DIR = sys.argv[1]
CONFIGS = ["0-none", "a-malware", "b-core", "c-hot", "d-full"]


def peak_rss_mib(path):
    try:
        text = open(path).read()
    except OSError:
        return None
    kb = [int(x) for x in re.findall(r"Maximum resident set size \(kbytes\): (\d+)", text)]
    return statistics.median(kb) / 1024 if kb else None


def dur(seconds):
    return "%.1f ms" % (seconds * 1000) if seconds < 1 else "%.2f s" % seconds


def row(cfg, mode):
    path = os.path.join(DIR, "%s-%s.json" % (cfg, mode))
    if not os.path.exists(path):
        return None
    r = json.load(open(path))["results"][0]
    times = r["times"]
    cpu = r["user"] + r["system"]  # hyperfine exports their means
    rss = peak_rss_mib(os.path.join(DIR, "%s-%s.time.txt" % (cfg, mode)))
    codes = sorted(set(r.get("exit_codes") or []))
    return "| %s | %s | %s (%s-%s) | %s | %s | %d | %s |" % (
        cfg,
        mode,
        dur(statistics.median(times)),
        dur(min(times)),
        dur(max(times)),
        dur(cpu),
        "%.0f MiB" % rss if rss is not None else "n/a",
        len(times),
        ",".join(str(c) for c in codes),
    )


print("| configuration | cache | wall, median (min-max) | CPU user+sys, mean | peak RSS | runs | exit |")
print("|---|---|---|---|---|---|---|")
for mode in ("warm", "cold"):
    for cfg in CONFIGS:
        line = row(cfg, mode)
        if line:
            print(line)

print()
print("| configuration | findings | by check | errors (check: count) | exit |")
print("|---|---|---|---|---|")
for cfg in CONFIGS:
    path = os.path.join(DIR, "findings-%s.json" % cfg)
    if not os.path.exists(path):
        continue
    rep = json.load(open(path))
    by = {}
    for f in rep.get("findings") or []:
        by[f["check"]] = by.get(f["check"], 0) + 1
    errs = {}
    for e in rep.get("errors") or []:
        errs[e["check"]] = errs.get(e["check"], 0) + 1
    code = open(os.path.join(DIR, "findings-%s.exit" % cfg)).read().strip()
    print("| %s | %d | %s | %s | %s |" % (
        cfg,
        len(rep.get("findings") or []),
        ", ".join("%s: %d" % kv for kv in sorted(by.items())) or "-",
        ", ".join("%s: %d" % kv for kv in sorted(errs.items())) or "-",
        code,
    ))

cold = os.path.join(DIR, "cold-unavailable.txt")
if os.path.exists(cold):
    print()
    print("Cold runs missing: " + open(cold).read().strip())
