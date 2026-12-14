#!/usr/bin/env python3
"""
WIDS pack regression test: feed every corpus line through wazuh-logtest and
print PASS/FAIL per line.

All lines go through ONE wazuh-logtest session (one process, lines on stdin),
so correlation rules (frequency/timeframe) see the earlier lines, exactly as
the manager would. wazuh-logtest runs with -d, which logs the raw JSON reply
of wazuh-analysisd for every line; the script reads the rule id, level and the
"alert" flag from that JSON instead of scraping the human-readable text.

Usage (on the Wazuh VM, as root):
    sudo python3 tools/run_corpus.py
    sudo python3 tools/run_corpus.py --corpus corpus/corpus.txt --out results

Outputs (in --out):
    logtest_raw.txt     everything wazuh-logtest printed (evidence)
    results.csv         one row per case
    report.txt          the same table + summary + correlation trigger counts
Exit code: 0 if every case passes, 1 otherwise.
"""
import argparse
import csv
import datetime
import json
import os
import subprocess
import sys

LOGTEST = "/var/ossec/bin/wazuh-logtest"
CORRELATION_RULES = {"100210": 5, "100211": 2}   # rule id -> frequency set in the XML


def load_corpus(path):
    cases = []
    with open(path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|", 4)]
            if len(parts) != 5:
                sys.exit(f"corpus line {lineno}: expected 5 fields separated by '|'")
            case, block, expected, desc, log = parts
            cases.append({"case": case, "block": block, "expected": expected,
                          "desc": desc, "log": log})
    return cases


def extract_replies(text):
    """Return the JSON replies printed by `wazuh-logtest -d` ('Reply: {...}')."""
    decoder = json.JSONDecoder()
    replies, pos = [], 0
    marker = "Reply: "
    while True:
        idx = text.find(marker, pos)
        if idx < 0:
            break
        start = idx + len(marker)
        try:
            obj, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            pos = start
            continue
        replies.append(obj)
        pos = end
    return replies


def run_logtest(logtest, logs):
    proc = subprocess.run([logtest, "-d"], input="\n".join(logs) + "\n",
                          capture_output=True, text=True, timeout=300)
    return proc.stdout + proc.stderr


def outcome(reply):
    data = reply.get("data", reply)
    out = data.get("output", {})
    rule = out.get("rule") or {}
    rule_id = str(rule.get("id", "")) or "-"
    level = rule.get("level", "-")
    alert = bool(data.get("alert"))
    decoder = (out.get("decoder") or {}).get("name", "-")
    return rule_id, level, alert, decoder


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--corpus", default=os.path.join(here, "..", "corpus", "corpus.txt"))
    ap.add_argument("--out", default=os.path.join(here, "..", "results"))
    ap.add_argument("--logtest", default=LOGTEST)
    args = ap.parse_args()

    cases = load_corpus(args.corpus)
    if any("SURNAME" in c["log"] for c in cases):
        print("WARNING: the corpus still says widsensor-SURNAME; run set_surname.sh first.\n")

    raw = run_logtest(args.logtest, [c["log"] for c in cases])
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "logtest_raw.txt"), "w", encoding="utf-8") as fh:
        fh.write(raw)

    replies = extract_replies(raw)
    if len(replies) != len(cases):
        print(f"ERROR: {len(cases)} lines sent but {len(replies)} replies parsed.")
        print("Check results/logtest_raw.txt (is the manager running? are you root?).")
        sys.exit(2)

    rows, fails = [], 0
    block_pos = {}
    for c, rep in zip(cases, replies):
        rule_id, level, alert, decoder = outcome(rep)
        actual = rule_id if alert else "none"
        ok = actual == c["expected"]
        fails += not ok
        block_pos[c["block"]] = block_pos.get(c["block"], 0) + 1
        rows.append({**c, "pos_in_block": block_pos[c["block"]], "decoder": decoder,
                     "rule": rule_id, "level": level, "alert": alert,
                     "actual": actual, "result": "PASS" if ok else "FAIL"})

    with open(os.path.join(args.out, "results.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["case", "block", "pos_in_block", "expected", "actual",
                                           "result", "rule", "level", "alert", "decoder", "desc", "log"])
        w.writeheader()
        w.writerows(rows)

    lines = []
    lines.append(f"WIDS pack regression test - {datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    lines.append(f"corpus: {os.path.abspath(args.corpus)}   cases: {len(cases)}")
    lines.append("")
    lines.append(f"{'case':<5} {'expected':<8} {'actual':<8} {'rule':<7} {'lvl':>3}  {'result':<6} description")
    lines.append("-" * 100)
    for r in rows:
        lines.append(f"{r['case']:<5} {r['expected']:<8} {r['actual']:<8} {r['rule']:<7} "
                     f"{str(r['level']):>3}  {r['result']:<6} {r['desc']}")
    lines.append("-" * 100)
    lines.append(f"PASSED {len(rows) - fails}/{len(rows)}   FAILED {fails}")
    lines.append("")
    lines.append("Correlation rules - measured trigger position inside each block")
    for rid, freq in CORRELATION_RULES.items():
        hits = [f"{r['case']} (event #{r['pos_in_block']} of block {r['block']})"
                for r in rows if r["rule"] == rid and r["alert"]]
        lines.append(f"  rule {rid} (frequency={freq}): fired {len(hits)}x -> "
                     + (", ".join(hits) if hits else "never"))
    report = "\n".join(lines)
    print(report)
    with open(os.path.join(args.out, "report.txt"), "w", encoding="utf-8") as fh:
        fh.write(report + "\n")
    sys.exit(0 if fails == 0 else 1)


if __name__ == "__main__":
    main()
