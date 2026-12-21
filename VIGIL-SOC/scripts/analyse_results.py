"""Compute the paper metrics from the filled labelling sheet(s).

Usage:
  python scripts/analyse_results.py --sheet experiment_out/labeling_sheet.csv
  python scripts/analyse_results.py --sheet rater1.csv --sheet2 rater2.csv      # adds Cohen's kappa
Needs: experiment_out/labeling_key_DO_NOT_OPEN.csv and outputs.jsonl (made by run_experiment.py).
Pure standard library.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "experiment_out"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 2
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def mcnemar_exact(b, c):
    """Two-sided exact binomial test on discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def kappa(x, y):
    n = len(x)
    if n == 0:
        return float("nan")
    po = sum(a == b for a, b in zip(x, y)) / n
    cats = set(x) | set(y)
    pe = sum((x.count(c) / n) * (y.count(c) / n) for c in cats)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def num(v):
    v = (v or "").strip()
    try:
        return float(v)
    except ValueError:
        return None


def read_sheet(path):
    with open(path, encoding="utf-8-sig") as f:
        return {r["item_id"]: r for r in csv.DictReader(f)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sheet", required=True)
    ap.add_argument("--sheet2", default="")
    a = ap.parse_args()

    key = {r["item_id"]: r for r in csv.DictReader(open(OUT / "labeling_key_DO_NOT_OPEN.csv", encoding="utf-8"))}
    lat = {}
    for line in (OUT / "outputs.jsonl").read_text(encoding="utf-8").splitlines():
        d = json.loads(line); lat[(d["alert_id"], d["condition"])] = d["latency_s"]
    s1 = read_sheet(a.sheet)

    per = defaultdict(lambda: {"n": 0, "h": 0, "ft": 0, "fc": 0, "m": [], "u": [], "lat": []})
    hall = {}
    for iid, r in s1.items():
        if r["hallucination_0or1"].strip() == "":
            continue
        k = key[iid]; c = k["condition"]; d = per[c]
        h = int(num(r["hallucination_0or1"])); hall[(k["alert_id"], c)] = h
        d["n"] += 1; d["h"] += h
        ft, fc = num(r["facts_total"]), num(r["facts_correct"])
        if ft is not None and fc is not None:
            d["ft"] += ft; d["fc"] += fc
        if r["mitre_ok_0or1_or_NA"].strip().upper() not in ("", "NA"):
            d["m"].append(int(num(r["mitre_ok_0or1_or_NA"])))
        u = num(r["useful_1to5"])
        if u is not None:
            d["u"].append(u)
        d["lat"].append(lat[(k["alert_id"], c)])

    print("\nPer condition (rater 1)")
    print(f"{'cond':5}{'n':>4}{'halluc %':>10}{'95% CI':>16}{'fact acc %':>12}{'MITRE ok %':>12}{'useful':>8}{'lat s':>8}")
    for c in sorted(per):
        d = per[c]; lo, hi = wilson(d["h"], d["n"])
        fa = 100 * d["fc"] / d["ft"] if d["ft"] else float("nan")
        mo = 100 * sum(d["m"]) / len(d["m"]) if d["m"] else float("nan")
        us = sum(d["u"]) / len(d["u"]) if d["u"] else float("nan")
        la = sum(d["lat"]) / len(d["lat"]) if d["lat"] else float("nan")
        print(f"{c:5}{d['n']:>4}{100*d['h']/d['n']:>10.1f}{f'[{100*lo:.1f}, {100*hi:.1f}]':>16}{fa:>12.1f}{mo:>12.1f}{us:>8.2f}{la:>8.1f}")

    def paired(x, y):
        ids = {aid for (aid, c) in hall if c == x} & {aid for (aid, c) in hall if c == y}
        b = sum(1 for i in ids if hall[(i, x)] == 1 and hall[(i, y)] == 0)
        c_ = sum(1 for i in ids if hall[(i, x)] == 0 and hall[(i, y)] == 1)
        print(f"\nPaired {x} vs {y} on {len(ids)} identical alerts: {x} halluc only={b}, {y} halluc only={c_}, "
              f"exact McNemar p={mcnemar_exact(b, c_):.3f}")
    if "A" in per and "B" in per:
        paired("A", "B")
    if "B" in per and "C" in per:
        paired("B", "C")

    if a.sheet2:
        s2 = read_sheet(a.sheet2)
        both = [i for i in s1 if i in s2 and s1[i]["hallucination_0or1"].strip() and s2[i]["hallucination_0or1"].strip()]
        x = [int(num(s1[i]["hallucination_0or1"])) for i in both]
        y = [int(num(s2[i]["hallucination_0or1"])) for i in both]
        print(f"\nInter-rater agreement on hallucination: n={len(both)}, Cohen's kappa={kappa(x, y):.2f}, "
              f"raw agreement={100*sum(p == q for p, q in zip(x, y))/max(1, len(x)):.0f}%")
    else:
        print("\nNo second rater supplied: kappa not computed. Report this as a limitation.")


if __name__ == "__main__":
    main()
