"""Run the A/B/C prompt comparison on live Wazuh alerts and write a blinded labelling sheet.

Conditions
  A  raw alert JSON, no rules, no fixed sections            (model: --model)
  B  guardrailed prompt (prompts/alert_analysis.md)         (model: --model)
  C  guardrailed prompt, larger model                       (model: --model-c)

Usage (from the repo root, with the SSH tunnel and Ollama running):
  python scripts/run_experiment.py --n 30 --model llama3.2:3b --conditions A B
  python scripts/run_experiment.py --n 30 --model llama3.2:3b --model-c llama3.1:8b --conditions C --limit-c 10
  python scripts/run_experiment.py --make-sheet

Read-only: it only reads alerts and talks to the local Ollama service.
Output goes to experiment_out/ (do not commit it: it contains lab host names).
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.connectors.ollama_client import MAX_RAW_CHARS, SAFE_RAW_KEYS, build_prompt  # noqa: E402
from backend.connectors.wazuh_indexer import get_connector  # noqa: E402
from config.settings import Settings  # noqa: E402

OUT = ROOT / "experiment_out"
ALERTS = OUT / "alerts.json"
OUTPUTS = OUT / "outputs.jsonl"


def evidence_text(a) -> str:
    """What a rater compares the output against: summary line + the slim raw JSON the model saw."""
    slim = {k: a.raw[k] for k in SAFE_RAW_KEYS if k in a.raw}
    blob = json.dumps(slim, indent=1, default=str)[:MAX_RAW_CHARS]
    return (f"rule {a.rule_id} level {a.rule_level} ({a.severity}): {a.rule_description}; "
            f"agent {a.agent_name}; MITRE {', '.join(a.mitre_ids) or 'none'}\n{blob}")


def prompt_a(a) -> str:
    slim = {k: a.raw[k] for k in SAFE_RAW_KEYS if k in a.raw}
    blob = json.dumps(slim, indent=1, default=str)[:MAX_RAW_CHARS]
    return f"Explain this security alert.\n\n{blob}"


def pick_alerts(alerts, n, seed):
    """Spread the sample across rules (round robin), then shuffle with a fixed seed."""
    rnd = random.Random(seed)
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a.rule_id].append(a)
    for v in by_rule.values():
        rnd.shuffle(v)
    rules = list(by_rule)
    rnd.shuffle(rules)
    chosen = []
    while len(chosen) < n and any(by_rule.values()):
        for r in rules:
            if by_rule[r] and len(chosen) < n:
                chosen.append(by_rule[r].pop())
    return chosen


def call_ollama(base, model, prompt, timeout, seed):
    t0 = time.time()
    r = requests.post(f"{base}/api/generate", timeout=timeout,
                      json={"model": model, "prompt": prompt, "stream": False,
                            "options": {"temperature": 0.2, "seed": seed}})
    r.raise_for_status()
    j = r.json()
    return {"text": (j.get("response") or "").strip(), "latency_s": round(time.time() - t0, 2),
            "eval_count": j.get("eval_count"), "eval_duration_ns": j.get("eval_duration")}


def load_done():
    done = set()
    if OUTPUTS.exists():
        for line in OUTPUTS.read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            done.add((d["alert_id"], d["condition"]))
    return done


def make_sheet(seed):
    """Blinded, shuffled labelling sheet + a hidden key mapping item -> condition."""
    alerts = {a["alert_id"]: a for a in json.loads(ALERTS.read_text(encoding="utf-8"))}
    rows = [json.loads(x) for x in OUTPUTS.read_text(encoding="utf-8").splitlines()]
    random.Random(seed).shuffle(rows)
    key, sheet = [], []
    for i, r in enumerate(rows, 1):
        iid = f"I{i:03d}"
        key.append({"item_id": iid, "alert_id": r["alert_id"], "condition": r["condition"], "model": r["model"]})
        sheet.append({"item_id": iid, "evidence": alerts[r["alert_id"]]["evidence"], "model_output": r["text"],
                      "hallucination_0or1": "", "facts_total": "", "facts_correct": "",
                      "mitre_ok_0or1_or_NA": "", "useful_1to5": "", "notes": ""})
    with open(OUT / "labeling_key_DO_NOT_OPEN.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(key[0])); w.writeheader(); w.writerows(key)
    with open(OUT / "labeling_sheet.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(sheet[0])); w.writeheader(); w.writerows(sheet)
    print(f"Wrote {len(sheet)} blinded rows to {OUT / 'labeling_sheet.csv'}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--min-level", type=int, default=3, help="skip very low-level noise")
    ap.add_argument("--fetch", type=int, default=1000)
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--model-c", default="")
    ap.add_argument("--conditions", nargs="+", default=["A", "B"], choices=["A", "B", "C"])
    ap.add_argument("--limit-c", type=int, default=0, help="run C on only the first N alerts (slow model)")
    ap.add_argument("--make-sheet", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="no model calls; writes placeholder text")
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)

    if args.make_sheet:
        make_sheet(args.seed); return

    s = Settings.load()
    if not ALERTS.exists():
        pool = get_connector(s).fetch_alerts(limit=args.fetch, min_level=args.min_level)
        chosen = pick_alerts(pool, args.n, args.seed)
        ALERTS.write_text(json.dumps([{
            "alert_id": a.alert_id, "timestamp": a.timestamp, "rule_id": a.rule_id, "level": a.rule_level,
            "description": a.rule_description, "agent": a.agent_name, "mitre": a.mitre_ids,
            "source": a.source, "evidence": evidence_text(a)} for a in chosen], indent=1), encoding="utf-8")
        print(f"Selected {len(chosen)} alerts from a pool of {len(pool)} (min level {args.min_level}).")
        pool_by_id = {a.alert_id: a for a in chosen}
    else:
        saved = json.loads(ALERTS.read_text(encoding="utf-8"))
        wanted = {x["alert_id"] for x in saved}
        pool = get_connector(s).fetch_alerts(limit=args.fetch, min_level=args.min_level)
        pool_by_id = {a.alert_id: a for a in pool if a.alert_id in wanted}
        missing = wanted - set(pool_by_id)
        if missing:
            sys.exit(f"{len(missing)} saved alerts not found in the latest {args.fetch}; raise --fetch.")
        print(f"Reusing the {len(saved)} alerts already selected in {ALERTS.name}.")

    order = [x["alert_id"] for x in json.loads(ALERTS.read_text(encoding="utf-8"))]
    done = load_done()
    base = s.ollama_url.rstrip("/")
    with open(OUTPUTS, "a", encoding="utf-8") as out:
        for cond in args.conditions:
            model = args.model_c if cond == "C" else args.model
            if cond == "C" and not model:
                sys.exit("Condition C needs --model-c")
            ids = order[:args.limit_c] if (cond == "C" and args.limit_c) else order
            for k, aid in enumerate(ids, 1):
                if (aid, cond) in done:
                    continue
                a = pool_by_id[aid]
                prompt = prompt_a(a) if cond == "A" else build_prompt(a)
                try:
                    res = ({"text": "[DRY RUN]", "latency_s": 0, "eval_count": 0, "eval_duration_ns": 0}
                           if args.dry_run else call_ollama(base, model, prompt, s.ollama_timeout, args.seed))
                except requests.RequestException as exc:
                    print(f"  {cond} {k}/{len(ids)} FAILED: {exc}"); continue
                rec = {"alert_id": aid, "condition": cond, "model": model, **res}
                out.write(json.dumps(rec) + "\n"); out.flush()
                print(f"  {cond} {k}/{len(ids)} {model} {res['latency_s']}s")
    print("Done. When all conditions are finished run:  python scripts/run_experiment.py --make-sheet")


if __name__ == "__main__":
    main()
