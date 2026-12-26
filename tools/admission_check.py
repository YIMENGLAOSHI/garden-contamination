#!/usr/bin/env python3
"""DATA-003 synthetic-data admission checker.

Parses a "key: value" markdown template and decides accepted / rejected.
Hard rules come from protocols/synthetic_admission.md.

    python tools/admission_check.py --input templates/合成数据准入表.md [--json]
Exit codes: 0 accepted, 2 rejected, 3 usage error.
"""
import argparse
import json
import re
import sys

REQUIRED = [
    "purpose_gap", "gap_type",
    "manifest_method", "manifest_version", "manifest_prompt",
    "manifest_filter_rules", "manifest_human_confirm",
    "validation_realism", "validation_validity", "validation_diversity",
    "validation_privacy", "validation_privacy_attack_strength", "validation_task_gain",
    "ratio_train", "ratio_offline_eval", "ratio_independent_eval", "ratio_online_replay",
    "ablation_plan", "ablation_runs", "ablation_repeatable",
    "owner_purpose", "owner_generate", "owner_verify", "owner_admit", "owner_rollback",
]

PLACEHOLDER = {"", "tbd", "todo", "n/a", "na", "none", "-"}

NO_SYNTH_GAP_TYPES = {
    "collection_broken", "label_unstable", "normal_distribution",
    "privacy_unverifiable", "mechanism_unknown",
}


def parse(path):
    kv = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", line)
            if m:
                kv[m.group(1)] = m.group(2)
    return kv


def is_blank(v):
    return (v or "").strip().lower() in PLACEHOLDER


def evaluate(kv):
    blockers, warnings = [], []

    missing = [k for k in REQUIRED if k not in kv or is_blank(kv.get(k))]
    if missing:
        blockers.append("missing/placeholder: " + ", ".join(missing))

    gap = (kv.get("gap_type") or "").strip().lower()
    if gap in NO_SYNTH_GAP_TYPES:
        blockers.append("gap_type=%s is explicitly a no-synthetic-data case" % gap)
    elif gap and gap not in ("genuine_scarcity",):
        warnings.append("gap_type=%s not in known enum" % gap)

    if (kv.get("manifest_human_confirm") or "").strip().lower() != "true":
        warnings.append("manifest_human_confirm is not true")

    if (kv.get("ablation_repeatable") or "").strip().lower() != "true":
        blockers.append("ablation_repeatable != true: must not raise synthetic ratio")

    if is_blank(kv.get("validation_privacy")):
        blockers.append("privacy validation missing")

    train = (kv.get("ratio_train") or "").strip()
    try:
        tv = float(train.rstrip("%"))
        if tv > 50:
            warnings.append("ratio_train=%s exceeds 50%%, require stronger justification" % train)
    except (TypeError, ValueError):
        if not is_blank(train):
            warnings.append("ratio_train not numeric: %s" % train)

    verdict = "rejected" if blockers else "accepted"
    return verdict, blockers, warnings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        kv = parse(args.input)
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (args.input, e))
        return 3

    verdict, blockers, warnings = evaluate(kv)
    out = {"protocol": "DATA-003", "input": args.input,
           "verdict": verdict, "blockers": blockers, "warnings": warnings}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print("verdict: " + verdict)
        for b in blockers:
            print("  blocker: " + b)
        for w in warnings:
            print("  warning: " + w)
    return 0 if verdict == "accepted" else 2


if __name__ == "__main__":
    sys.exit(main())
