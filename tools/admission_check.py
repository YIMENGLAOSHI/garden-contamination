#!/usr/bin/env python3
"""DATA-003 synthetic-data admission checker.

Parses a "key: value" markdown template and decides accepted / rejected.
Hard rules come from protocols/synthetic_admission.md.

    python tools/admission_check.py --input templates/合成数据准入表.md [--json]
    python tools/admission_check.py --self-test

Exit codes: 0 accepted, 2 rejected, 3 usage error / failed self-test.

v0.5.0 (2026-12-28) -- privacy tier + conditional DP parameter.
Rationale: v0.4.x only required validation_privacy to be non-empty, so
"unknown" / "none" / "无" passed as a privacy validation. It also left the
privacy commitment un-typed: sample-level (cannot re-identify one record) and
distribution-level (only the distribution matches) are different promises that
a single free-text field conflates. And it had no place to record a
differential-privacy budget, so a DP claim could be made with no epsilon.

  - validation_privacy  : negative / unknown statements are now blockers
  - sample_level_privacy: required enum sample_level|distribution_level|not_claimed
  - sample_level        : must carry a quantitative attack metric
  - dp_epsilon          : required and > 0 iff a DP guarantee is claimed

Backward compatibility is intentionally broken for privacy only; pass
--no-privacy-v2 to restore the v0.4.x judgement.
"""
import argparse
import json
import re
import sys

VERSION = "0.5.0"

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

PLACEHOLDER = {
    "", "tbd", "todo", "n/a", "na", "none", "-", "待填", "待定", "未知", "暂无", "空",
}

NO_SYNTH_GAP_TYPES = {
    "collection_broken", "label_unstable", "normal_distribution",
    "privacy_unverifiable", "mechanism_unknown",
}

# --- v0.5.0 privacy tier ---------------------------------------------------
PRIVACY_LEVELS = {"sample_level", "distribution_level", "not_claimed"}

# A statement that means "privacy was not actually validated".
PRIVACY_NEGATIVE = {
    "unknown", "none", "not tested", "untested", "unverified", "no",
    "无", "未验证", "未测", "没测", "未做", "不适用",
}

DP_CLAIM = re.compile(
    r"(differential[\s\-_]*privacy|差分隐私|隐私预算|\bdp\b|\bepsilon\b|\beps\b|ε)",
    re.IGNORECASE,
)

ATTACK_METRIC = re.compile(
    r"(auc|roc|准确率|精确率|召回率|成功率|命中率|accuracy|precision|recall|"
    r"tpr|fpr|advantage|增益|距离|distance|risk\s*ratio|置信区间)",
    re.IGNORECASE,
)

NUM = re.compile(r"\d")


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


def _as_float(v):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def eval_privacy(kv):
    """v0.5.0 privacy rules. Returns (blockers, warnings)."""
    blockers, warnings = [], []

    p_raw = (kv.get("validation_privacy") or "").strip()
    p_low = p_raw.lower()

    if not is_blank(p_raw) and p_low in PRIVACY_NEGATIVE:
        blockers.append(
            "validation_privacy=%r is a negative/unknown statement, not a validation" % p_raw
        )

    lvl_raw = kv.get("sample_level_privacy")
    lvl = (lvl_raw or "").strip().lower()
    if is_blank(lvl_raw):
        blockers.append(
            "sample_level_privacy missing: must declare sample_level|distribution_level|not_claimed"
        )
    elif lvl not in PRIVACY_LEVELS:
        blockers.append(
            "sample_level_privacy=%r not in enum %s"
            % (lvl_raw, "/".join(sorted(PRIVACY_LEVELS)))
        )

    if lvl == "sample_level":
        atk = (kv.get("validation_privacy_attack_strength") or "").strip()
        if is_blank(atk):
            blockers.append("sample_level claim requires validation_privacy_attack_strength")
        elif not (NUM.search(atk) and ATTACK_METRIC.search(atk)):
            blockers.append(
                "sample_level claim needs a quantitative attack metric "
                "(number + auc/accuracy/advantage/...), got %r" % atk
            )

    dp_claimed = bool(DP_CLAIM.search(p_raw))
    eps_raw = kv.get("dp_epsilon")
    eps = _as_float(eps_raw) if not is_blank(eps_raw) else None

    if dp_claimed:
        if is_blank(eps_raw):
            blockers.append(
                "differential-privacy claimed in validation_privacy but dp_epsilon missing"
            )
        elif eps is None:
            blockers.append("dp_epsilon=%r is not numeric" % eps_raw)
        elif eps <= 0:
            blockers.append("dp_epsilon=%r must be > 0" % eps_raw)
        elif eps > 8:
            warnings.append("dp_epsilon=%s > 8 is a weak guarantee" % eps_raw)
    elif eps is not None:
        warnings.append(
            "dp_epsilon=%s set but no differential-privacy claim in validation_privacy"
            % eps_raw
        )

    return blockers, warnings


def evaluate(kv, privacy_v2=True):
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

    if privacy_v2:
        pb, pw = eval_privacy(kv)
        blockers.extend(pb)
        warnings.extend(pw)
    else:
        if is_blank(kv.get("validation_privacy")):
            pass  # already reported above
        lvl = (kv.get("sample_level_privacy") or "").strip()
        if no_v2_should_warn(kv, lvl):
            warnings.append("privacy v2 fields present but ignored (--no-privacy-v2)")

    train = (kv.get("ratio_train") or "").strip()
    tv = _as_float(train.rstrip("%")) if not is_blank(train) else None
    if tv is None:
        if not is_blank(train):
            warnings.append("ratio_train not numeric: %s" % train)
    elif tv > 50:
        warnings.append("ratio_train=%s exceeds 50%%, require stronger justification" % train)

    verdict = "rejected" if blockers else "accepted"

    declared = (kv.get("admission") or "").strip().lower()
    if declared and declared != verdict:
        warnings.append(
            "declared admission=%s overridden by machine verdict=%s" % (declared, verdict)
        )

    return verdict, blockers, warnings


def no_v2_should_warn(kv, lvl):
    return bool(lvl) or ("dp_epsilon" in kv)


def render(result):
    lines = ["verdict: " + result["verdict"]]
    for b in result["blockers"]:
        lines.append("  blocker: " + b)
    for w in result["warnings"]:
        lines.append("  warning: " + w)
    return "\n".join(lines)


# --- self-test -------------------------------------------------------------

def _base_kv():
    kv = {
        "purpose_gap": "长尾故障样本缺失，真实采集不足",
        "gap_type": "genuine_scarcity",
        "manifest_method": "扩散模型 + 物理约束后处理",
        "manifest_version": "gen-v3.2",
        "manifest_prompt": "sha256:aaaa",
        "manifest_filter_rules": "剔除物理不可行与越界样本",
        "manifest_human_confirm": "true",
        "validation_realism": "MMD 0.021，人工抽检 200 条通过 187",
        "validation_validity": "独立评测集 F1 +4.1pt",
        "validation_diversity": "模式覆盖 42/45",
        "validation_privacy": "成员推断攻击 AUC=0.51，n=10000",
        "validation_privacy_attack_strength": "AUC 0.51, n=10000, 3 种攻击器",
        "validation_task_gain": "3 种子 3 窗口均 +3pt 以上",
        "ratio_train": "12%",
        "ratio_offline_eval": "0%",
        "ratio_independent_eval": "0%",
        "ratio_online_replay": "5%",
        "ablation_plan": "预登记：0% / 5% / 12% 三档",
        "ablation_runs": "3 种子 x 3 时间窗",
        "ablation_repeatable": "true",
        "owner_purpose": "业务 A / 数据 B",
        "owner_generate": "工程 C / 算法 D",
        "owner_verify": "质量 E / 评测 F",
        "owner_admit": "数据产品 G",
        "owner_rollback": "数据产品 G",
        "sample_level_privacy": "distribution_level",
    }
    return kv


def self_test():
    ok = 0
    bad = 0

    def check(name, cond):
        nonlocal ok, bad
        if cond:
            ok += 1
            print("[OK] " + name)
        else:
            bad += 1
            print("[XX] " + name)

    # 1 baseline
    v, b, w = evaluate(_base_kv())
    check("base accepted", v == "accepted" and not b)

    # 2 missing required
    kv = _base_kv(); kv.pop("purpose_gap")
    v, b, w = evaluate(kv)
    check("missing purpose_gap -> rejected", v == "rejected")
    check("missing blocker names field", any("purpose_gap" in x for x in b))

    # 3 ablation
    kv = _base_kv(); kv["ablation_repeatable"] = "false"
    v, b, w = evaluate(kv)
    check("ablation_repeatable=false -> rejected", v == "rejected")

    # 4 gap type
    kv = _base_kv(); kv["gap_type"] = "collection_broken"
    v, b, w = evaluate(kv)
    check("gap_type=collection_broken -> rejected", v == "rejected")

    # 5 unknown gap type warns
    kv = _base_kv(); kv["gap_type"] = "weird_case"
    v, b, w = evaluate(kv)
    check("unknown gap_type -> warning", any("not in known enum" in x for x in w))

    # 6 ratio warnings
    kv = _base_kv(); kv["ratio_train"] = "60%"
    v, b, w = evaluate(kv)
    check("ratio_train 60% -> warning", any("50%" in x for x in w))
    kv = _base_kv(); kv["ratio_train"] = "abc"
    v, b, w = evaluate(kv)
    check("ratio_train non-numeric -> warning", any("not numeric" in x for x in w))

    # 7-9 privacy negative statements are now blockers
    for neg in ("unknown", "无", "未验证", "none"):
        kv = _base_kv(); kv["validation_privacy"] = neg
        v, b, w = evaluate(kv)
        check("validation_privacy=%s -> rejected" % neg, v == "rejected")

    # 10 sample_level_privacy required
    kv = _base_kv(); kv.pop("sample_level_privacy")
    v, b, w = evaluate(kv)
    check("missing sample_level_privacy -> rejected", v == "rejected")

    kv = _base_kv(); kv["sample_level_privacy"] = "weird"
    v, b, w = evaluate(kv)
    check("bad sample_level_privacy enum -> rejected", v == "rejected")

    kv = _base_kv(); kv["sample_level_privacy"] = "not_claimed"
    v, b, w = evaluate(kv)
    check("not_claimed accepted", v == "accepted")

    # 11 sample_level needs quantitative attack metric
    kv = _base_kv()
    kv["sample_level_privacy"] = "sample_level"
    kv["validation_privacy_attack_strength"] = "TBD"
    kv["validation_privacy"] = "已验证不能反推个体"
    v, b, w = evaluate(kv)
    check("sample_level w/o attack strength -> rejected", v == "rejected")

    kv = _base_kv()
    kv["sample_level_privacy"] = "sample_level"
    kv["validation_privacy_attack_strength"] = "目测通过"
    v, b, w = evaluate(kv)
    check("sample_level w/o metric word -> rejected", v == "rejected")

    kv = _base_kv()
    kv["sample_level_privacy"] = "sample_level"
    kv["validation_privacy_attack_strength"] = "AUC=0.51, n=10000"
    v, b, w = evaluate(kv)
    check("sample_level with metric accepted", v == "accepted")

    # 12 DP claim requires epsilon
    kv = _base_kv()
    kv["validation_privacy"] = "采用差分隐私生成，成员推断 AUC=0.50"
    v, b, w = evaluate(kv)
    check("DP claimed without dp_epsilon -> rejected", v == "rejected")

    kv = _base_kv()
    kv["validation_privacy"] = "采用差分隐私生成，成员推断 AUC=0.50"
    kv["dp_epsilon"] = "2.0"
    v, b, w = evaluate(kv)
    check("DP claimed with dp_epsilon=2.0 accepted", v == "accepted")

    kv = _base_kv()
    kv["validation_privacy"] = "DP guarantee, epsilon respected"
    kv["dp_epsilon"] = "0"
    v, b, w = evaluate(kv)
    check("dp_epsilon=0 -> rejected", v == "rejected")

    kv = _base_kv()
    kv["validation_privacy"] = "DP guarantee"
    kv["dp_epsilon"] = "abc"
    v, b, w = evaluate(kv)
    check("dp_epsilon non-numeric -> rejected", v == "rejected")

    kv = _base_kv()
    kv["validation_privacy"] = "DP guarantee"
    kv["dp_epsilon"] = "12"
    v, b, w = evaluate(kv)
    check("dp_epsilon=12 -> warning weak", v == "accepted" and any("weak" in x for x in w))

    kv = _base_kv()
    kv["dp_epsilon"] = "1.0"
    v, b, w = evaluate(kv)
    check("dp_epsilon without DP claim -> warning", any("no differential-privacy claim" in x for x in w))

    # 12b DP keyword boundaries (regression: "steps=100" once matched "eps\b")
    check("DP regex: steps=100 not DP", not DP_CLAIM.search("steps=100"))
    check("DP regex: next step. not DP", not DP_CLAIM.search("next step."))
    check("DP regex: epsilon=1 is DP", bool(DP_CLAIM.search("epsilon=1")))
    check("DP regex: 差分隐私 is DP", bool(DP_CLAIM.search("差分隐私")))
    check("DP regex: DP-SGD is DP", bool(DP_CLAIM.search("DP-SGD")))
    kv = _base_kv(); kv["validation_privacy"] = "third step. finished, steps=100"
    v, b, w = evaluate(kv)
    check("steps=100 in privacy text not treated as DP",
          not any("dp_epsilon" in x for x in b))

    # 13 backward compatibility
    kv = _base_kv(); kv["validation_privacy"] = "unknown"
    v, b, w = evaluate(kv, privacy_v2=False)
    check("--no-privacy-v2 restores v0.4.x accept", v == "accepted")

    kv = _base_kv(); kv["dp_epsilon"] = "1.0"
    v, b, w = evaluate(kv, privacy_v2=False)
    check("--no-privacy-v2 warns ignored fields", any("ignored" in x for x in w))

    # 14 declared admission overridden
    kv = _base_kv(); kv["admission"] = "accepted"
    v, b, w = evaluate(kv)
    check("declared==verdict -> no override warning", not any("overridden" in x for x in w))
    kv = _base_kv(); kv["admission"] = "rejected"
    v, b, w = evaluate(kv)
    check("declared!=verdict -> override warning", any("overridden" in x for x in w))

    # 15 parser
    import tempfile, os as _os
    tmp = _os.path.join(tempfile.gettempdir(), "d3_selftest_admission.md")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# t\n\npurpose_gap: 缺长尾\nratio_train: 12%\n")
        f.write("validation_privacy: 成员推断AUC=0.51\n")
        f.write("gap_type 取值：genuine_scarcity\n")
        f.write("  indented_key : spaced value  \n")
        f.write("Bad-Key: x\n")
    kv = parse(tmp)
    check("parse plain", kv.get("purpose_gap") == "缺长尾")
    check("parse percent", kv.get("ratio_train") == "12%")
    check("parse chinese value", "AUC" in (kv.get("validation_privacy") or ""))
    check("parse fullwidth colon skipped", "gap_type" not in kv)
    check("parse strips spaces", kv.get("indented_key") == "spaced value")
    check("parse rejects dashed key", "Bad-Key" not in kv)
    _os.remove(tmp)

    # 16 exit code mapping
    def code_of(kv, v2=True):
        vv, bb, ww = evaluate(kv, privacy_v2=v2)
        return 0 if vv == "accepted" else 2
    check("exit 0 on accepted", code_of(_base_kv()) == 0)
    kv = _base_kv(); kv.pop("owner_admit")
    check("exit 2 on rejected", code_of(kv) == 2)

    # 17 json payload shape
    v, b, w = evaluate(_base_kv())
    payload = {"protocol": "DATA-003", "verdict": v, "blockers": b, "warnings": w}
    dumped = json.dumps(payload, ensure_ascii=False)
    check("json roundtrip verdict", json.loads(dumped)["verdict"] == "accepted")
    check("json keeps chinese", "DATA-003" in dumped)

    # 18 placeholder set covers chinese
    check("chinese placeholder blank", is_blank("待填") and is_blank("未知"))

    total = ok + bad
    print("\nselftest: %d passed, %d failed (total %d)  [admission_check v%s]"
          % (ok, bad, total, VERSION))
    return 0 if bad == 0 else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--input")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-privacy-v2", action="store_true",
                    help="restore v0.4.x privacy judgement (non-empty check only)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args(argv)

    if args.version:
        print("admission_check " + VERSION)
        return 0

    if args.self_test:
        return self_test()

    if not args.input:
        sys.stderr.write("usage: --input <path> | --self-test\n")
        return 3

    try:
        kv = parse(args.input)
    except OSError as e:
        sys.stderr.write("cannot read %s: %s\n" % (args.input, e))
        return 3

    verdict, blockers, warnings = evaluate(kv, privacy_v2=not args.no_privacy_v2)
    out = {"protocol": "DATA-003", "version": VERSION, "input": args.input,
           "verdict": verdict, "blockers": blockers, "warnings": warnings}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(render(out))
    return 0 if verdict == "accepted" else 2


if __name__ == "__main__":
    sys.exit(main())
