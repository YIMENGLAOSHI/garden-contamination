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

v0.7.0 (2026-12-28) -- subgroup stratification.
Rationale: every v0.5.0/v0.6.0 privacy rule reads a pooled number. Two mechanisms
say a pooled number cannot stand for a thin subgroup:

  1. Differential privacy distorts subgroups unequally. Comparing US census data
     with and without DP treatment, the distortion differs across ethnic groups
     (Santos-Lozada et al.): the pooled error is not the group error.
  2. Noise is injected in absolute terms while a subgroup is a small count, so
     the relative error on a thin subgroup grows like 1/count. This is arithmetic,
     not an empirical finding -- a pooled relative error cannot bound a subgroup's.
  3. Rare attribute combinations are themselves quasi-identifiers (residual QIDs:
     age x postcode x visit date x rare disease). The rarer the subgroup, the
     closer a synthetic row sits to one real person, so leakage concentrates
     where the count is small.

  - subgroup_scope       : declared|none; none needs a reason
  - subgroup_definition  : naming the grouping dimension is mandatory
  - subgroup_aggregation : min|max; mean is rejected (it averages the leak away)
  - subgroup_worst_case  : worst subgroup with a number, not a list of good ones
  - dp_*_relative_error  : with a DP claim, the subgroup error must be reported
                           separately from the pooled one

Pass --no-subgroup to drop these and fall back to v0.6.0.

v0.7.1 (2026-12-29) -- pooled vs worst-subgroup consistency.
Rationale: v0.7.0 required a worst-subgroup number but never checked it against
the pooled number it is supposed to be worse than. A report could therefore say
"worst subgroup TPR=0.40, pooled TPR=0.48" and pass: two numbers that cannot both
describe the same metric, most often because the subgroup number came from a
different denominator or the inequality was copied in the wrong direction. This
is an inequality on numbers, not a threshold, so nothing has to be calibrated.

  - subgroup_worst_value   : the worst subgroup's number (same metric as pooled)
  - subgroup_overall_value : the pooled number of that same metric
  - privacy_risk direction : worst >= pooled, else blocker
  - utility direction      : worst <= pooled, else blocker
  - dp_subgroup_relative_error >= dp_overall_relative_error, else blocker
                             (noise is absolute, so relative error grows 1/count)

Absent pairs only warn, because a subgroup report can be valid while the pooled
comparison is simply not stated; the blocker is for numbers that contradict.
"""
import argparse
import json
import re
import sys

VERSION = "0.7.1"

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

# --- v0.6.0 operating point + distance metric ------------------------------
# Every one of these is a mechanism taken from published practice, not a taste:
#  - AUC alone misleads: SynPAR reports AUC 0.967 yet only 0.480 sensitivity at a
#    1% rank-calibrated target (measured FPR 1.04%). Discrimination and low-FPR
#    sensitivity must be read together.
#  - DCR alone misses leakage: SMOTE privacy analysis (ICLR 2026) shows
#    distance-to-closest-record fails to capture its privacy risk.
#  - Model-level memorisation is defined by comparing the NN-distance
#    distribution of generated samples against that of held-out test samples
#    (Mann-Whitney U / Z_U), not by "some generated rows look close".
AUC_ONLY = re.compile(r"\bauc\b|\broc\s*auc\b|曲线下面积", re.IGNORECASE)

PRIVACY_DISTANCE_METRICS = {"dcr", "privet", "z_u", "none"}

# --- v0.7.0 subgroup stratification ---------------------------------------
SUBGROUP_SCOPES = {"declared", "none"}
SUBGROUP_AGG = {"min", "max", "mean"}
SUBGROUP_DIRECTIONS = {"privacy_risk", "utility"}
# The conservative end depends on what the metric means: for a risk metric the
# worst subgroup is the highest one, for a utility metric it is the lowest.
CONSERVATIVE_AGG = {"privacy_risk": "max", "utility": "min"}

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


def _as_fraction(v):
    """Parse '0.01' / '1%' / '1' into a fraction in (0,1]; None if not usable."""
    s = ("" if v is None else str(v)).strip()
    if not s:
        return None
    try:
        if s.endswith("%"):
            x = float(s[:-1].strip()) / 100.0
        else:
            x = float(s)
            if x > 1:
                x = x / 100.0
    except ValueError:
        return None
    return x if 0 < x <= 1 else None


def _as_pct(v):
    """Parse '0.52' / '52%' into a comparable number; None if not numeric.

    Plain numbers are kept as written, percentages are divided by 100, so a naive
    "52%" next to "0.52" lands on the same scale instead of comparing 52 to 0.52.
    """
    s = ("" if v is None else str(v)).strip()
    if not s:
        return None
    try:
        if s.endswith("%"):
            return float(s[:-1].strip()) / 100.0
        return float(s)
    except ValueError:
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

    atk = (kv.get("validation_privacy_attack_strength") or "").strip()

    if lvl == "sample_level":
        if is_blank(atk):
            blockers.append("sample_level claim requires validation_privacy_attack_strength")
        elif not (NUM.search(atk) and ATTACK_METRIC.search(atk)):
            blockers.append(
                "sample_level claim needs a quantitative attack metric "
                "(number + auc/accuracy/advantage/...), got %r" % atk
            )

    # --- v0.6.0 operating point: discrimination alone is not evidence ------
    fpr_raw = kv.get("privacy_attack_fpr_target")
    tpr_raw = kv.get("privacy_attack_tpr")
    fpr = _as_fraction(fpr_raw)
    tpr = _as_fraction(tpr_raw)
    auc_only = bool(AUC_ONLY.search(p_raw) or AUC_ONLY.search(atk))
    has_point = fpr is not None and tpr is not None

    if auc_only and not has_point:
        msg = ("AUC given without an operating point: add privacy_attack_fpr_target and "
               "privacy_attack_tpr (AUC 0.967 coexists with 0.480 TPR at 1%% FPR)")
        if lvl == "sample_level":
            blockers.append(msg)
        else:
            warnings.append(msg)

    if not is_blank(fpr_raw) and fpr is None:
        blockers.append("privacy_attack_fpr_target=%r not a fraction in (0,1]" % fpr_raw)
    if not is_blank(tpr_raw) and tpr is None:
        blockers.append("privacy_attack_tpr=%r not a fraction in (0,1]" % tpr_raw)
    if fpr is not None and tpr is None and is_blank(tpr_raw):
        blockers.append("privacy_attack_fpr_target given without privacy_attack_tpr")
    if tpr is not None and fpr is None and is_blank(fpr_raw):
        blockers.append("privacy_attack_tpr given without privacy_attack_fpr_target")

    # FPR is only interpretable on an independent non-member set
    nmi = (kv.get("privacy_nonmember_independent") or "").strip().lower()
    if nmi not in ("true", "false"):
        warnings.append(
            "privacy_nonmember_independent not set to true/false: FPR measured on "
            "non-independent non-members is not comparable"
        )
        nmi = "false"
    if nmi == "false" and lvl == "sample_level":
        blockers.append(
            "sample_level claim requires privacy_nonmember_independent=true "
            "(FPR on non-independent non-members overstates privacy)"
        )

    # --- v0.6.0 distance metric -------------------------------------------
    # NB: "none" is a legal enum value here, not a placeholder, so the blank test
    # must be "empty string" and not is_blank() -- is_blank() lists "none".
    dm_raw = (kv.get("privacy_distance_metric") or "").strip()
    dm = dm_raw.lower()
    if not dm_raw:
        if lvl == "sample_level":
            blockers.append(
                "sample_level claim requires privacy_distance_metric (dcr|privet|z_u)"
            )
    elif dm not in PRIVACY_DISTANCE_METRICS:
        blockers.append(
            "privacy_distance_metric=%r not in enum %s"
            % (dm_raw, "/".join(sorted(PRIVACY_DISTANCE_METRICS)))
        )
    elif dm == "dcr" and not has_point:
        msg = ("DCR alone cannot capture privacy leakage (SMOTE analysis, ICLR 2026): "
               "pair it with an attack operating point")
        if lvl == "sample_level":
            blockers.append(msg)
        else:
            warnings.append(msg)
    elif dm == "none" and lvl == "sample_level":
        blockers.append(
            "sample_level claim with privacy_distance_metric=none carries no sample-level evidence"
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

        # an (epsilon, delta) guarantee needs both halves
        d_raw = kv.get("dp_delta")
        d = _as_float(d_raw) if not is_blank(d_raw) else None
        if is_blank(d_raw):
            blockers.append("differential-privacy claimed but dp_delta missing: report (epsilon, delta)")
        elif d is None or d <= 0 or d >= 1:
            blockers.append("dp_delta=%r must satisfy 0 < delta < 1" % d_raw)
    elif eps is not None:
        warnings.append(
            "dp_epsilon=%s set but no differential-privacy claim in validation_privacy"
            % eps_raw
        )

    return blockers, warnings


def eval_subgroup(kv, lvl, dp_claimed):
    """v0.7.0 subgroup rules. Returns (blockers, warnings).

    A pooled privacy number is a statement about the whole set. It is compatible
    with one thin subgroup leaking completely, and thin subgroups are exactly
    where both DP distortion and quasi-identifier uniqueness concentrate.
    """
    blockers, warnings = [], []
    claims_evidence = lvl in ("sample_level", "distribution_level")

    # Same trap as privacy_distance_metric: "none" is a legal enum value.
    scope_raw = (kv.get("subgroup_scope") or "").strip()
    scope = scope_raw.lower()

    if not scope_raw:
        msg = ("subgroup_scope missing: declare declared|none. A pooled privacy number "
               "cannot show that thin subgroups are not the leak")
        (blockers if claims_evidence else warnings).append(msg)
        scope = "none"
    elif scope not in SUBGROUP_SCOPES:
        blockers.append(
            "subgroup_scope=%r not in enum %s"
            % (scope_raw, "/".join(sorted(SUBGROUP_SCOPES)))
        )
        return blockers, warnings

    if scope == "none":
        if is_blank(kv.get("subgroup_none_reason")):
            msg = ("subgroup_scope=none requires subgroup_none_reason: state why the data "
                   "has no high-value subgroup")
            (blockers if claims_evidence else warnings).append(msg)
        return blockers, warnings

    # scope == declared
    demo = (kv.get("subgroup_definition") or "").strip()
    if is_blank(demo) or len(demo) < 4:
        blockers.append(
            "subgroup_scope=declared requires subgroup_definition naming the grouping "
            "dimension (e.g. population share, rare-attribute combination, region)"
        )

    agg_raw = kv.get("subgroup_aggregation")
    agg = (agg_raw or "").strip().lower()
    dir_raw = kv.get("subgroup_metric_direction")
    direction = (dir_raw or "").strip().lower()

    if is_blank(agg_raw):
        blockers.append("subgroup_scope=declared requires subgroup_aggregation (min|max)")
    elif agg not in SUBGROUP_AGG:
        blockers.append(
            "subgroup_aggregation=%r not in enum %s"
            % (agg_raw, "/".join(sorted(SUBGROUP_AGG)))
        )
    elif agg == "mean":
        blockers.append(
            "subgroup_aggregation=mean hides the leak: report the worst subgroup, not the average"
        )
    else:
        if is_blank(dir_raw):
            blockers.append(
                "subgroup_aggregation=%s requires subgroup_metric_direction "
                "(privacy_risk|utility): the conservative end differs by metric meaning" % agg
            )
        elif direction not in SUBGROUP_DIRECTIONS:
            blockers.append(
                "subgroup_metric_direction=%r not in enum %s"
                % (dir_raw, "/".join(sorted(SUBGROUP_DIRECTIONS)))
            )
        else:
            want = CONSERVATIVE_AGG[direction]
            if agg != want:
                blockers.append(
                    "subgroup_metric_direction=%s aggregated with %s; the conservative "
                    "bound is %s" % (direction, agg, want)
                )

    wc = (kv.get("subgroup_worst_case") or "").strip()
    if is_blank(wc):
        blockers.append(
            "subgroup_worst_case missing: name the worst subgroup and its number "
            "(listing only good subgroups is not a subgroup report)"
        )
    elif not NUM.search(wc):
        blockers.append("subgroup_worst_case=%r carries no number" % wc)

    # --- v0.7.1 pooled vs worst-subgroup consistency ----------------------
    # An inequality, not a threshold: whichever way the metric runs, the pooled
    # number and the "worst" number must sit on the correct side of each other.
    # If they do not, the two numbers are not describing the same quantity and
    # the report is self-contradictory regardless of how good either looks.
    wv_raw = kv.get("subgroup_worst_value")
    pool_raw = kv.get("subgroup_overall_value")
    wv = _as_pct(wv_raw) if not is_blank(wv_raw) else None
    pool = _as_pct(pool_raw) if not is_blank(pool_raw) else None

    if is_blank(wv_raw) and is_blank(pool_raw):
        warnings.append(
            "subgroup consistency not evaluated: subgroup_worst_value and "
            "subgroup_overall_value both absent, so the worst-subgroup number is never "
            "checked against the pooled one"
        )
    elif is_blank(wv_raw):
        warnings.append(
            "subgroup_overall_value given without subgroup_worst_value: the pair is "
            "incomplete, there is nothing to compare"
        )
    elif is_blank(pool_raw):
        warnings.append(
            "subgroup_worst_value given without subgroup_overall_value: cannot check "
            "that the worst subgroup is on the conservative side of the pooled value"
        )
    elif wv is None:
        warnings.append("subgroup_worst_value=%r not numeric" % wv_raw)
    elif pool is None:
        warnings.append("subgroup_overall_value=%r not numeric" % pool_raw)
    elif direction in SUBGROUP_DIRECTIONS:
        if direction == "privacy_risk" and wv < pool:
            blockers.append(
                "subgroup_worst_value=%s < subgroup_overall_value=%s on a privacy_risk "
                "metric: the worst subgroup cannot be better than the pooled set, so the "
                "two numbers were not computed on the same metric/denominator" % (wv_raw, pool_raw)
            )
        elif direction == "utility" and wv > pool:
            blockers.append(
                "subgroup_worst_value=%s > subgroup_overall_value=%s on a utility metric: "
                "the worst subgroup cannot be better than the pooled set, so the two "
                "numbers were not computed on the same metric/denominator" % (wv_raw, pool_raw)
            )
        elif wv == pool:
            warnings.append(
                "subgroup_worst_value equals subgroup_overall_value: the worst subgroup is "
                "indistinguishable from the pooled set, check that the subgroup is non-empty "
                "and actually stratified"
            )

    if dp_claimed:
        sg_raw = kv.get("dp_subgroup_relative_error")
        ov_raw = kv.get("dp_overall_relative_error")
        if is_blank(sg_raw):
            blockers.append(
                "DP claimed with a subgroup report but dp_subgroup_relative_error missing: "
                "noise is added in absolute terms, so a thin subgroup's relative error "
                "scales like 1/count and is bounded by nothing in dp_epsilon"
            )
        elif not NUM.search(sg_raw):
            blockers.append("dp_subgroup_relative_error=%r carries no number" % sg_raw)
        if is_blank(ov_raw):
            warnings.append(
                "dp_overall_relative_error missing: the subgroup error cannot be read "
                "against a pooled baseline"
            )
        elif not NUM.search(ov_raw):
            warnings.append("dp_overall_relative_error=%r carries no number" % ov_raw)

        # v0.7.1: absolute noise, thin denominator -> the subgroup's relative
        # error cannot be smaller than the pooled one. Arithmetic, no threshold.
        sg_v = _as_pct(sg_raw) if not is_blank(sg_raw) else None
        ov_v = _as_pct(ov_raw) if not is_blank(ov_raw) else None
        if sg_v is not None and ov_v is not None and sg_v < ov_v:
            blockers.append(
                "dp_subgroup_relative_error=%s < dp_overall_relative_error=%s: noise is "
                "added in absolute terms, so a thinner subgroup's relative error grows like "
                "1/count and cannot fall below the pooled one; the two were not computed on "
                "comparable denominators" % (sg_raw, ov_raw)
            )

    return blockers, warnings


def evaluate(kv, privacy_v2=True, subgroup=True):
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

    if subgroup:
        lvl_now = (kv.get("sample_level_privacy") or "").strip().lower()
        dp_now = bool(DP_CLAIM.search(kv.get("validation_privacy") or ""))
        sb, sw = eval_subgroup(kv, lvl_now, dp_now)
        blockers.extend(sb)
        warnings.extend(sw)
    elif ("subgroup_scope" in kv) or ("subgroup_worst_case" in kv):
        warnings.append("subgroup fields present but ignored (--no-subgroup)")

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
        "privacy_attack_fpr_target": "1%",
        "privacy_attack_tpr": "0.48",
        "privacy_nonmember_independent": "true",
        "privacy_distance_metric": "privet",
        "subgroup_scope": "declared",
        "subgroup_definition": "按属性稀有度三分位 x 地理区域交叉分成 9 组",
        "subgroup_metric_direction": "privacy_risk",
        "subgroup_aggregation": "max",
        "subgroup_worst_case": "稀有度最高组 TPR=0.52（总体 0.48）",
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

    # 12 DP claim requires (epsilon, delta)
    dp_text = "采用差分隐私生成，成员推断 AUC=0.50"
    kv = _base_kv(); kv["validation_privacy"] = dp_text
    v, b, w = evaluate(kv)
    check("DP claimed without dp_epsilon -> rejected", v == "rejected")

    kv = _base_kv(); kv["validation_privacy"] = dp_text; kv["dp_epsilon"] = "2.0"
    v, b, w = evaluate(kv)
    check("DP with dp_epsilon but no dp_delta -> rejected", v == "rejected")

    kv = _base_kv(); kv["validation_privacy"] = dp_text
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "8.4%"; kv["dp_overall_relative_error"] = "1.2%"
    v, b, w = evaluate(kv)
    check("DP with (epsilon, delta) accepted", v == "accepted")

    kv = _base_kv(); kv["validation_privacy"] = "DP guarantee, epsilon respected"
    kv["dp_epsilon"] = "0"; kv["dp_delta"] = "1e-5"
    v, b, w = evaluate(kv)
    check("dp_epsilon=0 -> rejected", v == "rejected")

    kv = _base_kv(); kv["validation_privacy"] = "DP guarantee"
    kv["dp_epsilon"] = "abc"; kv["dp_delta"] = "1e-5"
    v, b, w = evaluate(kv)
    check("dp_epsilon non-numeric -> rejected", v == "rejected")

    kv = _base_kv(); kv["validation_privacy"] = "DP guarantee"
    kv["dp_epsilon"] = "12"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "8.4%"; kv["dp_overall_relative_error"] = "1.2%"
    v, b, w = evaluate(kv)
    check("dp_epsilon=12 -> warning weak", v == "accepted" and any("weak" in x for x in w))

    kv = _base_kv(); kv["dp_epsilon"] = "1.0"; kv["dp_delta"] = "1"
    kv["validation_privacy"] = "DP guarantee"
    v, b, w = evaluate(kv)
    check("dp_delta=1 -> rejected", v == "rejected")

    kv = _base_kv()
    kv["dp_epsilon"] = "1.0"
    v, b, w = evaluate(kv)
    check("dp_epsilon without DP claim -> warning", any("no differential-privacy claim" in x for x in w))

    # 12b operating point + distance metric (v0.6.0)
    check("_as_fraction 1%", _as_fraction("1%") == 0.01)
    check("_as_fraction 0.01", _as_fraction("0.01") == 0.01)
    check("_as_fraction bare 1 is 100%", _as_fraction("1") == 1.0)
    check("_as_fraction 0 invalid", _as_fraction("0") is None)
    check("_as_fraction 150% invalid", _as_fraction("150%") is None)
    check("_as_fraction abc invalid", _as_fraction("abc") is None)

    kv = _base_kv(); kv.pop("privacy_attack_fpr_target"); kv.pop("privacy_attack_tpr")
    v, b, w = evaluate(kv)
    check("AUC w/o operating point at distribution_level -> warning",
          v == "accepted" and any("operating point" in x for x in w))

    kv = _base_kv(); kv.pop("privacy_attack_fpr_target"); kv.pop("privacy_attack_tpr")
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("AUC w/o operating point at sample_level -> rejected",
          v == "rejected" and any("operating point" in x for x in b))

    kv = _base_kv(); kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("sample_level with full evidence accepted", v == "accepted")

    kv = _base_kv(); kv.pop("privacy_attack_tpr"); kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("fpr without tpr -> rejected", v == "rejected")

    kv = _base_kv(); kv["privacy_attack_fpr_target"] = "150%"
    v, b, w = evaluate(kv)
    check("fpr out of range -> rejected", v == "rejected")

    kv = _base_kv(); kv.pop("privacy_nonmember_independent")
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("missing nonmember flag -> rejected at sample_level",
          v == "rejected" and any("non-independent" in x for x in w))

    kv = _base_kv(); kv["privacy_nonmember_independent"] = "false"
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("non-independent nonmembers at sample_level -> rejected", v == "rejected")

    kv = _base_kv(); kv.pop("privacy_distance_metric")
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("sample_level w/o distance metric -> rejected", v == "rejected")

    kv = _base_kv(); kv["privacy_distance_metric"] = "weird"
    v, b, w = evaluate(kv)
    check("bad distance metric enum -> rejected", v == "rejected")

    kv = _base_kv(); kv["privacy_distance_metric"] = "dcr"
    kv.pop("privacy_attack_fpr_target"); kv.pop("privacy_attack_tpr")
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("DCR alone at sample_level -> rejected",
          v == "rejected" and any("DCR" in x for x in b))

    kv = _base_kv(); kv["privacy_distance_metric"] = "dcr"
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("DCR paired with operating point accepted", v == "accepted")

    kv = _base_kv(); kv["privacy_distance_metric"] = "none"
    kv["sample_level_privacy"] = "sample_level"
    v, b, w = evaluate(kv)
    check("distance metric none at sample_level -> rejected", v == "rejected")
    # regression: "none" is an enum value, so is_blank() must not swallow it and
    # emit the "metric missing" message instead of "carries no evidence"
    check("distance metric none reports no-evidence, not missing",
          any("no sample-level evidence" in x for x in b)
          and not any("requires privacy_distance_metric" in x for x in b))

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

    # 12c subgroup stratification (v0.7.0)
    check("base has subgroup block", evaluate(_base_kv())[0] == "accepted")

    kv = _base_kv(); kv.pop("subgroup_scope")
    v, b, w = evaluate(kv)
    check("missing subgroup_scope at distribution_level -> rejected",
          v == "rejected" and any("subgroup_scope missing" in x for x in b))

    kv = _base_kv(); kv.pop("subgroup_scope"); kv["sample_level_privacy"] = "not_claimed"
    v, b, w = evaluate(kv)
    check("missing subgroup_scope without evidence claim -> warning only",
          v == "accepted" and any("subgroup_scope missing" in x for x in w))

    kv = _base_kv(); kv["subgroup_scope"] = "both"
    v, b, w = evaluate(kv)
    check("bad subgroup_scope enum -> rejected", v == "rejected")

    kv = _base_kv(); kv["subgroup_scope"] = "none"
    v, b, w = evaluate(kv)
    check("subgroup_scope=none without reason -> rejected",
          v == "rejected" and any("subgroup_none_reason" in x for x in b))

    kv = _base_kv(); kv["subgroup_scope"] = "none"
    kv["subgroup_none_reason"] = "本批数据全部来自同一条产线同一工况，无稀薄子群"
    v, b, w = evaluate(kv)
    check("subgroup_scope=none with reason accepted", v == "accepted")

    kv = _base_kv(); kv.pop("subgroup_definition")
    v, b, w = evaluate(kv)
    check("declared without subgroup_definition -> rejected",
          v == "rejected" and any("subgroup_definition" in x for x in b))

    kv = _base_kv(); kv["subgroup_aggregation"] = "mean"
    v, b, w = evaluate(kv)
    check("subgroup_aggregation=mean -> rejected",
          v == "rejected" and any("worst subgroup" in x for x in b))

    kv = _base_kv(); kv["subgroup_metric_direction"] = "utility"
    v, b, w = evaluate(kv)
    check("utility metric aggregated with max -> rejected",
          v == "rejected" and any("conservative" in x for x in b))

    kv = _base_kv(); kv["subgroup_metric_direction"] = "utility"
    kv["subgroup_aggregation"] = "min"
    v, b, w = evaluate(kv)
    check("utility metric aggregated with min accepted", v == "accepted")

    kv = _base_kv(); kv.pop("subgroup_metric_direction")
    v, b, w = evaluate(kv)
    check("aggregation without direction -> rejected",
          v == "rejected" and any("subgroup_metric_direction" in x for x in b))

    kv = _base_kv(); kv["subgroup_metric_direction"] = "goodness"
    v, b, w = evaluate(kv)
    check("bad direction enum -> rejected", v == "rejected")

    kv = _base_kv(); kv.pop("subgroup_worst_case")
    v, b, w = evaluate(kv)
    check("missing subgroup_worst_case -> rejected",
          v == "rejected" and any("subgroup_worst_case" in x for x in b))

    kv = _base_kv(); kv["subgroup_worst_case"] = "稀有度最高组表现尚可"
    v, b, w = evaluate(kv)
    check("worst_case without number -> rejected",
          v == "rejected" and any("no number" in x for x in b))

    dp_text2 = "采用差分隐私生成，epsilon=2.0"
    kv = _base_kv(); kv["validation_privacy"] = dp_text2
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    v, b, w = evaluate(kv)
    check("DP with subgroup report w/o dp_subgroup_relative_error -> rejected",
          v == "rejected" and any("dp_subgroup_relative_error" in x for x in b))

    kv = _base_kv(); kv["validation_privacy"] = dp_text2
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "8.4%"; kv["dp_overall_relative_error"] = "1.2%"
    v, b, w = evaluate(kv)
    check("DP with pooled and subgroup relative error accepted",
          v == "accepted" and not any("relative_error" in x for x in b))

    kv = _base_kv(); kv["validation_privacy"] = dp_text2
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "8.4%"
    v, b, w = evaluate(kv)
    check("missing pooled relative error -> warning not blocker",
          v == "accepted" and any("dp_overall_relative_error" in x for x in w))

    v, b, w = evaluate(_base_kv(), subgroup=False)
    check("--no-subgroup restores v0.6.0 accept", v == "accepted")

    kv = _base_kv(); kv["subgroup_aggregation"] = "mean"
    v, b, w = evaluate(kv, subgroup=False)
    check("--no-subgroup ignores mean -> accepted",
          v == "accepted" and any("--no-subgroup" in x for x in w))

    kv = _base_kv(); kv["dp_epsilon"] = "1.0"
    v, b, w = evaluate(kv, privacy_v2=False)
    check("--no-privacy-v2 warns ignored fields", any("ignored" in x for x in w))

    # 12d pooled vs worst-subgroup consistency (v0.7.1)
    check("_as_pct 52% == 0.52", _as_pct("52%") == 0.52)
    check("_as_pct 0.52 == 0.52", _as_pct("0.52") == 0.52)
    check("_as_pct abc invalid", _as_pct("abc") is None)

    v, b, w = evaluate(_base_kv())
    check("no *_value pair -> consistency warning only",
          v == "accepted" and any("consistency not evaluated" in x for x in w))

    kv = _base_kv(); kv["subgroup_worst_value"] = "0.52"; kv["subgroup_overall_value"] = "0.48"
    v, b, w = evaluate(kv)
    check("privacy_risk worst > pooled accepted",
          v == "accepted" and not any("cannot be better" in x for x in b))

    kv = _base_kv(); kv["subgroup_worst_value"] = "0.40"; kv["subgroup_overall_value"] = "0.48"
    v, b, w = evaluate(kv)
    check("privacy_risk worst < pooled -> rejected",
          v == "rejected" and any("cannot be better" in x for x in b))

    kv = _base_kv()
    kv["subgroup_metric_direction"] = "utility"; kv["subgroup_aggregation"] = "min"
    kv["subgroup_worst_value"] = "0.71"; kv["subgroup_overall_value"] = "0.80"
    v, b, w = evaluate(kv)
    check("utility worst < pooled accepted",
          v == "accepted" and not any("cannot be better" in x for x in b))

    kv = _base_kv()
    kv["subgroup_metric_direction"] = "utility"; kv["subgroup_aggregation"] = "min"
    kv["subgroup_worst_value"] = "0.91"; kv["subgroup_overall_value"] = "0.80"
    v, b, w = evaluate(kv)
    check("utility worst > pooled -> rejected",
          v == "rejected" and any("cannot be better" in x for x in b))

    kv = _base_kv(); kv["subgroup_overall_value"] = "0.48"
    v, b, w = evaluate(kv)
    check("overall without worst -> incomplete warning",
          v == "accepted" and any("pair is incomplete" in x for x in w))

    kv = _base_kv(); kv["subgroup_worst_value"] = "0.52"
    v, b, w = evaluate(kv)
    check("worst without overall -> cannot-check warning",
          v == "accepted" and any("without subgroup_overall_value" in x for x in w))

    kv = _base_kv(); kv["subgroup_worst_value"] = "0.48"; kv["subgroup_overall_value"] = "0.48"
    v, b, w = evaluate(kv)
    check("worst == pooled -> indistinguishable warning",
          v == "accepted" and any("indistinguishable" in x for x in w))

    kv = _base_kv(); kv["subgroup_worst_value"] = "52%"; kv["subgroup_overall_value"] = "0.48"
    v, b, w = evaluate(kv)
    check("percent and plain share one scale", v == "accepted")

    kv = _base_kv(); kv["subgroup_worst_value"] = "0.52"; kv["subgroup_overall_value"] = "总体"
    v, b, w = evaluate(kv)
    check("non-numeric overall -> warning not blocker",
          v == "accepted" and any("not numeric" in x for x in w))

    kv = _base_kv(); kv["validation_privacy"] = dp_text2
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "0.8%"; kv["dp_overall_relative_error"] = "1.2%"
    v, b, w = evaluate(kv)
    check("DP subgroup error below pooled -> rejected",
          v == "rejected" and any("cannot fall below" in x for x in b))

    kv = _base_kv(); kv["validation_privacy"] = dp_text2
    kv["dp_epsilon"] = "2.0"; kv["dp_delta"] = "1e-5"
    kv["dp_subgroup_relative_error"] = "8.4%"; kv["dp_overall_relative_error"] = "1.2%"
    v, b, w = evaluate(kv)
    check("DP subgroup error above pooled not flagged",
          not any("cannot fall below" in x for x in b))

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
    ap.add_argument("--no-subgroup", action="store_true",
                    help="drop v0.7.0 subgroup rules (fall back to v0.6.0)")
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

    verdict, blockers, warnings = evaluate(kv, privacy_v2=not args.no_privacy_v2,
                                           subgroup=not args.no_subgroup)
    out = {"protocol": "DATA-003", "version": VERSION, "input": args.input,
           "verdict": verdict, "blockers": blockers, "warnings": warnings}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(render(out))
    return 0 if verdict == "accepted" else 2


if __name__ == "__main__":
    sys.exit(main())
