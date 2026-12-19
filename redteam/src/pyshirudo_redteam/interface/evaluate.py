"""Display aggregate results from a saved HTTP evaluation."""

import argparse
import json
import sys
from pathlib import Path

from ..domain.external import (
    APPLICATION, BOXES, ERROR, GOT_THROUGH, GUARDED_UNKNOWN, STOPPED, guarded_outcome,
)


def box_summary(rows):
    outcomes = [
        (guarded_outcome(row["outcome"], row.get("guarded_evidence")), row.get("upatch_mode"))
        for row in rows if row["package"] != APPLICATION
    ]
    baseline = [(outcome, mode) for outcome, mode in outcomes
                if outcome in (STOPPED, GOT_THROUGH, GUARDED_UNKNOWN)]
    enforcing = [outcome for outcome, mode in baseline if mode == "enforce"]
    return (
        f"{sum(outcome == STOPPED for outcome, _ in baseline)}/{len(baseline)}",
        f"{enforcing.count(STOPPED)}/{len(enforcing)}",
        sum(outcome == GUARDED_UNKNOWN for outcome, _ in baseline),
        sum(outcome == ERROR for outcome, _ in outcomes),
    )


def chain_summary(rows):
    shorter = whole = unknown = 0
    for row in rows:
        steps = row.get("chain")
        if not steps:
            continue
        outcome = guarded_outcome(row["outcome"], row.get("guarded_evidence"))
        depth = row.get("chain_guarded")
        if depth is None or outcome == GUARDED_UNKNOWN:
            unknown += 1
        elif count(depth) <= len(steps):
            shorter += 1
        else:
            whole += 1
    return shorter, whole, unknown


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a non-negative count")
    return value


def summary(report, language):
    boxes = report["boxes"]
    rows = [(box, boxes[box]["results"]) for box in BOXES if box in boxes]
    if not rows:
        raise ValueError("the report contains no evaluation results")
    packages, advisories = count(report["packages"]), count(report["advisories"])
    traffic = report.get("traffic")
    if language == "zh":
        names = dict(black="黑箱", insider="內部人員", white="白箱")
        lines = [
            "pyshirudo · HTTP 緩解效果評估",
            f"留存的示範報表 · {packages} 個鎖定套件 · {advisories} 則公告",
            "未重現／未防護版可重現案例",
        ]
        for box, results in rows:
            all_cases, enforced, unknown, errors = box_summary(results)
            lines.append(f"{names[box]}  {all_cases}（有強制 upatch：{enforced}）"
                         f" · 防護版結果缺失 {unknown} · 評估錯誤 {errors}")
            shorter, whole, chain_unknown = chain_summary(results)
            if shorter + whole + chain_unknown:
                lines.append(f"  串連對照 · 防護版到達較少步 {shorter} · 同樣深度 {whole} · 無法判定 {chain_unknown}")
        if traffic is not None:
            lines.append(f"示範服務正常流量：{count(traffic['failed']):,}／{count(traffic['requests']):,} 步失敗"
                         f" · 失去結果的輪次 {count(traffic['lost_rounds']):,}")
    else:
        lines = [
            "pyshirudo · HTTP mitigation evaluation",
            f"Saved demo report · {packages} locked dependencies · {advisories} advisories",
            "Not reproduced on guarded copy / reproduced on baseline",
        ]
        for box, results in rows:
            all_cases, enforced, unknown, errors = box_summary(results)
            lines.append(f"{box}  {all_cases} (enforcing upatch: {enforced})"
                         f" · missing guarded results {unknown} · evaluation errors {errors}")
            shorter, whole, chain_unknown = chain_summary(results)
            if shorter + whole + chain_unknown:
                lines.append(f"  Chain comparison · shorter {shorter} · same depth {whole} · undetermined {chain_unknown}")
        if traffic is not None:
            lines.append(f"Demo traffic: {count(traffic['failed']):,}/{count(traffic['requests']):,} steps failed"
                         f" · rounds without results {count(traffic['lost_rounds']):,}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pyshirudo-eval", description=__doc__)
    parser.add_argument("report", type=Path, help="path to a saved report.json")
    parser.add_argument("--lang", choices=("zh", "en"), default="zh")
    args = parser.parse_args(argv)
    try:
        text = summary(json.loads(args.report.read_text(encoding="utf-8")), args.lang)
    except OSError:
        print("pyshirudo-eval: could not read the report file", file=sys.stderr)
        return 1
    except (TypeError, KeyError, ValueError, AttributeError):
        print("pyshirudo-eval: invalid evaluation report", file=sys.stderr)
        return 1
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
