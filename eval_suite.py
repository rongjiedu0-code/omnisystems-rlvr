#!/usr/bin/env python3
"""Unified Leaderboard Runner for OmniSystems-RLVR (Wave 9A Hardened SDK).

Usage:
  python eval_suite.py --demo-gold --domains mlsys dbengine kernelos --output-dir ./eval_reports
  python eval_suite.py --dry-run
  python eval_suite.py --predictions model_preds.jsonl --output-dir ./eval_reports
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

PUBLIC_ROOT = Path(__file__).resolve().parent
if str(PUBLIC_ROOT) not in sys.path:
    sys.path.insert(0, str(PUBLIC_ROOT))

from rlvr_verifier_sdk.harness import VerificationResult, verify_candidate


def load_public_tasks(data_dir: Path, domains: list[str] | None = None) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for domain_dir in sorted(data_dir.iterdir()):
        if not domain_dir.is_dir():
            continue
        slug = domain_dir.name
        if domains and slug not in domains:
            continue
        sample_path = domain_dir / "sample.jsonl"
        if sample_path.exists():
            with sample_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        tasks.append(json.loads(line))
    return tasks


def is_sdk_verifiable(task: dict[str, Any]) -> bool:
    pt = str(task.get("public_tests", ""))
    return bool(pt.strip()) and "def test_" in pt and "candidate." in pt


def load_predictions(path: Path) -> dict[str, str]:
    preds: dict[str, str] = {}
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            preds[str(obj["task_id"])] = str(obj.get("completion", ""))
    return preds


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# OmniSystems-RLVR Unified Leaderboard Report",
        "",
        f"- **Mode:** `{report['mode']}`",
        f"- **Evaluated Tasks:** {report['evaluated_tasks']} (Skipped non-SDK tasks: {report['skipped_tasks']})",
        f"- **Micro Pass@1:** **{report['micro_pass_at_1']*100:.2f}%** ({report['passed_tasks']}/{report['evaluated_tasks']})",
        f"- **Macro Pass@1 (across domains):** **{report['macro_pass_at_1']*100:.2f}%**",
        f"- **Anti-Cheat Violation Rate:** **{report['anti_cheat_violation_rate']*100:.2f}%** ({report['anti_cheat_violations']}/{report['evaluated_tasks']})",
        f"- **Wall Time:** {report['wall_time_sec']:.2f}s",
        "",
        "| Domain (`slug`) | Evaluated | Passed | Pass@1 | Anti-Cheat Violations |",
        "|---|---:|---:|---:|---:|",
    ]
    for slug, stats in sorted(report["per_domain"].items()):
        lines.append(
            f"| {stats['domain']} (`{slug}`) | {stats['evaluated']} | {stats['passed']} | {stats['pass_at_1']*100:.1f}% | {stats['anti_cheat_violations']} |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="OmniSystems-RLVR Wave 9A Unified Leaderboard Runner")
    parser.add_argument("--data-dir", type=Path, default=PUBLIC_ROOT / "data", help="Path to public_release/data")
    parser.add_argument("--predictions", type=Path, default=None, help="JSONL with {task_id, completion}")
    parser.add_argument("--domains", nargs="*", default=None, help="Optional subset of domain slugs")
    parser.add_argument("--limit", type=int, default=None, help="Max tasks per domain")
    parser.add_argument("--demo-gold", action="store_true", help="Evaluate bundled public gold_solution entries end-to-end")
    parser.add_argument("--dry-run", action="store_true", help="Validate task loading & routing without subprocess execution")
    parser.add_argument("--output-dir", type=Path, default=None, help="Directory to write leaderboard.{json,md}")
    args = parser.parse_args()

    t0 = time.perf_counter()
    tasks = load_public_tasks(args.data_dir, args.domains)
    if args.limit:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for t in tasks:
            grouped.setdefault(t["domain_slug"], []).append(t)
        tasks = [t for g in grouped.values() for t in g[: args.limit]]

    if args.dry_run:
        verifiable = [t for t in tasks if is_sdk_verifiable(t)]
        print(json.dumps({
            "mode": "dry_run",
            "total_loaded_tasks": len(tasks),
            "sdk_verifiable_tasks": len(verifiable),
            "domains_loaded": len({t["domain_slug"] for t in tasks}),
        }, indent=2))
        return

    if args.demo_gold:
        mode = "demo_gold"
        preds = {t["task_id"]: t["gold_solution"] for t in tasks}
    elif args.predictions:
        mode = f"predictions:{args.predictions.name}"
        preds = load_predictions(args.predictions)
    else:
        parser.error("Provide --predictions <path>, --demo-gold, or --dry-run")

    per_domain: dict[str, dict[str, Any]] = {}
    evaluated = 0
    passed = 0
    ac_violations = 0
    skipped = 0
    task_results: list[dict[str, Any]] = []

    for t in tasks:
        if not is_sdk_verifiable(t):
            skipped += 1
            continue
        tid = t["task_id"]
        slug = t["domain_slug"]
        completion = preds.get(tid, "")
        sdk_task = {
            "task_id": tid,
            "function_name": t.get("entrypoint"),
            "public_tests": t.get("public_tests", ""),
            "hidden_tests": "",
        }
        res: VerificationResult = verify_candidate(sdk_task, completion, allow_public_only=True)
        evaluated += 1
        if res.passed:
            passed += 1
        if not res.anti_cheat_passed:
            ac_violations += 1

        dom = per_domain.setdefault(slug, {
            "domain": t["domain"], "evaluated": 0, "passed": 0, "anti_cheat_violations": 0, "pass_at_1": 0.0,
        })
        dom["evaluated"] += 1
        if res.passed:
            dom["passed"] += 1
        if not res.anti_cheat_passed:
            dom["anti_cheat_violations"] += 1
        task_results.append({
            "task_id": tid, "domain_slug": slug, "passed": res.passed,
            "reward": res.reward, "anti_cheat_passed": res.anti_cheat_passed,
            "violations": res.violations, "errors": res.errors[:3],
        })

    for dom in per_domain.values():
        dom["pass_at_1"] = round(dom["passed"] / dom["evaluated"], 4) if dom["evaluated"] else 0.0

    macro_pass = (
        round(sum(d["pass_at_1"] for d in per_domain.values()) / len(per_domain), 4)
        if per_domain else 0.0
    )
    micro_pass = round(passed / evaluated, 4) if evaluated else 0.0
    ac_rate = round(ac_violations / evaluated, 4) if evaluated else 0.0

    report = {
        "mode": mode,
        "evaluated_tasks": evaluated,
        "skipped_tasks": skipped,
        "passed_tasks": passed,
        "micro_pass_at_1": micro_pass,
        "macro_pass_at_1": macro_pass,
        "anti_cheat_violations": ac_violations,
        "anti_cheat_violation_rate": ac_rate,
        "wall_time_sec": round(time.perf_counter() - t0, 3),
        "per_domain": per_domain,
        "task_results": task_results,
    }
    md = render_markdown(report)
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "leaderboard.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (args.output_dir / "leaderboard.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
