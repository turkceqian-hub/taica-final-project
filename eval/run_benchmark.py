"""自動化多模式安全審查評測腳本（支援 bandit_only / pure_llm / hybrid 比較）。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv

# 確保可直接從專案根目錄或 eval/ 執行
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.benchmark_cases import BENCHMARK_CASES, BenchmarkCase  # noqa: E402
from src.agent.pipeline import SecurityAuditPipeline  # noqa: E402
from src.llm_client import LLMClient, LLMConfig  # noqa: E402
from src.schemas import PipelineResult  # noqa: E402

ModeType = Literal["bandit_only", "pure_llm", "hybrid"]


def _evaluate_case(case: BenchmarkCase, result: PipelineResult) -> dict[str, Any]:
    """評估單一案例的 TP/FP/FN/TN 與修補驗證通過情形。"""
    confirmed = result.audit_report.confirmed_findings
    detected_cwes = sorted({f.cwe_id.value for f in confirmed})
    has_finding = len(confirmed) > 0

    if case.expected_vulnerable:
        cwe_matched = any(cwe in case.expected_cwes for cwe in detected_cwes)
        # 若模型偵測出確認漏洞且命中預期 CWE，判為 TP；否則 FN
        outcome = "TP" if (has_finding and cwe_matched) else "FN"
    else:
        outcome = "FP" if has_finding else "TN"

    # 計算修補驗證通過統計（僅針對有執行 Patch 的檔案）
    patch_total = len(result.patch_results)
    syntax_passed = 0
    bandit_rescan_passed = 0
    full_patch_passed = 0

    for pr in result.patch_results.values():
        if pr.passed:
            full_patch_passed += 1
        if pr.attempts:
            last_checks = {c.name: c.passed for c in pr.attempts[-1].checks}
            if last_checks.get("AST 語法檢查", False):
                syntax_passed += 1
            if last_checks.get("Bandit 安全性複掃", False):
                bandit_rescan_passed += 1

    return {
        "case_id": case.case_id,
        "name": case.name,
        "expected_vulnerable": case.expected_vulnerable,
        "expected_cwes": list(case.expected_cwes),
        "detected_cwes": detected_cwes,
        "confirmed_count": len(confirmed),
        "dismissed_fp_count": len(result.audit_report.dismissed_findings),
        "bandit_raw_count": len(result.bandit_findings),
        "outcome": outcome,
        "elapsed_sec": result.total_elapsed_sec,
        "total_tokens": result.token_usage.total_tokens,
        "patch_total": patch_total,
        "patch_syntax_passed": syntax_passed,
        "patch_bandit_passed": bandit_rescan_passed,
        "patch_full_passed": full_patch_passed,
    }


def _aggregate_mode_metrics(mode: str, case_rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in case_rows if r["outcome"] == "TP")
    fp = sum(1 for r in case_rows if r["outcome"] == "FP")
    fn = sum(1 for r in case_rows if r["outcome"] == "FN")
    tn = sum(1 for r in case_rows if r["outcome"] == "TN")

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    total_patch_files = sum(r["patch_total"] for r in case_rows)
    total_syntax_pass = sum(r["patch_syntax_passed"] for r in case_rows)
    total_bandit_pass = sum(r["patch_bandit_passed"] for r in case_rows)
    total_full_pass = sum(r["patch_full_passed"] for r in case_rows)

    avg_latency = (
        sum(r["elapsed_sec"] for r in case_rows) / len(case_rows)
        if case_rows
        else 0.0
    )
    total_tokens = sum(r["total_tokens"] for r in case_rows)

    return {
        "mode": mode,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "patch_files": total_patch_files,
        "patch_syntax_pass_rate": round(total_syntax_pass / total_patch_files, 4)
        if total_patch_files > 0
        else None,
        "patch_bandit_pass_rate": round(total_bandit_pass / total_patch_files, 4)
        if total_patch_files > 0
        else None,
        "patch_full_pass_rate": round(total_full_pass / total_patch_files, 4)
        if total_patch_files > 0
        else None,
        "avg_latency_sec": round(avg_latency, 3),
        "total_tokens": total_tokens,
    }


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "N/A"
    return f"{value * 100:.1f}%"


def render_markdown_summary(
    summaries: list[dict[str, Any]],
    per_mode_cases: dict[str, list[dict[str, Any]]],
    meta: dict[str, Any],
) -> str:
    lines: list[str] = [
        "# AI Code Security Reviewer 自動化評測結果",
        "",
        f"- **執行時間**：{meta['timestamp']}",
        f"- **模型**：`{meta['model']}` (`{meta['base_url']}`)",
        f"- **案例數**：{meta['case_count']}（6 漏洞案例 + 4 安全負樣本）",
        "",
        "## 模式整體指標對照表",
        "",
        "| Mode | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Patch Syntax Pass | Bandit Re-scan Pass | Avg Latency (s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for s in summaries:
        lines.append(
            f"| `{s['mode']}` | {s['tp']} | {s['fp']} | {s['fn']} | {s['tn']} "
            f"| {_fmt_pct(s['precision'])} | {_fmt_pct(s['recall'])} | {_fmt_pct(s['f1'])} "
            f"| {_fmt_pct(s['fpr'])} | {_fmt_pct(s['patch_syntax_pass_rate'])} "
            f"| {_fmt_pct(s['patch_bandit_pass_rate'])} | {s['avg_latency_sec']:.2f} |"
        )

    lines.extend(["", "## 各案例明細", ""])
    for mode, rows in per_mode_cases.items():
        lines.append(f"### Mode: `{mode}`")
        lines.append("")
        lines.append("| Case ID | 案例名稱 | 預期 | 判定 | 檢出 CWE | 耗時 (s) |")
        lines.append("| --- | --- | --- | --- | --- | ---: |")
        for r in rows:
            exp = "漏洞" if r["expected_vulnerable"] else "安全"
            cwes = ", ".join(r["detected_cwes"]) if r["detected_cwes"] else "-"
            lines.append(
                f"| `{r['case_id']}` | {r['name']} | {exp} | **{r['outcome']}** | {cwes} | {r['elapsed_sec']:.2f} |"
            )
        lines.append("")

    return "\n".join(lines)


def run_benchmark(
    modes: list[ModeType],
    base_url: str,
    api_key: str,
    model: str,
    num_ctx: int = 16384,
    auto_patch: bool = True,
    max_verify_retries: int = 2,
    output_dir: Path = PROJECT_ROOT / "eval",
) -> dict[str, Any]:
    """執行評測並輸出 `results.json` 與 `results.md`。"""
    summaries: list[dict[str, Any]] = []
    per_mode_cases: dict[str, list[dict[str, Any]]] = {}

    llm_client: LLMClient | None = None
    if any(m != "bandit_only" for m in modes):
        cfg = LLMConfig(
            provider="Ollama (本機 / 桌機區網)" if ":11434" in base_url else "自訂 OpenAI-Compatible",
            base_url=base_url,
            api_key=api_key,
            model=model,
            num_ctx=num_ctx,
        )
        llm_client = LLMClient(cfg)

    for mode in modes:
        print(f"\n>>> 開始評測模式: {mode}（共 {len(BENCHMARK_CASES)} 個案例）...", flush=True)
        pipeline = SecurityAuditPipeline(
            llm_client=None if mode == "bandit_only" else llm_client,
            scan_mode=mode,
            auto_patch=(auto_patch and mode != "bandit_only"),
            max_verify_retries=max_verify_retries,
        )
        rows: list[dict[str, Any]] = []
        for case in BENCHMARK_CASES:
            result = pipeline.run(case.files)
            row = _evaluate_case(case, result)
            rows.append(row)
            print(
                f"  - [{row['outcome']}] {case.case_id:<32} "
                f"CWE={row['detected_cwes']} ({row['elapsed_sec']:.2f}s)",
                flush=True,
            )
        per_mode_cases[mode] = rows
        summaries.append(_aggregate_mode_metrics(mode, rows))

    meta = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "base_url": base_url,
        "model": model if any(m != "bandit_only" for m in modes) else "Bandit SAST Only",
        "num_ctx": num_ctx,
        "modes": modes,
        "case_count": len(BENCHMARK_CASES),
    }

    payload = {
        "meta": meta,
        "summaries": summaries,
        "cases": per_mode_cases,
    }

    md_text = render_markdown_summary(summaries, per_mode_cases, meta)

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "results.json"
    md_path = output_dir / "results.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(md_text, encoding="utf-8")

    print("\n" + md_text)
    print(f"結果已寫入：\n- {json_path}\n- {md_path}")
    return payload


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    load_dotenv(PROJECT_ROOT / ".env")
    parser = argparse.ArgumentParser(
        description="AI Code Security Reviewer 自動化評測腳本"
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("LLM_BASE_URL", "http://localhost:11434/v1"),
        help="OpenAI-Compatible API Base URL",
    )
    parser.add_argument(
        "--api-key",
        default=os.getenv("LLM_API_KEY", "ollama"),
        help="API Key（Ollama 可填 ollama）",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("LLM_MODEL", "qwen2.5-coder:7b"),
        help="模型名稱",
    )
    parser.add_argument(
        "--num-ctx",
        type=int,
        default=int(os.getenv("OLLAMA_NUM_CTX", "16384")),
        help="Ollama 上下文長度",
    )
    parser.add_argument(
        "--modes",
        default="bandit_only,pure_llm,hybrid",
        help="逗號分隔的評測模式（bandit_only,pure_llm,hybrid）",
    )
    parser.add_argument(
        "--bandit-only",
        action="store_true",
        help="僅執行 Bandit 基準評測（不呼叫 LLM）",
    )
    parser.add_argument(
        "--no-patch",
        action="store_true",
        help="評測 LLM 模式時略過自動修復驗證階段（加快速度）",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=2,
        help="自動修復驗證失敗時的最大 Self-Refine 次數",
    )
    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_ROOT / "eval"),
        help="結果輸出目錄（預設 eval/）",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    valid_modes: set[str] = {"bandit_only", "pure_llm", "hybrid"}
    if args.bandit_only:
        modes: list[ModeType] = ["bandit_only"]
    else:
        raw_modes = [m.strip() for m in args.modes.split(",") if m.strip()]
        for m in raw_modes:
            if m not in valid_modes:
                raise SystemExit(f"不支援的模式 `{m}`，允許值：{sorted(valid_modes)}")
        modes = raw_modes  # type: ignore[assignment]

    run_benchmark(
        modes=modes,
        base_url=args.base_url,
        api_key=args.api_key,
        model=args.model,
        num_ctx=args.num_ctx,
        auto_patch=not args.no_patch,
        max_verify_retries=args.max_retries,
        output_dir=Path(args.output_dir),
    )


if __name__ == "__main__":
    main()
