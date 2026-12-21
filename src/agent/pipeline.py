"""可觀測的 3 階段多檔安全審查與自動修復 Agent 工作流（Pipeline）。"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Callable, Literal, Optional

from src.agent.verifier import verify_patched_file
from src.llm_client import LLMClient
from src.prompts import (
    build_auditor_messages,
    build_patcher_messages,
    build_refinement_messages,
)
from src.scanners.bandit_scanner import run_bandit_scan
from src.scanners.context_builder import build_project_context
from src.schemas import (
    AgentStepLog,
    AuditReport,
    BanditFinding,
    CWEId,
    FilePatchResult,
    FindingSource,
    OWASPCategory,
    PatchAttempt,
    PatchOutput,
    PipelineResult,
    SecurityFinding,
    Severity,
    TokenUsage,
)

ProgressCallback = Callable[[str, str], None]

# Bandit 規則對應 CWE 與 OWASP 映射（供 Bandit-Only 基準模式使用）
BANDIT_RULE_MAPPING: dict[str, tuple[CWEId, OWASPCategory]] = {
    "B608": (CWEId.CWE_89, OWASPCategory.A03_INJECTION),
    "B602": (CWEId.CWE_78, OWASPCategory.A03_INJECTION),
    "B603": (CWEId.CWE_78, OWASPCategory.A03_INJECTION),
    "B604": (CWEId.CWE_78, OWASPCategory.A03_INJECTION),
    "B605": (CWEId.CWE_78, OWASPCategory.A03_INJECTION),
    "B324": (CWEId.CWE_327, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
    "B303": (CWEId.CWE_327, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
    "B105": (CWEId.CWE_798, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
    "B106": (CWEId.CWE_798, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
    "B107": (CWEId.CWE_798, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
    "B201": (CWEId.CWE_489, OWASPCategory.A05_SECURITY_MISCONFIGURATION),
    "B104": (CWEId.CWE_489, OWASPCategory.A05_SECURITY_MISCONFIGURATION),
    "B301": (CWEId.CWE_502, OWASPCategory.A08_INTEGRITY_FAILURES),
    "B506": (CWEId.CWE_502, OWASPCategory.A08_INTEGRITY_FAILURES),
}


def _map_bandit_to_cwe_owasp(bf: BanditFinding) -> tuple[CWEId, OWASPCategory]:
    if bf.test_id in BANDIT_RULE_MAPPING:
        return BANDIT_RULE_MAPPING[bf.test_id]
    if bf.cwe_id:
        for cwe in CWEId:
            if cwe.value == bf.cwe_id:
                if cwe in (CWEId.CWE_89, CWEId.CWE_78):
                    return cwe, OWASPCategory.A03_INJECTION
                if cwe in (CWEId.CWE_327, CWEId.CWE_328, CWEId.CWE_798):
                    return cwe, OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES
                if cwe in (CWEId.CWE_22, CWEId.CWE_639, CWEId.CWE_862):
                    return cwe, OWASPCategory.A01_BROKEN_ACCESS_CONTROL
                if cwe in (CWEId.CWE_489, CWEId.CWE_614):
                    return cwe, OWASPCategory.A05_SECURITY_MISCONFIGURATION
                if cwe == CWEId.CWE_502:
                    return cwe, OWASPCategory.A08_INTEGRITY_FAILURES
                return cwe, OWASPCategory.OTHER
    return CWEId.OTHER, OWASPCategory.OTHER


def _map_bandit_severity(sev: str) -> Severity:
    mapping = {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    return mapping.get(sev.upper(), Severity.LOW)


def _normalize_finding_filenames(
    report: AuditReport, valid_files: dict[str, str]
) -> AuditReport:
    """校正 LLM 回傳檔名中可能多出的 `./` 或反斜線，確保與專案檔案鍵值一致。"""
    valid_set = set(valid_files.keys())
    basename_map: dict[str, list[str]] = defaultdict(list)
    for fname in valid_files:
        basename_map[fname.split("/")[-1]].append(fname)

    for finding in report.findings:
        cleaned = finding.filename.replace("\\", "/").lstrip("./")
        if cleaned in valid_set:
            finding.filename = cleaned
        elif cleaned in basename_map and len(basename_map[cleaned]) == 1:
            finding.filename = basename_map[cleaned][0]
    return report


def _strip_code_fence_if_any(code: str) -> str:
    """若模型偶爾把 patched_code 包在 ```python ... ``` 或誤帶 `001 | ` 行號前綴，自動清理。"""
    import re

    text = code.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            text = "\n".join(lines[1:-1]).rstrip() + "\n"

    lines = text.splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    prefix_re = re.compile(r"^\s*\d{1,4}\s*\|\s?")
    if non_empty and sum(1 for ln in non_empty if prefix_re.match(ln)) >= max(1, len(non_empty) // 2):
        text = "\n".join(prefix_re.sub("", ln, count=1) for ln in lines) + "\n"
    return text


class SecurityAuditPipeline:
    """
    三階段安全審查與自動修復工作流：
    - Step 1: 多檔行號上下文 + AST 符號摘要 + Bandit SAST 靜態掃描
    - Step 2: Auditor Agent 跨檔案安全審查與 Bandit 警報分流
    - Step 3: 逐檔 Patcher + Deterministic Verifier + Self-Refine 迴圈
    """

    def __init__(
        self,
        llm_client: Optional[LLMClient] = None,
        scan_mode: Literal["hybrid", "pure_llm", "bandit_only"] = "hybrid",
        auto_patch: bool = True,
        max_verify_retries: int = 2,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> None:
        if scan_mode != "bandit_only" and llm_client is None:
            raise ValueError(f"模式 `{scan_mode}` 需要提供 llm_client。")
        self.llm_client = llm_client
        self.scan_mode = scan_mode
        self.auto_patch = auto_patch
        self.max_verify_retries = max(0, int(max_verify_retries))
        self.progress_callback = progress_callback

    def _emit(self, stage: str, message: str) -> None:
        if self.progress_callback:
            self.progress_callback(stage, message)

    def run(self, files: dict[str, str]) -> PipelineResult:
        """執行完整工作流並回傳 `PipelineResult`。"""
        pipeline_start = time.perf_counter()
        normalized_files = {
            k.replace("\\", "/").lstrip("./"): v for k, v in files.items() if v is not None
        }
        step_logs: list[AgentStepLog] = []
        token_usage = TokenUsage()

        # =====================================================================
        # Step 1: Context Builder + Bandit SAST
        # =====================================================================
        self._emit("step1", "正在建構多檔行號上下文、AST 符號摘要與執行 Bandit 靜態掃描...")
        t1 = time.perf_counter()
        project_ctx = build_project_context(normalized_files)

        bandit_findings: list[BanditFinding] = []
        bandit_error: Optional[str] = None
        if self.scan_mode in ("hybrid", "bandit_only"):
            bandit_findings, bandit_error = run_bandit_scan(normalized_files)
            step1_status: Literal["success", "warning", "failed", "skipped"] = (
                "warning" if bandit_error else "success"
            )
            step1_msg = (
                f"完成 {len(normalized_files)} 個檔案的 AST 上下文建構；"
                + (
                    f"Bandit 執行警告：{bandit_error}"
                    if bandit_error
                    else f"Bandit 偵測到 {len(bandit_findings)} 筆原始靜態警報。"
                )
            )
        else:
            step1_status = "success"
            step1_msg = (
                f"完成 {len(normalized_files)} 個檔案的 AST 上下文建構（Pure LLM 模式略過 Bandit 輸入）。"
            )

        step_logs.append(
            AgentStepLog(
                step="Step 1: 上下文建構與 Bandit 靜態掃描",
                status=step1_status,
                message=step1_msg,
                elapsed_sec=round(time.perf_counter() - t1, 3),
                details={
                    "file_count": len(normalized_files),
                    "bandit_raw_count": len(bandit_findings),
                    "bandit_error": bandit_error,
                },
            )
        )

        # =====================================================================
        # Bandit-Only 基準模式：直接轉換 Bandit 警報並結束
        # =====================================================================
        if self.scan_mode == "bandit_only":
            converted: list[SecurityFinding] = []
            for idx, bf in enumerate(bandit_findings, start=1):
                cwe_id, owasp = _map_bandit_to_cwe_owasp(bf)
                converted.append(
                    SecurityFinding(
                        finding_id=f"F{idx}",
                        filename=bf.filename,
                        line_start=bf.line_number,
                        line_end=bf.end_line_number or bf.line_number,
                        title=f"[Bandit {bf.test_id}] {bf.test_name}",
                        source=FindingSource.BANDIT_CONFIRMED,
                        bandit_ref_id=bf.finding_id,
                        reasoning=(
                            f"由 Bandit 規則 {bf.test_id} ({bf.test_name}) 靜態偵測："
                            f"{bf.issue_text}（信心度：{bf.confidence}）"
                        ),
                        cross_file_trace=None,
                        is_vulnerable=True,
                        severity=_map_bandit_severity(bf.severity),
                        owasp_category=owasp,
                        cwe_id=cwe_id,
                        vulnerable_snippet=bf.code,
                        remediation=f"請依 Bandit {bf.test_id} 規範修正：{bf.issue_text}",
                    )
                )
            audit_report = AuditReport(
                project_summary=(
                    f"Bandit Only 靜態掃描完成，共檢出 {len(converted)} 筆警報。"
                    "（此基準模式未啟用 LLM 跨檔語意分析與自動修補）"
                ),
                findings=converted,
            )
            step_logs.append(
                AgentStepLog(
                    step="Step 2 & 3: LLM 審查與自動修復",
                    status="skipped",
                    message="Bandit Only 模式不呼叫 LLM。",
                    elapsed_sec=0.0,
                )
            )
            return PipelineResult(
                scan_mode=self.scan_mode,
                files=normalized_files,
                patched_files=dict(normalized_files),
                bandit_findings=bandit_findings,
                bandit_error=bandit_error,
                audit_report=audit_report,
                patch_results={},
                step_logs=step_logs,
                total_elapsed_sec=round(time.perf_counter() - pipeline_start, 3),
                token_usage=token_usage,
                model_name="Bandit SAST Only",
                provider_name="Local Bandit",
            )

        assert self.llm_client is not None

        # =====================================================================
        # Step 2: Auditor Agent（多檔安全審查與 Bandit 警報分流）
        # =====================================================================
        self._emit("step2", "正在執行 Auditor Agent 多檔跨檔語意審查與誤報分流...")
        t2 = time.perf_counter()
        auditor_messages = build_auditor_messages(
            project_context=project_ctx,
            bandit_findings=bandit_findings if self.scan_mode == "hybrid" else [],
            mode="hybrid" if self.scan_mode == "hybrid" else "pure_llm",
        )
        audit_resp = self.llm_client.complete_structured(
            messages=auditor_messages,
            response_model=AuditReport,
            max_parse_retries=2,
        )
        audit_report = _normalize_finding_filenames(audit_resp.data, normalized_files)
        token_usage.add(
            audit_resp.prompt_tokens,
            audit_resp.completion_tokens,
            audit_resp.total_tokens,
        )
        step_logs.append(
            AgentStepLog(
                step="Step 2: Auditor Agent 跨檔審查與誤報分流",
                status="success",
                message=(
                    f"審查完成：確認 {len(audit_report.confirmed_findings)} 筆漏洞"
                    f"（Bandit 確認 {len(audit_report.bandit_confirmed_findings)} 筆、"
                    f"LLM 跨檔新發現 {len(audit_report.semantic_only_findings)} 筆），"
                    f"排除 {len(audit_report.dismissed_findings)} 筆誤報。"
                ),
                elapsed_sec=round(time.perf_counter() - t2, 3),
                details={
                    "confirmed": len(audit_report.confirmed_findings),
                    "bandit_confirmed": len(audit_report.bandit_confirmed_findings),
                    "semantic_only": len(audit_report.semantic_only_findings),
                    "dismissed_fp": len(audit_report.dismissed_findings),
                    "parse_retries": audit_resp.retries_used,
                    "tokens": audit_resp.total_tokens,
                },
            )
        )

        # =====================================================================
        # Step 3: Per-file Patch + Deterministic Verify + Self-Refine Loop
        # =====================================================================
        patched_files = dict(normalized_files)
        patch_results: dict[str, FilePatchResult] = {}

        if not self.auto_patch:
            step_logs.append(
                AgentStepLog(
                    step="Step 3: 自動修復與驗證迴圈",
                    status="skipped",
                    message="使用者設定關閉自動生成修復碼，略過 Step 3。",
                    elapsed_sec=0.0,
                )
            )
        elif not audit_report.confirmed_findings:
            step_logs.append(
                AgentStepLog(
                    step="Step 3: 自動修復與驗證迴圈",
                    status="skipped",
                    message="無已確認漏洞，不需產生修復碼。",
                    elapsed_sec=0.0,
                )
            )
        else:
            # 依目標檔案分組已確認漏洞
            findings_by_file: dict[str, list[SecurityFinding]] = defaultdict(list)
            for finding in audit_report.confirmed_findings:
                if finding.filename in normalized_files:
                    findings_by_file[finding.filename].append(finding)

            # 整理各檔案的 Bandit 確認警報（用於 Verifier 複掃比對）
            bandit_by_id = {bf.finding_id: bf for bf in bandit_findings}
            bandit_orig_by_file: dict[str, list[BanditFinding]] = defaultdict(list)
            for bf in bandit_findings:
                bandit_orig_by_file[bf.filename].append(bf)

            for filename, file_findings in findings_by_file.items():
                self._emit(
                    "step3",
                    f"正在修補並驗證 `{filename}`（共 {len(file_findings)} 筆確認漏洞）...",
                )
                file_t0 = time.perf_counter()
                orig_code = normalized_files[filename]
                confirmed_bandit_for_file: list[BanditFinding] = []
                for f in file_findings:
                    if f.source == FindingSource.BANDIT_CONFIRMED and f.bandit_ref_id:
                        ref = bandit_by_id.get(f.bandit_ref_id)
                        if ref and ref.filename == filename:
                            confirmed_bandit_for_file.append(ref)

                # 若為 Pure LLM 模式或模型未填 bandit_ref_id，仍於驗證時保留原本的高風險 Bandit 檢查基準
                base_messages = build_patcher_messages(
                    target_filename=filename,
                    target_code=orig_code,
                    findings_for_file=file_findings,
                    readonly_files=patched_files,
                    symbol_table_markdown=project_ctx.symbol_table_markdown,
                )
                current_messages = base_messages
                attempts: list[PatchAttempt] = []
                final_passed = False
                final_code = orig_code
                file_error: Optional[str] = None

                max_total_attempts = 1 + self.max_verify_retries
                for attempt_idx in range(1, max_total_attempts + 1):
                    attempt_t0 = time.perf_counter()
                    try:
                        patch_resp = self.llm_client.complete_structured(
                            messages=current_messages,
                            response_model=PatchOutput,
                            max_parse_retries=2,
                        )
                    except Exception as exc:  # noqa: BLE001
                        file_error = str(exc)
                        step_logs.append(
                            AgentStepLog(
                                step=f"Step 3: Patch & Verify ({filename}) - 第 {attempt_idx} 次",
                                status="failed",
                                message=f"呼叫 Patcher 失敗：{exc}",
                                elapsed_sec=round(time.perf_counter() - attempt_t0, 3),
                            )
                        )
                        break

                    token_usage.add(
                        patch_resp.prompt_tokens,
                        patch_resp.completion_tokens,
                        patch_resp.total_tokens,
                    )
                    candidate_code = _strip_code_fence_if_any(patch_resp.data.patched_code)
                    passed, checks, feedback = verify_patched_file(
                        filename=filename,
                        original_code=orig_code,
                        patched_code=candidate_code,
                        all_files=patched_files,
                        confirmed_bandit_findings_for_file=confirmed_bandit_for_file,
                        original_bandit_findings_for_file=bandit_orig_by_file.get(filename, []),
                    )
                    attempt_elapsed = round(time.perf_counter() - attempt_t0, 3)

                    attempts.append(
                        PatchAttempt(
                            attempt=attempt_idx,
                            patched_code=candidate_code,
                            changes_summary=patch_resp.data.changes_summary,
                            checks=checks,
                            passed=passed,
                            failure_feedback=feedback,
                            elapsed_sec=attempt_elapsed,
                            tokens_used=patch_resp.total_tokens,
                        )
                    )
                    final_code = candidate_code

                    if passed:
                        final_passed = True
                        patched_files[filename] = candidate_code
                        step_logs.append(
                            AgentStepLog(
                                step=f"Step 3: Patch & Verify ({filename}) - 第 {attempt_idx} 次",
                                status="success",
                                message=(
                                    f"`{filename}` 第 {attempt_idx} 次修復通過全部 {len(checks)} 項自動化驗證"
                                    "（AST 語法、函式完整性、Bandit 複掃）。"
                                ),
                                elapsed_sec=attempt_elapsed,
                                details={
                                    "attempt": attempt_idx,
                                    "checks": [c.model_dump() for c in checks],
                                    "tokens": patch_resp.total_tokens,
                                },
                            )
                        )
                        break

                    # 未通過驗證：記錄日誌並在剩餘次數內觸發 Self-Refine
                    will_retry = attempt_idx < max_total_attempts
                    step_logs.append(
                        AgentStepLog(
                            step=f"Step 3: Patch & Verify ({filename}) - 第 {attempt_idx} 次",
                            status="warning" if will_retry else "failed",
                            message=(
                                f"`{filename}` 第 {attempt_idx} 次驗證未通過"
                                + ("，自動觸發 Self-Refine 重修。" if will_retry else "，已達最大重試次數。")
                            ),
                            elapsed_sec=attempt_elapsed,
                            details={
                                "attempt": attempt_idx,
                                "feedback": feedback,
                                "checks": [c.model_dump() for c in checks],
                                "tokens": patch_resp.total_tokens,
                            },
                        )
                    )

                    if will_retry:
                        self._emit(
                            "step3",
                            f"`{filename}` 第 {attempt_idx} 次驗證失敗，正在進行第 {attempt_idx + 1} 次 Self-Refine 重修...",
                        )
                        current_messages = build_refinement_messages(
                            previous_messages=base_messages,
                            previous_patched_code=candidate_code,
                            verification_feedback=feedback,
                            attempt_number=attempt_idx,
                        )

                patch_results[filename] = FilePatchResult(
                    filename=filename,
                    original_code=orig_code,
                    final_code=final_code,
                    passed=final_passed,
                    attempts=attempts,
                    addressed_finding_ids=[f.finding_id for f in file_findings],
                    error=file_error,
                )
                _ = file_t0

        return PipelineResult(
            scan_mode=self.scan_mode,
            files=normalized_files,
            patched_files=patched_files,
            bandit_findings=bandit_findings,
            bandit_error=bandit_error,
            audit_report=audit_report,
            patch_results=patch_results,
            step_logs=step_logs,
            total_elapsed_sec=round(time.perf_counter() - pipeline_start, 3),
            token_usage=token_usage,
            model_name=self.llm_client.config.model,
            provider_name=self.llm_client.config.provider,
        )
