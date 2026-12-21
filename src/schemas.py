"""嚴格的 Pydantic v2 資料結構與安全標準列舉定義。"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class OWASPCategory(str, Enum):
    """OWASP Top 10 (2021) 漏洞分類列舉。"""

    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_INTEGRITY_FAILURES = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"
    OTHER = "Other"


class CWEId(str, Enum):
    """常見 CWE 漏洞編號列舉。"""

    CWE_89 = "CWE-89"    # SQL Injection
    CWE_639 = "CWE-639"  # IDOR / Authorization Bypass Through User-Controlled Key
    CWE_862 = "CWE-862"  # Missing Authorization
    CWE_22 = "CWE-22"    # Path Traversal
    CWE_327 = "CWE-327"  # Use of a Broken or Risky Cryptographic Algorithm
    CWE_328 = "CWE-328"  # Use of Weak Hash
    CWE_798 = "CWE-798"  # Use of Hard-coded Credentials
    CWE_78 = "CWE-78"    # OS Command Injection
    CWE_489 = "CWE-489"  # Active Debug Code
    CWE_614 = "CWE-614"  # Insecure Session / Cookie
    CWE_502 = "CWE-502"  # Insecure Deserialization
    OTHER = "OTHER"


class Severity(str, Enum):
    """漏洞嚴重度等級。"""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class FindingSource(str, Enum):
    """漏洞發現來源與分流狀態。"""

    BANDIT_CONFIRMED = "bandit_confirmed"
    BANDIT_DISMISSED_FP = "bandit_dismissed_fp"
    LLM_SEMANTIC_ONLY = "llm_semantic_only"


class BanditFinding(BaseModel):
    """Bandit 靜態分析原始警報結構。"""

    finding_id: str = Field(..., description="Bandit 警報序號，例如 B1, B2")
    test_id: str = Field(..., description="Bandit 規則代碼，例如 B608, B324")
    test_name: str = Field(..., description="Bandit 規則名稱")
    filename: str = Field(..., description="相對檔案路徑")
    line_number: int = Field(..., ge=1, description="起始行號")
    end_line_number: Optional[int] = Field(default=None, description="結束行號")
    severity: str = Field(..., description="Bandit 原始嚴重度 (HIGH/MEDIUM/LOW)")
    confidence: str = Field(..., description="Bandit 信心等級 (HIGH/MEDIUM/LOW)")
    issue_text: str = Field(..., description="Bandit 問題說明")
    cwe_id: Optional[str] = Field(default=None, description="對應 CWE 編號")
    code: str = Field(default="", description="問題程式碼片段")


class SecurityFinding(BaseModel):
    """
    安全審查發現結構。
    注意：reasoning 與 cross_file_trace 特意置於 is_vulnerable / severity / remediation 之前，
    以強制 LLM 在 JSON 生成過程中先進行 Chain-of-Thought 推理，再下最終判定。
    """

    finding_id: str = Field(..., description="發現編號，例如 F1, F2")
    filename: str = Field(..., description="問題所在之相對檔案路徑")
    line_start: int = Field(..., ge=1, description="問題起始行號")
    line_end: int = Field(..., ge=1, description="問題結束行號")
    title: str = Field(..., description="精簡且明確的漏洞標題（繁體中文）")
    source: FindingSource = Field(
        ...,
        description="來源：bandit_confirmed / bandit_dismissed_fp / llm_semantic_only",
    )
    bandit_ref_id: Optional[str] = Field(
        default=None,
        description="若為 Bandit 警報分流結果，填入對應 Bandit finding_id（如 B1）",
    )
    reasoning: str = Field(
        ...,
        description="先進行資料流與安全邏輯推理（Chain-of-Thought），再給出後續結論",
    )
    cross_file_trace: Optional[str] = Field(
        default=None,
        description="跨檔案呼叫與資料流追蹤路徑（例如 app.py:L28 -> db.py:L42）",
    )
    is_vulnerable: bool = Field(
        ...,
        description="是否確認為真實安全漏洞（誤報排除時為 false）",
    )
    severity: Severity = Field(..., description="漏洞嚴重度")
    owasp_category: OWASPCategory = Field(..., description="OWASP Top 10 2021 分類")
    cwe_id: CWEId = Field(..., description="CWE 漏洞編號")
    vulnerable_snippet: str = Field(default="", description="有問題的程式碼片段")
    remediation: str = Field(..., description="具體可執行的修復建議（繁體中文）")

    @field_validator("source", mode="before")
    @classmethod
    def _normalize_source(cls, v: Any) -> Any:
        if isinstance(v, FindingSource):
            return v
        if isinstance(v, str):
            val = v.strip().lower()
            for item in FindingSource:
                if val == item.value:
                    return item
            if "dismiss" in val or "fp" in val or "false" in val:
                return FindingSource.BANDIT_DISMISSED_FP
            if "bandit" in val:
                return FindingSource.BANDIT_CONFIRMED
            if "llm" in val or "semantic" in val:
                return FindingSource.LLM_SEMANTIC_ONLY
        return v

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, v: Any) -> Any:
        if isinstance(v, Severity):
            return v
        if isinstance(v, str):
            val = v.strip().lower()
            mapping = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "moderate": Severity.MEDIUM,
                "low": Severity.LOW,
                "info": Severity.INFO,
                "informational": Severity.INFO,
                "none": Severity.INFO,
            }
            if val in mapping:
                return mapping[val]
        return v

    @field_validator("owasp_category", mode="before")
    @classmethod
    def _normalize_owasp(cls, v: Any) -> Any:
        if isinstance(v, OWASPCategory):
            return v
        if isinstance(v, str):
            val = v.strip()
            for item in OWASPCategory:
                if val.lower() == item.value.lower():
                    return item
            match = re.search(r"A(0[1-9]|10)", val, re.IGNORECASE)
            if match:
                prefix = f"A{match.group(1)}:"
                for item in OWASPCategory:
                    if item.value.startswith(prefix):
                        return item
            if val.lower() in {"other", "none", "n/a", ""}:
                return OWASPCategory.OTHER
        return v

    @field_validator("cwe_id", mode="before")
    @classmethod
    def _normalize_cwe(cls, v: Any) -> Any:
        if isinstance(v, CWEId):
            return v
        if isinstance(v, str):
            val = v.strip().upper()
            match = re.search(r"CWE-(\d+)", val)
            if match:
                candidate = f"CWE-{match.group(1)}"
                # 常見 MITRE CWE 子類別正規化（例如 Bandit B105 回報 CWE-259 屬於 CWE-798 子類）
                cwe_aliases = {
                    "CWE-259": CWEId.CWE_798,
                    "CWE-23": CWEId.CWE_22,
                    "CWE-36": CWEId.CWE_22,
                    "CWE-284": CWEId.CWE_862,
                    "CWE-285": CWEId.CWE_862,
                    "CWE-605": CWEId.CWE_489,
                }
                if candidate in cwe_aliases:
                    return cwe_aliases[candidate]
                for item in CWEId:
                    if item.value == candidate:
                        return item
                return CWEId.OTHER
            if val in {"OTHER", "NONE", "N/A", ""}:
                return CWEId.OTHER
        return v

    @field_validator("line_end")
    @classmethod
    def _ensure_line_end_ge_start(cls, v: int, info: Any) -> int:
        line_start = info.data.get("line_start")
        if isinstance(line_start, int) and v < line_start:
            return line_start
        return v


class AuditReport(BaseModel):
    """Auditor Agent 的結構化審查報告輸出。"""

    project_summary: str = Field(..., description="專案整體資安態勢摘要（繁體中文）")
    findings: list[SecurityFinding] = Field(
        default_factory=list,
        description="完整審查發現清單（包含確認漏洞與 Bandit 誤報排除紀錄）",
    )

    @property
    def confirmed_findings(self) -> list[SecurityFinding]:
        """所有確認為真實漏洞的項目。"""
        return [
            f
            for f in self.findings
            if f.is_vulnerable and f.source != FindingSource.BANDIT_DISMISSED_FP
        ]

    @property
    def dismissed_findings(self) -> list[SecurityFinding]:
        """被判斷為誤報排除的 Bandit 警報。"""
        return [
            f
            for f in self.findings
            if (not f.is_vulnerable) or f.source == FindingSource.BANDIT_DISMISSED_FP
        ]

    @property
    def bandit_confirmed_findings(self) -> list[SecurityFinding]:
        """由 Bandit 偵測並經 LLM 確認的漏洞。"""
        return [
            f
            for f in self.confirmed_findings
            if f.source == FindingSource.BANDIT_CONFIRMED
        ]

    @property
    def semantic_only_findings(self) -> list[SecurityFinding]:
        """由 LLM 語意與跨檔分析新發現（Bandit 無法偵測）的漏洞。"""
        return [
            f
            for f in self.confirmed_findings
            if f.source == FindingSource.LLM_SEMANTIC_ONLY
        ]


class PatchOutput(BaseModel):
    """Patcher Agent 針對單一檔案生成的結構化修復結果。"""

    reasoning: str = Field(..., description="修復設計說明與跨檔相容性確認（繁體中文）")
    changes_summary: list[str] = Field(
        default_factory=list,
        description="逐項列出所做的安全修改重點",
    )
    patched_code: str = Field(..., description="完整修復後的 Python 原始碼（不可省略任何函式）")


class VerificationCheck(BaseModel):
    """單項自動化驗證檢查結果。"""

    name: str = Field(..., description="驗證項目名稱")
    passed: bool = Field(..., description="是否通過")
    details: str = Field(..., description="詳細說明或錯誤資訊")


class PatchAttempt(BaseModel):
    """單次修復嘗試與對應的驗證結果。"""

    attempt: int = Field(..., ge=1, description="第幾次嘗試")
    patched_code: str = Field(..., description="該次生成的完整修復程式碼")
    changes_summary: list[str] = Field(default_factory=list, description="修改摘要")
    checks: list[VerificationCheck] = Field(default_factory=list, description="驗證檢查明細")
    passed: bool = Field(..., description="該次嘗試是否全數驗證通過")
    failure_feedback: str = Field(default="", description="失敗時的回饋訊息（供下次 Refine）")
    elapsed_sec: float = Field(default=0.0, description="耗時（秒）")
    tokens_used: int = Field(default=0, description="本次消耗 Token 數")


class FilePatchResult(BaseModel):
    """單一檔案完整的 Patch + Verify + Self-Refine 執行結果。"""

    filename: str = Field(..., description="目標檔案路徑")
    original_code: str = Field(..., description="修復前程式碼")
    final_code: str = Field(..., description="最終候選修復程式碼")
    passed: bool = Field(..., description="是否通過所有自動化驗證")
    attempts: list[PatchAttempt] = Field(default_factory=list, description="所有嘗試與重修紀錄")
    addressed_finding_ids: list[str] = Field(default_factory=list, description="處理的漏洞 ID")
    error: Optional[str] = Field(default=None, description="若呼叫失敗之錯誤訊息")


class AgentStepLog(BaseModel):
    """Agent 執行軌跡紀錄（供前端即時與事後檢視）。"""

    step: str = Field(..., description="步驟名稱")
    status: Literal["success", "warning", "failed", "skipped"] = Field(
        ..., description="執行狀態"
    )
    message: str = Field(..., description="步驟摘要訊息")
    elapsed_sec: float = Field(default=0.0, description="步驟耗時（秒）")
    details: dict[str, Any] = Field(default_factory=dict, description="額外結構化細節")


class TokenUsage(BaseModel):
    """Token 消耗統計。"""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    def add(self, prompt: int, completion: int, total: int) -> None:
        self.prompt_tokens += max(0, prompt)
        self.completion_tokens += max(0, completion)
        self.total_tokens += max(0, total)


class PipelineResult(BaseModel):
    """完整多階段安全審查與自動修復工作流之輸出結果。"""

    scan_mode: Literal["hybrid", "pure_llm", "bandit_only"] = "hybrid"
    files: dict[str, str] = Field(default_factory=dict, description="原始檔案內容")
    patched_files: dict[str, str] = Field(
        default_factory=dict,
        description="最終檔案內容（驗證通過的檔案套用修復碼，其餘保留原碼）",
    )
    bandit_findings: list[BanditFinding] = Field(default_factory=list)
    bandit_error: Optional[str] = None
    audit_report: AuditReport
    patch_results: dict[str, FilePatchResult] = Field(default_factory=dict)
    step_logs: list[AgentStepLog] = Field(default_factory=list)
    total_elapsed_sec: float = 0.0
    token_usage: TokenUsage = Field(default_factory=TokenUsage)
    model_name: str = ""
    provider_name: str = ""
