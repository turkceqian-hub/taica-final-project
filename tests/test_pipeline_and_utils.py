"""完整 Hybrid Pipeline（含 Verify 失敗 -> Self-Refine 通過）、Diff/匯出、Benchmark 與 Streamlit 煙霧測試。"""

from __future__ import annotations

import ast
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Type

from eval.run_benchmark import run_benchmark
from src.agent.pipeline import SecurityAuditPipeline
from src.llm_client import LLMConfig, StructuredLLMResponse
from src.schemas import (
    AuditReport,
    CWEId,
    FindingSource,
    OWASPCategory,
    PatchOutput,
    SecurityFinding,
    Severity,
)
from src.utils.diff_report import (
    build_patched_zip,
    generate_markdown_report,
    generate_side_by_side_html_diff,
    generate_unified_diff,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class MockLLMClient:
    """依序回傳預設結構化物件的模擬 LLM 用戶端，用於確定性端對端測試。"""

    def __init__(self, scripted_outputs: list[Any]) -> None:
        self.config = LLMConfig(
            provider="Mock Provider",
            base_url="http://mock.local/v1",
            api_key="mock",
            model="mock-coder-7b",
        )
        self._outputs = list(scripted_outputs)
        self.calls: list[list[dict[str, str]]] = []

    def complete_structured(
        self,
        messages: list[dict[str, str]],
        response_model: Type[Any],
        max_parse_retries: int = 2,
        temperature: float | None = None,
    ) -> StructuredLLMResponse[Any]:
        _ = (max_parse_retries, temperature)
        self.calls.append(messages)
        data = self._outputs.pop(0)
        assert isinstance(data, response_model)
        return StructuredLLMResponse(
            data=data,
            raw_text=json.dumps(data.model_dump(mode="json"), ensure_ascii=False),
            elapsed_sec=0.05,
            prompt_tokens=200,
            completion_tokens=100,
            total_tokens=300,
            retries_used=0,
        )


def test_hybrid_pipeline_normal_and_self_refine_cycle() -> None:
    files = {
        "auth.py": '''import hashlib


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def get_current_user() -> dict:
    return {"id": 1}
''',
        "app.py": '''import auth


def get_order(order_id: int, order: dict) -> dict:
    _ = order_id
    return order
''',
    }

    mock_audit = AuditReport(
        project_summary="發現 1 筆 Bandit 確認之弱雜湊與 1 筆 LLM 跨檔 IDOR 漏洞。",
        findings=[
            SecurityFinding(
                finding_id="F1",
                filename="auth.py",
                line_start=5,
                line_end=5,
                title="密碼使用弱雜湊演算法 MD5",
                source=FindingSource.BANDIT_CONFIRMED,
                bandit_ref_id="B1",
                reasoning="hash_password 直接使用無鹽 MD5 雜湊密碼，易受彩虹表與暴力破解攻擊。",
                cross_file_trace=None,
                is_vulnerable=True,
                severity=Severity.HIGH,
                owasp_category=OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
                cwe_id=CWEId.CWE_327,
                vulnerable_snippet='return hashlib.md5(password.encode("utf-8")).hexdigest()',
                remediation="改用 hashlib.pbkdf2_hmac 搭配隨機鹽值。",
            ),
            SecurityFinding(
                finding_id="F2",
                filename="app.py",
                line_start=4,
                line_end=6,
                title="訂單查詢缺少擁有權驗證 (跨檔 IDOR)",
                source=FindingSource.LLM_SEMANTIC_ONLY,
                bandit_ref_id=None,
                reasoning="get_order 未比對 order['user_id'] 與 auth.get_current_user()['id']。",
                cross_file_trace="app.py:L4 (get_order) -> auth.py:L8 (get_current_user)",
                is_vulnerable=True,
                severity=Severity.HIGH,
                owasp_category=OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
                cwe_id=CWEId.CWE_639,
                vulnerable_snippet="return order",
                remediation="驗證 order['user_id'] == auth.get_current_user()['id']，否則拋出 PermissionError。",
            ),
        ],
    )

    # 針對 auth.py：刻意讓第 1 次 Patch 遺漏 get_current_user 且含 # ...（觸發 Verify 失敗），
    # 第 2 次 Self-Refine 輸出正確完整且消除 MD5 的修復碼（通過全部驗證）！
    bad_auth_patch_attempt1 = PatchOutput(
        reasoning="初次嘗試修復（刻意遺漏函式以測試自癒迴圈）",
        changes_summary=["替換 MD5"],
        patched_code='''import hashlib
import secrets


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000).hex()

# ...
''',
    )

    good_auth_patch_attempt2 = PatchOutput(
        reasoning="根據驗證回饋補回 get_current_user 並移除省略註解。",
        changes_summary=["改用 PBKDF2-HMAC-SHA256 搭配隨機鹽值", "完整保留 get_current_user"],
        patched_code='''import hashlib
import secrets


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}:{digest.hex()}"


def get_current_user() -> dict:
    return {"id": 1}
''',
    )

    # 針對 app.py：第 1 次即輸出安全完整修補碼（一次通過）
    good_app_patch = PatchOutput(
        reasoning="新增擁有權比對避免跨檔 IDOR。",
        changes_summary=["比對 order['user_id'] 與 current_user['id']"],
        patched_code='''import auth


def get_order(order_id: int, order: dict) -> dict:
    _ = order_id
    current_user = auth.get_current_user()
    if order.get("user_id") != current_user["id"]:
        raise PermissionError("無權存取他人訂單")
    return order
''',
    )

    mock_client = MockLLMClient(
        [mock_audit, bad_auth_patch_attempt1, good_auth_patch_attempt2, good_app_patch]
    )
    pipeline = SecurityAuditPipeline(
        llm_client=mock_client,
        scan_mode="hybrid",
        auto_patch=True,
        max_verify_retries=2,
    )
    result = pipeline.run(files)

    assert len(result.bandit_findings) == 1
    assert len(result.audit_report.confirmed_findings) == 2
    assert len(result.audit_report.semantic_only_findings) == 1

    # 驗證 auth.py 確實經歷「第 1 次失敗 -> 第 2 次 Self-Refine 成功」
    auth_pr = result.patch_results["auth.py"]
    assert auth_pr.passed is True
    assert len(auth_pr.attempts) == 2
    assert auth_pr.attempts[0].passed is False
    assert "get_current_user" in auth_pr.attempts[0].failure_feedback
    assert auth_pr.attempts[1].passed is True

    # 驗證 app.py 一次即通過
    app_pr = result.patch_results["app.py"]
    assert app_pr.passed is True
    assert len(app_pr.attempts) == 1

    # 驗證最終 patched_files 已套用安全修補碼
    assert "pbkdf2_hmac" in result.patched_files["auth.py"]
    assert "PermissionError" in result.patched_files["app.py"]

    # 驗證 Refine 對話確實把錯誤回饋送回給模型
    refine_messages = mock_client.calls[2]
    assert "get_current_user" in refine_messages[-1]["content"]

    # 測試 Diff 與匯出工具
    unified = generate_unified_diff(files["auth.py"], result.patched_files["auth.py"], "auth.py")
    assert "-    return hashlib.md5" in unified
    assert "+    digest = hashlib.pbkdf2_hmac" in unified

    html_diff = generate_side_by_side_html_diff(files["auth.py"], result.patched_files["auth.py"], "auth.py")
    assert "auth.py" in html_diff
    assert "<table" in html_diff

    md_report = generate_markdown_report(result)
    assert "AI Code Security Reviewer 資安審查與自動修復報告" in md_report
    assert "跨檔案追蹤路徑" in md_report

    zip_bytes = build_patched_zip(result.patched_files)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        assert set(zf.namelist()) == {"auth.py", "app.py"}
        assert "pbkdf2_hmac" in zf.read("auth.py").decode("utf-8")


def test_bandit_only_benchmark_execution(tmp_path: Path) -> None:
    payload = run_benchmark(
        modes=["bandit_only"],
        base_url="http://localhost:11434/v1",
        api_key="ollama",
        model="unused",
        output_dir=tmp_path,
    )
    assert (tmp_path / "results.json").exists()
    assert (tmp_path / "results.md").exists()
    summary = payload["summaries"][0]
    assert summary["mode"] == "bandit_only"
    # Bandit 應能抓到 SQLi / MD5 / Command Injection / Hardcoded+Debug (4 TP)，
    # 但漏掉 Cross-file IDOR 與 Path Traversal (2 FN)，且 4 個安全案例全為 TN (0 FP)
    assert summary["tp"] == 4
    assert summary["fn"] == 2
    assert summary["fp"] == 0
    assert summary["tn"] == 4


def test_streamlit_app_syntax_and_import_smoke() -> None:
    app_path = PROJECT_ROOT / "app.py"
    source = app_path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(app_path))

    import app as streamlit_app  # noqa: PLC0415

    flask_files = streamlit_app.load_sample_files(PROJECT_ROOT / "samples" / "flask_ecommerce")
    fastapi_files = streamlit_app.load_sample_files(PROJECT_ROOT / "samples" / "fastapi_fileservice")
    assert set(flask_files.keys()) == {"app.py", "auth.py", "db.py"}
    assert set(fastapi_files.keys()) == {"deps.py", "main.py", "storage.py"}
