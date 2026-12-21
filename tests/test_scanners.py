"""Bandit 靜態掃描與 AST 上下文建構器單元測試。"""

from __future__ import annotations

from pathlib import Path

from src.scanners.bandit_scanner import run_bandit_scan
from src.scanners.context_builder import build_project_context, number_lines

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_dir(path: Path) -> dict[str, str]:
    return {
        p.relative_to(path).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(path.rglob("*.py"))
    }


def test_bandit_scanner_flask_ecommerce() -> None:
    files = _load_dir(PROJECT_ROOT / "samples" / "flask_ecommerce")
    findings, err = run_bandit_scan(files)

    assert err is None
    assert len(findings) >= 4

    test_ids = {f.test_id for f in findings}
    filenames = {f.filename for f in findings}

    # 應檢出 SQLi (B608)、MD5 弱雜湊 (B324)、硬編碼密鑰 (B105) 與 Flask debug=True (B201)
    assert "B608" in test_ids
    assert "B324" in test_ids
    assert "B105" in test_ids
    assert "B201" in test_ids
    # 檔名必須乾淨地映射回相對路徑
    assert filenames.issubset(set(files.keys()))
    assert findings[0].finding_id == "B1"


def test_bandit_scanner_fastapi_fileservice() -> None:
    files = _load_dir(PROJECT_ROOT / "samples" / "fastapi_fileservice")
    findings, err = run_bandit_scan(files)

    assert err is None
    test_ids = {f.test_id for f in findings}
    # 應檢出 subprocess shell=True (B602)
    assert "B602" in test_ids
    # 驗證所有回傳檔名皆屬於輸入檔案集合
    assert {f.filename for f in findings}.issubset(set(files.keys()))


def test_context_builder_line_numbers_and_ast() -> None:
    files = _load_dir(PROJECT_ROOT / "samples" / "flask_ecommerce")
    ctx = build_project_context(files)

    # 行號格式檢查
    numbered = number_lines("a = 1\nb = 2")
    assert numbered == "001 | a = 1\n002 | b = 2"

    assert set(ctx.summaries.keys()) == {"app.py", "auth.py", "db.py"}

    app_summary = ctx.summaries["app.py"]
    assert app_summary.syntax_error is None
    route_handlers = {r.handler_name for r in app_summary.routes}
    assert "get_order_detail" in route_handlers
    assert "get_order_detail_safe" in route_handlers
    assert "download_invoice" in route_handlers

    # 跨檔符號摘要應包含函式與呼叫關係
    assert "db.get_order_by_id" in ctx.symbol_table_markdown
    assert "auth.login_required" in ctx.symbol_table_markdown
    assert "001 | " in ctx.full_code_block
