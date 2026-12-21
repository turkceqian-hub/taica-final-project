"""自動修復結果的確定性驗證引擎（AST 語法、函式完整性與防偷懶檢查、Bandit 複掃）。"""

from __future__ import annotations

import ast
import re
from typing import Optional

from src.scanners.bandit_scanner import run_bandit_scan
from src.schemas import BanditFinding, VerificationCheck

# 偵測 LLM 偷懶省略程式碼的常見註解/佔位模式
TRUNCATION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("省略註解 (# ...)", re.compile(r"^\s*#\s*\.\.\.\s*$")),
    ("省略註解 (rest of code)", re.compile(r"#.*\b(rest of|remaining code|unchanged code|existing code|omitted)\b", re.IGNORECASE)),
    ("中文省略佔位註解", re.compile(r"#.*(其餘程式碼略|略過未改|同上略|以下省略|保留原本)")),
]


def _extract_defined_symbols(tree: ast.AST) -> tuple[set[str], set[str], set[str]]:
    """擷取頂層函式、頂層類別、以及類別方法名稱集合。"""
    top_funcs: set[str] = set()
    classes: set[str] = set()
    methods: set[str] = set()

    if not isinstance(tree, ast.Module):
        return top_funcs, classes, methods

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_funcs.add(node.name)
        elif isinstance(node, ast.ClassDef):
            classes.add(node.name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.add(f"{node.name}.{item.name}")
    return top_funcs, classes, methods


def _count_ellipsis_stmts(tree: ast.AST) -> int:
    """統計函式/類別主體中作為獨立語句出現的 `...` (Ellipsis) 數量。"""
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and stmt.value.value is Ellipsis
                ):
                    count += 1
    return count


def _check_ast_syntax(filename: str, patched_code: str) -> tuple[VerificationCheck, Optional[ast.AST]]:
    if not patched_code or not patched_code.strip():
        return (
            VerificationCheck(
                name="AST 語法檢查",
                passed=False,
                details="修復後的程式碼為空。",
            ),
            None,
        )
    try:
        tree = ast.parse(patched_code, filename=filename)
        return (
            VerificationCheck(
                name="AST 語法檢查",
                passed=True,
                details="通過 `ast.parse()` 語法驗證，無語法錯誤。",
            ),
            tree,
        )
    except SyntaxError as exc:
        line_info = f"第 {exc.lineno} 行" if exc.lineno else "未知行號"
        snippet = (exc.text or "").strip()
        return (
            VerificationCheck(
                name="AST 語法檢查",
                passed=False,
                details=f"Python 語法錯誤（{line_info}）：{exc.msg}（片段：{snippet}）",
            ),
            None,
        )


def _check_completeness(
    filename: str,
    original_code: str,
    patched_code: str,
    patched_tree: Optional[ast.AST],
) -> VerificationCheck:
    issues: list[str] = []

    # 1. 檢查常見省略註解
    for lineno, line in enumerate(patched_code.splitlines(), start=1):
        for label, pattern in TRUNCATION_PATTERNS:
            if pattern.search(line):
                issues.append(f"第 {lineno} 行偵測到疑似省略佔位符（{label}）：`{line.strip()}`")
                break

    # 2. 比對原始與修復後 AST 的函式與類別完整性
    if patched_tree is not None:
        try:
            orig_tree = ast.parse(original_code, filename=filename)
        except SyntaxError:
            orig_tree = None

        if orig_tree is not None:
            orig_funcs, orig_classes, orig_methods = _extract_defined_symbols(orig_tree)
            new_funcs, new_classes, new_methods = _extract_defined_symbols(patched_tree)

            dropped_funcs = sorted(orig_funcs - new_funcs)
            dropped_classes = sorted(orig_classes - new_classes)
            dropped_methods = sorted(orig_methods - new_methods)

            if dropped_funcs:
                issues.append(f"遺漏了原有頂層函式：{', '.join(dropped_funcs)}")
            if dropped_classes:
                issues.append(f"遺漏了原有類別：{', '.join(dropped_classes)}")
            if dropped_methods:
                issues.append(f"遺漏了原有類別方法：{', '.join(dropped_methods)}")

            orig_ellipsis = _count_ellipsis_stmts(orig_tree)
            new_ellipsis = _count_ellipsis_stmts(patched_tree)
            if new_ellipsis > orig_ellipsis:
                issues.append(
                    f"偵測到新增 {new_ellipsis - orig_ellipsis} 處 `...` 省略主體語句，疑似未輸出完整實作。"
                )

    if issues:
        return VerificationCheck(
            name="函式與程式碼完整性檢查",
            passed=False,
            details="；".join(issues),
        )

    return VerificationCheck(
        name="函式與程式碼完整性檢查",
        passed=True,
        details="保留所有原有頂層函式、類別與方法，且未發現省略佔位符。",
    )


def _check_bandit_rescan(
    filename: str,
    patched_code: str,
    all_files: dict[str, str],
    confirmed_bandit_findings_for_file: list[BanditFinding],
    original_bandit_findings_for_file: Optional[list[BanditFinding]] = None,
) -> VerificationCheck:
    test_files = dict(all_files)
    test_files[filename] = patched_code

    new_findings, err = run_bandit_scan(test_files)
    if err:
        return VerificationCheck(
            name="Bandit 安全性複掃",
            passed=False,
            details=f"Bandit 複掃執行失敗：{err}",
        )

    norm_target = filename.replace("\\", "/")
    target_new_findings = [
        f for f in new_findings if f.filename.replace("\\", "/") == norm_target
    ]

    confirmed_test_ids = {f.test_id for f in confirmed_bandit_findings_for_file}
    remaining_confirmed = [
        f for f in target_new_findings if f.test_id in confirmed_test_ids
    ]

    orig_test_ids = {
        f.test_id for f in (original_bandit_findings_for_file or confirmed_bandit_findings_for_file)
    }
    introduced_high_med = [
        f
        for f in target_new_findings
        if f.severity.upper() in {"HIGH", "MEDIUM"}
        and (f.test_id not in orig_test_ids or f.test_id in confirmed_test_ids)
    ]

    # 若原本就有已確認的 Bandit 問題，確保其完全消除；同時不得新引入任何 HIGH/MEDIUM 問題
    problems: list[str] = []
    if remaining_confirmed:
        desc = "；".join(
            f"{f.test_id} (L{f.line_number}, {f.severity}): {f.issue_text}"
            for f in remaining_confirmed
        )
        problems.append(f"原先確認的 Bandit 漏洞尚未消除：{desc}")

    extra_new = [f for f in introduced_high_med if f not in remaining_confirmed]
    if extra_new:
        desc = "；".join(
            f"{f.test_id} (L{f.line_number}, {f.severity}): {f.issue_text}"
            for f in extra_new
        )
        problems.append(f"修復後新引入 HIGH/MEDIUM 等級 Bandit 警報：{desc}")

    if problems:
        return VerificationCheck(
            name="Bandit 安全性複掃",
            passed=False,
            details=" | ".join(problems),
        )

    if confirmed_test_ids:
        return VerificationCheck(
            name="Bandit 安全性複掃",
            passed=True,
            details=(
                f"原確認的 Bandit 規則 ({', '.join(sorted(confirmed_test_ids))}) 已全數消除，"
                "且未引入新的 HIGH/MEDIUM 警報。"
            ),
        )
    return VerificationCheck(
        name="Bandit 安全性複掃",
        passed=True,
        details="複掃通過，未引入任何新的 HIGH/MEDIUM Bandit 安全警報。",
    )


def verify_patched_file(
    filename: str,
    original_code: str,
    patched_code: str,
    all_files: dict[str, str],
    confirmed_bandit_findings_for_file: Optional[list[BanditFinding]] = None,
    original_bandit_findings_for_file: Optional[list[BanditFinding]] = None,
) -> tuple[bool, list[VerificationCheck], str]:
    """
    對修復後的單一檔案執行 3 階段確定性驗證：
    1. `ast.parse()` 語法檢查
    2. 函式/類別完整性與防偷懶省略檢查
    3. Bandit 安全性複掃（若語法失敗則跳過或回報無法複掃）

    回傳：(all_passed, checks, failure_feedback)
    """
    checks: list[VerificationCheck] = []

    syntax_check, patched_tree = _check_ast_syntax(filename, patched_code)
    checks.append(syntax_check)

    completeness_check = _check_completeness(
        filename=filename,
        original_code=original_code,
        patched_code=patched_code,
        patched_tree=patched_tree,
    )
    checks.append(completeness_check)

    if syntax_check.passed:
        bandit_check = _check_bandit_rescan(
            filename=filename,
            patched_code=patched_code,
            all_files=all_files,
            confirmed_bandit_findings_for_file=confirmed_bandit_findings_for_file or [],
            original_bandit_findings_for_file=original_bandit_findings_for_file,
        )
    else:
        bandit_check = VerificationCheck(
            name="Bandit 安全性複掃",
            passed=False,
            details="因 AST 語法檢查未通過，無法執行 Bandit 複掃。",
        )
    checks.append(bandit_check)

    all_passed = all(c.passed for c in checks)
    failed_lines = [f"- [{c.name}] {c.details}" for c in checks if not c.passed]
    failure_feedback = "\n".join(failed_lines)
    return all_passed, checks, failure_feedback
