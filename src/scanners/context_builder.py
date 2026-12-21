"""多檔案行號標記與輕量 AST 跨檔符號摘要建構器。"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FunctionInfo:
    """函式或方法的 AST 摘要資訊。"""

    name: str
    line_start: int
    line_end: int
    args: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    is_async: bool = False


@dataclass
class RouteInfo:
    """偵測到的 Flask / FastAPI 路由資訊。"""

    decorator: str
    handler_name: str
    line_number: int


@dataclass
class FileASTSummary:
    """單一 Python 檔案的 AST 結構摘要。"""

    filename: str
    line_count: int
    imports: list[str] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    routes: list[RouteInfo] = field(default_factory=list)
    syntax_error: Optional[str] = None


@dataclass
class ProjectContext:
    """供 Auditor / Patcher Agent 使用的完整多檔上下文。"""

    files: dict[str, str]
    numbered_files: dict[str, str]
    summaries: dict[str, FileASTSummary]
    symbol_table_markdown: str
    full_code_block: str


def number_lines(code: str) -> str:
    """為程式碼加上對齊的行號前綴（例如 `001 | import os`），避免 LLM 報錯行號。"""
    lines = code.splitlines()
    if not lines:
        return "001 | "
    width = max(3, len(str(len(lines))))
    return "\n".join(f"{idx:0{width}d} | {line}" for idx, line in enumerate(lines, start=1))


def _unparse_safe(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001
        return type(node).__name__


def _extract_calls_in_node(node: ast.AST) -> list[str]:
    calls: list[str] = []
    seen: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            callee = _unparse_safe(child.func)
            if callee not in seen:
                seen.add(callee)
                calls.append(callee)
    return calls[:20]


def _is_route_decorator(dec_text: str) -> bool:
    route_markers = (
        ".route(",
        ".get(",
        ".post(",
        ".put(",
        ".delete(",
        ".patch(",
        ".api_route(",
    )
    return any(marker in dec_text for marker in route_markers)


def extract_file_ast_summary(filename: str, code: str) -> FileASTSummary:
    """以 Python AST 擷取單檔 imports、類別、函式、路由與呼叫關係。"""
    line_count = len(code.splitlines())
    summary = FileASTSummary(filename=filename, line_count=line_count)

    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as exc:
        summary.syntax_error = f"Line {exc.lineno}: {exc.msg}"
        return summary

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = f"{alias.name} as {alias.asname}" if alias.asname else alias.name
                summary.imports.append(name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = ", ".join(
                f"{a.name} as {a.asname}" if a.asname else a.name for a in node.names
            )
            prefix = "." * node.level
            summary.imports.append(f"from {prefix}{module} import {names}")
        elif isinstance(node, ast.ClassDef):
            summary.classes.append(node.name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = [_unparse_safe(d) for d in item.decorator_list]
                    args = [a.arg for a in item.args.args]
                    fn_info = FunctionInfo(
                        name=f"{node.name}.{item.name}",
                        line_start=item.lineno,
                        line_end=getattr(item, "end_lineno", item.lineno) or item.lineno,
                        args=args,
                        decorators=decorators,
                        calls=_extract_calls_in_node(item),
                        is_async=isinstance(item, ast.AsyncFunctionDef),
                    )
                    summary.functions.append(fn_info)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorators = [_unparse_safe(d) for d in node.decorator_list]
            args = [a.arg for a in node.args.args]
            fn_info = FunctionInfo(
                name=node.name,
                line_start=node.lineno,
                line_end=getattr(node, "end_lineno", node.lineno) or node.lineno,
                args=args,
                decorators=decorators,
                calls=_extract_calls_in_node(node),
                is_async=isinstance(node, ast.AsyncFunctionDef),
            )
            summary.functions.append(fn_info)
            for dec in decorators:
                if _is_route_decorator(dec):
                    summary.routes.append(
                        RouteInfo(
                            decorator=f"@{dec}",
                            handler_name=node.name,
                            line_number=node.lineno,
                        )
                    )

    return summary


def format_symbol_table_markdown(summaries: dict[str, FileASTSummary]) -> str:
    """將多檔 AST 摘要格式化為精簡 Markdown，協助 LLM 追蹤跨檔 IDOR 與認證流程。"""
    parts: list[str] = ["### 專案跨檔案 AST 符號摘要"]
    for filename, summary in summaries.items():
        parts.append(f"\n#### `{filename}`（共 {summary.line_count} 行）")
        if summary.syntax_error:
            parts.append(f"- ⚠️ 語法解析失敗：{summary.syntax_error}")
            continue
        if summary.imports:
            parts.append(f"- **Imports**: `{'`; `'.join(summary.imports)}`")
        if summary.classes:
            parts.append(f"- **Classes**: `{', '.join(summary.classes)}`")
        if summary.routes:
            fn_by_name = {fn.name: fn for fn in summary.functions}
            route_strs: list[str] = []
            for r in summary.routes:
                fn_meta = fn_by_name.get(r.handler_name)
                id_args = [a for a in (fn_meta.args if fn_meta else []) if a.endswith("_id") or a == "id"]
                note = ""
                if id_args and fn_meta is not None:
                    calls_joined = ", ".join(fn_meta.calls) if fn_meta.calls else "無"
                    uses_user_ctx = any(
                        kw in " ".join(fn_meta.calls).lower()
                        for kw in ("current_user", "for_user", "for_owner", "owner")
                    )
                    ctx_hint = "有呼叫使用者/擁有者函式" if uses_user_ctx else "函式內未呼叫 get_current_user 或 owner 篩選函式（請確認是否存在跨檔 IDOR）"
                    note = f" [參數: {', '.join(id_args)}; 呼叫: {calls_joined}; AST觀察: {ctx_hint}]"
                route_strs.append(f"{r.decorator} -> `{r.handler_name}` (L{r.line_number}){note}")
            parts.append(f"- **API Routes**: {'; '.join(route_strs)}")
        if summary.functions:
            fn_lines: list[str] = []
            for fn in summary.functions:
                dec_txt = f" [{' | '.join('@' + d for d in fn.decorators)}]" if fn.decorators else ""
                calls_txt = f" -> calls: {', '.join(fn.calls[:8])}" if fn.calls else ""
                fn_lines.append(
                    f"  - `{fn.name}({', '.join(fn.args)})` (L{fn.line_start}-L{fn.line_end}){dec_txt}{calls_txt}"
                )
            parts.append("- **Functions / Methods**:\n" + "\n".join(fn_lines))
    return "\n".join(parts)


def build_project_context(files: dict[str, str]) -> ProjectContext:
    """建構包含行號程式碼與跨檔 AST 摘要的完整專案審查上下文。"""
    normalized_files = {name.replace("\\", "/"): content for name, content in files.items()}
    numbered_files: dict[str, str] = {}
    summaries: dict[str, FileASTSummary] = {}
    code_blocks: list[str] = []

    for filename, content in normalized_files.items():
        numbered = number_lines(content)
        numbered_files[filename] = numbered
        summaries[filename] = extract_file_ast_summary(filename, content)
        code_blocks.append(f"=== FILE: {filename} ===\n```python\n{numbered}\n```")

    symbol_table_md = format_symbol_table_markdown(summaries)
    full_code_block = "\n\n".join(code_blocks)
    return ProjectContext(
        files=normalized_files,
        numbered_files=numbered_files,
        summaries=summaries,
        symbol_table_markdown=symbol_table_md,
        full_code_block=full_code_block,
    )
