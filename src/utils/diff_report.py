"""本機 Diff 視覺化（GitHub Primer Light Side-by-Side HTML / Unified Diff）與報告/ZIP 匯出工具。"""

from __future__ import annotations

import difflib
import html
import io
import zipfile
from datetime import datetime

from src.schemas import FindingSource, PipelineResult


def compute_diff_stats(original: str, patched: str) -> tuple[int, int]:
    """計算修復前後新增行數 (+added) 與刪除行數 (-removed)。"""
    orig_lines = original.splitlines()
    patch_lines = patched.splitlines()
    matcher = difflib.SequenceMatcher(None, orig_lines, patch_lines)
    added = 0
    removed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "replace":
            removed += i2 - i1
            added += j2 - j1
        elif tag == "delete":
            removed += i2 - i1
        elif tag == "insert":
            added += j2 - j1
    return added, removed


def generate_unified_diff(original: str, patched: str, filename: str) -> str:
    """使用 Python 標準庫 `difflib.unified_diff` 產生 Unified Diff 文字。"""
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        lineterm="",
    )
    text = "\n".join(line.rstrip("\r\n") for line in diff_lines)
    return text if text.strip() else "（無程式碼差異）"


def generate_side_by_side_html_diff(
    original: str,
    patched: str,
    filename: str,
) -> str:
    """
    產生符合 GitHub Primer Light 風格的 Side-by-Side HTML Diff 表格（適用 Streamlit `components.html`）。
    """
    orig_lines = original.splitlines()
    patch_lines = patched.splitlines()
    added_cnt, removed_cnt = compute_diff_stats(original, patched)
    matcher = difflib.SequenceMatcher(None, orig_lines, patch_lines)

    rows: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                lno = i1 + offset + 1
                rno = j1 + offset + 1
                left_txt = html.escape(orig_lines[i1 + offset])
                right_txt = html.escape(patch_lines[j1 + offset])
                rows.append(
                    "<tr>"
                    f"<td class='ln eq-ln'>{lno}</td>"
                    f"<td class='code eq'><span class='sig'> </span>{left_txt}</td>"
                    f"<td class='ln eq-ln'>{rno}</td>"
                    f"<td class='code eq'><span class='sig'> </span>{right_txt}</td>"
                    "</tr>"
                )
        elif tag == "replace":
            max_len = max(i2 - i1, j2 - j1)
            for offset in range(max_len):
                has_left = (i1 + offset) < i2
                has_right = (j1 + offset) < j2
                lno = str(i1 + offset + 1) if has_left else ""
                rno = str(j1 + offset + 1) if has_right else ""
                left_txt = html.escape(orig_lines[i1 + offset]) if has_left else ""
                right_txt = html.escape(patch_lines[j1 + offset]) if has_right else ""
                l_ln_cls = "del-ln" if has_left else "empty-ln"
                r_ln_cls = "add-ln" if has_right else "empty-ln"
                l_cls = "del" if has_left else "empty"
                r_cls = "add" if has_right else "empty"
                l_sig = "-" if has_left else " "
                r_sig = "+" if has_right else " "
                rows.append(
                    "<tr>"
                    f"<td class='ln {l_ln_cls}'>{lno}</td>"
                    f"<td class='code {l_cls}'><span class='sig'>{l_sig}</span>{left_txt}</td>"
                    f"<td class='ln {r_ln_cls}'>{rno}</td>"
                    f"<td class='code {r_cls}'><span class='sig'>{r_sig}</span>{right_txt}</td>"
                    "</tr>"
                )
        elif tag == "delete":
            for idx in range(i1, i2):
                left_txt = html.escape(orig_lines[idx])
                rows.append(
                    "<tr>"
                    f"<td class='ln del-ln'>{idx + 1}</td>"
                    f"<td class='code del'><span class='sig'>-</span>{left_txt}</td>"
                    "<td class='ln empty-ln'></td>"
                    "<td class='code empty'></td>"
                    "</tr>"
                )
        elif tag == "insert":
            for idx in range(j1, j2):
                right_txt = html.escape(patch_lines[idx])
                rows.append(
                    "<tr>"
                    "<td class='ln empty-ln'></td>"
                    "<td class='code empty'></td>"
                    f"<td class='ln add-ln'>{idx + 1}</td>"
                    f"<td class='code add'><span class='sig'>+</span>{right_txt}</td>"
                    "</tr>"
                )

    safe_title = html.escape(filename)
    table_body = (
        "\n".join(rows)
        if rows
        else "<tr><td colspan='4' class='code eq' style='padding:14px;text-align:center;color:#656D76;'>（檔案內容完全相同）</td></tr>"
    )

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 0;
    background: #FFFFFF;
    color: #1F2328;
    font-family: "JetBrains Mono", "Consolas", "SFMono-Regular", Menlo, monospace;
  }}
  .diff-wrapper {{
    border: 1px solid #D0D7DE;
    border-radius: 8px;
    overflow: hidden;
    background: #FFFFFF;
  }}
  .diff-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 9px 14px;
    background: #F6F8FA;
    border-bottom: 1px solid #D0D7DE;
    font-size: 12.5px;
    color: #1F2328;
  }}
  .diff-file {{
    font-weight: 600;
    letter-spacing: -0.01em;
  }}
  .diff-stats {{
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 12px;
    font-weight: 600;
  }}
  .stat-add {{ color: #1A7F37; }}
  .stat-del {{ color: #CF222E; }}
  .diff-scroll {{
    overflow-x: auto;
    max-height: 520px;
    overflow-y: auto;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
    font-size: 12px;
    line-height: 1.55;
  }}
  th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: #F6F8FA;
    color: #656D76;
    text-align: left;
    padding: 6px 10px;
    border-bottom: 1px solid #D0D7DE;
    font-family: "Inter", "Noto Sans TC", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 11.5px;
    font-weight: 600;
  }}
  td.ln {{
    width: 44px;
    min-width: 44px;
    text-align: right;
    padding: 1px 8px;
    color: #656D76;
    border-right: 1px solid #D0D7DE;
    user-select: none;
    vertical-align: top;
  }}
  td.eq-ln {{ background: #F6F8FA; }}
  td.del-ln {{ background: #FFD7D5; color: #82071E; }}
  td.add-ln {{ background: #CCFFD8; color: #116329; }}
  td.empty-ln {{ background: #F6F8FA; }}
  td.code {{
    width: calc(50% - 44px);
    padding: 1px 10px 1px 6px;
    white-space: pre-wrap;
    word-break: break-word;
    vertical-align: top;
    border-right: 1px solid #D0D7DE;
  }}
  td.code:last-child {{ border-right: none; }}
  td.eq {{ background: #FFFFFF; color: #1F2328; }}
  td.del {{ background: #FFEBE9; color: #1F2328; box-shadow: inset 3px 0 0 #FF818266; }}
  td.add {{ background: #E6FFEC; color: #1F2328; box-shadow: inset 3px 0 0 #ABF2BC; }}
  td.empty {{ background: #F6F8FA; }}
  .sig {{
    display: inline-block;
    width: 14px;
    color: #656D76;
    user-select: none;
    font-weight: 600;
  }}
  td.del .sig {{ color: #CF222E; }}
  td.add .sig {{ color: #1A7F37; }}
</style>
</head>
<body>
  <div class="diff-wrapper">
    <div class="diff-header">
      <span class="diff-file">{safe_title}</span>
      <span class="diff-stats">
        <span class="stat-add">+{added_cnt}</span>
        <span class="stat-del">-{removed_cnt}</span>
      </span>
    </div>
    <div class="diff-scroll">
      <table>
        <thead>
          <tr>
            <th style="width:44px;">行</th>
            <th>修復前（Original）</th>
            <th style="width:44px;">行</th>
            <th>修復後（Patched）</th>
          </tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def _source_label(source: FindingSource) -> str:
    if source == FindingSource.BANDIT_CONFIRMED:
        return "[SAST + LLM 確認]"
    if source == FindingSource.BANDIT_DISMISSED_FP:
        return "[Bandit 誤報排除]"
    return "[LLM 跨檔發現]"


def generate_markdown_report(result: PipelineResult) -> str:
    """產生結構化、可直接作為專案交付文件的繁體中文 Markdown 資安審查報告。"""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    confirmed = result.audit_report.confirmed_findings
    dismissed = result.audit_report.dismissed_findings
    total_patched = len(result.patch_results)
    passed_patched = sum(1 for pr in result.patch_results.values() if pr.passed)

    lines: list[str] = [
        "# AI Code Security Reviewer 資安審查與自動修復報告",
        "",
        f"- **產生時間**：{now_str}",
        f"- **掃描模式**：`{result.scan_mode}`",
        f"- **模型設定**：{result.provider_name} / `{result.model_name}`",
        f"- **總耗時**：{result.total_elapsed_sec:.2f} 秒",
        f"- **Token 消耗**：Total {result.token_usage.total_tokens}（Prompt {result.token_usage.prompt_tokens} / Completion {result.token_usage.completion_tokens}）",
        "",
        "## 1. 總覽摘要",
        "",
        result.audit_report.project_summary,
        "",
        "| 指標 | 數值 |",
        "| --- | ---: |",
        f"| 審查檔案數 | {len(result.files)} |",
        f"| Bandit 原始警報數 | {len(result.bandit_findings)} |",
        f"| 確認漏洞總數 | {len(confirmed)} |",
        f"| Bandit 確認漏洞數 | {len(result.audit_report.bandit_confirmed_findings)} |",
        f"| LLM 跨檔/語意新發現數 | {len(result.audit_report.semantic_only_findings)} |",
        f"| Bandit 誤報排除數 | {len(dismissed)} |",
        f"| 自動修復驗證通過 | {passed_patched} / {total_patched} |",
        "",
        "## 2. 已確認安全漏洞明細",
        "",
    ]

    if not confirmed:
        lines.append("本次審查未發現已確認的安全漏洞。")
        lines.append("")
    else:
        for f in confirmed:
            lines.extend(
                [
                    f"### {f.finding_id}. {f.title} `{_source_label(f.source)}`",
                    f"- **檔案位置**：`{f.filename}` (L{f.line_start}-L{f.line_end})",
                    f"- **嚴重度**：`{f.severity.value}` | **OWASP**：`{f.owasp_category.value}` | **CWE**：`{f.cwe_id.value}`",
                ]
            )
            if f.bandit_ref_id:
                lines.append(f"- **對應 Bandit 警報**：`{f.bandit_ref_id}`")
            if f.cross_file_trace:
                lines.append(f"- **跨檔案追蹤路徑**：`{f.cross_file_trace}`")
            lines.extend(
                [
                    f"- **推理分析**：{f.reasoning}",
                    f"- **修復建議**：{f.remediation}",
                    "",
                ]
            )

    if dismissed:
        lines.extend(["## 3. 已排除之 Bandit 誤報（False Positives）", ""])
        for f in dismissed:
            lines.extend(
                [
                    f"- **{f.finding_id}**（對應 `{f.bandit_ref_id or 'N/A'}`，`{f.filename}` L{f.line_start}）：{f.title}",
                    f"  - 排除理由：{f.reasoning}",
                ]
            )
        lines.append("")

    if result.patch_results:
        lines.extend(["## 4. 自動修復與驗證結果（Unified Diff）", ""])
        for fname, pr in result.patch_results.items():
            status_badge = "[PASS] 驗證通過" if pr.passed else "[FAIL] 未通過驗證"
            lines.append(f"### `{fname}` — {status_badge}（共嘗試 {len(pr.attempts)} 次）")
            lines.append("")
            if pr.attempts:
                last_attempt = pr.attempts[-1]
                for chk in last_attempt.checks:
                    tag = "[PASS]" if chk.passed else "[FAIL]"
                    lines.append(f"- {tag} **{chk.name}**：{chk.details}")
                lines.append("")
            diff_text = generate_unified_diff(pr.original_code, pr.final_code, fname)
            lines.extend(["```diff", diff_text, "```", ""])

    lines.extend(["## 5. Agent 執行軌跡", ""])
    for log in result.step_logs:
        lines.append(
            f"- **[{log.status.upper()}] {log.step}**（{log.elapsed_sec:.2f}s）：{log.message}"
        )
    lines.append("")

    return "\n".join(lines)


def build_patched_zip(files: dict[str, str]) -> bytes:
    """將修復後的專案檔案打包為記憶體中的 `.zip` 位元組資料。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for filename, content in files.items():
            arcname = filename.replace("\\", "/").lstrip("/")
            zf.writestr(arcname, content.encode("utf-8"))
    return buf.getvalue()
