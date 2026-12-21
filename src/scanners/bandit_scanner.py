"""Bandit 靜態安全掃描器封裝模組。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

from src.schemas import BanditFinding


def _safe_relpath(filename: str) -> str:
    """正規化檔名為安全的相對 POSIX 路徑，防止寫出暫存目錄之外。"""
    normalized = filename.replace("\\", "/").lstrip("/")
    parts = [p for p in normalized.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) if parts else "snippet.py"


def run_bandit_scan(
    files: dict[str, str],
    timeout: int = 60,
) -> tuple[list[BanditFinding], Optional[str]]:
    """
    將提交的 Python 檔案寫入暫存目錄並呼叫 `python -m bandit -r <tmpdir> -f json` 進行掃描。

    回傳：
        (findings, error_message)
        注意：Bandit 在發現漏洞時會回傳 exit code 1，此為正常行為，不應視為錯誤。
    """
    py_files = {
        _safe_relpath(name): content
        for name, content in files.items()
        if name.lower().endswith(".py")
    }
    if not py_files:
        return [], None

    # 記錄安全路徑回映至原始檔名，確保前端顯示與使用者輸入一致
    safe_to_orig: dict[str, str] = {}
    for orig_name in files:
        if orig_name.lower().endswith(".py"):
            safe_to_orig[_safe_relpath(orig_name)] = orig_name.replace("\\", "/")

    with tempfile.TemporaryDirectory(prefix="taica_bandit_") as tmpdir:
        tmp_root = Path(tmpdir).resolve()
        for rel_path, content in py_files.items():
            dest = (tmp_root / rel_path).resolve()
            if not str(dest).startswith(str(tmp_root)):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

        cmd = [
            sys.executable,
            "-m",
            "bandit",
            "-r",
            str(tmp_root),
            "-f",
            "json",
            "-q",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return [], f"Bandit 掃描逾時（超過 {timeout} 秒）。"
        except Exception as exc:  # noqa: BLE001
            return [], f"執行 Bandit 時發生例外錯誤：{exc}"

        # Bandit: 0 = 無發現, 1 = 有發現（皆屬正常結束）
        if proc.returncode not in (0, 1):
            err_msg = (proc.stderr or proc.stdout or "").strip()
            return [], f"Bandit 執行失敗（exit code {proc.returncode}）：{err_msg}"

        stdout = (proc.stdout or "").strip()
        if not stdout:
            if proc.returncode == 0:
                return [], None
            return [], f"Bandit 未輸出 JSON 結果：{proc.stderr.strip()}"

        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return [], f"無法解析 Bandit JSON 輸出：{exc}"

        raw_results = payload.get("results", [])
        parsed: list[BanditFinding] = []
        for item in raw_results:
            abs_file = Path(item.get("filename", "")).resolve()
            try:
                rel = os.path.relpath(abs_file, tmp_root).replace("\\", "/")
            except ValueError:
                rel = item.get("filename", "").replace("\\", "/")
            display_name = safe_to_orig.get(rel, rel)

            line_num = int(item.get("line_number") or 1)
            line_range = item.get("line_range") or []
            end_line = int(max(line_range)) if line_range else line_num

            cwe_info = item.get("issue_cwe")
            cwe_id: Optional[str] = None
            if isinstance(cwe_info, dict) and cwe_info.get("id"):
                cwe_id = f"CWE-{cwe_info['id']}"

            parsed.append(
                BanditFinding(
                    finding_id="PENDING",
                    test_id=str(item.get("test_id", "UNKNOWN")),
                    test_name=str(item.get("test_name", "unknown")),
                    filename=display_name,
                    line_number=line_num,
                    end_line_number=end_line,
                    severity=str(item.get("issue_severity", "LOW")).upper(),
                    confidence=str(item.get("issue_confidence", "LOW")).upper(),
                    issue_text=str(item.get("issue_text", "")).strip(),
                    cwe_id=cwe_id,
                    code=str(item.get("code", "")).strip(),
                )
            )

        # 依檔名、行號、規則代碼排序並賦予穩定編號 B1, B2...
        parsed.sort(key=lambda f: (f.filename, f.line_number, f.test_id))
        for idx, finding in enumerate(parsed, start=1):
            finding.finding_id = f"B{idx}"

        return parsed, None
