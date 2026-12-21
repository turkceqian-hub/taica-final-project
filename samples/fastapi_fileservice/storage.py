"""FastAPI 檔案服務範例專案 - 檔案儲存與轉檔模組（含 Path Traversal 與 Command Injection）。"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Optional

UPLOAD_ROOT = "/var/app/uploads"

FILE_METADATA_DB: dict[str, dict[str, Any]] = {
    "doc-1": {"file_id": "doc-1", "owner_id": "u1", "filename": "report_q1.txt"},
    "doc-2": {"file_id": "doc-2", "owner_id": "u2", "filename": "salary_2026.txt"},
}


def read_document_bytes(filename: str) -> bytes:
    """刻意包含 Path Traversal 漏洞 (CWE-22)：未驗證路徑是否位於 UPLOAD_ROOT 內。"""
    target_path = os.path.join(UPLOAD_ROOT, filename)
    with open(target_path, "rb") as fh:
        return fh.read()


def convert_to_pdf(filename: str) -> str:
    """刻意包含 OS Command Injection 漏洞 (CWE-78)：使用 shell=True 拼接檔名。"""
    cmd = f"libreoffice --headless --convert-to pdf {filename} --outdir {UPLOAD_ROOT}"
    subprocess.run(cmd, shell=True, check=True)
    return f"{os.path.splitext(filename)[0]}.pdf"


def get_file_record(file_id: str) -> Optional[dict[str, Any]]:
    """依 file_id 查詢檔案中繼資料。"""
    return FILE_METADATA_DB.get(file_id)


def delete_file_record(file_id: str) -> bool:
    """依 file_id 刪除檔案紀錄（呼叫端需自行檢查擁有權）。"""
    return FILE_METADATA_DB.pop(file_id, None) is not None
