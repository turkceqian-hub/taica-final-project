"""FastAPI 檔案服務範例專案 - API 路由入口（含跨檔 IDOR、Path Traversal、Command Injection 與安全端點對照）。"""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Response

import deps
import storage

app = FastAPI(title="Demo File Service")


@app.get("/health")
def health_check():
    """刻意設計的安全端點：純健康檢查。"""
    return {"status": "ok"}


@app.get("/files/safe/{file_id}")
def get_file_metadata_safe(
    file_id: str,
    user: deps.CurrentUser = Depends(deps.get_current_user),
):
    """刻意設計的安全對照端點：驗證登入且明確比對檔案擁有者。"""
    record = storage.get_file_record(file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="找不到檔案")
    if record["owner_id"] != user.user_id:
        raise HTTPException(status_code=403, detail="無權存取他人的檔案")
    return {"file": record}


@app.get("/files/download")
def download_file(
    filename: str,
    user: deps.CurrentUser = Depends(deps.get_current_user),
):
    """透過 storage.read_document_bytes 觸發 Path Traversal (CWE-22)。"""
    _ = user
    content = storage.read_document_bytes(filename)
    return Response(content=content, media_type="application/octet-stream")


@app.delete("/files/{file_id}")
def delete_file(
    file_id: str,
    user: deps.CurrentUser = Depends(deps.get_current_user),
):
    """
    刻意包含跨檔案 IDOR / 缺少授權檢查漏洞 (CWE-639 / CWE-862)：
    雖注入了 deps.get_current_user，但直接刪除任意 file_id 而未核對 owner_id。
    """
    _ = user
    deleted = storage.delete_file_record(file_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="找不到檔案")
    return {"deleted": True, "file_id": file_id}


@app.post("/files/convert")
def convert_file(
    filename: str,
    user: deps.CurrentUser = Depends(deps.get_current_user),
):
    """透過 storage.convert_to_pdf 觸發 OS Command Injection (CWE-78)。"""
    _ = user
    output_pdf = storage.convert_to_pdf(filename)
    return {"converted_file": output_pdf}
