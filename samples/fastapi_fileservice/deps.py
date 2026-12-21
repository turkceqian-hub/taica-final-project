"""FastAPI 檔案服務範例專案 - 認證依賴模組。"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Header, HTTPException


@dataclass
class CurrentUser:
    user_id: str
    username: str
    role: str = "member"


ACTIVE_SESSIONS: dict[str, CurrentUser] = {
    "session-u1": CurrentUser(user_id="u1", username="chloe", role="member"),
    "session-u2": CurrentUser(user_id="u2", username="david", role="member"),
}


def get_current_user(x_api_token: str = Header(...)) -> CurrentUser:
    """從 Header 解析並驗證使用者身分。"""
    user = ACTIVE_SESSIONS.get(x_api_token)
    if user is None:
        raise HTTPException(status_code=401, detail="無效的存取憑證")
    return user
