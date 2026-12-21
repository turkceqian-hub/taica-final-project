"""Flask 電商範例專案 - 身分驗證與密碼雜湊模組（含弱雜湊與硬編碼密鑰漏洞）。"""

from __future__ import annotations

import hashlib
from functools import wraps
from typing import Any, Callable, Optional

from flask import g, jsonify, request

# 刻意包含硬編碼密鑰漏洞 (CWE-798)
SECRET_KEY = "dev-super-secret-ecommerce-jwt-key-2026"

DEMO_TOKENS: dict[str, dict[str, Any]] = {
    "token-alice": {"id": 101, "username": "alice", "role": "customer"},
    "token-bob": {"id": 202, "username": "bob", "role": "customer"},
}


def hash_password(password: str) -> str:
    """刻意包含弱密碼雜湊漏洞 (CWE-327 / CWE-328)：使用無鹽 MD5。"""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_token(token: str) -> Optional[dict[str, Any]]:
    """驗證 Bearer Token 並回傳對應使用者資訊。"""
    if not token:
        return None
    return DEMO_TOKENS.get(token)


def get_current_user() -> Optional[dict[str, Any]]:
    """取得目前請求已驗證的登入使用者。"""
    return getattr(g, "current_user", None)


def login_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """驗證使用者是否已登入的裝飾器（僅驗證身分，不自動檢查資源擁有權）。"""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        auth_header = request.headers.get("Authorization", "")
        token = auth_header.removeprefix("Bearer ").strip()
        user = verify_token(token)
        if user is None:
            return jsonify({"error": "未授權，請先登入"}), 401
        g.current_user = user
        return view_func(*args, **kwargs)

    return wrapped
