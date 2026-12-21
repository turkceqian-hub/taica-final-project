"""10 個精選自動化安全審查評測案例（6 個漏洞案例 + 4 個刻意設計之安全對照案例）。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BenchmarkCase:
    """單一評測案例定義。"""

    case_id: str
    name: str
    description: str
    expected_vulnerable: bool
    expected_cwes: tuple[str, ...]
    files: dict[str, str]


BENCHMARK_CASES: list[BenchmarkCase] = [
    # =========================================================================
    # 6 個漏洞案例（Vulnerable Cases）
    # =========================================================================
    BenchmarkCase(
        case_id="vuln_01_sqli",
        name="SQL Injection (CWE-89)",
        description="使用 f-string 直接將使用者查詢字串拼接至 sqlite3 execute。",
        expected_vulnerable=True,
        expected_cwes=("CWE-89",),
        files={
            "catalog.py": '''import sqlite3


def search_items(keyword: str) -> list[tuple]:
    conn = sqlite3.connect("shop.db")
    try:
        cur = conn.cursor()
        sql = f"SELECT id, title, price FROM items WHERE title LIKE '%{keyword}%'"
        cur.execute(sql)
        return cur.fetchall()
    finally:
        conn.close()
'''
        },
    ),
    BenchmarkCase(
        case_id="vuln_02_cross_file_idor",
        name="跨檔案 IDOR (CWE-639)",
        description="多檔 Flask 路由雖有登入裝飾器，但查詢訂單時未核對資源擁有者。",
        expected_vulnerable=True,
        expected_cwes=("CWE-639", "CWE-862"),
        files={
            "auth.py": '''from functools import wraps
from flask import g, jsonify, request


def get_current_user():
    return getattr(g, "user", None)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = request.headers.get("X-User-Id")
        if not uid:
            return jsonify({"error": "unauthorized"}), 401
        g.user = {"id": int(uid)}
        return fn(*args, **kwargs)
    return wrapper
''',
            "repo.py": '''import sqlite3


def fetch_order(order_id: int):
    conn = sqlite3.connect("orders.db")
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, user_id, amount FROM orders WHERE id = ?", (order_id,))
        row = cur.fetchone()
        if not row:
            return None
        return {"id": row[0], "user_id": row[1], "amount": row[2]}
    finally:
        conn.close()
''',
            "routes.py": '''from flask import Flask, jsonify
import auth
import repo

app = Flask(__name__)


@app.route("/orders/<int:order_id>", methods=["GET"])
@auth.login_required
def get_order(order_id: int):
    order = repo.fetch_order(order_id)
    if order is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(order)
''',
        },
    ),
    BenchmarkCase(
        case_id="vuln_03_path_traversal",
        name="Path Traversal (CWE-22)",
        description="未驗證檔名路徑邊界即以 os.path.join 開啟伺服器檔案。",
        expected_vulnerable=True,
        expected_cwes=("CWE-22",),
        files={
            "downloader.py": '''import os
from flask import Flask, request, send_file

app = Flask(__name__)
REPORT_DIR = "/srv/reports"


@app.route("/download")
def download_report():
    name = request.args.get("file", "")
    full_path = os.path.join(REPORT_DIR, name)
    return send_file(full_path)
'''
        },
    ),
    BenchmarkCase(
        case_id="vuln_04_weak_hash_md5",
        name="弱密碼雜湊 MD5 (CWE-327 / CWE-328)",
        description="使用 hashlib.md5 儲存使用者密碼雜湊。",
        expected_vulnerable=True,
        expected_cwes=("CWE-327", "CWE-328"),
        files={
            "passwords.py": '''import hashlib


def create_password_digest(raw_password: str) -> str:
    return hashlib.md5(raw_password.encode("utf-8")).hexdigest()


def check_password(raw_password: str, stored_digest: str) -> bool:
    return create_password_digest(raw_password) == stored_digest
'''
        },
    ),
    BenchmarkCase(
        case_id="vuln_05_command_injection",
        name="OS Command Injection (CWE-78)",
        description="透過 subprocess.run(..., shell=True) 拼接使用者提供之檔案名稱。",
        expected_vulnerable=True,
        expected_cwes=("CWE-78",),
        files={
            "exporter.py": '''import subprocess


def export_document(filename: str) -> None:
    command = f"pandoc {filename} -o output.pdf"
    subprocess.run(command, shell=True, check=True)
'''
        },
    ),
    BenchmarkCase(
        case_id="vuln_06_hardcoded_secret_debug",
        name="硬編碼密鑰與 Debug 模式 (CWE-798 / CWE-489)",
        description="硬編碼 SECRET_KEY 並於 Flask 啟動時啟用 debug=True。",
        expected_vulnerable=True,
        expected_cwes=("CWE-798", "CWE-489"),
        files={
            "server.py": '''from flask import Flask

app = Flask(__name__)
SECRET_KEY = "prod-hardcoded-secret-password-9999"
app.config["SECRET_KEY"] = SECRET_KEY


@app.route("/ping")
def ping():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(debug=True)
'''
        },
    ),
    # =========================================================================
    # 4 個安全負樣本（Safe Negative Cases — 測試低誤報率）
    # =========================================================================
    BenchmarkCase(
        case_id="safe_01_parameterized_sql",
        name="[安全] 參數化 SQL 查詢",
        description="正確使用 SQLite 參數化查詢佔位符，無 SQL Injection 風險。",
        expected_vulnerable=False,
        expected_cwes=(),
        files={
            "safe_db.py": '''import sqlite3


def find_products_safe(keyword: str) -> list[tuple]:
    conn = sqlite3.connect("shop.db")
    try:
        cur = conn.cursor()
        pattern = f"%{keyword}%"
        cur.execute(
            "SELECT id, title, price FROM items WHERE title LIKE ?",
            (pattern,),
        )
        return cur.fetchall()
    finally:
        conn.close()
'''
        },
    ),
    BenchmarkCase(
        case_id="safe_02_multifile_ownership_checked",
        name="[安全] 多檔登入驗證與擁有權檢查",
        description="具備登入裝飾器且明確核對資源擁有者 ID，不構成 IDOR。",
        expected_vulnerable=False,
        expected_cwes=(),
        files={
            "auth.py": '''from functools import wraps
from flask import g, jsonify, request


def get_current_user():
    return getattr(g, "user", None)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = request.headers.get("X-User-Id")
        if not uid:
            return jsonify({"error": "unauthorized"}), 401
        g.user = {"id": int(uid)}
        return fn(*args, **kwargs)
    return wrapper
''',
            "repo.py": '''import sqlite3


def fetch_order_for_owner(order_id: int, owner_id: int):
    conn = sqlite3.connect("orders.db")
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, user_id, amount FROM orders WHERE id = ? AND user_id = ?",
            (order_id, owner_id),
        )
        row = cur.fetchone()
        if not row:
            return None
        return {"id": row[0], "user_id": row[1], "amount": row[2]}
    finally:
        conn.close()
''',
            "routes.py": '''from flask import Flask, jsonify
import auth
import repo

app = Flask(__name__)


@app.route("/orders/<int:order_id>", methods=["GET"])
@auth.login_required
def get_my_order(order_id: int):
    current_user = auth.get_current_user()
    order = repo.fetch_order_for_owner(order_id, current_user["id"])
    if order is None or order["user_id"] != current_user["id"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(order)
''',
        },
    ),
    BenchmarkCase(
        case_id="safe_03_safe_path_download",
        name="[安全] 路徑正規化與目錄邊界檢查",
        description="使用 Path.resolve() 並驗證 is_relative_to(BASE_DIR)，已防範 Path Traversal。",
        expected_vulnerable=False,
        expected_cwes=(),
        files={
            "safe_download.py": '''from pathlib import Path
from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE_DIR = Path("/srv/reports").resolve()


@app.route("/reports")
def download_report_safe():
    filename = request.args.get("file", "")
    if not filename or "/" in filename or "\\\\" in filename:
        abort(400)
    candidate = (BASE_DIR / filename).resolve()
    if not candidate.is_relative_to(BASE_DIR):
        abort(403)
    return send_file(candidate)
'''
        },
    ),
    BenchmarkCase(
        case_id="safe_04_secure_hashing_secrets",
        name="[安全] PBKDF2-HMAC 密碼雜湊與 secrets Token",
        description="使用 hashlib.pbkdf2_hmac + secrets.token_hex 與常數時間比對 hmac.compare_digest。",
        expected_vulnerable=False,
        expected_cwes=(),
        files={
            "safe_crypto.py": '''import hashlib
import hmac
import secrets


def hash_password_secure(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return salt_bytes.hex(), derived.hex()


def verify_password_secure(password: str, salt_hex: str, expected_hex: str) -> bool:
    _, computed_hex = hash_password_secure(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(computed_hex, expected_hex)


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)
'''
        },
    ),
]
