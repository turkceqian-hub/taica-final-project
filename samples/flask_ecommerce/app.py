"""Flask 電商範例專案 - API 路由入口（含跨檔 IDOR、Path Traversal、Debug 模式與安全路由對照）。"""

from __future__ import annotations

import os

from flask import Flask, jsonify, request, send_file

import auth
import db

app = Flask(__name__)
app.config["SECRET_KEY"] = auth.SECRET_KEY

INVOICE_DIR = "/var/app/invoices"


@app.route("/api/products", methods=["GET"])
def list_products():
    """商品搜尋端點：將未過濾的 q 參數傳入 db.search_products（觸發跨檔 SQLi）。"""
    keyword = request.args.get("q", "")
    items = db.search_products(keyword)
    return jsonify({"items": items})


@app.route("/api/orders/<int:order_id>", methods=["GET"])
@auth.login_required
def get_order_detail(order_id: int):
    """
    刻意包含跨檔案 IDOR 漏洞 (CWE-639)：
    雖有 @auth.login_required 驗證登入，但呼叫 db.get_order_by_id 後
    完全未核對 order["user_id"] 是否等於 auth.get_current_user()["id"]。
    """
    order = db.get_order_by_id(order_id)
    if order is None:
        return jsonify({"error": "查無訂單"}), 404
    return jsonify({"order": order})


@app.route("/api/orders/safe/<int:order_id>", methods=["GET"])
@auth.login_required
def get_order_detail_safe(order_id: int):
    """刻意設計的安全對照路由：具備登入驗證、擁有權綁定與參數化查詢。"""
    current_user = auth.get_current_user()
    if current_user is None:
        return jsonify({"error": "未授權"}), 401
    order = db.get_order_for_user(order_id, current_user["id"])
    if order is None:
        return jsonify({"error": "查無此訂單或無權存取"}), 404
    return jsonify({"order": order})


@app.route("/api/my-profile", methods=["GET"])
@auth.login_required
def get_my_profile():
    """刻意設計的安全對照路由：僅查詢當前登入者自己的個人資料。"""
    current_user = auth.get_current_user()
    if current_user is None:
        return jsonify({"error": "未授權"}), 401
    profile = db.get_user_profile(current_user["id"])
    return jsonify({"profile": profile})


@app.route("/api/invoices/download", methods=["GET"])
@auth.login_required
def download_invoice():
    """
    刻意包含 Path Traversal 漏洞 (CWE-22)：
    直接以 os.path.join 拼接使用者輸入的 filename，未檢查路徑是否逃逸 INVOICE_DIR。
    """
    filename = request.args.get("filename", "")
    if not filename:
        return jsonify({"error": "缺少 filename 參數"}), 400
    filepath = os.path.join(INVOICE_DIR, filename)
    return send_file(filepath, as_attachment=True)


if __name__ == "__main__":
    # 刻意包含正式環境 Debug 模式開啟漏洞 (CWE-489)
    app.run(host="127.0.0.1", port=5000, debug=True)
