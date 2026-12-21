"""Flask 電商範例專案 - 資料庫存取層（含 SQLi 漏洞與安全參數化查詢對照）。"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

DB_PATH = "ecommerce.db"

# 純常數查詢字串（無使用者輸入拼接，屬於安全常數）
BASE_PRODUCT_COUNT_SQL = "SELECT COUNT(*) FROM products WHERE active = 1"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def search_products(keyword: str) -> list[dict[str, Any]]:
    """搜尋商品（刻意包含 SQL Injection 漏洞：f-string 直接拼接輸入）。"""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        query = (
            f"SELECT id, name, price FROM products "
            f"WHERE name LIKE '%{keyword}%' ORDER BY id ASC"
        )
        cursor.execute(query)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_order_by_id(order_id: int) -> Optional[dict[str, Any]]:
    """
    依訂單編號查詢訂單（本函式本身採參數化查詢，但未篩選 user_id，
    若呼叫端未檢查擁有權將導致跨檔案 IDOR）。
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, user_id, total_amount, status FROM orders WHERE id = ?",
            (order_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_order_for_user(order_id: int, user_id: int) -> Optional[dict[str, Any]]:
    """安全寫法：參數化查詢且同時限定訂單擁有者 user_id。"""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, user_id, total_amount, status FROM orders WHERE id = ? AND user_id = ?",
            (order_id, user_id),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_profile(user_id: int) -> Optional[dict[str, Any]]:
    """安全寫法：以參數化 SQL 查詢指定使用者個人資料。"""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, email FROM users WHERE id = ?",
            (user_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
