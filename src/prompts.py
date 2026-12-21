"""安全審查（Auditor）與自動修復（Patcher / Refinement）Prompt 工程模組。"""

from __future__ import annotations

import json
from typing import Literal

from src.scanners.context_builder import ProjectContext, number_lines
from src.schemas import BanditFinding, SecurityFinding

ALLOWED_OWASP_VALUES = [
    "A01:2021-Broken Access Control",
    "A02:2021-Cryptographic Failures",
    "A03:2021-Injection",
    "A04:2021-Insecure Design",
    "A05:2021-Security Misconfiguration",
    "A06:2021-Vulnerable and Outdated Components",
    "A07:2021-Identification and Authentication Failures",
    "A08:2021-Software and Data Integrity Failures",
    "A09:2021-Security Logging and Monitoring Failures",
    "A10:2021-Server-Side Request Forgery",
    "Other",
]

ALLOWED_CWE_VALUES = [
    "CWE-89",
    "CWE-639",
    "CWE-862",
    "CWE-22",
    "CWE-327",
    "CWE-328",
    "CWE-798",
    "CWE-78",
    "CWE-489",
    "CWE-614",
    "CWE-502",
    "OTHER",
]

AUDITOR_SYSTEM_PROMPT = """你是一位資深的應用程式安全架構師（Senior Application Security Architect），專精於 Python Web 後端（Flask / FastAPI / Django）的多檔案靜態安全審查與跨檔案語意分析。

你的任務是審查使用者提交的整個 Python 專案（含多個檔案與 AST 符號摘要），並輸出**嚴格符合指定 JSON Schema** 的結構化安全報告。

## 一、核心審查準則（OWASP Top 10 2021 + CWE）
請系統性檢查以下高風險漏洞類別（包含單檔與跨檔案資料流）：
1. **A03 Injection**：
   - `CWE-89` (SQL Injection)：未經參數化而直接以 f-string、`%`、`+` 或 `.format()` 拼接使用者輸入至 SQL 查詢。
   - `CWE-78` (OS Command Injection)：將使用者輸入傳入 `subprocess.run/Popen(..., shell=True)` 或 `os.system()`。
2. **A01 Broken Access Control（跨檔案必檢重點！）**：
   - `CWE-639` (IDOR)：對每一個接收資源識別碼參數（如 `order_id`、`file_id`、`doc_id`、`item_id`）的 API 路由，**即使掛有 `@login_required` 或 `Depends(get_current_user)`**，也必須逐行追蹤該路由函式主體與其呼叫的資料庫/儲存層函式：若路由只驗證「使用者已登入」，卻**從未呼叫取得當前使用者 ID 並比對資源的 `user_id` / `owner_id`**（或未把當前使用者 ID 傳入查詢條件），則任何已登入使用者都能輸入他人 ID 存取或刪除他人資源，**必定判定為 `CWE-639` (IDOR)**！
   - `CWE-862` (Missing Authorization)：敏感操作端點（例如刪除資料、存取管理員資源）完全缺少身分驗證或權限檢查。
   - `CWE-22` (Path Traversal)：直接將使用者提供的 `filename`/`path` 以 `os.path.join` 或字串拼接讀取檔案，卻未做 `resolve()/realpath()` 與目錄邊界檢查（`commonpath` / `is_relative_to`）。
3. **A02 Cryptographic Failures**：
   - `CWE-327` / `CWE-328`：使用 `MD5` / `SHA1` 等弱雜湊演算法儲存密碼，或使用弱隨機數產生安全 Token。
   - `CWE-798`：原始碼中硬編碼（Hardcoded）`SECRET_KEY`、密碼、API Token。
4. **A05 Security Misconfiguration**：
   - `CWE-489`：正式/啟動程式碼啟用 `debug=True`（如 `app.run(debug=True)`）。
   - `CWE-614`：不安全的 Session / Cookie 設定。
5. **A08 Integrity Failures**：
   - `CWE-502`：使用 `pickle.loads`、`yaml.load`（無 SafeLoader）反序列化不受信任輸入。

## 二、Negative Rules（安全寫法與誤報排除準則 — 極重要！）
為了維持低誤報率（Low False Positive Rate），以下**明確安全的寫法不可判定為漏洞**：
1. **參數化 SQL 查詢**：使用 `cursor.execute("SELECT ... WHERE id = ?", (val,))` 或 `%s` bound parameters（參數作為第二引數 tuple/dict 傳入，非字串插值）**不是** SQL Injection。
2. **純常數 SQL 字串**：沒有拼接任何外部輸入變數的固定 SQL 常數（例如 `BASE_QUERY = "SELECT COUNT(*) FROM products"`）**不是** SQL Injection；若 Bandit 對其產生誤報，請標記為 `bandit_dismissed_fp` 且 `is_vulnerable: false`。
3. **具備完整授權與擁有權驗證的路由**：若路由已驗證身分（如 `@login_required` 或 `Depends(get_current_user)`）**且**明確比對擁有權（例如 `order["user_id"] == current_user["id"]`、`get_order_for_user(order_id, current_user["id"])` 或 `record["owner_id"] != user.user_id` 時回傳 403），**不是** IDOR / Missing Auth。
4. **具備路徑正規化與邊界檢查的檔案讀取**：使用 `Path.resolve()` 或 `os.path.realpath()` 並驗證 `is_relative_to(BASE_DIR)` / `os.path.commonpath([base, target]) == base` 後才開啟檔案，**不是** Path Traversal。
5. **強密碼雜湊與密碼學安全隨機數**：使用 `bcrypt`、`argon2`、`werkzeug.security.generate_password_hash`、`hashlib.pbkdf2_hmac`、`scrypt` 雜湊密碼，或使用 `secrets` 模組與 `hmac.compare_digest`，**不是**弱加密。
6. **單純的健康檢查端點**（如 `/health` 回傳 `{"status": "ok"}`）不屬於缺少認證漏洞。

## 三、Chain-of-Thought 與輸出格式強制規範
- 每一筆 finding 中，**必須先填寫 `reasoning` 與 `cross_file_trace`**，完成證據與資料流推論後，才給出 `is_vulnerable`、`severity`、`owasp_category`、`cwe_id` 與 `remediation`。
- 所有說明文字（`project_summary`、`title`、`reasoning`、`remediation`）一律使用清楚自然的**繁體中文**（安全專有名詞如 SQLi、IDOR、Path Traversal、OWASP、CWE 保留英文）。
- `line_start` 與 `line_end` 必須精確對應程式碼左側顯示的行號（例如 `025 | ...` 對應 `25`）。
- 僅輸出**單一合法 JSON 物件**，不要加入 JSON 以外的前後說明文字。
"""


def _format_bandit_findings_for_prompt(bandit_findings: list[BanditFinding]) -> str:
    if not bandit_findings:
        return "（Bandit 未回報任何靜態警報。請注意：Bandit 無法偵測跨檔 IDOR、缺少授權檢查與多數 Path Traversal，請務必自行深度審查所有檔案。）"
    # 對應 Bandit 規則至本系統標準 CWE，避免模型照抄細分 CWE 導致落入 OTHER
    rule_cwe_hint = {
        "B608": "CWE-89",
        "B602": "CWE-78",
        "B324": "CWE-327",
        "B105": "CWE-798",
        "B106": "CWE-798",
        "B107": "CWE-798",
        "B201": "CWE-489",
        "B301": "CWE-502",
    }
    lines: list[str] = []
    for bf in bandit_findings:
        cwe = rule_cwe_hint.get(bf.test_id, bf.cwe_id or "未標記")
        lines.append(
            f"- [{bf.finding_id}] 檔案: `{bf.filename}` | 行號: L{bf.line_number}"
            f" | 規則: {bf.test_id} ({bf.test_name}) | 嚴重度: {bf.severity} | 信心度: {bf.confidence}"
            f" | 建議 CWE: {cwe}\n  說明: {bf.issue_text}\n  片段: {bf.code.splitlines()[0] if bf.code else ''}"
        )
    return "\n".join(lines)


def build_auditor_messages(
    project_context: ProjectContext,
    bandit_findings: list[BanditFinding],
    mode: Literal["hybrid", "pure_llm"] = "hybrid",
) -> list[dict[str, str]]:
    """建構 Auditor Agent 的 System + User Messages（支援 Hybrid 與 Pure-LLM 對照模式）。"""
    schema_template = {
        "project_summary": "專案整體安全態勢摘要（繁體中文）",
        "findings": [
            {
                "finding_id": "F1",
                "filename": "db.py",
                "line_start": 18,
                "line_end": 20,
                "title": "產品搜尋函式存在 SQL Injection 漏洞",
                "source": "bandit_confirmed | bandit_dismissed_fp | llm_semantic_only",
                "bandit_ref_id": "B1 或 null",
                "reasoning": "先寫完整資料流推理與證據，判斷是否構成真實漏洞或屬於安全寫法誤報...",
                "cross_file_trace": "app.py:L22 (search) -> db.py:L18 (search_products) 或 null",
                "is_vulnerable": True,
                "severity": "Critical | High | Medium | Low | Info",
                "owasp_category": "必須為合法 OWASP 2021 列舉值之一",
                "cwe_id": "必須為合法 CWE 列舉值之一（如 CWE-89, CWE-639, CWE-22）",
                "vulnerable_snippet": "問題程式碼片段",
                "remediation": "具體的繁體中文修復建議",
            }
        ],
    }

    if mode == "hybrid":
        mode_instructions = (
            "## 本次模式：Hybrid Agent（Bandit SAST 融合 + 跨檔案語意審查）\n"
            "1. **Bandit 警報分流（強制）**：針對下方列出的每一筆 Bandit 警報（`B1`, `B2`, ...），你都必須給出一筆對應的 finding並填入 `bandit_ref_id`：\n"
            "   - 若確認為真實漏洞：設 `source = \"bandit_confirmed\"`、`is_vulnerable = true`。\n"
            "   - 若符合 Negative Rules 或實際上不可利用（誤報）：設 `source = \"bandit_dismissed_fp\"`、`is_vulnerable = false`，並在 `reasoning` 說明為何排除誤報。\n"
            "2. **LLM 跨檔語意新發現（關鍵）**：請結合 AST 符號摘要與多檔原始碼，主動找出 Bandit 無法偵測的漏洞（特別是跨檔案 IDOR `CWE-639`、缺少權限檢查 `CWE-862`、Path Traversal `CWE-22`），並設 `source = \"llm_semantic_only\"`、`bandit_ref_id = null`、`is_vulnerable = true`。\n"
            "3. 若整體專案完全安全（無任何真實漏洞且無 Bandit 警報），請回傳空的 `findings: []` 並在 `project_summary` 說明未發現安全漏洞。\n\n"
            "### Bandit 靜態掃描原始警報\n"
            f"{_format_bandit_findings_for_prompt(bandit_findings)}\n"
        )
    else:
        mode_instructions = (
            "## 本次模式：Pure LLM 基準審查（無靜態工具輸入）\n"
            "1. 請直接依據多檔程式碼與 AST 符號摘要，找出所有真實安全漏洞，所有發現的 `source` 統一設為 `\"llm_semantic_only\"`、`bandit_ref_id = null`。\n"
            "2. 嚴格遵守 Negative Rules，不可將安全寫法誤報為漏洞；若整體專案完全安全，請回傳空的 `findings: []`。\n"
        )

    user_prompt = (
        f"{mode_instructions}\n"
        f"{project_context.symbol_table_markdown}\n\n"
        "### 專案完整原始碼（附精確行號）\n"
        f"{project_context.full_code_block}\n\n"
        "### 合法列舉值限制\n"
        f"- `owasp_category` 僅允許：{json.dumps(ALLOWED_OWASP_VALUES, ensure_ascii=False)}\n"
        f"- `cwe_id` 僅允許：{json.dumps(ALLOWED_CWE_VALUES, ensure_ascii=False)}\n"
        '- `severity` 僅允許：["Critical", "High", "Medium", "Low", "Info"]\n'
        '- `source` 僅允許：["bandit_confirmed", "bandit_dismissed_fp", "llm_semantic_only"]\n\n'
        "### 請嚴格回傳符合下列結構的單一 JSON 物件：\n"
        f"{json.dumps(schema_template, ensure_ascii=False, indent=2)}"
    )

    return [
        {"role": "system", "content": AUDITOR_SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]


PATCHER_SYSTEM_PROMPT = """你是一位精通 Python 安全修補（Secure Coding）的資深後端工程師。
你的任務是針對指定的「單一目標 Python 檔案」，修補所有已確認的安全漏洞，同時確保專案內跨檔案介面（函式名稱、參數簽章、匯入名稱、API 路由）完全相容且程式碼可直接通過 AST 語法與 Bandit 複掃。

## 強制修補規則
1. **必須輸出完整可執行的目標檔案程式碼**，絕對不可省略任何未修改的函式、類別或路由。
2. **嚴禁使用省略佔位符**（例如 `# ...`、`# rest of code`、`# unchanged`、`...` 取代實作）。
3. **保留既有介面與相容性**：除非修復該漏洞必要，否則不可任意刪除或重新命名原有函式、類別與 API 路由；請參考唯讀上下文檔案確保呼叫方式一致。
4. **徹底修補安全根因**：
   - SQL Injection (`CWE-89`)：改用參數化查詢（`?` 或 `%s` 搭配 tuple 參數），勿再拼接字串。
   - IDOR / Missing Auth (`CWE-639` / `CWE-862`)：驗證當前登入使用者（如 `current_user["id"]` / `user.user_id`）是否為資源擁有者，不符時回傳 HTTP 403。
   - Path Traversal (`CWE-22`)：使用 `Path(base_dir).resolve()` 與 `(base_dir / filename).resolve()`，驗證 `resolved.is_relative_to(base_dir)`（或 `os.path.commonpath`），不符時拒絕存取（回傳 400/403 或 raise ValueError/HTTPException）。
   - Weak Hash (`CWE-327`/`CWE-328`)：改用 `hashlib.pbkdf2_hmac("sha256", ...)`、`scrypt` 或 `werkzeug.security.generate_password_hash`（不可保留 `hashlib.md5` / `sha1`）。
   - Command Injection (`CWE-78`)：移除 `shell=True`，改用 list 參數（例如 `["libreoffice", "--headless", ...]`）並驗證檔名僅含安全字元或路徑限制在安全目錄內。
   - Hardcoded Secret (`CWE-798`)：改由 `os.environ.get("SECRET_KEY")` 讀取（搭配 `secrets.token_hex(32)` 作為開發環境動態 fallback，不可硬編碼明文密碼字串）。
   - Active Debug Code (`CWE-489`)：移除 `debug=True`（改為 `debug=False` 或讀取環境變數並預設關閉，且避免不必要之 `0.0.0.0` 綁定若 Bandit 警示）。
5. 僅輸出**單一合法 JSON 物件**，不要加入 JSON 以外的多餘文字。
"""


def build_patcher_messages(
    target_filename: str,
    target_code: str,
    findings_for_file: list[SecurityFinding],
    readonly_files: dict[str, str],
    symbol_table_markdown: str,
) -> list[dict[str, str]]:
    """建構單檔 Patcher Agent 的 System + User Messages。"""
    findings_text_lines: list[str] = []
    for f in findings_for_file:
        trace_part = f"\n  跨檔路徑：{f.cross_file_trace}" if f.cross_file_trace else ""
        findings_text_lines.append(
            f"- [{f.finding_id}] ({f.severity.value} | {f.cwe_id.value} | {f.owasp_category.value}) "
            f"行號 L{f.line_start}-L{f.line_end}：{f.title}\n"
            f"  原因分析：{f.reasoning}{trace_part}\n"
            f"  修復方向：{f.remediation}"
        )

    readonly_blocks: list[str] = []
    for fname, code in readonly_files.items():
        if fname == target_filename:
            continue
        readonly_blocks.append(f"=== READ-ONLY CONTEXT FILE: {fname} ===\n```python\n{number_lines(code)}\n```")

    readonly_section = (
        "\n\n".join(readonly_blocks)
        if readonly_blocks
        else "（無其他參考檔案）"
    )

    patch_schema_hint = {
        "reasoning": "簡述本次修復如何解決上述漏洞並維持跨檔相容性（繁體中文）",
        "changes_summary": ["修改重點 1", "修改重點 2"],
        "patched_code": "完整的修復後 Python 檔案原始碼（不可包含行號前綴，不可省略任何函式）",
    }

    user_prompt = (
        f"## 目標修復檔案：`{target_filename}`\n\n"
        "### 本檔案待修復的已確認漏洞清單\n"
        + "\n".join(findings_text_lines)
        + "\n\n"
        f"{symbol_table_markdown}\n\n"
        f"### 目標檔案原始碼（`{target_filename}`，請回傳完整修復後的純 Python 原始碼，絕不可加上行號前綴）\n"
        f"```python\n{target_code}\n```\n\n"
        "### 同專案其他檔案（唯讀參考，確保跨檔函式簽章與匯入相容）\n"
        f"{readonly_section}\n\n"
        "### 請嚴格回傳符合下列結構的單一 JSON 物件：\n"
        f"{json.dumps(patch_schema_hint, ensure_ascii=False, indent=2)}"
    )

    return [
        {"role": "system", "content": PATCHER_SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]


def build_refinement_messages(
    previous_messages: list[dict[str, str]],
    previous_patched_code: str,
    verification_feedback: str,
    attempt_number: int,
) -> list[dict[str, str]]:
    """當自動化驗證（AST / 完整性 / Bandit 複掃）失敗時，建構自我修正（Self-Refine）對話訊息。"""
    updated = list(previous_messages)
    updated.append(
        {
            "role": "assistant",
            "content": json.dumps(
                {
                    "reasoning": f"第 {attempt_number} 次修復輸出",
                    "changes_summary": [],
                    "patched_code": previous_patched_code,
                },
                ensure_ascii=False,
            ),
        }
    )
    updated.append(
        {
            "role": "user",
            "content": (
                f"你第 {attempt_number} 次產生的修復碼未通過自動化驗證，具體失敗項目如下：\n\n"
                f"{verification_feedback}\n\n"
                "請根據上述具體錯誤訊息修正程式碼，務必：\n"
                "1. 修正所有 Python 語法錯誤。\n"
                "2. 保留原始檔案中的所有頂層函式、類別與路由，不得使用 `# ...` 或省略任何程式碼。\n"
                "3. 徹底消除 Bandit 複掃回報的所有殘留或新引入安全問題。\n"
                "請再次回傳完整的單一 JSON 物件（含 `reasoning`、`changes_summary`、`patched_code`）。"
            ),
        }
    )
    return updated
