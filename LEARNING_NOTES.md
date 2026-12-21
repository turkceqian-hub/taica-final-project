# AI Code Security Reviewer 技術學習筆記（由淺入深完整導讀）

> 這份筆記專為「邊看程式碼邊學生成式 AI 工程實作」而寫。你可以搭配專案原始碼逐章閱讀，徹底掌握本專案背後的系統設計、靜態分析、Prompt 工程、結構化輸出、Agent 自我驗證閉環、本地模型部署與量化評測方法。

---

## 一、系統設計總覽與架構演進

### 1.1 為什麼不是「把程式碼貼給 ChatGPT」的套殼應用？
如果只是做一個網頁把程式碼塞進單次 Prompt 請 LLM「幫我找漏洞」，在實務與評審眼中會有四個致命問題：
1. **容易漏掉基礎明確漏洞或行號亂報**：LLM 讀長程式碼時常把第 28 行講成第 35 行，甚至漏掉明顯的 `hashlib.md5` 或 `debug=True`。
2. **容易產生誤報（False Positives）**：看到 `SELECT` 或 `open()` 就緊張，把原本已經用參數化查詢或路徑驗證保護好的安全寫法也判成高危漏洞。
3. **跨檔案脈絡容易遺失**：真實 Web 專案的路由（`app.py`）、登入驗證（`auth.py`）和資料庫查詢（`db.py`）是分開的。單檔掃描根本看不出「有登入但沒檢查訂單擁有者（跨檔 IDOR）」。
4. **自動修復不可靠**：LLM 產出的修補碼常出現「語法錯誤」、「用 `# ...` 偷懶把沒改到的函式刪掉」、或「號稱修好了但其實還留著漏洞」。

### 1.2 為什麼本專案放棄 RAG，改採「Hybrid SAST + Multi-file Agent」？
很多生成式 AI 專題會習慣性套用 RAG（檢索增強生成，把文件切片做向量相似度檢索），但在「小型多檔案程式碼安全審查」場景下，**RAG 反而是反模式**：
- **切塊會切斷跨檔資料流**：資安漏洞（例如 IDOR）往往靠 `app.py` 呼叫 `db.py` 卻沒呼叫 `auth.get_current_user()` 才成立。若用 Top-K 語意切塊，檢索器可能漏抓關鍵驗證函式，導致嚴重誤判。
- **小型專案放得進 Context Window**：3～10 個後端檔案大約 2,000～6,000 tokens，只要正確設定 Ollama 的 `num_ctx=16384`，完整放入整份多檔原始碼搭配 AST 符號摘要，比向量切塊精準得多。
- **1 天個人專案的最高性價比架構**：結合 **確定性工具（Bandit + Python AST）** 與 **語意推理模型（LLM）**，讓機器做擅長的規則檢查、讓 LLM 做擅長的跨檔邏輯推理，最後再用確定性驗證器把關修補品質，技術深度與實測穩定度都遠勝單純 RAG。

---

## 二、傳統靜態分析與程式解析（Bandit + Python `ast`）

### 2.1 AST（抽象語法樹）是什麼？
原始碼對電腦來說一開始只是純文字；Python 內建的 `ast.parse(code)` 會把程式碼解析成一棵結構化的語法樹（Abstract Syntax Tree），讓我們不必靠脆弱的正規表達式（Regex），就能精準知道：
- 這個檔案 `import` 了哪些模組？
- 定義了哪些頂層函式（`ast.FunctionDef` / `ast.AsyncFunctionDef`）與類別（`ast.ClassDef`）？
- 每個函式掛了哪些裝飾器（例如 `@app.route("/api/orders/<int:order_id>")`、`@auth.login_required`）？
- 函式內部呼叫了哪些其他函式（`ast.Call`）？

### 2.2 `src/scanners/context_builder.py` 的兩個關鍵設計
1. **精準行號前綴（`number_lines`）**：
   把每一行轉換成 `001 | import os`、`002 | ...`。這招成本極低，卻能把 LLM 報錯行號的幻覺率大幅壓低，因為模型不必自己從第一行數到第 60 行。
2. **跨檔符號摘要表（`extract_file_ast_summary` + `format_symbol_table_markdown`）**：
   在送給 LLM 的 Prompt 最前面先附上整個專案的地圖，例如：
   - `app.py` 的路由 `@app.route("/api/orders/<int:order_id>") -> get_order_detail` 呼叫了 `db.get_order_by_id`，但**沒有**呼叫 `auth.get_current_user`。
   - 對照組 `get_order_detail_safe` 則同時呼叫了 `auth.get_current_user` 與 `db.get_order_for_user`。
   這張 AST 地圖能大幅提升 7B 本地模型追蹤跨檔 IDOR 的成功率。

### 2.3 `src/scanners/bandit_scanner.py` 如何安全整合 Bandit？
- 使用 `tempfile.TemporaryDirectory()` 將使用者提交的所有 `.py` 檔案暫存於獨立目錄，並透過 `_safe_relpath()` 過濾 `..` 避免檔名穿越暫存目錄。
- 用 `sys.executable -m bandit -r <tmpdir> -f json -q` 呼叫目前 `.venv` 中的 Bandit，不依賴全域 PATH。
- **常見實作坑**：Bandit 在「成功掃描且發現漏洞」時會回傳 **exit code 1**（不是 0！），只有 exit code 非 `0` 且非 `1` 才是執行錯誤。本專案明確處理此行為，並將 Bandit 回傳的暫存絕對路徑乾淨還原為原始相對檔名，再排序賦予穩定編號 `B1`, `B2`...。

---

## 三、Prompt Engineering 四大實戰技法（解析 `src/prompts.py`）

本專案的 Prompt 不是隨意寫幾句話，而是結合了四種可解釋、可評測的工程設計：

### 技法 1：Role + 結構化 Audit Rubric（OWASP Top 10 2021 + CWE）
在 `AUDITOR_SYSTEM_PROMPT` 中明確列出 5 大類高風險漏洞（A03 Injection、A01 Broken Access Control、A02 Cryptographic Failures、A05 Misconfiguration、A08 Integrity），並點出 Bandit 看不到的跨檔檢查重點（例如「即使有 `@login_required`，若未核對 `owner_id` 仍屬 IDOR」）。

### 技法 2：Negative Rules（顯式安全寫法準則 — 壓低誤報的關鍵）
許多新手寫安全審查 Prompt 只告訴模型「要抓什麼」，卻沒告訴模型「**什麼寫法是安全的，不要亂報**」。本專案在 `AUDITOR_SYSTEM_PROMPT` 明確條列 6 條 Negative Rules：
- 參數化 SQL 查詢（`?` / `%s` 搭配 tuple 第二參數）不是 SQLi。
- 純常數 SQL 字串沒有拼接使用者輸入，若 Bandit 誤報要標成 `bandit_dismissed_fp`。
- 有登入檢查**且**明確比對資源擁有者（`record["owner_id"] == user.user_id`）的路由不是 IDOR。
- 經過 `Path.resolve()` + `is_relative_to(BASE_DIR)` 檢查的檔案讀取不是 Path Traversal。
- 使用 `pbkdf2_hmac` / `bcrypt` / `secrets` 不是弱加密。

### 技法 3：Chain-of-Thought（CoT）欄位順序設計
打開 `src/schemas.py` 看 `SecurityFinding`，你會發現一個刻意的細節：
```python
reasoning: str                    # 1. 先寫資料流與邏輯推理
cross_file_trace: Optional[str]   # 2. 再寫跨檔呼叫路徑
is_vulnerable: bool               # 3. 最後才下「是否為漏洞」結論！
severity: Severity
remediation: str
```
因為 LLM 是由左到右逐個 Token 生成（Autoregressive），如果把 `is_vulnerable` 放第一個欄位，模型還沒思考完就先猜了 `true` 或 `false`，後面的 `reasoning` 只會淪為替錯誤結論硬凹；把 `reasoning` 和 `cross_file_trace` 排在前面，等同在 JSON 結構層強制模型「先推論、後定罪」。

### 技法 4：Feedback-Driven Refinement（錯誤回饋驅動重修）
在 `build_refinement_messages()` 中，當 Patcher 產出的程式碼沒通過驗證時，系統不是籠統地叫它「重寫一次」，而是把驗證器抓到的**精準錯誤**餵回去（例如：「第 24 行語法錯誤」、「遺漏原有函式 `get_current_user`」、「Bandit 複掃仍偵測到 `B324` 弱雜湊」），讓模型對症下藥自我修正。

---

## 四、Structured Outputs 與 Pydantic v2（`src/schemas.py` 與 `src/llm_client.py`）

### 4.1 為什麼需要 Pydantic v2 + `Enum`？
如果讓 LLM 自由輸出 Markdown 文字，前端就沒辦法做嚴重度統計、篩選器、Master-Detail 介面或自動化 F1 評測。透過 Pydantic v2：
- 用 `OWASPCategory`、`CWEId`、`Severity`、`FindingSource` 四個 `Enum` 鎖死合法值。
- 同時加上 `@field_validator(..., mode="before")` 做溫和正規化（例如本地 7B 模型有時會輸出 `"CWE-89 (SQL Injection)"` 或 `"HIGH"`，驗證器會自動正規化成 `CWEId.CWE_89` 與 `Severity.HIGH`），兼顧嚴格結構與本地模型容錯率。

### 4.2 重要觀念：Pydantic 能防「格式錯」，但不能防「內容幻覺」
Pydantic 只能保證回傳的 JSON 一定有 `line_start: int`、`cwe_id: CWEId`，但無法保證「模型說的第 20 行真的有漏洞」或「修補後的 Python 程式碼真的能跑」。這正是為什麼需要搭配 **行號標記 + Bandit 佐證 + Deterministic Verifier**。

### 4.3 針對開源與推理模型的 JSON 容錯機制（`src/llm_client.py`）
本地模型（特別是 Qwen3、DeepSeek-R1）常會在輸出前夾帶 `<think>...</think>` 思考過程，或在 JSON 前後加上解說文字與 Markdown 圍欄。`LLMClient.complete_structured()` 設計了三道防線：
1. `strip_think_blocks()`：先徹底剝除 `<think>...</think>` 區塊。
2. `extract_json_text()`：優先擷取 Markdown ` ```json ` 圍欄，否則使用括號平衡演算法 `_extract_balanced_json()`（正確忽略字串內的 `{` `}`）抽取出最外層 JSON。
3. **自動帶錯重試（`max_parse_retries=2`）**：若 `json.loads()` 或 `model_validate()` 失敗，直接將具體錯誤訊息與 JSON Schema 回傳給模型重試。

---

## 五、Agentic Self-Verification Loop（`src/agent/pipeline.py` 與 `src/agent/verifier.py`）

### 5.1 為什麼要「審查多檔、修補逐檔」？
- **審查階段（Auditor）必須看全部檔案**：否則看不到 `app.py -> auth.py -> db.py` 之間的跨檔呼叫鏈。
- **修補階段（Patcher）必須逐檔進行**：如果叫 7B 模型一次把 3 個檔案完整程式碼全部包進同一個 JSON 輸出，輸出長度動輒破千行，極易超時、截斷或 JSON 轉義出錯。改成「一次只修一個受影響檔案，其餘檔案當唯讀上下文參考」，介面既能維持相容，輸出又短又穩。

### 5.2 三道確定性驗證關卡（`verify_patched_file`）
每一份修補程式碼都必須通過三項**完全不靠 LLM、100% 確定性**的檢查：
1. **AST 語法檢查（`_check_ast_syntax`）**：用 `ast.parse()` 確認產出的程式碼沒有任何 Python 語法錯誤。
2. **函式與程式碼完整性檢查（`_check_completeness`）**：
   - 用正規表達式攔截 LLM 常見偷懶佔位符（`# ...`、`# rest of code`、`# 其餘程式碼略`）與新增的獨立 `...` (`Ellipsis`) 語句。
   - 比對修補前後的 AST 符號集合，只要原有頂層函式、類別或方法被意外刪掉，立刻判定失敗並點名遺漏了哪幾個函式。
3. **Bandit 安全性複掃（`_check_bandit_rescan`）**：把修補後的檔案放回完整專案重跑 Bandit，確認原本確認的 Bandit 規則已消除，且沒有在修補過程引入新的 `HIGH` / `MEDIUM` 風險。

只有三關全過，系統才會將修補碼寫入 `patched_files`；若失敗且未達重試上限，便自動觸發 Self-Refine 迴圈。

---

## 六、本地 LLM 與跨機部署實戰（Ollama + RTX 3050 8GB）

### 6.1 專屬 VRAM vs 系統共用記憶體
在 Windows 工作管理員看 GPU 記憶體時，常會看到「專屬 GPU 記憶體（8 GB）」與「共用 GPU 記憶體（例如 8 GB）」。跑本地 LLM 時**真正決定推論速度的是專屬 VRAM**：一旦模型權重＋KV Cache 超過 8GB 溢出到系統主記憶體（共用 GPU 記憶體），推論速度會從每秒數十 tokens 暴跌至每秒 1～3 tokens。

### 6.2 為什麼選 `qwen2.5-coder:7b`？
- Q4 量化後的 `qwen2.5-coder:7b` 權重約佔 **4.7 GB**，在 RTX 3050 8GB 上能完整常駐專屬 VRAM，還留下約 3 GB 空間給較長的 KV Cache（支援 `num_ctx=16384`）。
- 專精程式碼理解與生成，對 Python Flask/FastAPI 與嚴格 JSON 結構的遵循度明顯優於同參數規模的通用聊天模型。
- 程式碼完全留在自己區域網路內，不必把原始碼上傳至第三方雲端，符合資安工具最核心的隱私訴求。

### 6.3 隱藏大坑：Ollama 預設 `num_ctx = 4096` 靜默截斷
Ollama 即使面對支援 32K/128K 的模型，透過 API 呼叫時**預設只開 4096 tokens 的 Context Window**！一旦多檔原始碼加上 System Prompt 超過 4096 tokens，Ollama 不會報錯，而是直接靜默丟棄前面或後面的內容。
解法就在 `src/llm_client.py` 的 `_raw_chat_completion()`：當偵測到連線對象是 Ollama 時，主動傳入：
```python
kwargs["extra_body"] = {
    "options": {
        "num_ctx": int(self.config.num_ctx),  # 預設 16384
        "temperature": float(temperature),
    }
}
```

### 6.4 區網跨機連線與統一 OpenAI-Compatible 介面
因為 Ollama 原生提供 `/v1/chat/completions` OpenAI 相容端點，本專案只需用一套 `openai` Python SDK，就能在「本機 Ollama」、「桌機區網 Ollama（設定 `OLLAMA_HOST=0.0.0.0` + 防火牆開私人網路 TCP 11434）」與 OpenRouter / DashScope / DeepSeek / Gemini 之間無縫切換。

---

## 七、五大經典 Web 安全漏洞白話圖解（危險寫法 vs 安全修法）

### 1. SQL Injection（SQL 注入，CWE-89 / OWASP A03）
- **白話解釋**：把使用者輸入直接拼進 SQL 指令字串，攻擊者只要輸入 `' OR '1'='1`，就能改寫資料庫查詢邏輯、撈出所有資料甚至刪表。
- **危險寫法（`samples/flask_ecommerce/db.py`）**：
  ```python
  query = f"SELECT id, name, price FROM products WHERE name LIKE '%{keyword}%'"
  cursor.execute(query)
  ```
- **安全修法（參數化查詢）**：
  ```python
  cursor.execute(
      "SELECT id, name, price FROM products WHERE name LIKE ?",
      (f"%{keyword}%",),
  )
  ```

### 2. 跨檔案 IDOR（不安全的直接物件參考，CWE-639 / OWASP A01）
- **白話解釋**：系統只確認「你有登入（Authentication）」，卻沒確認「這筆訂單是不是你的（Authorization）」。登入者 Alice 把網址 `/api/orders/101` 改成 `/api/orders/202`，就能偷看或刪除 Bob 的資料。
- **危險寫法（`samples/flask_ecommerce/app.py`）**：
  ```python
  @app.route("/api/orders/<int:order_id>")
  @auth.login_required
  def get_order_detail(order_id: int):
      order = db.get_order_by_id(order_id)  # 未核對 current_user["id"]！
      return jsonify({"order": order})
  ```
- **安全修法（比對資源擁有者）**：
  ```python
  @app.route("/api/orders/<int:order_id>")
  @auth.login_required
  def get_order_detail(order_id: int):
      current_user = auth.get_current_user()
      order = db.get_order_for_user(order_id, current_user["id"])
      if order is None:
          return jsonify({"error": "查無此訂單或無權存取"}), 403
      return jsonify({"order": order})
  ```

### 3. Path Traversal（路徑穿越，CWE-22 / OWASP A01）
- **白話解釋**：下載檔案時直接把使用者傳來的檔名接在目錄後面，攻擊者輸入 `../../../../etc/passwd` 或 `..\..\.env` 就能跳出下載資料夾，讀取伺服器任意機密檔案。
- **危險寫法（`samples/fastapi_fileservice/storage.py`）**：
  ```python
  target_path = os.path.join(UPLOAD_ROOT, filename)
  with open(target_path, "rb") as fh:
      return fh.read()
  ```
- **安全修法（正規化路徑並檢查目錄邊界）**：
  ```python
  base_dir = Path(UPLOAD_ROOT).resolve()
  target_path = (base_dir / filename).resolve()
  if not target_path.is_relative_to(base_dir):
      raise ValueError("非法的檔案路徑")
  return target_path.read_bytes()
  ```

### 4. 弱密碼雜湊 MD5（CWE-327 / CWE-328 / OWASP A02）
- **白話解釋**：MD5 運算太快且容易碰撞，沒有加隨機鹽值（Salt）時，資料庫一旦外洩，攻擊者幾秒內就能用彩虹表或 GPU 暴力還原大量明文密碼。
- **危險寫法（`samples/flask_ecommerce/auth.py`）**：
  ```python
  return hashlib.md5(password.encode("utf-8")).hexdigest()
  ```
- **安全修法（PBKDF2-HMAC-SHA256 + 隨機 Salt，或 bcrypt/argon2）**：
  ```python
  salt = secrets.token_bytes(16)
  digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
  return f"{salt.hex()}:{digest.hex()}"
  ```

### 5. OS Command Injection（作業系統指令注入，CWE-78 / OWASP A03）
- **白話解釋**：用 `shell=True` 把使用者輸入拼成終端機指令，攻擊者只要傳入 `a.docx; whoami` 或 `a.docx && cat .env`，就能在伺服器上執行任意系統指令。
- **危險寫法（`samples/fastapi_fileservice/storage.py`）**：
  ```python
  cmd = f"libreoffice --headless --convert-to pdf {filename} --outdir {UPLOAD_ROOT}"
  subprocess.run(cmd, shell=True, check=True)
  ```
- **安全修法（移除 `shell=True` 並使用參數串列 + 檔名邊界驗證）**：
  ```python
  safe_path = _resolve_safe_upload_path(filename)
  subprocess.run(
      ["libreoffice", "--headless", "--convert-to", "pdf", str(safe_path), "--outdir", UPLOAD_ROOT],
      shell=False,
      check=True,
  )
  ```

---

## 八、評測指標速成（看懂 `eval/run_benchmark.py`）

本專案內建 10 題評測集（`eval/benchmark_cases.py`）：**6 題真實漏洞** + **4 題刻意設計的安全負樣本**。每個案例的判定會落入混淆矩陣的四格之一：

| 指標 | 全名與意義 | 在本專案中的白話解讀 |
| --- | --- | --- |
| **TP** | True Positive（真陽性） | 真的有洞，而且系統抓到正確的 CWE 類別。 |
| **FN** | False Negative（偽陰性／漏報） | 真的有洞，但系統沒抓到（最危險，例如 Bandit 漏掉跨檔 IDOR）。 |
| **FP** | False Positive（偽陽性／誤報） | 程式碼明明是安全的，系統卻大驚小怪亂報漏洞（會讓開發者厭煩）。 |
| **TN** | True Negative（真陰性） | 程式碼本來就安全，系統正確放行。 |
| **Precision** | $\frac{TP}{TP + FP}$ | 系統報出來的漏洞裡，有多少比例是真的？（越高代表越少狼來了） |
| **Recall** | $\frac{TP}{TP + FN}$ | 所有真實漏洞裡，系統成功抓到多少比例？（Bandit Only 只有 4/6 = 66.7%） |
| **F1-Score** | $\frac{2 \times Precision \times Recall}{Precision + Recall}$ | Precision 與 Recall 的調和平均，綜合衡量偵測能力。 |
| **FPR** | $\frac{FP}{FP + TN}$ | 安全程式碼被誤判的比例（越低越好，檢驗 Negative Rules 是否奏效）。 |
| **Patch Syntax Pass** | 修補碼通過 `ast.parse()` 的比例 | 衡量自動修補產出的程式碼是否「至少能執行」。 |
| **Bandit Re-scan Pass** | 修補碼重跑 Bandit 通過的比例 | 衡量漏洞是否真的被修掉，而非表面改寫。 |

---

## 九、推薦程式碼閱讀順序（Learning Roadmap）

建議依照「資料結構 → 靜態掃描 → Prompt 與模型呼叫 → Agent 閉環 → 前端介面 → 自動化評測」的順序讀完專案，每檔約 10～15 分鐘：

1. **`src/schemas.py`**（資料契約起點）
   - 核心類別：`SecurityFinding`、`AuditReport`、`PipelineResult`
   - 思考題：為什麼 `SecurityFinding` 要把 `reasoning` 寫在 `is_vulnerable` 前面？`@field_validator` 如何幫 7B 模型提高結構解析成功率？
2. **`src/scanners/context_builder.py`**（多檔上下文建構）
   - 核心函式：`number_lines()`、`extract_file_ast_summary()`、`build_project_context()`
   - 思考題：如果不加行號前綴或 AST 路由摘要，Auditor 在 3 檔範例中會發生什麼問題？
3. **`src/scanners/bandit_scanner.py`**（確定性工具封裝）
   - 核心函式：`_safe_relpath()`、`run_bandit_scan()`
   - 思考題：為什麼 `proc.returncode == 1` 不該當作錯誤處理？為何要先寫進暫存目錄再映射回相對檔名？
4. **`src/prompts.py`**（Prompt 工程核心）
   - 核心函式：`build_auditor_messages()`、`build_patcher_messages()`、`build_refinement_messages()`
   - 思考題：`hybrid` 模式與 `pure_llm` 模式的 Prompt 差異在哪裡？Negative Rules 對哪四個評測案例最關鍵？
5. **`src/llm_client.py`**（統一推論與容錯層）
   - 核心函式：`strip_think_blocks()`、`extract_json_text()`、`test_connection()`、`LLMClient.complete_structured()`
   - 思考題：為什麼針對 Ollama 要額外傳遞 `extra_body={"options": {"num_ctx": ...}}`？如果模型第一次輸出缺欄位，重試對話是怎麼組裝的？
6. **`src/agent/verifier.py`**（確定性驗證關卡）
   - 核心函式：`_check_ast_syntax()`、`_check_completeness()`、`_check_bandit_rescan()`、`verify_patched_file()`
   - 思考題：`_check_completeness()` 如何同時防範 `# ...` 註解省略與不小心刪掉既有函式？
7. **`src/agent/pipeline.py`**（三階段工作流總指揮）
   - 核心方法：`SecurityAuditPipeline.run()`、`_normalize_finding_filenames()`
   - 思考題：為什麼修補失敗時 `patched_files` 選擇保留原碼，而不是把壞掉的程式碼塞進 `.zip`？
8. **`app.py` 與 `src/utils/diff_report.py`**（開發者工作台 UI）
   - 核心函式：`_render_top_header()`、`_render_tab_findings()`、`_render_tab_diff()`、`generate_side_by_side_html_diff()`
   - 思考題：Master-Detail 介面相比全部塞進長串 Expander，在檢視跨檔漏洞時有哪些體驗優勢？
9. **`eval/benchmark_cases.py` 與 `eval/run_benchmark.py`**（科學化評測）
   - 核心函式：`_evaluate_case()`、`_aggregate_mode_metrics()`、`run_benchmark()`
   - 思考題：為什麼評測集一定要包含「安全負樣本」？如果只放漏洞案例，一個把所有檔案都判成有洞的爛模型會拿到多高的 Recall？
