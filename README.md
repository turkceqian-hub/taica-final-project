# 🛡️ AI Code Security Reviewer — 多檔案混合式靜態安全審查與自動修復 Agent

> **TAICA 生成式 AI 期末專案**｜結合確定性靜態分析工具（Bandit SAST + Python AST）與大語言模型跨檔案語意推理（LLM Auditor / Patcher / Verifier Self-Refine）的自動化資安審查與修補系統。

---

## 1. 專案簡介

傳統單檔靜態分析工具（如 Bandit）雖然速度快、規則穩定，但面對需要**跨檔案追蹤資料流與業務邏輯**的漏洞（例如跨檔 IDOR 越權存取、缺少資源擁有權檢查、Path Traversal 路徑穿越）往往無能為力；反之，純 LLM 審查又容易出現行號飄移、將安全寫法誤判為漏洞（高誤報率）、或產出帶有語法錯誤與 `# ...` 省略片段的不可用修補碼。

本專案設計了一套 **Hybrid SAST + Multi-file Agent** 架構：
- **多檔案跨檔審查**：自動對所有上傳或載入的 `.py` 檔案加上精準行號前綴並萃取 AST 跨檔符號摘要（Imports、Classes、Functions、Flask/FastAPI Routes 與呼叫關係）。
- **Bandit 融合與誤報分流**：先由 Bandit 掃描高確信語法/呼叫模式，再交由 Auditor Agent 逐一分流為 `[Bandit 確認]` 或 `[Bandit 誤報排除]`，同時挖掘 `[LLM 跨檔發現]` 的語意漏洞。
- **可驗證的自動修復與自我修正迴圈（Patch → Verify → Self-Refine）**：逐檔生成完整修補碼，經由 **AST 語法檢查**、**函式與類別完整性（防 `# ...` 偷懶省略）檢查**、以及 **Bandit 安全性複掃**；若任一檢查失敗，會自動將精準錯誤回饋給 Patcher Agent 進行多輪重修。
- **彈性 OpenAI-Compatible 模型切換**：預設支援本機與**區網桌機 Ollama**（自動設定 `num_ctx=16384` 防截斷），亦內建 OpenRouter、阿里雲國際版 DashScope、DeepSeek、Google Gemini 與自訂端點。
- **完整視覺化與報告交付**：提供 Streamlit 五大分頁介面（總覽儀表板、漏洞與跨檔推理、Side-by-Side / Unified Diff、Agent 執行軌跡、一鍵匯出 `.zip` / `.md` / `.json`）與 10 題自動化評測基準腳本。

---

## 2. 系統架構圖

```mermaid
flowchart TD
    A["多檔案 Python 專案輸入<br/>(內建範例 / 上傳多檔 / 貼上程式碼)"] --> B["Step 1: Context Builder + Bandit SAST<br/>• 精準行號標記 (001 | ...)<br/>• AST 符號與路由摘要<br/>• Bandit JSON 靜態掃描"]
    B --> C["Step 2: Auditor Agent (LLM)<br/>• Chain-of-Thought 跨檔資料流推理<br/>• Bandit 警報分流 (Confirmed / Dismissed FP)<br/>• 挖掘跨檔 IDOR / Missing Auth / Path Traversal<br/>• 嚴格 Pydantic v2 JSON 驗證與重試"]
    C --> D{"是否有確認漏洞<br/>且啟用自動修復？"}
    D -- 否 --> H["輸出結果：5 大分頁儀表板 & 匯出報告"]
    D -- 是 --> E["Step 3: 逐檔 Patcher Agent (LLM)<br/>• 帶入其餘檔案唯讀上下文維持介面相容<br/>• 產出完整修復程式碼"]
    E --> F["Deterministic Verifier (確定性驗證引擎)<br/>1. ast.parse() 語法驗證<br/>2. AST 函式/類別完整性 & 防 # ... 省略檢查<br/>3. Bandit 安全性複掃"]
    F -- 驗證通過 --> G["套用至 patched_files 並記錄軌跡"]
    F -- 驗證失敗 & 未達重試上限 --> I["Self-Refine 自我修正<br/>將精準錯誤行號與 Bandit 警報回饋給 Patcher"]
    I --> E
    F -- 達重試上限 --> G
    G --> H
```

---

## 3. Hybrid + Agent 設計動機與 Prompt 工程技術亮點

### 為什麼需要 Hybrid + Agent？
| 能力面向 | Bandit Only (純 SAST) | Pure LLM (純大模型) | **Hybrid Agent (本系統)** |
| --- | :---: | :---: | :---: |
| 語法/危險 API 檢出穩定度（SQLi、MD5、shell=True） | 高 | 中～高 | **高（Bandit 底座保障）** |
| 跨檔語意漏洞（跨檔 IDOR、Path Traversal） | ❌ 無法偵測 | ✅ 可偵測 | **✅ AST 符號摘要 + 跨檔推理** |
| 誤報排除（Negative Rules / 安全寫法辨識） | 易誤報 | 依賴 Prompt | **✅ 顯式誤報分流 + 負樣本準則** |
| 修補碼可用性（語法正確、不刪函式、不留洞） | ❌ 無修復能力 | 易偷懶截斷或語法錯 | **✅ 確定性 Verifier + Self-Refine** |

### Prompt 工程與系統可靠性亮點
1. **Schema 層級強制 Chain-of-Thought（CoT Ordering）**：在 `SecurityFinding` Pydantic 模型中，將 `reasoning` 與 `cross_file_trace` 欄位排序置於 `is_vulnerable`、`severity` 與 `remediation` 之前，使 LLM 在生成 JSON 判定結論前必須先完成證據與跨檔資料流推論。
2. **顯式 Negative Rules（安全寫法準則）**：在 Auditor System Prompt 中明列參數化 SQL、登入＋擁有權比對、`Path.resolve() + is_relative_to()`、PBKDF2/bcrypt/secrets 等安全樣式，顯著壓低誤報率（FPR）。
3. **跨推理模型 JSON 解析器**：自動剝除 Qwen3 / DeepSeek-R1 的 `<think>...</think>` 思考區塊、處理 Markdown 圍欄與括號平衡萃取，並在 Pydantic 驗證失敗時將精準錯誤回傳自動重試。
4. **Ollama 防靜默截斷機制**：呼叫 Ollama 時自動注入 `extra_body={"options": {"num_ctx": 16384}}`，解決 Ollama 預設 4096 tokens 導致多檔程式碼後半部被截斷的隱性問題。

---

## 4. 專案目錄結構

```text
TAICA期末專案/
├── app.py                          # Streamlit 開發者工作台介面（GitHub Primer Light 風格）
├── .streamlit/config.toml          # Primer Light 主題與精簡工具列設定
├── LEARNING_NOTES.md               # 技術原理與程式碼導讀學習筆記（9 大主題）
├── requirements.txt                # Python 相依套件清單
├── .env.example                    # 環境變數設定範本
├── .gitignore
├── run_app.bat                     # Windows 一鍵啟動腳本
├── README.md                       # 專案完整說明文件
├── submission/
│   ├── build_slides.py             # 12 頁期末簡報自動產生腳本
│   ├── TAICA期末專案簡報.pptx      # 12 頁寬螢幕簡報（含首頁連結與截圖佔位框）
│   ├── DEMO_VIDEO_SCRIPT.md        # 2 分 40 秒內 Demo 影片分鏡與口白腳本
│   └── SUBMISSION_CHECKLIST.md     # 繳交前逐項檢核清單
├── src/
│   ├── schemas.py                  # Pydantic v2 嚴格資料模型與 OWASP/CWE 列舉
│   ├── llm_client.py               # 統一 OpenAI-Compatible 用戶端（含 Ollama num_ctx & 連線測試）
│   ├── prompts.py                  # Auditor / Patcher / Refinement Prompt 工程模組
│   ├── scanners/
│   │   ├── bandit_scanner.py       # Bandit 靜態掃描器封裝
│   │   └── context_builder.py      # 行號標記與輕量 AST 跨檔符號摘要
│   ├── agent/
│   │   ├── verifier.py             # AST 語法、函式完整性與 Bandit 複掃驗證引擎
│   │   └── pipeline.py             # 可觀測 3 階段多檔審查與修復 Agent Pipeline
│   └── utils/
│       └── diff_report.py          # Side-by-Side HTML Diff、Unified Diff、Markdown 報告與 ZIP 打包
├── samples/
│   ├── flask_ecommerce/            # 內建範例 1：Flask 電商 API (app.py, auth.py, db.py)
│   └── fastapi_fileservice/        # 內建範例 2：FastAPI 檔案服務 (main.py, deps.py, storage.py)
├── eval/
│   ├── benchmark_cases.py          # 10 題自動化評測案例（6 漏洞 + 4 安全負樣本）
│   └── run_benchmark.py            # 多模式對照評測 CLI（輸出 results.json / results.md）
└── tests/
    ├── test_scanners.py
    ├── test_llm_client.py
    ├── test_verifier.py
    └── test_pipeline_and_utils.py
```

---

## 5. 安裝與啟動指南

### 步驟 1：建立虛擬環境並安裝相依套件（Windows PowerShell）
```powershell
cd "C:\Users\mybab\Desktop\TAICA期末專案"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 步驟 2：（選用）建立 `.env` 設定檔
```powershell
Copy-Item .env.example .env
```
編輯 `.env` 填入你的 `LLM_BASE_URL`、`LLM_MODEL` 與 `LLM_API_KEY`（也可以直接在網頁左側欄即時切換）。

### 步驟 3：啟動 Streamlit 網頁介面
雙擊 `run_app.bat`，或在 PowerShell 執行：
```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

---

## 6. 桌機 Ollama 區網連線教學（筆電跑前端、桌機 GPU 跑推論）

若你在配備獨立顯卡的桌機上運行 Ollama，並從同一區網（Wi-Fi / 乙太網路）的筆電啟動本系統：

### 在桌機端（Windows）設定
1. **下載推薦程式碼模型**（依顯卡 VRAM 挑選）：
   ```powershell
   ollama pull qwen2.5-coder:7b    # 8GB VRAM 推薦
   # 或
   ollama pull qwen2.5-coder:14b   # 12GB~16GB VRAM 推薦
   ```
2. **開放區網監聽介面**：
   - 在 Windows「系統環境變數」新增使用者變數：`OLLAMA_HOST` = `0.0.0.0`（或臨時在終端機執行 `$env:OLLAMA_HOST="0.0.0.0"; ollama serve`）。
   - 若使用 Ollama Desktop 常駐程式，設定環境變數後請從右下角系統匣完整結束（Quit）再重新啟動 Ollama。
3. **開啟 Windows 防火牆 Port 11434（僅限私人網路）**：
   - 確認桌機目前的網路設定檔為**「私人網路（Private）」**。
   - 以系統管理員開啟 PowerShell 執行：
     ```powershell
     New-NetFirewallRule -DisplayName "Ollama LAN 11434" -Direction Inbound -Protocol TCP -LocalPort 11434 -Profile Private -Action Allow
     ```
4. **查詢桌機區網 IP**：
   ```powershell
   ipconfig
   ```
   記下 IPv4 位址（例如 `192.168.1.50`）。

### 在筆電端（本專案介面）連線
1. 啟動 `streamlit run app.py`。
2. 在左側欄「模型服務提供者」維持 `Ollama (本機 / 桌機區網)`。
3. 將 `Base URL` 修改為：`http://192.168.1.50:11434/v1`。
4. 點擊 **「🔌 測試連線 & 偵測可用模型」**，系統會自動透過 `/api/tags` 載入桌機上已安裝的模型供下拉選擇！

---

## 7. 自動化評測與單元測試指南

### 執行完整單元與整合測試（`pytest`）
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 執行 Bandit Only 基準評測（無須 LLM，秒級完成）
```powershell
.\.venv\Scripts\python.exe eval\run_benchmark.py --bandit-only
```

### 執行三模式完整對照評測（`bandit_only` vs `pure_llm` vs `hybrid`）
連線本機或桌機 Ollama 執行 10 題評測（6 漏洞案例 + 4 安全負樣本），自動計算 TP / FP / FN / TN、Precision、Recall、F1、FPR、Patch 語法通過率與 Bandit 複掃通過率，並輸出 `eval/results.json` 與 `eval/results.md`：
```powershell
.\.venv\Scripts\python.exe eval\run_benchmark.py `
  --base-url "http://<桌機IP或localhost>:11434/v1" `
  --api-key "ollama" `
  --model "qwen2.5-coder:7b" `
  --num-ctx 16384 `
  --modes "bandit_only,pure_llm,hybrid"
```
