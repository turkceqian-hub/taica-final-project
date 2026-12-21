# TAICA 生成式人工智慧期末專案 — 繳交前最終檢核清單（洪睿謙 · 411577022）

> 所有系統開發、桌機 Ollama 實測評測、5 張實機與 AI 協作截圖、3 分鐘內旁白配樂 Demo 影片、YouTube 與 GitHub 公開連結嵌入、以及最終 12 頁「檔案終端」PDF 簡報皆已**全數完成並通過驗證**！

---

## 全項目完成總覽

- [x] **YouTube 專案介紹與 Demo 影片連結（< 3 分鐘，已驗證公開可存取）**
  - 連結：`https://youtu.be/b97bQ7JLvf8`（片長 `2:51.9`，oEmbed 驗證通過：`TAICA 期末專案 Demo`）
  - 已嵌入簡報第 1 頁並設為可點擊超連結。
- [x] **GitHub 公開原始碼連結（對應課程註一，已驗證 HTTP 200 公開存取）**
  - 連結：`https://github.com/turkceqian-hub/taica-final-project`
  - 已嵌入簡報第 1 頁並設為可點擊超連結。
- [x] **`.env` 桌機區網設定**：已寫入 `http://192.168.0.104:11434/v1`（`qwen2.5-coder:7b`、`num_ctx=16384`）。
- [x] **真實三模式自動化評測（`eval/results.json` & `eval/results.md`）**：已於桌機 RTX 3050 8GB 實測完畢並自動填入 Slide 9：
  - `Bandit Only`：TP=4, FP=0, FN=2, TN=4｜Precision **100.0%**｜Recall **66.7%**｜F1 **80.0%**｜FPR **0.0%**
  - `Pure LLM`：TP=6, FP=0, FN=0, TN=4｜Precision **100.0%**｜Recall **100.0%**｜F1 **100.0%**｜FPR **0.0%**｜Patch 通過 **83.3%**
  - `Hybrid Agent`：TP=6, FP=0, FN=0, TN=4｜Precision **100.0%**｜Recall **100.0%**｜F1 **100.0%**｜FPR **0.0%**｜Patch 通過 **83.3%**
- [x] **5 張實機運作與 AI 協作截圖（`submission/screenshots/01`–`05`）**：已全部嵌入 Slides 6、7、8、12（對應課程註二、註三）。
- [x] **最終簡報 PPTX 與 PDF（`submission/TAICA期末專案簡報.pptx` & `.pdf`）**：12 頁「檔案終端」風格、零殘留佔位文字、PDF 第 1 頁兩個連結皆具可點擊 `/URI` 註解。
- [x] **3 分鐘內中文旁白＋配樂 Demo 影片（`submission/TAICA_Demo.mp4`）**：1920×1080 30fps H.264 + AAC，台灣腔語音旁白＋無版權輕音樂＋清晰繁體中文字幕。
- [x] **自動化測試（`pytest`）**：19 項測試全數通過。

---

## 直接上傳繳交

最終可直接上傳至 TAICA 課程平台的檔案位於：
- `C:\Users\mybab\Desktop\TAICA期末專案\submission\TAICA期末專案簡報.pdf`
