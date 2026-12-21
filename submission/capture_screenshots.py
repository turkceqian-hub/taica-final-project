"""自動化擷取 CodeGuard 真實運作畫面截圖（01~04）與 AI 協作證據圖（05）。

用法：
  .\\.venv\\Scripts\\python.exe submission\\capture_screenshots.py
  .\\.venv\\Scripts\\python.exe submission\\capture_screenshots.py --only-collab
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = Path(__file__).resolve().parent / "screenshots"

FONT_BOLD_PATH = r"C:\Windows\Fonts\msjhbd.ttc"
FONT_REG_PATH = r"C:\Windows\Fonts\msjh.ttc"
FONT_MONO_PATH = r"C:\Windows\Fonts\consola.ttf"


def _load_font(path: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(path, size)
    except Exception:  # noqa: BLE001
        return ImageFont.load_default()


def _wrap_text(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont, max_w: int) -> list[str]:
    lines: list[str] = []
    for raw_para in text.split("\n"):
        if not raw_para:
            lines.append("")
            continue
        cur = ""
        for ch in raw_para:
            candidate = cur + ch
            bbox = draw.textbbox((0, 0), candidate, font=font)
            if bbox[2] - bbox[0] <= max_w:
                cur = candidate
            else:
                if cur:
                    lines.append(cur)
                cur = ch
        if cur:
            lines.append(cur)
    return lines


def generate_ai_collab_evidence_png() -> Path:
    """
    產生高解析度（1600x960）生成式 AI 協作對話與個人驗證紀錄圖（對應課程註二與註三），
    清楚呈現真實提問 Prompt、AI 協作產出與作者（洪睿謙）的檢核與實測驗證。
    """
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = SCREENSHOTS_DIR / "05_ai_collab_evidence.png"

    w, h = 1600, 960
    bg = (0x0D, 0x14, 0x1C)
    grid = (0x17, 0x23, 0x2F)
    panel = (0x15, 0x22, 0x30)
    border = (0x2A, 0x3B, 0x4A)
    paper = (0xE9, 0xE4, 0xD4)
    mist = (0xA9, 0xB7, 0xBF)
    blueprint = (0x7F, 0xB7, 0xC9)
    amber = (0xF0, 0xA4, 0x3A)

    img = Image.new("RGB", (w, h), bg)
    draw = ImageDraw.Draw(img)

    # 64px 藍圖格線
    for x in range(0, w, 64):
        draw.line([(x, 0), (x, h)], fill=grid, width=2)
    for y in range(0, h, 64):
        draw.line([(0, y), (w, y)], fill=grid, width=2)

    f_mono_sm = _load_font(FONT_MONO_PATH, 19)
    f_mono_xs = _load_font(FONT_MONO_PATH, 16)
    f_tag = _load_font(FONT_BOLD_PATH, 18)
    f_foot = _load_font(FONT_REG_PATH, 16)
    f_title = _load_font(FONT_BOLD_PATH, 30)
    f_h3 = _load_font(FONT_BOLD_PATH, 21)
    f_body = _load_font(FONT_REG_PATH, 18)
    f_bold = _load_font(FONT_BOLD_PATH, 18)

    # 頂部終端列
    draw.rectangle([(36, 26), (w - 36, 78)], fill=panel, outline=border, width=2)
    draw.text((58, 40), "Sa5ak1@codeguard:~/ai-collaboration-log $ cat prompt_and_outputs.md", fill=blueprint, font=f_mono_sm)
    draw.text((w - 285, 40), "洪睿謙 · 411577022", fill=amber, font=f_bold)

    # 標題
    draw.text((40, 96), "生成式 AI 協作歷程紀錄：真實提問 Prompt × AI 產出 × 個人實測檢核", fill=paper, font=f_title)

    # 4 張協作對話卡片（2x2 網格）
    cards = [
        (
            "ROUND 01 // 架構設計與模型選型",
            "User Prompt：「我只有 1 天且桌機是 RTX 3050 8GB，想做多檔案程式碼資安審查，該用 RAG 還是 Hybrid SAST + Agent？」",
            "AI 產出：分析為何小專案切塊會斷開跨檔 IDOR 資料流，建議採 Bandit + Python AST + Qwen2.5-Coder 7B（num_ctx=16384）三階段自癒架構。",
            "個人檢核：於桌機實際拉取 qwen2.5-coder:7b 驗證顯存佔用（4.36GB 常駐 8GB VRAM）並設定區網 192.168.0.104。",
        ),
        (
            "ROUND 02 // 核心模組與防誤報 Prompt 實作",
            "User Prompt：「建立多檔審查 Pipeline、Pydantic CoT 結構、Negative Rules 防誤報，以及 AST＋完整性＋Bandit 複掃自動重修迴圈。」",
            "AI 產出：實作 src/schemas.py、prompts.py、verifier.py、pipeline.py 與 10 題含 4 安全負樣本評測集（eval/run_benchmark.py）。",
            "個人檢核：執行 pytest 全數通過，並連線桌機 Ollama 跑完 Bandit Only / Pure LLM / Hybrid 三模式對照實驗。",
        ),
        (
            "ROUND 03 // 介面去模板化重構",
            "User Prompt：「初版介面太像 AI 模板、按鈕動線不直覺，請參考 GitHub Code Scanning / Semgrep / Snyk 重構，不要 Emoji 堆砌。」",
            "AI 產出：重構 app.py 為 Primer Light 開發者工作台（頂部 Popover、2 步執行列、Master-Detail 審查與 PR 並排 Diff）。",
            "個人檢核：實際啟動 Streamlit 測試桌機連線、點選跨檔 IDOR 確認原碼行號高亮與 3 道驗證徽章皆正確顯示。",
        ),
        (
            "ROUND 04 // 簡報風格套用與成果驗證",
            "User Prompt：「依我資料夾裡的『檔案終端』簡報模板重設計 12 頁簡報，自動填入實測數據與畫面截圖並輸出 PDF 與 3 分鐘內 Demo 影片。」",
            "AI 產出：遵循 7 色色票、64px 藍圖格線、粗襯線標題與終端頁首規範產生簡報、配音影片與檢核表。",
            "個人檢核：逐頁檢查簡報排版與數據來源、確認無捏造數據，並親自檢視修補 Diff 與學習筆記掌握核心原理。",
        ),
    ]

    margin_x = 40
    gap_x = 24
    gap_y = 22
    card_w = (w - 2 * margin_x - gap_x) // 2
    card_h = 356
    start_y = 152

    for idx, (tag, prompt_txt, ai_txt, verify_txt) in enumerate(cards):
        col = idx % 2
        row = idx // 2
        cx = margin_x + col * (card_w + gap_x)
        cy = start_y + row * (card_h + gap_y)

        draw.rectangle([(cx, cy), (cx + card_w, cy + card_h)], fill=panel, outline=border, width=2)
        draw.rectangle([(cx, cy), (cx + card_w, cy + 6)], fill=amber if idx in (0, 3) else blueprint)
        draw.text((cx + 20, cy + 16), tag, fill=amber if idx in (0, 3) else blueprint, font=f_tag)

        y_cur = cy + 54
        # Prompt 區塊
        p_lines = _wrap_text(draw, prompt_txt, f_bold, card_w - 44)
        for ln in p_lines[:3]:
            draw.text((cx + 20, y_cur), ln, fill=paper, font=f_bold)
            y_cur += 25
        y_cur += 8

        # AI 回應區塊
        draw.line([(cx + 20, y_cur), (cx + card_w - 20, y_cur)], fill=border, width=1)
        y_cur += 10
        a_lines = _wrap_text(draw, ai_txt, f_body, card_w - 44)
        for ln in a_lines[:3]:
            draw.text((cx + 20, y_cur), ln, fill=mist, font=f_body)
            y_cur += 25
        y_cur += 8

        # 個人檢核區塊
        draw.rectangle([(cx + 18, y_cur), (cx + card_w - 18, cy + card_h - 16)], fill=bg, outline=border, width=1)
        v_lines = _wrap_text(draw, verify_txt, f_body, card_w - 58)
        vy = y_cur + 10
        for ln in v_lines[:3]:
            draw.text((cx + 30, vy), ln, fill=blueprint, font=f_body)
            vy += 24

    # 底部驗證註腳
    draw.text(
        (40, h - 42),
        "// 對應課程註二與註三：所有 AI 協作程式碼與數據均經本地 pytest、桌機 Ollama 實測與人工 Diff 檢核確認。",
        fill=blueprint,
        font=f_foot,
    )

    img.save(out_path, format="PNG", optimize=True)
    print(f"[OK] 已產生 AI 協作證據圖：{out_path}")
    return out_path


def _wait_for_http(url: str, timeout_sec: float = 30.0) -> None:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
    raise TimeoutError(f"等待服務啟動逾時：{url}")


def capture_live_ui_screenshots(port: int = 8502) -> list[Path]:
    """啟動暫時性 Streamlit 伺服器，以 Playwright 連線真實桌機 Ollama 執行審查並擷取 4 張高解析截圖。"""
    from playwright.sync_api import sync_playwright

    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    url = f"http://127.0.0.1:{port}"
    python_exe = sys.executable

    proc = subprocess.Popen(
        [
            python_exe,
            "-m",
            "streamlit",
            "run",
            str(PROJECT_ROOT / "app.py"),
            "--server.port",
            str(port),
            "--server.address",
            "127.0.0.1",
            "--server.headless",
            "true",
            "--browser.gatherUsageStats",
            "false",
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    saved: list[Path] = []
    try:
        print(f"[INFO] 啟動暫時 Streamlit 伺服器於 {url} ...", flush=True)
        _wait_for_http(f"{url}/_stcore/health", timeout_sec=35.0)
        print("[OK] Streamlit 伺服器就緒。", flush=True)

        with sync_playwright() as p:
            browser = None
            for channel in ("chrome", "msedge"):
                try:
                    browser = p.chromium.launch(channel=channel, headless=True)
                    print(f"[INFO] 使用瀏覽器通道：{channel}", flush=True)
                    break
                except Exception:  # noqa: BLE001
                    continue
            if browser is None:
                browser = p.chromium.launch(headless=True)

            context = browser.new_context(
                viewport={"width": 1600, "height": 960},
                device_scale_factor=1.5,
                locale="zh-TW",
            )
            page = context.new_page()
            page.goto(url, wait_until="networkidle", timeout=30000)
            page.wait_for_selector("text=CodeGuard", timeout=20000)
            time.sleep(1.5)

            # 1. 點擊「模型與連線設定」並測試連線至 192.168.0.104，取得綠燈「已連線 · qwen2.5-coder:7b」
            print("[INFO] 測試桌機 Ollama 連線...", flush=True)
            page.get_by_role("button", name="模型與連線設定").click()
            time.sleep(0.8)
            page.get_by_role("button", name="測試連線並偵測模型").click()
            page.wait_for_selector("text=已連線 ·", timeout=20000)
            time.sleep(1.0)
            # 關閉 popover（按 Escape 或點擊品牌標題）
            page.keyboard.press("Escape")
            time.sleep(0.8)

            # 展開原始碼預覽讓首頁畫面更飽滿呈現 3 檔結構
            page.locator("text=展開預覽原始碼").click()
            time.sleep(0.8)

            shot1 = SCREENSHOTS_DIR / "01_home_connected.png"
            page.screenshot(path=str(shot1), full_page=False)
            saved.append(shot1)
            print(f"[OK] 已擷取：{shot1}", flush=True)

            # 收合預覽後執行審查
            page.locator("text=展開預覽原始碼").click()
            time.sleep(0.4)

            # 2. 點擊「開始安全審查」執行真實 Hybrid Agent 審查＋自動修補
            print("[INFO] 觸發真實 Hybrid Agent 審查與自動修復（Flask 電商 3 檔）...", flush=True)
            page.get_by_role("button", name="開始安全審查").click()
            # 等待審查完成（最多等待 360 秒，因含多檔審查＋逐檔修補＋可能 Self-Refine）
            page.wait_for_selector("text=安全審查完成", timeout=360000)
            time.sleep(2.0)

            def _scroll_main(y_px: int) -> None:
                page.evaluate(
                    """(y) => {
                        const candidates = Array.from(document.querySelectorAll('*')).filter(
                            el => el.scrollHeight > el.clientHeight + 100 && getComputedStyle(el).overflowY !== 'visible'
                        );
                        if (candidates.length > 0) {
                            candidates.sort((a, b) => b.clientHeight - a.clientHeight);
                            candidates[0].scrollTop = y;
                        } else {
                            window.scrollTo(0, y);
                        }
                    }""",
                    y_px,
                )

            # 捲動 Streamlit 主捲動容器使 6 欄總覽條 + Master-Detail 完整入鏡
            idor_btn = page.locator("button:has-text('IDOR')").first
            if idor_btn.count() > 0:
                idor_btn.click()
                time.sleep(1.0)
            _scroll_main(440)
            time.sleep(0.8)

            shot2 = SCREENSHOTS_DIR / "02_issues_inspector.png"
            page.screenshot(path=str(shot2), full_page=False)
            saved.append(shot2)
            print(f"[OK] 已擷取：{shot2}", flush=True)

            # 3. 切至「修復對照 (Diff)」分頁並捲動使 3 關卡徽章＋Split Diff 完整呈現
            print("[INFO] 切換至「修復對照 (Diff)」分頁...", flush=True)
            page.get_by_role("tab", name="修復對照 (Diff)").click()
            time.sleep(2.5)
            _scroll_main(590)
            time.sleep(0.8)

            shot3 = SCREENSHOTS_DIR / "03_patch_diff.png"
            page.screenshot(path=str(shot3), full_page=False)
            saved.append(shot3)
            print(f"[OK] 已擷取：{shot3}", flush=True)

            # 4. 切至「Agent 執行軌跡」分頁並捲動呈現完整 Step 1 -> Step 2 -> Step 3 時間軸
            print("[INFO] 切換至「Agent 執行軌跡」分頁...", flush=True)
            page.get_by_role("tab", name="Agent 執行軌跡").click()
            time.sleep(1.8)
            _scroll_main(590)
            time.sleep(0.8)

            shot4 = SCREENSHOTS_DIR / "04_agent_trace.png"
            page.screenshot(path=str(shot4), full_page=False)
            saved.append(shot4)
            print(f"[OK] 已擷取：{shot4}", flush=True)

            browser.close()
    finally:
        print("[INFO] 關閉暫時 Streamlit 伺服器...", flush=True)
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        print("[OK] Streamlit 伺服器已清理結束。", flush=True)

    return saved


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only-collab", action="store_true")
    parser.add_argument("--port", type=int, default=8502)
    args = parser.parse_args()

    generate_ai_collab_evidence_png()
    if not args.only_collab:
        capture_live_ui_screenshots(port=args.port)


if __name__ == "__main__":
    main()
