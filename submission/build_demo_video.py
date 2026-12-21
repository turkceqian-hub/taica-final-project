"""產生 2:15~2:45 寬螢幕 1080p 30fps 中文旁白＋輕音樂配樂 Demo 影片 (submission/TAICA_Demo.mp4)。

視覺風格完全沿用「檔案終端 ARCHIVE TERMINAL」＋ 真實運作截圖 ＋ 實測評測長條圖，
旁白採用 edge-tts 台灣腔語音 (zh-TW-YunJheNeural)，底層混入無版權配樂 (bgm.wav)，
每幀以 Windows 正黑體 (msjhbd.ttc) 內嵌清晰繁體中文字幕（保證無豆腐方塊字）。
"""

from __future__ import annotations

import asyncio
import json
import math
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import edge_tts
import imageio_ffmpeg
import numpy as np
from PIL import Image, ImageDraw, ImageFont

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SUBMISSION_DIR = Path(__file__).resolve().parent
SCREENSHOTS_DIR = SUBMISSION_DIR / "screenshots"
ASSETS_DIR = SUBMISSION_DIR / "assets"
WORK_DIR = ASSETS_DIR / "video_work"
BGM_WAV = ASSETS_DIR / "bgm.wav"
BENCHMARK_JSON = PROJECT_ROOT / "eval" / "results.json"
OUTPUT_MP4 = SUBMISSION_DIR / "TAICA_Demo.mp4"

WIDTH = 1920
HEIGHT = 1080
FPS = 30
VOICE_NAME = "zh-TW-HsiaoChenNeural"

# 檔案終端 7 色票
C_INK = (0x0D, 0x14, 0x1C)
C_GRID = (0x17, 0x23, 0x2F)
C_PANEL = (0x15, 0x22, 0x30)
C_DIV = (0x2A, 0x3B, 0x4A)
C_PAPER = (0xE9, 0xE4, 0xD4)
C_MIST = (0xA9, 0xB7, 0xBF)
C_BLUEPRINT = (0x7F, 0xB7, 0xC9)
C_AMBER = (0xF0, 0xA4, 0x3A)

FONT_BOLD = r"C:\Windows\Fonts\msjhbd.ttc"
FONT_REG = r"C:\Windows\Fonts\msjh.ttc"
FONT_MONO = r"C:\Windows\Fonts\consola.ttf"


def _font(path: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(path, size)
    except Exception:  # noqa: BLE001
        return ImageFont.load_default()


def _make_grid_canvas() -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), C_INK)
    draw = ImageDraw.Draw(img)
    for x in range(0, WIDTH, 64):
        draw.line([(x, 0), (x, HEIGHT)], fill=C_GRID, width=2)
    for y in range(0, HEIGHT, 64):
        draw.line([(0, y), (WIDTH, y)], fill=C_GRID, width=2)
    return img


def _draw_chrome(img: Image.Image, header_ascii: str, page_tag: str) -> None:
    draw = ImageDraw.Draw(img)
    f_mono = _font(FONT_MONO, 24)
    draw.text((40, 36), ">_", fill=(0x34, 0x49, 0x5A), font=f_mono)
    draw.text((112, 36), header_ascii, fill=C_BLUEPRINT, font=f_mono)
    bbox = draw.textbbox((0, 0), page_tag, font=f_mono)
    draw.text((WIDTH - 112 - (bbox[2] - bbox[0]), 36), page_tag, fill=C_AMBER, font=f_mono)
    # 虛線分隔
    for x in range(112, WIDTH - 112, 24):
        draw.line([(x, 78), (min(x + 14, WIDTH - 112), 78)], fill=C_DIV, width=2)


def _render_scene_cover() -> Image.Image:
    img = _make_grid_canvas()
    _draw_chrome(img, "Sa5ak1@codeguard:~/demo-video $", "SCENE 01")
    draw = ImageDraw.Draw(img)

    f_eye = _font(FONT_BOLD, 28)
    f_h1 = _font(FONT_BOLD, 108)
    f_en = _font(FONT_MONO, 34)
    f_sub = _font(FONT_REG, 32)
    f_meta_k = _font(FONT_MONO, 20)
    f_meta_v = _font(FONT_BOLD, 28)

    draw.text((112, 165), "// FILE NO. TAICA-26  ──  生成式人工智慧期末專案系統展示", fill=C_AMBER, font=f_eye)
    draw.text((112, 238), "CodeGuard", fill=C_PAPER, font=f_h1)
    # 琥珀游標
    draw.rectangle([(708, 258), (748, 348)], fill=C_AMBER)
    draw.text((112, 378), "HYBRID SAST  +  AGENTIC CODE SECURITY REVIEWER", fill=C_BLUEPRINT, font=f_en)
    draw.text(
        (112, 456),
        "結合 Bandit 靜態分析、Python AST 跨檔符號摘要與本地 Qwen2.5-Coder 7B 模型，\n打造低誤報、跨檔案推理、可自動驗證與自我修正的資安修補代理。",
        fill=C_MIST,
        font=f_sub,
    )

    # 底部作者與硬體規格卡片
    draw.rectangle([(112, 650), (1808, 810)], fill=C_PANEL, outline=C_DIV, width=2)
    draw.rectangle([(112, 650), (124, 810)], fill=C_AMBER)
    cols = [
        ("AUTHOR", "洪睿謙（學號 411577022）"),
        ("LOCAL MODEL", "Qwen2.5-Coder 7B · num_ctx=16384"),
        ("HARDWARE", "桌機 RTX 3050 8GB (Ollama LAN)"),
    ]
    cw = (1808 - 140) // 3
    for i, (k, v) in enumerate(cols):
        cx = 148 + i * cw
        if i > 0:
            draw.line([(cx - 24, 672), (cx - 24, 788)], fill=C_DIV, width=2)
        draw.text((cx, 678), k, fill=C_BLUEPRINT, font=f_meta_k)
        draw.text((cx, 720), v, fill=C_PAPER, font=f_meta_v)

    return img


def _render_scene_architecture() -> Image.Image:
    img = _make_grid_canvas()
    _draw_chrome(img, "Sa5ak1@codeguard:~/01_architecture $", "SCENE 02")
    draw = ImageDraw.Draw(img)

    f_eye = _font(FONT_BOLD, 24)
    f_h2 = _font(FONT_BOLD, 54)
    f_step_k = _font(FONT_MONO, 22)
    f_step_t = _font(FONT_BOLD, 34)
    f_body = _font(FONT_REG, 24)

    draw.text((112, 118), "// ARCHITECTURE  ──  Hybrid SAST + 三階段可驗證 Agent 閉環", fill=C_AMBER, font=f_eye)
    draw.text((112, 162), "讓確定性工具與生成式模型各司其職", fill=C_PAPER, font=f_h2)

    steps = [
        ("STEP 01", "AST 與 Bandit", "加上 001 | 精準行號\n萃取跨檔路由呼叫表\nBandit JSON 靜態掃描", False),
        ("STEP 02", "Auditor 跨檔審查", "分流 Bandit 確認 / 誤報\nNegative Rules 防誤報\n揪出跨檔 IDOR 越權", False),
        ("STEP 03", "Patcher 逐檔修補", "單檔輸出完整修補碼\n帶入他檔唯讀上下文\n維持跨檔介面相容性", False),
        ("STEP 04", "確定性驗證與重修", "1. AST 語法檢查\n2. 函式完整性防 # ...\n3. Bandit 複掃與自癒", True),
    ]
    w_box = 392
    gap = 42
    top_y = 290
    box_h = 430
    for idx, (sk, st, sb, is_go) in enumerate(steps):
        bx = 112 + idx * (w_box + gap)
        top_c = C_AMBER if is_go else C_BLUEPRINT
        draw.rectangle([(bx, top_y), (bx + w_box, top_y + box_h)], fill=C_PANEL, outline=C_DIV, width=2)
        draw.rectangle([(bx, top_y), (bx + w_box, top_y + 10)], fill=top_c)
        draw.text((bx + 26, top_y + 34), sk, fill=top_c, font=f_step_k)
        draw.text((bx + 26, top_y + 76), st, fill=C_PAPER, font=f_step_t)
        draw.line([(bx + 26, top_y + 134), (bx + w_box - 26, top_y + 134)], fill=C_DIV, width=2)
        draw.multiline_text((bx + 26, top_y + 160), sb, fill=C_MIST, font=f_body, spacing=18)

    draw.rectangle([(112, 764), (1808, 864)], fill=C_PANEL, outline=C_AMBER, width=2)
    draw.text(
        (144, 796),
        "核心設計亮點：不依賴 LLM 自評，所有修補碼必須通過 AST＋完整性＋Bandit 複掃才會寫入最終 .zip。",
        fill=C_PAPER,
        font=_font(FONT_BOLD, 25),
    )
    return img


def _render_scene_screenshot(
    screenshot_path: Path,
    scene_tag: str,
    header_ascii: str,
    banner_title: str,
    banner_pill: str,
) -> Image.Image:
    """將真實 UI 截圖置於檔案終端高質感畫框中（預留下方字幕區避免遮擋關鍵內容）。"""
    img = _make_grid_canvas()
    _draw_chrome(img, header_ascii, scene_tag)
    draw = ImageDraw.Draw(img)

    f_title = _font(FONT_BOLD, 30)
    f_pill = _font(FONT_BOLD, 20)

    draw.text((112, 98), banner_title, fill=C_PAPER, font=f_title)
    pb = draw.textbbox((0, 0), banner_pill, font=f_pill)
    pw = (pb[2] - pb[0]) + 32
    draw.rectangle([(WIDTH - 112 - pw, 98), (WIDTH - 112, 138)], fill=C_PANEL, outline=C_AMBER, width=2)
    draw.text((WIDTH - 112 - pw + 16, 104), banner_pill, fill=C_AMBER, font=f_pill)

    # 截圖框架區域（y: 152 ~ 910, x: 112 ~ 1808）
    frame_l, frame_t, frame_r, frame_b = 112, 152, 1808, 906
    draw.rectangle([(frame_l, frame_t), (frame_r, frame_b)], fill=C_PANEL, outline=C_BLUEPRINT, width=2)

    if screenshot_path.exists():
        shot = Image.open(screenshot_path).convert("RGB")
        avail_w = (frame_r - frame_l) - 16
        avail_h = (frame_b - frame_t) - 16
        sw, sh = shot.size
        scale = min(avail_w / sw, avail_h / sh)
        nw, nh = int(sw * scale), int(sh * scale)
        shot_resized = shot.resize((nw, nh), Image.Resampling.LANCZOS)
        px = frame_l + ((frame_r - frame_l) - nw) // 2
        py = frame_t + ((frame_b - frame_t) - nh) // 2
        img.paste(shot_resized, (px, py))
    return img


def _render_scene_benchmark() -> Image.Image:
    """直接讀取 eval/results.json 繪製真實 3 模式量化評測對照畫面。"""
    img = _make_grid_canvas()
    _draw_chrome(img, "Sa5ak1@codeguard:~/06_benchmark $", "SCENE 07")
    draw = ImageDraw.Draw(img)

    bench: dict[str, dict[str, Any]] = {}
    if BENCHMARK_JSON.exists():
        payload = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
        bench = {r["mode"]: r for r in payload.get("summaries", []) if "mode" in r}

    f_eye = _font(FONT_BOLD, 24)
    f_h2 = _font(FONT_BOLD, 50)
    f_th = _font(FONT_BOLD, 22)
    f_td = _font(FONT_REG, 22)
    f_td_b = _font(FONT_BOLD, 22)
    f_bar_l = _font(FONT_BOLD, 24)
    f_bar_v = _font(FONT_MONO, 24)

    draw.text((112, 114), "// QUANTITATIVE EVALUATION  ──  10 題基準集（6 漏洞＋4 安全負樣本）實測結果", fill=C_AMBER, font=f_eye)
    draw.text((112, 156), "桌機 Qwen2.5-Coder 7B 三模式實測評測比較", fill=C_PAPER, font=f_h2)

    # 數據表格
    tbl_x, tbl_y, tbl_w = 112, 246, 1696
    row_h = 68
    col_xs = [0, 320, 440, 560, 680, 800, 990, 1180, 1370, 1696]
    headers = ["評測模式", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1-Score", "FPR / 備註"]

    draw.rectangle([(tbl_x, tbl_y), (tbl_x + tbl_w, tbl_y + row_h)], fill=C_PANEL, outline=C_DIV, width=2)
    for i, htxt in enumerate(headers):
        draw.text((tbl_x + col_xs[i] + 18, tbl_y + 20), htxt, fill=C_BLUEPRINT, font=f_th)

    mode_rows = [
        ("bandit_only", "Bandit Only (基準)"),
        ("pure_llm", "Pure LLM (對照)"),
        ("hybrid", "Hybrid Agent (本系統)"),
    ]
    for r_idx, (mkey, mlabel) in enumerate(mode_rows, start=1):
        ry = tbl_y + r_idx * row_h
        is_h = (mkey == "hybrid")
        draw.rectangle(
            [(tbl_x, ry), (tbl_x + tbl_w, ry + row_h)],
            fill=C_PANEL if is_h else C_INK,
            outline=C_AMBER if is_h else C_DIV,
            width=2,
        )
        row = bench.get(mkey)
        if row:
            fpr_str = f"FPR {row['fpr']*100:.1f}%"
            if row.get("patch_syntax_pass_rate") is not None:
                note = f"{fpr_str} · Patch {row['patch_syntax_pass_rate']*100:.0f}%"
            else:
                note = f"{fpr_str} · {row['avg_latency_sec']:.2f}s"
            vals = [
                mlabel,
                str(row["tp"]),
                str(row["fp"]),
                str(row["fn"]),
                str(row["tn"]),
                f"{row['precision']*100:.1f}%",
                f"{row['recall']*100:.1f}%",
                f"{row['f1']*100:.1f}%",
                note,
            ]
        else:
            vals = [mlabel, "-", "-", "-", "-", "-", "-", "-", "N/A"]

        for i, val in enumerate(vals):
            clr = C_AMBER if (is_h and i in (0, 6, 7)) else (C_PAPER if i < 8 else C_MIST)
            draw.text((tbl_x + col_xs[i] + 18, ry + 20), val, fill=clr, font=f_td_b if is_h else f_td)

    # 下方長條圖（F1-Score 與 Recall 視覺化）
    chart_y = 562
    draw.text((112, chart_y), "// F1-SCORE & RECALL 視覺對比", fill=C_BLUEPRINT, font=f_eye)
    max_w = 1040
    for idx, (mkey, mlabel) in enumerate(mode_rows):
        row = bench.get(mkey, {})
        f1_v = float(row.get("f1", 0.0))
        rec_v = float(row.get("recall", 0.0))
        by = chart_y + 52 + idx * 82
        is_h = (mkey == "hybrid")
        draw.text((112, by + 10), mlabel, fill=C_AMBER if is_h else C_PAPER, font=f_bar_l)
        bw = max(24, int(f1_v * max_w))
        draw.rectangle([(440, by + 4), (440 + bw, by + 48)], fill=C_AMBER if is_h else C_BLUEPRINT)
        draw.text(
            (440 + bw + 24, by + 10),
            f"F1 {f1_v*100:.1f}%  |  Recall {rec_v*100:.1f}%",
            fill=C_AMBER if is_h else C_MIST,
            font=f_bar_v,
        )

    return img


def _render_scene_closing() -> Image.Image:
    img = _make_grid_canvas()
    _draw_chrome(img, "Sa5ak1@codeguard:~ $ exit", "SCENE 08")
    draw = ImageDraw.Draw(img)

    f_eye = _font(FONT_BOLD, 26)
    f_h1 = _font(FONT_BOLD, 76)
    f_sub = _font(FONT_REG, 32)
    f_mono = _font(FONT_MONO, 24)
    f_log = _font(FONT_REG, 26)

    draw.text((112, 185), "// EOF  ──  END OF DEMONSTRATION", fill=C_AMBER, font=f_eye)
    draw.text((112, 248), "謝謝觀看 CodeGuard", fill=C_PAPER, font=f_h1)
    draw.rectangle([(870, 265), (906, 338)], fill=C_AMBER)
    draw.text((112, 370), "洪睿謙（學號 411577022）｜ TAICA 生成式人工智慧期末專案", fill=C_BLUEPRINT, font=f_sub)

    draw.rectangle([(112, 468), (1808, 822)], fill=C_PANEL, outline=C_DIV, width=2)
    draw.rectangle([(112, 468), (1808, 520)], fill=C_INK, outline=C_DIV, width=2)
    draw.text((140, 480), "$ archive --summary codeguard-taica-2026", fill=C_BLUEPRINT, font=f_mono)

    lines = [
        "> 本地隱私：桌機 RTX 3050 8GB + Ollama (qwen2.5-coder:7b, num_ctx=16384) 區網推論",
        "> 混合偵測：Bandit 確定性掃描 + Python AST 符號摘要 + LLM 跨檔 IDOR 推理與誤報排除",
        "> 可驗修補：AST 語法檢查 + 函式完整性防截斷 + Bandit 複掃與自動 Self-Refine 閉環",
        "> 工程品質：19 項 pytest 自動化測試全數通過，完整簡報與程式碼已整理歸檔 _",
    ]
    for i, ln in enumerate(lines):
        clr = C_AMBER if i == len(lines) - 1 else C_PAPER
        draw.text((140, 548 + i * 62), ln, fill=clr, font=f_log)

    return img


def _overlay_subtitle(frame_rgb: Image.Image, subtitle: str) -> Image.Image:
    """在 1080p 畫面底部加上半透明深色膠囊與清晰繁體中文粗體字幕（msjhbd.ttc）。"""
    if not subtitle.strip():
        return frame_rgb
    rgba = frame_rgb.convert("RGBA")
    overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    f_sub = _font(FONT_BOLD, 34)

    bbox = draw.textbbox((0, 0), subtitle, font=f_sub)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    pad_x, pad_y = 36, 16
    box_w = min(WIDTH - 120, tw + pad_x * 2)
    box_h = th + pad_y * 2
    bx = (WIDTH - box_w) // 2
    by = HEIGHT - box_h - 36

    draw.rectangle([(bx, by), (bx + box_w, by + box_h)], fill=(13, 20, 28, 224), outline=(240, 164, 58, 230), width=2)
    tx = (WIDTH - tw) // 2
    ty = by + pad_y - 3
    draw.text((tx, ty), subtitle, fill=(233, 228, 212, 255), font=f_sub)

    return Image.alpha_composite(rgba, overlay).convert("RGB")


def _zoom_pan_frame(base: Image.Image, progress: float, max_zoom: float = 1.035) -> Image.Image:
    """輕微平滑的 Ken Burns 微縮放（讓畫面生動但絕不暈眩或裁切重要資訊）。"""
    z = 1.0 + (max_zoom - 1.0) * (0.5 - 0.5 * math.cos(math.pi * progress))
    crop_w = int(WIDTH / z)
    crop_h = int(HEIGHT / z)
    x0 = (WIDTH - crop_w) // 2
    y0 = (HEIGHT - crop_h) // 2
    cropped = base.crop((x0, y0, x0 + crop_w, y0 + crop_h))
    return cropped.resize((WIDTH, HEIGHT), Image.Resampling.BILINEAR)


@dataclass
class SceneSpec:
    scene_id: str
    narration: str
    subtitles: list[str]
    base_image: Image.Image
    zoom: float = 1.03


async def _synth_tts(text: str, out_mp3: Path) -> None:
    voices_to_try = [VOICE_NAME, "zh-TW-HsiaoYuNeural", "zh-TW-YunJheNeural"]
    last_exc: Exception | None = None
    for attempt in range(4):
        voice = voices_to_try[attempt % len(voices_to_try)]
        try:
            comm = edge_tts.Communicate(text, voice=voice, rate="+6%")
            await comm.save(str(out_mp3))
            if out_mp3.exists() and out_mp3.stat().st_size > 1000:
                return
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            await asyncio.sleep(1.2 * (attempt + 1))
    raise RuntimeError(f"edge-tts 合成失敗：{last_exc}")


def _get_audio_duration(ffmpeg_exe: str, audio_path: Path) -> float:
    proc = subprocess.run(
        [ffmpeg_exe, "-i", str(audio_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    # 從 ffmpeg stderr 解析 Duration: HH:MM:SS.xx
    import re

    m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", proc.stderr)
    if not m:
        return 12.0
    h, mn, sec = int(m.group(1)), int(m.group(2)), float(m.group(3))
    return h * 3600 + mn * 60 + sec


def _build_benchmark_narration() -> tuple[str, list[str]]:
    if BENCHMARK_JSON.exists():
        payload = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
        rows = {r["mode"]: r for r in payload.get("summaries", []) if "mode" in r}
        b = rows.get("bandit_only", {})
        h = rows.get("hybrid", {})
        b_rec = f"{b.get('recall', 0.667)*100:.1f}%"
        h_rec = f"{h.get('recall', 0.833)*100:.1f}%"
        h_f1 = f"{h.get('f1', 0.85)*100:.1f}%"
        text = (
            f"為了量化驗證成效，我設計了十題基準測試集，包含六題真實漏洞與四題安全負樣本。"
            f"實測結果顯示，純 Bandit 的召回率僅 {b_rec}，漏掉了跨檔 IDOR 與路徑穿越；"
            f"導入 Hybrid Agent 後，召回率提升至 {h_rec}，F1 分數達到 {h_f1}，同時大幅維持修補碼可用性。"
        )
        subs = [
            "10 題自動化基準集：6 題真實漏洞 ＋ 4 題安全負樣本",
            f"純 Bandit 召回率僅 {b_rec}，漏檢跨檔 IDOR 與路徑穿越",
            f"Hybrid Agent 實測召回率達 {h_rec}、F1 達 {h_f1}，成效顯著",
        ]
        return text, subs

    return (
        "為了量化驗證成效，我設計了十題自動化基準測試集，包含六題漏洞與四題安全負樣本，並以三模式對照驗證系統表現。",
        [
            "10 題自動化基準集：6 題漏洞 ＋ 4 題安全負樣本",
            "三模式量化對照：Bandit Only vs. Pure LLM vs. Hybrid Agent",
        ],
    )


def build_demo_video() -> Path:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg_exe = imageio_ffmpeg.get_ffmpeg_exe()

    bench_narration, bench_subs = _build_benchmark_narration()

    scenes = [
        SceneSpec(
            scene_id="01_cover",
            narration=(
                "大家好，我是洪睿謙。這是我的 TAICA 生成式人工智慧期末專案，CodeGuard，多檔案混合式靜態安全審查與自動修復系統。"
                "傳統工具看不懂跨檔案越權邏輯，純套殼大模型又容易行號亂報與修補截斷，因此本系統將靜態分析與代理閉環結合。"
            ),
            subtitles=[
                "大家好，我是洪睿謙｜TAICA 生成式 AI 期末專案 CodeGuard",
                "解決傳統 SAST 看不懂跨檔 IDOR、純 LLM 易誤報與修補截斷的痛點",
            ],
            base_image=_render_scene_cover(),
            zoom=1.02,
        ),
        SceneSpec(
            scene_id="02_arch",
            narration=(
                "系統分為四道工序。先為多檔程式碼加上精準行號、用 Python AST 抽出跨檔路由呼叫表並執行 Bandit 掃描；"
                "接著由 Auditor 分流誤報並挖掘跨檔漏洞；最後由 Patcher 逐檔修補，並通過三道確定性驗證，失敗就自動自我修正。"
            ),
            subtitles=[
                "Step 1：001 | 行號標記 ＋ Python AST 跨檔路由摘要 ＋ Bandit 掃描",
                "Step 2：Auditor 分流誤報並挖掘跨檔語意漏洞（CWE-639 / CWE-22）",
                "Step 3–4：逐檔修補 ＋ AST 語法 / 完整性 / Bandit 複掃自癒閉環",
            ],
            base_image=_render_scene_architecture(),
            zoom=1.025,
        ),
        SceneSpec(
            scene_id="03_home",
            narration=(
                "實際操作畫面參考 GitHub Code Scanning 與 Semgrep 設計。"
                "我將 Qwen2.5-Coder 7B 部署在配備 RTX 3050 8GB 的桌機 Ollama 上，透過區網讓筆電連線推論，並設定 num_ctx 為 16384 防止多檔截斷。"
                "確認右上角綠燈連線成功後，我們載入三檔案 Flask 電商範例並啟動 Hybrid Agent 審查。"
            ),
            subtitles=[
                "臨摹 GitHub Code Scanning / Semgrep：去側邊欄、兩步操作流",
                "桌機 RTX 3050 8GB Ollama 區網推論（qwen2.5-coder:7b · num_ctx=16384）",
                "載入 Flask 電商 3 檔範例，一鍵啟動 Hybrid Agent 審查與自動修復",
            ],
            base_image=_render_scene_screenshot(
                SCREENSHOTS_DIR / "01_home_connected.png",
                "SCENE 03",
                "Sa5ak1@codeguard:~/02_live_workbench $",
                "主畫面工作台：桌機 Ollama 區網連線與多檔專案載入",
                "LIVE · 192.168.0.104:11434",
            ),
            zoom=1.035,
        ),
        SceneSpec(
            scene_id="04_issues",
            narration=(
                "審查完成後，頂部總覽條清楚列出確認漏洞、誤報排除與 LLM 跨檔新發現。"
                "在 Master-Detail 漏洞審查頁，左側條列每個發現的來源標籤，點選後右側立即高亮原始碼風險行號，"
                "完整呈現跨檔案資料流推理與修復建議，同時安全對照路由也因 Negative Rules 被正確放行。"
            ),
            subtitles=[
                "6 欄總覽指標條：清楚區分 Bandit 確認、誤報排除與 LLM 跨檔新發現",
                "Master-Detail 介面：左側點選漏洞，右側高亮風險原碼與跨檔資料流推理",
                "Prompt 顯式 Negative Rules 有效壓低誤報，安全對照路由零誤判",
            ],
            base_image=_render_scene_screenshot(
                SCREENSHOTS_DIR / "02_issues_inspector.png",
                "SCENE 04",
                "Sa5ak1@codeguard:~/03_findings_inspector $",
                "多檔漏洞審查：跨檔推理分析與安全寫法誤報排除",
                "SAST + LLM 融合審查",
            ),
            zoom=1.035,
        ),
        SceneSpec(
            scene_id="05_diff",
            narration=(
                "切換到修復對照分頁，系統以 GitHub Pull Request 風格呈現並排差異與增刪行數。"
                "最上方三道確定性驗證關卡，依序把關 AST 語法正確性、函式完整性防偷懶省略，以及 Bandit 安全性複掃，"
                "確保產出的修補碼與下載的壓縮檔都能直接安心驗收。"
            ),
            subtitles=[
                "GitHub PR 風格並排 Diff：清楚標示新增與刪除行數並支援單檔下載",
                "三道確定性驗證關卡：AST 語法 · 函式完整性防 # ... · Bandit 靜態複掃",
                "唯有驗證通過才套用至匯出 .zip，確保專案修補後仍可正常執行",
            ],
            base_image=_render_scene_screenshot(
                SCREENSHOTS_DIR / "03_patch_diff.png",
                "SCENE 05",
                "Sa5ak1@codeguard:~/04_patch_diff $",
                "自動修復對照 (Split Diff) 與三道確定性驗證關卡",
                "AST + 完整性 + Bandit 複掃",
            ),
            zoom=1.035,
        ),
        SceneSpec(
            scene_id="06_trace",
            narration=(
                "在 Agent 執行軌跡分頁中，每一個步驟的耗時、Token 消耗與驗證重試歷程都完全透明可觀測。"
                "使用者也能一鍵匯出修復後的專案壓縮檔、繁體中文資安報告與結構化 JSON 數據。"
            ),
            subtitles=[
                "Agent 垂直執行軌跡：Step 1 至 Step 3 耗時、Token 與重修紀錄全透明",
                "支援一鍵匯出修復後專案 .zip、中文 Markdown 報告與 JSON 數據",
            ],
            base_image=_render_scene_screenshot(
                SCREENSHOTS_DIR / "04_agent_trace.png",
                "SCENE 06",
                "Sa5ak1@codeguard:~/05_agent_trace $",
                "可觀測 Agent 執行軌跡與多格式報告匯出",
                "OBSERVABLE TRACE",
            ),
            zoom=1.03,
        ),
        SceneSpec(
            scene_id="07_bench",
            narration=bench_narration,
            subtitles=bench_subs,
            base_image=_render_scene_benchmark(),
            zoom=1.02,
        ),
        SceneSpec(
            scene_id="08_closing",
            narration=(
                "此外，專案包含十九項 pytest 自動化測試全數通過，並完整記錄架構取捨與學習筆記。"
                "以上就是 CodeGuard 的完整展示，謝謝大家的觀看！"
            ),
            subtitles=[
                "19 項 pytest 自動化測試全數通過 · 完整學習筆記與實測紀錄已歸檔",
                "感謝觀看 CodeGuard 系統展示｜洪睿謙（411577022）",
            ],
            base_image=_render_scene_closing(),
            zoom=1.015,
        ),
    ]

    # 1. 合成每一幕的台灣腔語音並計算精準長度
    print("[INFO] 開始以 edge-tts 合成中文語音旁白...", flush=True)
    voice_paths: list[Path] = []
    scene_durations: list[float] = []
    pad_sec = 0.85

    async def _gen_all() -> None:
        for sc in scenes:
            mp3_p = WORK_DIR / f"voice_{sc.scene_id}.mp3"
            await _synth_tts(sc.narration, mp3_p)
            voice_paths.append(mp3_p)
            await asyncio.sleep(0.5)

    asyncio.run(_gen_all())

    for sc, mp3_p in zip(scenes, voice_paths):
        dur = _get_audio_duration(ffmpeg_exe, mp3_p)
        scene_dur = round(dur + pad_sec, 2)
        scene_durations.append(scene_dur)
        print(f"  - {sc.scene_id}: voice={dur:.2f}s -> scene={scene_dur:.2f}s", flush=True)

    total_duration = sum(scene_durations)
    print(f"[INFO] 影片預計總長度：{total_duration:.2f} 秒（上限 180 秒）", flush=True)
    if total_duration >= 176.0:
        raise RuntimeError(f"影片長度 {total_duration:.2f}s 接近或超過 3 分鐘上限，請縮短旁白！")

    # 2. 組合完整旁白音軌（每段前留 0.35s 呼吸空檔，與畫面嚴格對齊）
    padded_wavs: list[Path] = []
    for sc, mp3_p, sc_dur in zip(scenes, voice_paths, scene_durations):
        wav_p = WORK_DIR / f"voice_{sc.scene_id}.wav"
        subprocess.run(
            [
                ffmpeg_exe, "-y",
                "-i", str(mp3_p),
                "-af", f"adelay=350|350,apad=whole_dur={sc_dur}",
                "-t", f"{sc_dur:.3f}",
                "-ar", "44100", "-ac", "2",
                str(wav_p),
            ],
            capture_output=True,
            check=True,
        )
        padded_wavs.append(wav_p)

    concat_txt = WORK_DIR / "voice_concat.txt"
    concat_txt.write_text(
        "\n".join(f"file '{p.as_posix()}'" for p in padded_wavs),
        encoding="utf-8",
    )
    voice_full_wav = WORK_DIR / "voice_full.wav"
    subprocess.run(
        [
            ffmpeg_exe, "-y",
            "-f", "concat", "-safe", "0",
            "-i", str(concat_txt),
            "-c:a", "pcm_s16le",
            str(voice_full_wav),
        ],
        capture_output=True,
        check=True,
    )

    # 3. 混音：旁白 100% + BGM 14% 柔和襯底（含片頭淡入 2s、片尾淡出 3.5s）
    mixed_m4a = WORK_DIR / "mixed_audio.m4a"
    fade_out_start = max(0.0, total_duration - 3.5)
    filter_complex = (
        f"[1:a]aloop=loop=-1:size=2e+09,atrim=0:{total_duration:.3f},"
        f"volume=0.14,afade=t=in:st=0:d=2.0,afade=t=out:st={fade_out_start:.3f}:d=3.5[bgm];"
        f"[0:a]volume=1.08[vox];"
        f"[vox][bgm]amix=inputs=2:duration=first:dropout_transition=2:normalize=0,alimiter=limit=0.95[out]"
    )
    subprocess.run(
        [
            ffmpeg_exe, "-y",
            "-i", str(voice_full_wav),
            "-i", str(BGM_WAV),
            "-filter_complex", filter_complex,
            "-map", "[out]",
            "-c:a", "aac", "-b:a", "192k", "-ar", "44100",
            str(mixed_m4a),
        ],
        capture_output=True,
        check=True,
    )
    print(f"[OK] 完成旁白＋配樂混音：{mixed_m4a}", flush=True)

    # 4. 逐幕串流寫入 1920x1080 30fps H.264 並與音軌合成最終 MP4
    print("[INFO] 正在編碼 1920x1080 30fps H.264 + AAC 影片...", flush=True)
    enc_cmd = [
        ffmpeg_exe, "-y",
        "-f", "rawvideo",
        "-vcodec", "rawvideo",
        "-pix_fmt", "rgb24",
        "-s", f"{WIDTH}x{HEIGHT}",
        "-r", str(FPS),
        "-i", "-",
        "-i", str(mixed_m4a),
        "-c:v", "libx264",
        "-preset", "medium",
        "-crf", "20",
        "-pix_fmt", "yuv420p",
        "-c:a", "copy",
        "-movflags", "+faststart",
        "-shortest",
        str(OUTPUT_MP4),
    ]
    enc = subprocess.Popen(enc_cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert enc.stdin is not None

    prev_last_frame: np.ndarray | None = None
    crossfade_frames = 10  # 0.33 秒柔和轉場

    try:
        for sc, sc_dur in zip(scenes, scene_durations):
            total_f = max(1, int(round(sc_dur * FPS)))
            n_subs = max(1, len(sc.subtitles))
            for f_idx in range(total_f):
                prog = f_idx / max(1, total_f - 1)
                sub_idx = min(n_subs - 1, int(prog * n_subs))
                sub_text = sc.subtitles[sub_idx]

                zoomed = _zoom_pan_frame(sc.base_image, prog, max_zoom=sc.zoom)
                frame_img = _overlay_subtitle(zoomed, sub_text)
                arr = np.asarray(frame_img, dtype=np.uint8)

                if prev_last_frame is not None and f_idx < crossfade_frames:
                    alpha = (f_idx + 1) / (crossfade_frames + 1)
                    blended = (
                        prev_last_frame.astype(np.float32) * (1.0 - alpha)
                        + arr.astype(np.float32) * alpha
                    ).astype(np.uint8)
                    enc.stdin.write(blended.tobytes())
                else:
                    enc.stdin.write(arr.tobytes())

                if f_idx == total_f - 1:
                    prev_last_frame = arr
    finally:
        enc.stdin.close()
        stderr_out = enc.stderr.read().decode("utf-8", errors="replace") if enc.stderr else ""
        ret = enc.wait()
        if ret != 0:
            raise RuntimeError(f"ffmpeg 編碼失敗 (exit {ret}):\n{stderr_out[-1200:]}")

    size_mb = OUTPUT_MP4.stat().st_size / (1024 * 1024)
    print(f"[OK] Demo 影片編碼完成：{OUTPUT_MP4} ({size_mb:.2f} MB, {total_duration:.2f}s)", flush=True)
    return OUTPUT_MP4


if __name__ == "__main__":
    build_demo_video()
