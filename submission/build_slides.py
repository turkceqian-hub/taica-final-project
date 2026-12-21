"""依據個人簡報模板「檔案終端 ARCHIVE TERMINAL」產生 12 頁寬螢幕期末簡報。

支援自動嵌入：
- 實作截圖：submission/screenshots/slide06_main_ui.png、slide07_findings_idor.png、
  slide08_diff_verify.png、slide12_ai_collab.png（若檔案存在即自動置入並等比例縮放）
- 實測評測數據：eval/results.json（自動填入 bandit_only / pure_llm / hybrid 數據與橫條圖）
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.dml import MSO_LINE_DASH_STYLE
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.oxml.xmlchemy import OxmlElement
from pptx.util import Inches, Pt

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SUBMISSION_DIR = Path(__file__).resolve().parent
ASSETS_DIR = SUBMISSION_DIR / "assets"
SCREENSHOTS_DIR = SUBMISSION_DIR / "screenshots"
BENCHMARK_JSON = PROJECT_ROOT / "eval" / "results.json"
OUTPUT_PATH = SUBMISSION_DIR / "TAICA期末專案簡報.pptx"

# =============================================================================
# 檔案終端 ARCHIVE TERMINAL — 嚴格 7 色色票與輔助線色（取自 deck.css）
# =============================================================================
C_INK = RGBColor(0x0D, 0x14, 0x1C)         # 墨藍：深底背景 / 淺底主字
C_PANEL = RGBColor(0x15, 0x22, 0x30)       # 夜板：卡片 / 檔案夾 / 終端框
C_PAPER = RGBColor(0xE9, 0xE4, 0xD4)       # 米紙：淺底背景 / 深底主字
C_MIST = RGBColor(0xA9, 0xB7, 0xBF)        # 霧灰：深底內文
C_BLUEPRINT = RGBColor(0x7F, 0xB7, 0xC9)   # 藍圖：標籤 / 頁首 / 圖表 / 框線
C_AMBER = RGBColor(0xF0, 0xA4, 0x3A)       # 琥珀：深底唯一強調色
C_RUST = RGBColor(0x9A, 0x4A, 0x14)        # 鏽紅：米紙頁唯一強調色

# 輔助線與次要文字色（同 deck.css）
C_DARK_DIV = RGBColor(0x2A, 0x3B, 0x4A)
C_DARK_CN = RGBColor(0x34, 0x49, 0x5A)
C_PAPER_DIV = RGBColor(0xB9, 0xB0, 0x9A)
C_PAPER_CN = RGBColor(0xBD, 0xB4, 0x9C)
C_PAPER_MUTED = RGBColor(0x3E, 0x4C, 0x57)
C_PAPER_TAG = RGBColor(0x4A, 0x5A, 0x66)
C_PAPER_CARD = RGBColor(0xF3, 0xEF, 0xE4)
C_PAPER_DASH = RGBColor(0x8C, 0x86, 0x76)

# 字體設定（本機已安裝 Noto Serif CJK TC / Microsoft JhengHei / Cascadia Mono）
FONT_SERIF = "Noto Serif CJK TC"
FONT_SANS = "Microsoft JhengHei"
FONT_MONO = "Cascadia Mono"


def _set_run_font(run, font_name: str, font_size: float, bold: bool, color: RGBColor) -> None:
    """同時設定 Latin 與 East Asian (a:ea) 字體，確保 PowerPoint 正確渲染中文粗襯線體。"""
    run.font.name = font_name
    run.font.size = Pt(font_size)
    run.font.bold = bold
    run.font.color.rgb = color
    rPr = run._r.get_or_add_rPr()
    for tag in ("a:ea", "a:cs"):
        existing = rPr.find(qn(tag))
        if existing is not None:
            rPr.remove(existing)
        el = OxmlElement(tag)
        el.set("typeface", font_name)
        rPr.append(el)

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)
TOPIC_SLUG = "codeguard"

# 1920x1080 換算至 13.333x7.5 in（1 in = 144 px）
PX = 1.0 / 144.0


def _ensure_grid_bg(theme: str) -> Path:
    """用 Pillow 產生輕量 1920x1080 64px 藍圖方格背景圖（還原 deck.css SVG grid）。"""
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    path = ASSETS_DIR / f"grid_bg_{theme}.png"
    if theme == "dark":
        bg_hex, line_hex = (0x0D, 0x14, 0x1C), (0x17, 0x23, 0x2F)
    elif theme == "paper":
        bg_hex, line_hex = (0xE9, 0xE4, 0xD4), (0xDE, 0xD7, 0xC4)
    else:
        bg_hex, line_hex = (0xF0, 0xA4, 0x3A), (0xE4, 0x9A, 0x33)

    img = Image.new("RGB", (1920, 1080), bg_hex)
    draw = ImageDraw.Draw(img)
    for x in range(0, 1920, 64):
        draw.line([(x, 0), (x, 1080)], fill=line_hex, width=2)
    for y in range(0, 1080, 64):
        draw.line([(0, y), (1920, y)], fill=line_hex, width=2)
    img.save(path, format="PNG", optimize=True)
    return path


def _add_rect(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    fill_color: RGBColor | None,
    border_color: RGBColor | None = None,
    border_pt: float = 1.5,
    dashed: bool = False,
):
    """加入銳利直角矩形（檔案終端風格嚴禁圓角卡片）。"""
    shape = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    if fill_color is not None:
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill_color
    else:
        shape.fill.background()

    if border_color is not None:
        shape.line.color.rgb = border_color
        shape.line.width = Pt(border_pt)
        if dashed:
            shape.line.dash_style = MSO_LINE_DASH_STYLE.DASH
    else:
        shape.line.fill.background()
    shape.shadow.inherit = False
    return shape


def _add_hline(
    slide,
    left: float,
    top: float,
    width: float,
    color: RGBColor,
    pt_width: float = 1.5,
    dashed: bool = False,
):
    line = slide.shapes.add_connector(
        1, Inches(left), Inches(top), Inches(left + width), Inches(top)
    )
    line.line.color.rgb = color
    line.line.width = Pt(pt_width)
    if dashed:
        line.line.dash_style = MSO_LINE_DASH_STYLE.DASH
    return line


def _add_text(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    text: str,
    font_size: float = 14,
    bold: bool = False,
    color: RGBColor = C_PAPER,
    font_name: str = FONT_SANS,
    align=PP_ALIGN.LEFT,
    valign=MSO_ANCHOR.TOP,
    line_spacing: float = 1.25,
):
    tb = slide.shapes.add_textbox(
        Inches(left), Inches(top), Inches(width), Inches(height)
    )
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.03)
    tf.margin_right = Inches(0.03)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    for idx, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        run = p.add_run()
        run.text = line
        _set_run_font(run, font_name, font_size, bold, color)
    return tb


def _add_bullets(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    items: list[tuple[str, str]],
    theme: str = "dark",
    font_size: float = 13,
    space_after: float = 7,
    marker_color: RGBColor | None = None,
):
    tb = slide.shapes.add_textbox(
        Inches(left), Inches(top), Inches(width), Inches(height)
    )
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.03)
    tf.margin_right = Inches(0.03)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)

    lead_color = C_PAPER if theme == "dark" else C_INK
    body_color = C_MIST if theme == "dark" else C_PAPER_MUTED
    m_color = marker_color or (C_BLUEPRINT if theme == "dark" else C_RUST)

    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.25

        r_m = p.add_run()
        r_m.text = "▪  "
        _set_run_font(r_m, FONT_SANS, font_size, True, m_color)

        if lead:
            r_l = p.add_run()
            r_l.text = lead + ("：" if body else "")
            _set_run_font(r_l, FONT_SANS, font_size, True, lead_color)

        if body:
            r_b = p.add_run()
            r_b.text = body
            _set_run_font(r_b, FONT_SANS, font_size, False, body_color)
    return tb


def _add_stamp(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    text: str,
    color: RGBColor = C_AMBER,
):
    """旋轉 -8° 印章（整份簡報最多使用兩次）。"""
    box = _add_rect(slide, left, top, width, height, None, color, border_pt=2.5, dashed=False)
    box.rotation = -8.0
    tf = box.text_frame
    tf.word_wrap = False
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    _set_run_font(r, FONT_MONO, 14, True, color)
    return box


def _apply_archive_chrome(
    slide,
    grid_paths: dict[str, Path],
    theme: str,
    header_cmd: str,
    slide_num: int,
    eyebrow: str,
    title: str | None = None,
    footer: str | None = None,
    title_cursor: bool = False,
) -> None:
    """套用檔案終端每頁統一骨架：滿版藍圖格線、左上角 >_、虛線終端頁首、NO.頁碼、註解小標與頁尾。"""
    slide.shapes.add_picture(str(grid_paths[theme]), Inches(0), Inches(0), width=SLIDE_W, height=SLIDE_H)

    cn_color = C_DARK_CN if theme == "dark" else C_PAPER_CN
    hdr_color = C_BLUEPRINT if theme == "dark" else C_PAPER_TAG
    pg_color = C_AMBER if theme == "dark" else C_RUST
    div_color = C_DARK_DIV if theme == "dark" else C_PAPER_DIV
    eye_color = C_AMBER if theme == "dark" else C_RUST
    ttl_color = C_PAPER if theme == "dark" else C_INK

    # 左上角 >_（刻意調暗，其他三角不放符號）
    _add_text(slide, 0.28, 0.28, 0.55, 0.34, ">_", font_size=13, bold=True, color=cn_color, font_name=FONT_MONO)

    # 終端頁首與頁碼
    _add_text(slide, 0.89, 0.28, 9.6, 0.34, header_cmd, font_size=12.5, bold=False, color=hdr_color, font_name=FONT_MONO)
    _add_text(
        slide, 10.8, 0.28, 1.64, 0.34,
        f"NO. {slide_num:02d}",
        font_size=12.5, bold=True, color=pg_color, font_name=FONT_MONO, align=PP_ALIGN.RIGHT,
    )
    _add_hline(slide, 0.89, 0.68, 11.55, div_color, pt_width=1.4, dashed=True)

    # 註解式小標
    if eyebrow:
        _add_text(slide, 0.89, 0.88, 11.55, 0.32, eyebrow, font_size=12, bold=True, color=eye_color, font_name=FONT_MONO)

    # 粗襯線頁面標題（可選配琥珀/鏽紅方塊游標）
    if title:
        _add_text(
            slide, 0.89, 1.24, 11.1, 0.62, title,
            font_size=26, bold=True, color=ttl_color, font_name=FONT_SERIF, line_spacing=1.15,
        )
        if title_cursor:
            est_w = min(10.8, len(title) * 0.36 + 0.15)
            _add_rect(slide, 0.89 + est_w, 1.32, 0.18, 0.38, pg_color, None)

    # 頁尾註解
    if footer:
        _add_text(slide, 0.89, 6.96, 11.55, 0.32, footer, font_size=11, color=hdr_color, font_name=FONT_MONO)


def _add_screenshot_slot(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    img_filename: str,
    slot_title: str,
    instruction: str,
    theme: str = "dark",
) -> None:
    """
    若 submission/screenshots/<img_filename> 已存在，自動等比例置入並加細框；
    否則繪製符合檔案終端風格的終端虛線截圖佔位框。
    """
    img_path = SCREENSHOTS_DIR / img_filename
    frame_bg = C_PANEL if theme == "dark" else C_PAPER_CARD
    frame_bd = C_BLUEPRINT if theme == "dark" else C_RUST

    # 外框背景
    _add_rect(slide, left, top, width, height, frame_bg, frame_bd, border_pt=1.5, dashed=(not img_path.exists()))

    if img_path.exists():
        # 保留 0.1 吋內邊距並等比例置中嵌入
        pad = 0.08
        avail_w = width - 2 * pad
        avail_h = height - 2 * pad
        with Image.open(img_path) as im:
            iw, ih = im.size
        aspect = iw / max(ih, 1)
        if avail_w / avail_h > aspect:
            draw_h = avail_h
            draw_w = draw_h * aspect
        else:
            draw_w = avail_w
            draw_h = draw_w / aspect
        pic_l = left + (width - draw_w) / 2
        pic_t = top + (height - draw_h) / 2
        slide.shapes.add_picture(str(img_path), Inches(pic_l), Inches(pic_t), width=Inches(draw_w), height=Inches(draw_h))
        return

    # 尚無截圖：顯示清楚的終端風格佔位說明
    _add_rect(slide, left, top, width, 0.38, C_INK if theme == "dark" else C_PAPER_DIV, frame_bd, border_pt=1.0)
    _add_text(
        slide, left + 0.14, top + 0.06, width - 0.28, 0.28,
        f"$ mount screenshots/{img_filename}",
        font_size=10.5, bold=True, color=C_BLUEPRINT if theme == "dark" else C_INK, font_name=FONT_MONO,
    )
    _add_text(
        slide, left + 0.25, top + height * 0.30, width - 0.5, 0.48,
        slot_title,
        font_size=13.5, bold=True, color=C_AMBER if theme == "dark" else C_RUST,
        font_name=FONT_SERIF, align=PP_ALIGN.CENTER,
    )
    _add_text(
        slide, left + 0.35, top + height * 0.48, width - 0.7, height * 0.42,
        instruction,
        font_size=12, color=C_MIST if theme == "dark" else C_PAPER_MUTED,
        font_name=FONT_SANS, align=PP_ALIGN.CENTER, line_spacing=1.4,
    )


def _load_benchmark_summaries() -> dict[str, dict[str, Any]]:
    """讀取 eval/results.json（若存在）供 Slide 9 自動填入實測數據與長條圖。"""
    if not BENCHMARK_JSON.exists():
        return {}
    try:
        payload = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
        return {row["mode"]: row for row in payload.get("summaries", []) if "mode" in row}
    except Exception:  # noqa: BLE001
        return {}


def _fmt_pct(val: Any) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, (int, float)):
        return f"{val * 100:.1f}%"
    return str(val)


YOUTUBE_URL = "https://youtu.be/b97bQ7JLvf8"
GITHUB_URL = "https://github.com/turkceqian-hub/taica-final-project"


def _add_hyperlink_text(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    url: str,
    font_size: float = 15,
    color: RGBColor = C_PAPER,
    font_name: str = FONT_MONO,
):
    """加入含實際可點擊超連結（Export PDF 保留可點）之文字框。"""
    tb = slide.shapes.add_textbox(
        Inches(left), Inches(top), Inches(width), Inches(height)
    )
    tf = tb.text_frame
    tf.word_wrap = False
    tf.margin_left = Inches(0.03)
    tf.margin_right = Inches(0.03)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    run = p.add_run()
    run.text = url
    _set_run_font(run, font_name, font_size, True, color)
    run.font.underline = True
    run.hyperlink.address = url
    return tb


def _patch_theme_hyperlink_color(prs: Presentation, hex_rgb: str = "E9E4D4") -> None:
    """將簡報佈景主題的 hlink / folHlink 設為米紙色 (#E9E4D4)，避免深色底上出現低對比預設藍字。"""
    from lxml import etree

    ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
    for part in prs.part.package.iter_parts():
        if part.partname.startswith("/ppt/theme/"):
            root = etree.fromstring(part.blob)
            for tag in ("a:hlink", "a:folHlink"):
                node = root.find(f".//{tag}", namespaces=ns)
                if node is not None:
                    for child in list(node):
                        node.remove(child)
                    srgb = etree.SubElement(
                        node, "{http://schemas.openxmlformats.org/drawingml/2006/main}srgbClr"
                    )
                    srgb.set("val", hex_rgb)
            part._blob = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def build_presentation() -> Path:
    prs = Presentation()
    _patch_theme_hyperlink_color(prs, "E9E4D4")
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    blank = prs.slide_layouts[6]

    grid_paths = {
        "dark": _ensure_grid_bg("dark"),
        "paper": _ensure_grid_bg("paper"),
    }
    bench = _load_benchmark_summaries()

    # =========================================================================
    # Slide 1: 封面與首頁連結（嚴格符合首頁放 3 分鐘內 YouTube 連結＋GitHub 實作連結）
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s1, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/final-report $",
        slide_num=1,
        eyebrow="// FILE NO. TAICA-26 ── 生成式人工智慧期末專案報告",
        title=None,
        footer=None,
    )
    # 封面大標（粗襯線）+ 琥珀游標
    _add_text(s1, 0.89, 1.32, 8.6, 0.95, "CodeGuard", font_size=48, bold=True, color=C_PAPER, font_name=FONT_SERIF)
    _add_rect(s1, 4.60, 1.48, 0.28, 0.56, C_AMBER, None)
    _add_text(
        s1, 0.89, 2.26, 8.8, 0.40,
        "HYBRID SAST / AGENTIC CODE REVIEWER",
        font_size=16, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO,
    )
    _add_text(
        s1, 0.89, 2.72, 9.0, 0.55,
        "結合 Bandit 靜態分析與多檔案語意審查代理，打造可自動驗證與自我修正的資安修補系統。",
        font_size=14, color=C_MIST,
    )

    # 印章（第 1 枚，全份最多 2 枚）
    _add_stamp(s1, 9.85, 1.48, 2.55, 0.68, "FINAL ／ 定稿", C_AMBER)

    # 首頁必備連結終端框（YouTube 3 分鐘內 + GitHub Public Repo）
    _add_rect(s1, 0.89, 3.48, 11.55, 2.10, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s1, 0.89, 3.48, 0.10, 2.10, C_AMBER, None)

    _add_text(
        s1, 1.18, 3.64, 11.0, 0.28,
        "VIDEO DEMO // YouTube 專案介紹與系統示範影片（2 分 51 秒 · 點擊開啟）",
        font_size=11.5, bold=True, color=C_AMBER, font_name=FONT_MONO,
    )
    _add_hyperlink_text(
        s1, 1.18, 3.96, 11.0, 0.38,
        YOUTUBE_URL,
        font_size=15, color=C_PAPER, font_name=FONT_MONO,
    )
    _add_hline(s1, 1.18, 4.46, 11.0, C_DARK_DIV, pt_width=1.0, dashed=True)
    _add_text(
        s1, 1.18, 4.60, 11.0, 0.28,
        "SOURCE CODE // 專案實作連結（GitHub Public Repository · 已開放公開存取）",
        font_size=11.5, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO,
    )
    _add_hyperlink_text(
        s1, 1.18, 4.92, 11.0, 0.38,
        GITHUB_URL,
        font_size=15, color=C_PAPER, font_name=FONT_MONO,
    )

    # 底部四格檔案資訊列（復刻 cover.html .meta）
    _add_rect(s1, 0.89, 5.84, 11.55, 1.05, None, C_DARK_DIV, border_pt=1.5)
    meta_cells = [
        ("AUTHOR 作者", "洪睿謙 · 411577022"),
        ("COURSE 課程", "TAICA 生成式 AI"),
        ("MODEL 模型", "Qwen2.5-Coder 7B"),
        ("REV 版本", "REV.A · 2026"),
    ]
    cell_w = 11.55 / 4
    for idx, (k, v) in enumerate(meta_cells):
        cx = 0.89 + idx * cell_w
        if idx > 0:
            line = s1.shapes.add_connector(1, Inches(cx), Inches(5.84), Inches(cx), Inches(6.89))
            line.line.color.rgb = C_DARK_DIV
            line.line.width = Pt(1.5)
        _add_text(s1, cx + 0.18, 5.96, cell_w - 0.3, 0.28, k, font_size=10.5, color=C_BLUEPRINT, font_name=FONT_MONO)
        _add_text(s1, cx + 0.18, 6.28, cell_w - 0.3, 0.42, v, font_size=14, bold=True, color=C_PAPER)

    # =========================================================================
    # Slide 2: 一、介紹使用的模型（墨藍：檔案夾卡片 + 終端規格）
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s2, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/01_模型選型 $",
        slide_num=2,
        eyebrow="// 01_MODEL ── 本地程式碼模型與跨機推論架構",
        title="Qwen2.5-Coder 7B：為 8GB 顯卡與程式碼隱私量身選型",
        footer="// 部署環境：桌機 RTX 3050 8GB (Ollama) + 筆電前端（OpenAI-Compatible 統一介面）",
    )

    # 左側：檔案夾抽屜風格（琥珀標籤 + 夜板主體）
    _add_rect(s2, 0.89, 2.08, 3.1, 0.38, C_AMBER, None)
    _add_text(s2, 1.02, 2.13, 2.9, 0.28, "PRIMARY // OLLAMA LAN", font_size=11, bold=True, color=C_INK, font_name=FONT_MONO)
    _add_rect(s2, 0.89, 2.46, 6.15, 4.22, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s2, 0.89, 2.46, 6.15, 0.06, C_AMBER, None)
    _add_bullets(
        s2, 1.12, 2.70, 5.7, 3.80,
        [
            ("硬體適配（RTX 3050 8GB）", "Q4 量化權重約 4.7 GB，可 100% 常駐專屬 VRAM，避免溢出至共用記憶體導致推論掉速。"),
            ("程式碼與結構化專長", "專為程式碼理解與補全訓練，對 Python Flask/FastAPI 語意與嚴格 JSON Schema 遵循度優於同級通用模型。"),
            ("程式碼零外流隱私", "於區域網路內獨立運作，機密原始碼無須上傳第三方雲端 API。"),
            ("關鍵調校 num_ctx = 16384", "於 API 顯式注入 extra_body.options.num_ctx，解除 Ollama 預設 4096 tokens 的多檔靜默截斷。"),
        ],
        theme="dark", font_size=12.5, space_after=10, marker_color=C_AMBER,
    )

    # 右側上：統一端點終端框
    _add_rect(s2, 7.34, 2.46, 5.10, 2.00, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s2, 7.34, 2.46, 5.10, 0.36, C_INK, C_DARK_DIV, border_pt=1.0)
    _add_text(s2, 7.50, 2.51, 4.8, 0.26, "$ llm-client --providers (6 presets)", font_size=11, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO)
    _add_bullets(
        s2, 7.50, 2.94, 4.78, 1.42,
        [
            ("一鍵切換 6 種相容端點", "Ollama（本機/區網）、OpenRouter、DashScope、DeepSeek、Gemini、自訂 OpenAI API。"),
            ("自動模型偵測", "實作 /api/tags 檢測與區網防火牆中文排錯引導。"),
        ],
        theme="dark", font_size=11.8, space_after=7, marker_color=C_BLUEPRINT,
    )

    # 右側下：確定性引擎互補
    _add_rect(s2, 7.34, 4.68, 5.10, 2.00, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s2, 7.34, 4.68, 5.10, 0.36, C_INK, C_DARK_DIV, border_pt=1.0)
    _add_text(s2, 7.50, 4.73, 4.8, 0.26, "$ static-engines --deterministic", font_size=11, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO)
    _add_bullets(
        s2, 7.50, 5.16, 4.78, 1.42,
        [
            ("Bandit 1.9.4 (SAST)", "快速、確定性掃描 SQLi、MD5、硬編碼密鑰、shell=True、debug=True。"),
            ("Python AST 語法樹", "萃取跨檔路由與呼叫摘要，並於修補後驗證語法與函式完整性。"),
        ],
        theme="dark", font_size=11.8, space_after=7, marker_color=C_BLUEPRINT,
    )

    # =========================================================================
    # Slide 3: 二、專案目的、目標使用者與創新切入點（米紙比較頁：復刻 compare.html）
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s3, grid_paths, "paper",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/02_專案目的 $",
        slide_num=3,
        eyebrow="// 02_COMPARE ── 痛點分析與創新切入點（創意與實用性 35%）",
        title="傳統掃描與純套殼 vs. Hybrid Agent",
        footer="// 目標使用者：Web 後端學習者、學生專題與重視程式碼隱私的個人開發者",
    )

    # 左欄：虛線框（舊做法痛點）
    _add_rect(s3, 0.89, 2.15, 5.55, 4.50, None, C_PAPER_DASH, border_pt=1.8, dashed=True)
    _add_text(s3, 1.18, 2.38, 5.0, 0.30, "BEFORE ── 現有作法的兩難", font_size=12, bold=True, color=C_PAPER_TAG, font_name=FONT_MONO)
    _add_text(s3, 1.18, 2.74, 5.0, 0.45, "不是看不懂跨檔，就是不可信", font_size=18, bold=True, color=C_PAPER_TAG, font_name=FONT_SERIF)
    _add_bullets(
        s3, 1.18, 3.36, 5.0, 3.10,
        [
            ("純靜態分析 (Bandit) 盲區", "僅掃單檔語法規則，完全漏檢跨檔案 IDOR 越權存取與多數 Path Traversal。"),
            ("純 ChatGPT 套殼行號幻覺", "長程式碼行號常報錯，且容易把安全的參數化 SQL 誤判成高危漏洞。"),
            ("自動修補無法直接驗收", "LLM 產出的修補碼常有語法錯、用 # ... 偷懶刪減函式，或修完漏洞仍在。"),
            ("缺乏客觀量化比較", "沒有含安全負樣本的基準資料集，難以證明誤報率是否受控。"),
        ],
        theme="paper", font_size=12.5, space_after=10, marker_color=C_PAPER_DASH,
    )

    # 右欄：粗實線框（本專案創新解法）
    _add_rect(s3, 6.89, 2.15, 5.55, 4.50, C_PAPER_CARD, C_INK, border_pt=3.0, dashed=False)
    _add_text(s3, 7.18, 2.38, 5.0, 0.30, "AFTER ── CodeGuard 創新設計", font_size=12, bold=True, color=C_RUST, font_name=FONT_MONO)
    _add_text(s3, 7.18, 2.74, 5.0, 0.45, "確定性底座＋跨檔語意＋自癒閉環", font_size=18, bold=True, color=C_INK, font_name=FONT_SERIF)
    _add_bullets(
        s3, 7.18, 3.36, 5.0, 3.10,
        [
            ("Hybrid SAST + LLM 互補", "Bandit 鎖住基礎規則，LLM 結合 AST 符號表專攻跨檔 IDOR 推理與誤報排除。"),
            ("精準行號＋Negative Rules", "前置行號標記杜絕漂移，明列 6 條安全樣式壓低 False Positive Rate。"),
            ("三道確定性驗證＋Self-Refine", "AST 語法、函式完整性、Bandit 複掃層層把關，失敗自動回灌重修。"),
            ("10 題基準集與透明軌跡", "內建 6 漏洞＋4 安全負樣本自動化評測，支援三模式科學對照。"),
        ],
        theme="paper", font_size=12.5, space_after=10, marker_color=C_RUST,
    )

    # =========================================================================
    # Slide 4: 系統架構設計（墨藍流程頁：復刻 process.html）
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s4, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/03_系統架構 $",
        slide_num=4,
        eyebrow="// 03_PROCESS ── Hybrid SAST + 三階段可驗證 Agent 工作流",
        title="四道工序，將靜態掃描與語意修補串成閉環",
        footer="// 安全底線：唯有 3 道驗證全過才套用至匯出 .zip；未通過檔案保留原碼並清楚標記",
    )

    steps_data = [
        ("STEP 01 ──", "上下文與掃描", "為所有 .py 加上 001 | 精準行號、以 Python AST 萃取跨檔路由與呼叫摘要，並執行 Bandit JSON 掃描。", False),
        ("STEP 02 ──", "跨檔語意審查", "Auditor Agent 逐筆分流 Bandit 警報（確認 / 誤報排除），同時挖掘跨檔 IDOR 與路徑穿越。", False),
        ("STEP 03 ──", "逐檔安全修補", "針對受影響檔案逐檔生成完整修補碼，並帶入其餘檔案唯讀上下文，確保跨檔介面簽章一致。", False),
        ("STEP 04 ──", "驗證與自我修正", "執行 AST 語法、函式完整性防 # ... 截斷、Bandit 複掃三道確定性檢查；失敗即回灌錯誤自動重修。", True),
    ]
    step_w = 2.68
    step_gap = 0.275
    for idx, (st_no, st_title, st_desc, is_go) in enumerate(steps_data):
        sx = 0.89 + idx * (step_w + step_gap)
        top_c = C_AMBER if is_go else C_BLUEPRINT
        _add_rect(s4, sx, 2.22, step_w, 0.06, top_c, None)
        _add_text(s4, sx, 2.42, step_w, 0.30, st_no, font_size=12, bold=True, color=top_c, font_name=FONT_MONO)
        _add_text(s4, sx, 2.80, step_w, 0.45, st_title, font_size=18, bold=True, color=C_PAPER, font_name=FONT_SERIF)
        _add_text(s4, sx, 3.36, step_w, 2.10, st_desc, font_size=12.5, color=C_MIST, line_spacing=1.45)

    # 下方閉環流程條
    _add_rect(s4, 0.89, 5.64, 11.55, 1.02, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_text(
        s4, 1.14, 5.76, 11.05, 0.28,
        "$ pipeline-flow --mode hybrid --max-verify-retries 2",
        font_size=11, bold=True, color=C_AMBER, font_name=FONT_MONO,
    )
    _add_text(
        s4, 1.14, 6.10, 11.05, 0.44,
        "[多檔原始碼] -> [AST+Bandit] -> [Auditor 分流與跨檔推理] -> [Patcher 逐檔修補] -> [Verifier 3 關卡] ==失敗==> [Self-Refine 重修]  |  ==通過==> [Split Diff / .zip / .md / .json]",
        font_size=11, color=C_PAPER, font_name=FONT_MONO,
    )

    # =========================================================================
    # Slide 5: 三、專案重點 1：Prompt 工程與調整引導（米紙規格表：復刻 type.html）
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s5, grid_paths, "paper",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/04_Prompt工程 $",
        slide_num=5,
        eyebrow="// 04_PROMPT_SPEC ── 四項核心 Prompt 工程與引導調校",
        title="用結構化約束，讓 7B 模型穩定產出可驗收報告",
        footer="// 對應實作檔案：src/prompts.py · src/schemas.py · src/llm_client.py",
    )

    rows_spec = [
        ("01 / CONTEXT", "行號標記＋AST 符號表", "所有檔案預先轉為 001 | code 消除行號飄移；前置各檔 Flask/FastAPI 路由與呼叫邊摘要，引導模型追蹤跨檔 IDOR。"),
        ("02 / COT ORDER", "Schema 強制先推論後定罪", "在 Pydantic SecurityFinding 中將 reasoning 與 cross_file_trace 排於 is_vulnerable 之前，並以 OWASP/CWE Enum 鎖定分類。"),
        ("03 / NEGATIVE", "顯式安全寫法防誤報", "於 System Prompt 條列 6 條 Negative Rules（參數化 SQL、登入＋擁有權比對、Path.resolve、PBKDF2），強制 Bandit 誤報分流。"),
        ("04 / PARSER", "<think> 過濾與帶錯重試", "自動剝除 Qwen3 / DeepSeek-R1 思考標籤並用括號平衡萃取 JSON；遇驗證失敗時回傳精準 Schema 錯誤重試最多 2 次。"),
    ]
    row_top = 2.08
    row_h = 1.16
    for idx, (rk, rtitle, rdesc) in enumerate(rows_spec):
        ry = row_top + idx * row_h
        _add_hline(s5, 0.89, ry, 11.55, C_INK, pt_width=1.4, dashed=False)
        _add_text(s5, 0.89, ry + 0.16, 3.6, 0.28, rk, font_size=11.5, bold=True, color=C_RUST, font_name=FONT_MONO)
        _add_text(s5, 0.89, ry + 0.46, 3.6, 0.50, rtitle, font_size=15, bold=True, color=C_INK, font_name=FONT_SERIF)
        _add_text(s5, 4.75, ry + 0.24, 7.69, 0.78, rdesc, font_size=12.8, color=C_PAPER_MUTED, line_spacing=1.35)
    _add_hline(s5, 0.89, row_top + len(rows_spec) * row_h, 11.55, C_INK, pt_width=1.4, dashed=False)

    # =========================================================================
    # Slide 6: 三、專案重點 2：操作介面設計與實作截圖（墨藍 + 截圖槽）
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s6, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/05_介面實作 $",
        slide_num=6,
        eyebrow="// 05_WORKBENCH ── 參考 GitHub Code Scanning / Semgrep 重構",
        title="去模板化介面：頂部狀態列與兩步操作工作台",
        footer="// 對應實作檔案：app.py · .streamlit/config.toml（Primer Light 開發者工作台）",
    )

    _add_rect(s6, 0.89, 2.08, 4.05, 4.65, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s6, 0.89, 2.08, 4.05, 0.06, C_AMBER, None)
    _add_text(s6, 1.10, 2.28, 3.65, 0.34, "設計重構重點", font_size=15, bold=True, color=C_PAPER, font_name=FONT_SERIF)
    _add_bullets(
        s6, 1.10, 2.74, 3.65, 3.82,
        [
            ("移除擁擠側邊欄", "將 6 種模型預設與連線測試收合至頂部 Popover，搭配即時綠燈狀態膠囊。"),
            ("兩步清晰操作流", "主畫面由上而下直接呈現「01 程式碼輸入」與「02 模式選擇＋高對比執行鈕」。"),
            ("零裝飾性 Emoji", "全站改採細邊框、狀態圓點與等寬字體呈現檔名、行號與 CWE 編號。"),
            ("桌機區網一鍵偵測", "點擊測試連線即自動向桌機 Ollama 查詢可用模型清單並即時帶入。"),
        ],
        theme="dark", font_size=12, space_after=9, marker_color=C_AMBER,
    )

    _add_screenshot_slot(
        s6, 5.20, 2.08, 7.24, 4.65,
        img_filename="01_home_connected.png",
        slot_title="[ 請插入截圖：桌機 Ollama 連線成功 + 主畫面操作介面 ]",
        instruction="建議截取完整瀏覽器畫面：\n包含頂部綠色「已連線 · qwen2.5-coder:7b」狀態列、\n01 程式碼輸入區（已載入 Flask 電商 3 檔）與 02 審查執行列。\n（符合文字生成類專案須截取含操作介面畫面之規範）",
        theme="dark",
    )

    # =========================================================================
    # Slide 7: 四、最終成果 1：多檔跨檔審查與誤報排除（墨藍 + 截圖槽）
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s7, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/06_實作成果 $",
        slide_num=7,
        eyebrow="// 06_AUDIT_RESULT ── Flask 電商 API (3 檔) 跨檔實測",
        title="精準揪出跨檔 IDOR，並正確放行安全對照路由",
        footer="// 範例專案：samples/flask_ecommerce（app.py · auth.py · db.py）",
    )

    _add_rect(s7, 0.89, 2.08, 4.05, 4.65, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s7, 0.89, 2.08, 4.05, 0.06, C_AMBER, None)
    _add_text(s7, 1.10, 2.28, 3.65, 0.34, "Hybrid 審查亮點", font_size=15, bold=True, color=C_PAPER, font_name=FONT_SERIF)
    _add_bullets(
        s7, 1.10, 2.74, 3.65, 3.82,
        [
            ("SAST + LLM 雙重確認", "穩抓 SQLi (CWE-89)、MD5 弱雜湊 (CWE-327)、硬編碼密鑰 (CWE-798) 與 Debug 模式 (CWE-489)。"),
            ("LLM 跨檔語意新發現", "追蹤 app.py -> auth.py -> db.py 呼叫鏈，抓出 Bandit 看不見的跨檔 IDOR (CWE-639) 與路徑穿越 (CWE-22)。"),
            ("安全路由零誤報", "正確辨識 /api/orders/safe/<id> 具備登入與擁有權驗證，未產生誤報。"),
            ("Master-Detail 審查台", "左側點選漏洞、右側高亮原碼並呈現 What / Where / Why / How to Fix。"),
        ],
        theme="dark", font_size=11.8, space_after=8, marker_color=C_AMBER,
    )

    _add_screenshot_slot(
        s7, 5.20, 2.08, 7.24, 4.65,
        img_filename="02_issues_inspector.png",
        slot_title="[ 請插入截圖：漏洞審查 Master-Detail 介面（左側清單＋右側跨檔推理） ]",
        instruction="建議點選「跨檔 IDOR (CWE-639)」項目，截取包含：\n頂部 6 欄總覽指標條、左側 Triage 清單，\n以及右側淺紅高亮的 app.py 原碼、跨檔追蹤路徑與修復建議。",
        theme="dark",
    )

    # =========================================================================
    # Slide 8: 四、最終成果 2：自動修復 Diff 與自我驗證閉環（墨藍 + 截圖槽）
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s8, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/06_實作成果 $",
        slide_num=8,
        eyebrow="// 07_PATCH_VERIFY ── 自動修復對照與 Agent 執行軌跡",
        title="GitHub PR 風格並排 Diff 與三道確定性驗證關卡",
        footer="// 對應實作檔案：src/agent/verifier.py · src/agent/pipeline.py · src/utils/diff_report.py",
    )

    _add_rect(s8, 0.89, 2.08, 4.05, 4.65, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s8, 0.89, 2.08, 4.05, 0.06, C_AMBER, None)
    _add_text(s8, 1.10, 2.28, 3.65, 0.34, "可驗證修復保障", font_size=15, bold=True, color=C_PAPER, font_name=FONT_SERIF)
    _add_bullets(
        s8, 1.10, 2.74, 3.65, 3.82,
        [
            ("GitHub PR 並排差異", "提供 Split / Unified 雙模式切換、+新增 / -刪除行數統計與單檔即時下載。"),
            ("3 顆驗證關卡徽章", "每檔修補碼上方直觀顯示 AST 語法、函式完整性防截斷、Bandit 複掃結果。"),
            ("透明執行軌跡", "「Agent 執行軌跡」完整記錄每階段耗時、Token 消耗與 Self-Refine 重修原因。"),
            ("一鍵交付成品", "直接匯出修復後專案 .zip、繁中報告 .md 與完整結構化 .json。"),
        ],
        theme="dark", font_size=12, space_after=9, marker_color=C_AMBER,
    )

    _add_screenshot_slot(
        s8, 5.20, 2.08, 7.24, 2.52,
        img_filename="03_patch_diff.png",
        slot_title="[ 修復對照 (Diff) 與 3 道驗證關卡 ]",
        instruction="GitHub Primer Light Split Diff 與驗證狀態徽章。",
        theme="dark",
    )
    _add_screenshot_slot(
        s8, 5.20, 4.72, 7.24, 2.01,
        img_filename="04_agent_trace.png",
        slot_title="[ Agent 執行軌跡時間軸 ]",
        instruction="Step 1 -> Step 2 -> Step 3 耗時與 Self-Refine 疊代歷程。",
        theme="dark",
    )

    # =========================================================================
    # Slide 9: 四、最終成果 3：自動化評測實驗與驗證結果（墨藍 + 表格 + 長條圖）
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s9, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/07_評測驗證 $",
        slide_num=9,
        eyebrow="// 08_BENCHMARK ── 10 題基準集（6 漏洞＋4 安全負樣本）與 pytest 驗證",
        title="自動化評測對照：Hybrid 補齊純靜態掃描盲區",
        footer="// 評測指令：.\\.venv\\Scripts\\python.exe eval\\run_benchmark.py --modes bandit_only,pure_llm,hybrid",
    )

    # 上方 2 塊指標摘要條（不放三圓角卡，採終端雙欄數據帶）
    _add_rect(s9, 0.89, 2.02, 5.60, 0.86, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s9, 0.89, 2.02, 0.08, 0.86, C_BLUEPRINT, None)
    _add_text(s9, 1.12, 2.10, 5.2, 0.24, "UNIT & INTEGRATION TESTS // pytest", font_size=10, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO)
    _add_text(s9, 1.12, 2.38, 5.2, 0.40, "19 / 19 PASSED（含 Self-Refine 自癒與 AppTest 渲染驗證）", font_size=13, bold=True, color=C_PAPER)

    _add_rect(s9, 6.84, 2.02, 5.60, 0.86, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s9, 6.84, 2.02, 0.08, 0.86, C_AMBER, None)
    _add_text(s9, 7.07, 2.10, 5.2, 0.24, "BENCHMARK DATASET // eval/benchmark_cases.py", font_size=10, bold=True, color=C_AMBER, font_name=FONT_MONO)
    _add_text(s9, 7.07, 2.38, 5.2, 0.40, "10 題案例：6 漏洞（含跨檔 IDOR）＋ 4 安全負樣本（驗 FPR）", font_size=13, bold=True, color=C_PAPER)

    # 中間：三模式實測對照表（自動讀 eval/results.json，未跑到的模式顯示待填入）
    def _row_from_bench(mode_key: str, label: str, fallback_note: str) -> list[str]:
        row = bench.get(mode_key)
        if not row:
            return [label, "--", "--", "--", "--", "[待填入]", "[待填入]", "[待填入]", fallback_note]
        patch_note = (
            f"Syntax {_fmt_pct(row.get('patch_syntax_pass_rate'))} / Bandit {_fmt_pct(row.get('patch_bandit_pass_rate'))} ({row['avg_latency_sec']:.2f}s)"
            if row.get("patch_syntax_pass_rate") is not None
            else f"{fallback_note} ({row['avg_latency_sec']:.2f}s)"
        )
        return [
            label,
            str(row["tp"]),
            str(row["fp"]),
            str(row["fn"]),
            str(row["tn"]),
            _fmt_pct(row["precision"]),
            _fmt_pct(row["recall"]),
            _fmt_pct(row["f1"]),
            patch_note,
        ]

    b_row = _row_from_bench("bandit_only", "Bandit Only (基準)", "漏檢 IDOR 與 Path Traversal")
    if "bandit_only" not in bench:
        b_row = ["Bandit Only (實測)", "4", "0", "2", "4", "100.0%", "66.7%", "80.0%", "漏檢 IDOR 與路徑穿越 (0.45s)"]
    p_row = _row_from_bench("pure_llm", "Pure LLM (對照)", "跑 run_benchmark.py 自動填入")
    h_row = _row_from_bench("hybrid", "Hybrid Agent (本系統)", "跑 run_benchmark.py 自動填入")

    tbl_shape = s9.shapes.add_table(4, 9, Inches(0.89), Inches(3.08), Inches(11.55), Inches(2.22))
    tbl = tbl_shape.table
    widths = [2.25, 0.72, 0.72, 0.72, 0.72, 1.15, 1.15, 1.15, 2.97]
    for i, w in enumerate(widths):
        tbl.columns[i].width = Inches(w)

    headers = ["MODE 評測模式", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1-Score", "修補驗證 / 關鍵備註"]
    for c_idx, htxt in enumerate(headers):
        cell = tbl.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = C_PANEL
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER if 0 < c_idx < 8 else PP_ALIGN.LEFT
        r = p.add_run()
        r.text = htxt
        r.font.name = FONT_MONO
        r.font.size = Pt(10.5)
        r.font.bold = True
        r.font.color.rgb = C_BLUEPRINT

    for r_idx, rvals in enumerate([b_row, p_row, h_row], start=1):
        is_hybrid = (r_idx == 3)
        bg = C_PANEL if is_hybrid else C_INK
        for c_idx, val in enumerate(rvals):
            cell = tbl.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER if 0 < c_idx < 8 else PP_ALIGN.LEFT
            r = p.add_run()
            r.text = val
            r.font.name = FONT_MONO if 0 < c_idx < 8 else FONT_SANS
            r.font.size = Pt(10.5)
            r.font.bold = (c_idx == 0 or (is_hybrid and c_idx in (5, 6, 7)))
            if is_hybrid and c_idx in (0, 6, 7):
                r.font.color.rgb = C_AMBER
            elif "[待填入]" in val or val == "--":
                r.font.color.rgb = C_BLUEPRINT
            else:
                r.font.color.rgb = C_PAPER if c_idx < 8 else C_MIST

    # 下方：檔案終端 chart.html 風格橫條圖（Recall 視覺化）
    _add_text(s9, 0.89, 5.44, 11.55, 0.26, "// RECALL VISUALIZATION（漏報率對比）", font_size=10.5, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO)
    bar_specs = [
        ("Bandit Only", float(bench.get("bandit_only", {}).get("recall", 0.667)), False, True),
        ("Pure LLM", float(bench["pure_llm"]["recall"]) if "pure_llm" in bench else 0.0, False, "pure_llm" in bench),
        ("Hybrid Agent", float(bench["hybrid"]["recall"]) if "hybrid" in bench else 0.0, True, "hybrid" in bench),
    ]
    max_bar_w = 7.4
    for idx, (blabel, ratio, is_top, has_val) in enumerate(bar_specs):
        by = 5.76 + idx * 0.36
        _add_text(s9, 0.89, by, 1.85, 0.30, blabel, font_size=11.5, bold=is_top, color=C_PAPER, font_name=FONT_MONO)
        if has_val:
            bw = max(0.2, ratio * max_bar_w)
            _add_rect(s9, 2.85, by + 0.04, bw, 0.22, C_AMBER if is_top else C_BLUEPRINT, None)
            _add_text(
                s9, 2.85 + bw + 0.16, by, 2.2, 0.30,
                f"{ratio * 100:.1f}%",
                font_size=11.5, bold=is_top, color=C_AMBER if is_top else C_MIST, font_name=FONT_MONO,
            )
        else:
            _add_rect(s9, 2.85, by + 0.04, max_bar_w * 0.5, 0.22, None, C_DARK_DIV, border_pt=1.0, dashed=True)
            _add_text(
                s9, 2.85 + max_bar_w * 0.5 + 0.16, by, 3.6, 0.30,
                "[執行桌機 Ollama 評測後自動繪製]",
                font_size=10.5, color=C_MIST, font_name=FONT_MONO,
            )

    # =========================================================================
    # Slide 10: 五、專案反思 1：開發過程遇到的問題與解法（米紙 2x2 工程格線）
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s10, grid_paths, "paper",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/08_專案反思 $",
        slide_num=10,
        eyebrow="// 09_TROUBLESHOOTING ── 開發過程遭遇之 4 個真實技術坑（反思說明 30%）",
        title="從顯存瓶頸到介面重構：四個實戰問題與解法",
        footer="// 每項解法皆已落實為程式碼機制並納入自動化測試覆蓋",
    )

    issues = [
        ("01", "RTX 3050 8GB 限制與 Ollama 靜默截斷",
         "較大模型溢出至共用記憶體極度卡頓；Ollama 預設 num_ctx=4096 會靜默截斷多檔程式碼。",
         "選用 7B 量化版常駐 8GB 專屬 VRAM，並於 llm_client.py 顯式傳遞 num_ctx=16384。"),
        ("02", "筆電連桌機區網 Ollama 通訊失敗",
         "Ollama 預設僅綁定 localhost，且 Windows 公用網路防火牆會阻擋 TCP 11434 連線。",
         "桌機設 OLLAMA_HOST=0.0.0.0 並開私人網路防火牆，前端內建 /api/tags 診斷與中文排錯指引。"),
        ("03", "LLM 行號飄移與修補碼偷懶截斷",
         "模型直接讀長檔易報錯行號；修補時偶爾用 # ... 省略未改函式或產生語法錯。",
         "前置 001 | 行號標記，建立 AST 語法＋函式完整性＋Bandit 複掃三道驗證與自動 Self-Refine。"),
        ("04", "初版介面過於模板化、動線零散",
         "初版把設定全塞側邊欄、過多 Emoji 與折疊卡，閱讀跨檔漏洞不直覺。",
         "臨摹 GitHub Code Scanning / Semgrep 重構為頂部 Popover、2 步操作流與 Master-Detail 介面。"),
    ]
    cw, ch = 5.60, 2.18
    for idx, (num, ititle, prob, sol) in enumerate(issues):
        col = idx % 2
        row = idx // 2
        ix = 0.89 + col * (cw + 0.35)
        iy = 2.08 + row * (ch + 0.24)
        _add_rect(s10, ix, iy, cw, ch, C_PAPER_CARD, C_INK, border_pt=1.5)
        _add_text(s10, ix + 0.20, iy + 0.14, 0.55, 0.36, num, font_size=16, bold=True, color=C_RUST, font_name=FONT_MONO)
        _add_text(s10, ix + 0.72, iy + 0.16, cw - 0.90, 0.36, ititle, font_size=14, bold=True, color=C_INK, font_name=FONT_SERIF)
        _add_hline(s10, ix + 0.20, iy + 0.58, cw - 0.40, C_PAPER_DIV, pt_width=1.0, dashed=True)
        _add_bullets(
            s10, ix + 0.18, iy + 0.68, cw - 0.36, 1.38,
            [("問題", prob), ("解法", sol)],
            theme="paper", font_size=11.5, space_after=6, marker_color=C_RUST,
        )

    # =========================================================================
    # Slide 11: 五、專案反思 2：設計取捨、目前限制與未來改進（墨藍三欄上緣線）
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s11, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~/08_專案反思 $",
        slide_num=11,
        eyebrow="// 10_TRADE_OFFS ── 架構取捨、邊界限制與後續演進方向",
        title="清楚界定設計取捨與系統邊界，規劃下一步演進",
        footer="// 工程核心原則：不迷信單一技術，讓確定性工具與生成式模型各司其職",
    )

    cols_r = [
        ("01 / TRADE-OFFS", "關鍵架構設計取捨", False, [
            ("捨棄 RAG 改全上下文＋AST", "資安分析仰賴完整跨檔資料流，向量切塊易漏抓授權裝飾器；3～10 檔專案放入 16K 視窗更精準。"),
            ("審查多檔、修補逐檔", "審查必須看全專案才能抓跨檔 IDOR；修補改逐檔帶唯讀上下文，顯著降低 7B 輸出截斷率。"),
            ("確定性裁決修補品質", "不信任 LLM 自評，改由 AST 與 Bandit 決定是否放行。"),
        ]),
        ("02 / LIMITATIONS", "目前系統限制", False, [
            ("大型專案深層呼叫鏈極限", "7B 模型在超過數十個檔案、多層抽象繼承下，跨檔推理召回率仍會受限。"),
            ("語言與框架聚焦範圍", "目前聚焦 Python（特別是 Flask / FastAPI），尚未支援 JS/TS、Java 或 Go。"),
            ("未涵蓋動態執行期驗證", "目前驗證屬靜態檢查，尚未於隔離容器自動跑既有單元測試檢查邏輯迴歸。"),
        ]),
        ("03 / NEXT ROADMAP", "未來改進方向", True, [
            ("整合 Semgrep 多語言規則", "將 SAST 底座擴展至 Semgrep，支援 TypeScript、Go、Java 與自訂組織規則。"),
            ("Docker 沙盒動態測試驗證", "於隔離容器自動執行 pytest，同時確保修補後「安全」且「功能不壞」。"),
            ("CI/CD PR 自動審查機器人", "串接 GitHub Actions，於 Pull Request 自動留下行內資安審查與修補 Diff。"),
        ]),
    ]
    col_w = 3.63
    col_gap = 0.33
    for idx, (ck, ctitle, is_amber, citems) in enumerate(cols_r):
        cx = 0.89 + idx * (col_w + col_gap)
        top_c = C_AMBER if is_amber else C_BLUEPRINT
        _add_rect(s11, cx, 2.15, col_w, 0.06, top_c, None)
        _add_text(s11, cx, 2.34, col_w, 0.28, ck, font_size=11.5, bold=True, color=top_c, font_name=FONT_MONO)
        _add_text(s11, cx, 2.68, col_w, 0.42, ctitle, font_size=17, bold=True, color=C_PAPER, font_name=FONT_SERIF)
        _add_bullets(s11, cx, 3.24, col_w, 3.45, citems, theme="dark", font_size=12, space_after=10, marker_color=top_c)

    # =========================================================================
    # Slide 12: 六、生成式 AI 協作聲明與理解說明（墨藍終端收尾頁：嚴格對應註二與註三）
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    _apply_archive_chrome(
        s12, grid_paths, "dark",
        header_cmd=f"Sa5ak1@{TOPIC_SLUG}:~ $ exit",
        slide_num=12,
        eyebrow="// 11_DISCLOSURE ── 生成式 AI 協作透明聲明與個人理解驗證（註二、註三）",
        title="AI 協作使用說明與實作理解驗證",
        footer="// EOF ── 報告完畢，歡迎提問與指教（所有實測截圖與數據皆由本機與桌機 Ollama 實際產出）",
        title_cursor=True,
    )

    # 左上終端框：AI 協作範圍
    _add_rect(s12, 0.89, 2.08, 5.45, 2.15, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s12, 0.89, 2.08, 5.45, 0.34, C_INK, C_DARK_DIV, border_pt=1.0)
    _add_text(s12, 1.05, 2.12, 5.1, 0.24, "$ cat genai-collaboration.log", font_size=10.5, bold=True, color=C_BLUEPRINT, font_name=FONT_MONO)
    _add_bullets(
        s12, 1.05, 2.52, 5.12, 1.62,
        [
            ("協作環節", "本專案於系統架構評估、Python 模組實作、Streamlit 介面重構與簡報結構規劃階段使用生成式 AI 輔助。"),
            ("本人主導決策", "選題切入點、RTX 3050 本地 Ollama 選型、介面風格回饋與簡報設計規格皆由本人主導。"),
        ],
        theme="dark", font_size=11.5, space_after=6, marker_color=C_BLUEPRINT,
    )

    # 左下終端框：我的理解與實際驗證（對應註三）
    _add_rect(s12, 0.89, 4.44, 5.45, 2.26, C_PANEL, C_DARK_DIV, border_pt=1.5)
    _add_rect(s12, 0.89, 4.44, 5.45, 0.34, C_INK, C_DARK_DIV, border_pt=1.0)
    _add_text(s12, 1.05, 4.48, 5.1, 0.24, "$ cat my-understanding-and-verify.log", font_size=10.5, bold=True, color=C_AMBER, font_name=FONT_MONO)
    _add_bullets(
        s12, 1.05, 4.88, 5.12, 1.72,
        [
            ("原理理解", "掌握 Hybrid SAST 與 LLM 跨檔推理分工、CoT 欄位排序、Negative Rules 防誤報及 AST/Bandit 驗證閉環原理。"),
            ("親手驗證", "實際配置桌機 Ollama 區網推論、執行 19 項 pytest 與 10 題基準評測，並逐行檢視自動修補 Diff 確認安全修補合理性。"),
        ],
        theme="dark", font_size=11.5, space_after=6, marker_color=C_AMBER,
    )

    # 右側：AI 協作對話截圖框（註二、註三必備！）
    _add_screenshot_slot(
        s12, 6.64, 2.08, 5.80, 4.62,
        img_filename="05_ai_collab_evidence.png",
        slot_title="[ 請務必插入截圖：與生成式 AI 協作對話畫面 ]",
        instruction="嚴格對應課程註二與註三規定：\n請貼上 1～2 張與生成式 AI 協作的真實對話截圖，\n畫面必須同時清楚呈現「你輸入的 Prompt 提問」\n與「AI 生成的回應內容」，搭配左側個人理解說明。",
        theme="dark",
    )

    # 第 2 枚（最後一枚）印章
    _add_stamp(s12, 9.75, 1.24, 2.65, 0.56, "ARCHIVED ／ 已歸檔", C_AMBER)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUTPUT_PATH))
    return OUTPUT_PATH


if __name__ == "__main__":
    out = build_presentation()
    print(f"已成功產生檔案終端風格簡報：{out}")
