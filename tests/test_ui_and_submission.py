"""新版 Primer Light UI、Diff 樣式、LEARNING_NOTES 與期末簡報 PPTX 驗證測試。"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

from pptx import Presentation

from src.schemas import CWEId, FindingSource, OWASPCategory, SecurityFinding, Severity
from src.utils.diff_report import compute_diff_stats, generate_side_by_side_html_diff

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# 偵測常見裝飾用 Emoji（避免 UI 出現 AI 模板感）
EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\u2600-\u27BF"
    "]+",
    flags=re.UNICODE,
)


def test_streamlit_config_primer_light() -> None:
    cfg_path = PROJECT_ROOT / ".streamlit" / "config.toml"
    assert cfg_path.exists()
    data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    theme = data["theme"]
    assert theme["base"] == "light"
    assert theme["primaryColor"] == "#1F2328"
    assert theme["backgroundColor"] == "#F6F8FA"
    assert theme["secondaryBackgroundColor"] == "#FFFFFF"


def test_app_py_zero_emoji_and_code_context_helper() -> None:
    app_path = PROJECT_ROOT / "app.py"
    source = app_path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(app_path))

    found_emojis = EMOJI_RE.findall(source)
    assert found_emojis == [], f"app.py 不應包含裝飾性 Emoji，卻發現：{found_emojis}"

    import app as streamlit_app  # noqa: PLC0415

    sample_finding = SecurityFinding(
        finding_id="F1",
        filename="app.py",
        line_start=2,
        line_end=3,
        title="SQL Injection",
        source=FindingSource.BANDIT_CONFIRMED,
        reasoning="直接拼接字串",
        cross_file_trace="app.py:L2 -> db.py:L10",
        is_vulnerable=True,
        severity=Severity.HIGH,
        owasp_category=OWASPCategory.A03_INJECTION,
        cwe_id=CWEId.CWE_89,
        remediation="使用參數化查詢",
    )
    rendered = streamlit_app._render_highlighted_code_context(
        sample_finding,
        {"app.py": "line1\nvuln_line2\nvuln_line3\nline4\n"},
    )
    assert "src-hit" in rendered
    assert "vuln_line2" in rendered
    assert "Line 2-3" in rendered


def test_primer_light_html_diff_and_stats() -> None:
    orig = "a = 1\nb = 2\nc = 3\n"
    patched = "a = 1\nb = 20\nd = 4\nc = 3\n"
    added, removed = compute_diff_stats(orig, patched)
    assert added == 2
    assert removed == 1

    html_diff = generate_side_by_side_html_diff(orig, patched, "demo.py")
    assert "#FFFFFF" in html_diff
    assert "#FFEBE9" in html_diff
    assert "#E6FFEC" in html_diff
    assert "#F6F8FA" in html_diff
    assert "+2" in html_diff
    assert "-1" in html_diff


def test_learning_notes_completeness() -> None:
    notes_path = PROJECT_ROOT / "LEARNING_NOTES.md"
    assert notes_path.exists()
    content = notes_path.read_text(encoding="utf-8")
    for heading in (
        "一、系統設計總覽與架構演進",
        "二、傳統靜態分析與程式解析",
        "三、Prompt Engineering 四大實戰技法",
        "四、Structured Outputs 與 Pydantic v2",
        "五、Agentic Self-Verification Loop",
        "六、本地 LLM 與跨機部署實戰",
        "七、五大經典 Web 安全漏洞白話圖解",
        "八、評測指標速成",
        "九、推薦程式碼閱讀順序",
    ):
        assert heading in content


def test_submission_package_and_pptx_12_slides() -> None:
    pptx_path = PROJECT_ROOT / "submission" / "TAICA期末專案簡報.pptx"
    script_path = PROJECT_ROOT / "submission" / "DEMO_VIDEO_SCRIPT.md"
    checklist_path = PROJECT_ROOT / "submission" / "SUBMISSION_CHECKLIST.md"

    assert pptx_path.exists()
    assert script_path.exists()
    assert checklist_path.exists()

    prs = Presentation(str(pptx_path))
    assert len(prs.slides) == 12

    all_slide_texts: list[str] = []
    for idx, slide in enumerate(prs.slides, start=1):
        chunks: list[str] = []
        for shape in slide.shapes:
            if shape.has_text_frame:
                txt = shape.text_frame.text.strip()
                if txt:
                    chunks.append(txt)
            if shape.has_table:
                for row in shape.table.rows:
                    for cell in row.cells:
                        c_txt = cell.text.strip()
                        if c_txt:
                            chunks.append(c_txt)
        joined = "\n".join(chunks)
        assert len(joined) > 40, f"Slide {idx} 文字內容過少或為空"
        all_slide_texts.append(joined)

    # Slide 1: 首頁必須含 YouTube 與 GitHub 連結區
    assert "YouTube" in all_slide_texts[0]
    assert "GitHub" in all_slide_texts[0]

    # Slide 9: 必須含 Bandit Only 實測表格數據
    assert "100.0%" in all_slide_texts[8]
    assert "66.7%" in all_slide_texts[8]
    assert "80.0%" in all_slide_texts[8]

    # Slide 12: 必須含生成式 AI 協作聲明（註二/註三）且已嵌入截圖或保留截圖提示
    assert "生成式 AI" in all_slide_texts[11]
    assert "註二" in all_slide_texts[11]
    from pptx.enum.shapes import MSO_SHAPE_TYPE  # noqa: PLC0415

    slide12_pics = [s for s in prs.slides[11].shapes if s.shape_type == MSO_SHAPE_TYPE.PICTURE]
    assert len(slide12_pics) >= 2 or "Prompt" in all_slide_texts[11]

    # 驗證最終 PDF 與 Demo MP4 交付物存在
    assert (PROJECT_ROOT / "submission" / "TAICA期末專案簡報.pdf").exists()
    assert (PROJECT_ROOT / "submission" / "TAICA_Demo.mp4").exists()
