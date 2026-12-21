"""CodeGuard - Hybrid SAST + Agentic Code Security Reviewer (GitHub Primer Light / Semgrep 風格)."""

from __future__ import annotations

import html
import json
import os
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Literal

import streamlit as st
import streamlit.components.v1 as components
from dotenv import load_dotenv

from src.agent.pipeline import SecurityAuditPipeline
from src.llm_client import LLMClient, LLMConfig, PROVIDER_PRESETS, test_connection
from src.schemas import FindingSource, PipelineResult, SecurityFinding, Severity
from src.utils.diff_report import (
    build_patched_zip,
    compute_diff_stats,
    generate_markdown_report,
    generate_side_by_side_html_diff,
    generate_unified_diff,
)

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")

SAMPLE_PROJECTS: dict[str, dict[str, object]] = {
    "Flask 電商 API (3 檔)": {
        "path": PROJECT_ROOT / "samples" / "flask_ecommerce",
        "desc": "包含 SQLi (db.py)、跨檔 IDOR (app.py -> auth.py -> db.py)、Path Traversal、弱雜湊 MD5、硬編碼密鑰、Debug 模式，以及 2 個安全對照路由。",
    },
    "FastAPI 檔案服務 (3 檔)": {
        "path": PROJECT_ROOT / "samples" / "fastapi_fileservice",
        "desc": "包含跨檔 IDOR / 缺少授權刪除端點 (main.py -> deps.py -> storage.py)、Path Traversal、OS Command Injection (shell=True)，以及安全存取對照端點。",
    },
}

SCAN_MODE_LABELS: dict[str, Literal["hybrid", "pure_llm", "bandit_only"]] = {
    "Hybrid Agent (推薦)": "hybrid",
    "Pure LLM (對照)": "pure_llm",
    "Bandit Only (對照)": "bandit_only",
}

SEVERITY_COLORS: dict[Severity, tuple[str, str, str]] = {
    # (text_color, bg_color, border_color)
    Severity.CRITICAL: ("#CF222E", "#FFEBE9", "#FF818266"),
    Severity.HIGH: ("#BC4C00", "#FFF1E5", "#FB8F4466"),
    Severity.MEDIUM: ("#9A6700", "#FFF8C5", "#D4A72C66"),
    Severity.LOW: ("#0969DA", "#DDF4FF", "#54AEFF66"),
    Severity.INFO: ("#57606A", "#F6F8FA", "#D0D7DE"),
}

DEFAULT_PASTE_SNIPPET = '''import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/search")
def search_users():
    q = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, username FROM users WHERE username LIKE '%{q}%'")
    return jsonify(cur.fetchall())
'''


def load_sample_files(sample_dir: Path) -> dict[str, str]:
    """讀取內建範例資料夾中的所有 .py 檔案。"""
    files: dict[str, str] = {}
    if not sample_dir.exists():
        return files
    for py_path in sorted(sample_dir.rglob("*.py")):
        rel = py_path.relative_to(sample_dir).as_posix()
        files[rel] = py_path.read_text(encoding="utf-8")
    return files


def _inject_custom_css() -> None:
    st.markdown(
        """
        <style>
          @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Noto+Sans+TC:wght@400;500;600;700&display=swap');

          html, body, [class*="css"] {
            font-family: 'Inter', 'Noto Sans TC', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            color: #1F2328;
          }
          code, pre, .mono {
            font-family: 'JetBrains Mono', 'Consolas', 'SFMono-Regular', Menlo, monospace !important;
          }

          /* 隱藏預設多餘選單與頁尾，保留乾淨工作台頂部空間 */
          #MainMenu { visibility: hidden; }
          footer { visibility: hidden; }
          div[data-testid="stSkillsNudgeAnchor"] { display: none !important; }
          header[data-testid="stHeader"] {
            background: #F6F8FA;
            border-bottom: 1px solid #D0D7DE;
            height: 2.6rem;
          }

          .stApp {
            background-color: #F6F8FA;
          }
          .block-container {
            max-width: 1320px;
            padding-top: 3.2rem;
            padding-bottom: 2.5rem;
          }

          /* 表面卡片容器 */
          div[data-testid="stVerticalBlockBorderWrapper"] {
            background-color: #FFFFFF;
            border: 1px solid #D0D7DE !important;
            border-radius: 8px !important;
            box-shadow: 0 1px 2px rgba(31, 35, 40, 0.04);
          }

          /* Primary CTA 按鈕：高對比深炭黑 (#1F2328) */
          button[kind="primary"], button[data-testid="stBaseButton-primary"] {
            background-color: #1F2328 !important;
            color: #FFFFFF !important;
            border: 1px solid #1F2328 !important;
            border-radius: 6px !important;
            font-weight: 600 !important;
            letter-spacing: 0.01em;
            transition: background-color 0.15s ease, border-color 0.15s ease;
          }
          button[kind="primary"]:hover, button[data-testid="stBaseButton-primary"]:hover {
            background-color: #32383F !important;
            border-color: #32383F !important;
            color: #FFFFFF !important;
          }
          button[kind="primary"]:disabled, button[data-testid="stBaseButton-primary"]:disabled {
            background-color: #8C959F !important;
            border-color: #8C959F !important;
            color: #FFFFFF !important;
          }

          /* Secondary 按鈕：Primer 淺色邊框 */
          button[kind="secondary"], button[data-testid="stBaseButton-secondary"] {
            background-color: #FFFFFF !important;
            color: #1F2328 !important;
            border: 1px solid #D0D7DE !important;
            border-radius: 6px !important;
            font-weight: 500 !important;
          }
          button[kind="secondary"]:hover, button[data-testid="stBaseButton-secondary"]:hover {
            background-color: #F3F4F6 !important;
            border-color: #8C959F !important;
          }

          /* Popover 按鈕對齊 */
          div[data-testid="stPopover"] > button {
            background-color: #FFFFFF !important;
            color: #1F2328 !important;
            border: 1px solid #D0D7DE !important;
            border-radius: 6px !important;
            font-weight: 500 !important;
            font-size: 13px !important;
          }
          div[data-testid="stPopover"] > button:hover {
            background-color: #F3F4F6 !important;
            border-color: #8C959F !important;
          }

          /* Tabs 改為 GitHub 底線風格 */
          div[data-testid="stTabs"] button[role="tab"] {
            font-size: 14px;
            font-weight: 500;
            color: #656D76;
            padding: 10px 16px;
          }
          div[data-testid="stTabs"] button[role="tab"][aria-selected="true"] {
            color: #1F2328 !important;
            font-weight: 600 !important;
          }

          /* 導覽列與狀態膠囊 */
          .cg-wordmark {
            display: flex;
            align-items: center;
            gap: 10px;
            line-height: 1.2;
          }
          .cg-brand {
            font-size: 20px;
            font-weight: 700;
            color: #1F2328;
            letter-spacing: -0.02em;
          }
          .cg-version {
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            font-weight: 600;
            color: #656D76;
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 999px;
            padding: 2px 8px;
          }
          .cg-subtitle {
            font-size: 12.5px;
            color: #656D76;
            margin-top: 3px;
          }
          .cg-status-pill {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 6px;
            padding: 7px 12px;
            font-size: 12.5px;
            color: #1F2328;
            width: 100%;
            justify-content: flex-start;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
          }
          .cg-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            flex-shrink: 0;
          }

          /* 區塊標頭 */
          .cg-section-kicker {
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #656D76;
            margin-bottom: 6px;
          }
          .cg-file-strip {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 8px;
            margin-bottom: 6px;
          }
          .cg-file-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: #F6F8FA;
            border: 1px solid #D0D7DE;
            border-radius: 6px;
            padding: 4px 10px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            color: #1F2328;
          }
          .cg-file-meta {
            color: #656D76;
            font-size: 11px;
          }

          /* 精簡型水平 Summary Bar */
          .cg-summary-bar {
            display: grid;
            grid-template-columns: repeat(6, minmax(0, 1fr));
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            overflow: hidden;
            margin-bottom: 14px;
          }
          .cg-kpi {
            padding: 12px 14px;
            border-right: 1px solid #D0D7DE;
          }
          .cg-kpi:last-child { border-right: none; }
          .cg-kpi-label {
            font-size: 11.5px;
            font-weight: 500;
            color: #656D76;
            margin-bottom: 4px;
          }
          .cg-kpi-value {
            font-size: 20px;
            font-weight: 700;
            color: #1F2328;
            line-height: 1.2;
          }
          .cg-kpi-sub {
            margin-top: 5px;
            display: flex;
            flex-wrap: wrap;
            gap: 4px;
            font-size: 11px;
            color: #656D76;
          }

          /* 標籤與徽章 */
          .cg-badge {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 2px 8px;
            border-radius: 999px;
            font-size: 11.5px;
            font-weight: 600;
            border: 1px solid transparent;
            line-height: 1.4;
          }
          .cg-mono-tag {
            display: inline-block;
            font-family: 'JetBrains Mono', monospace;
            font-size: 11.5px;
            font-weight: 500;
            color: #1F2328;
            background: #F6F8FA;
            border: 1px solid #D0D7DE;
            border-radius: 6px;
            padding: 2px 8px;
          }

          /* 漏洞程式碼上下文高亮區塊 */
          .cg-code-box {
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            overflow: hidden;
            background: #FFFFFF;
            margin: 10px 0 14px 0;
          }
          .cg-code-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 7px 12px;
            background: #F6F8FA;
            border-bottom: 1px solid #D0D7DE;
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            color: #1F2328;
          }
          .cg-code-table {
            width: 100%;
            border-collapse: collapse;
            font-family: 'JetBrains Mono', 'Consolas', monospace;
            font-size: 12px;
            line-height: 1.55;
          }
          .cg-code-table td.ln {
            width: 46px;
            text-align: right;
            padding: 1px 10px 1px 6px;
            background: #F6F8FA;
            color: #656D76;
            border-right: 1px solid #D0D7DE;
            user-select: none;
            vertical-align: top;
          }
          .cg-code-table td.ln-hit {
            background: #FFD7D5;
            color: #82071E;
            font-weight: 600;
          }
          .cg-code-table td.src {
            padding: 1px 12px;
            white-space: pre-wrap;
            word-break: break-word;
            color: #1F2328;
            background: #FFFFFF;
          }
          .cg-code-table td.src-hit {
            background: #FFEBE9;
            box-shadow: inset 3px 0 0 #CF222E;
          }

          /* 推理與修復 Callout */
          .cg-callout {
            background: #F6F8FA;
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            padding: 12px 14px;
            margin-bottom: 12px;
          }
          .cg-callout-fix {
            background: #F6FBF7;
            border: 1px solid #ACEEBB;
            border-radius: 8px;
            padding: 12px 14px;
            margin-bottom: 6px;
          }
          .cg-callout-title {
            font-size: 12px;
            font-weight: 700;
            color: #1F2328;
            margin-bottom: 6px;
            letter-spacing: 0.01em;
          }
          .cg-trace-pill {
            display: block;
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            color: #0969DA;
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 6px;
            padding: 6px 10px;
            margin-bottom: 8px;
          }

          /* 驗證關卡列 */
          .cg-gate-strip {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 12px;
          }
          .cg-gate-pills {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
          }
          .cg-gate-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            border: 1px solid #D0D7DE;
          }

          /* 左側 Triage 列表按鈕左對齊樣式 */
          .triage-item-meta {
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 11px;
            margin-bottom: 2px;
          }

          /* Agent 垂直時間軸 */
          .cg-timeline-row {
            display: flex;
            gap: 12px;
            padding: 10px 14px;
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            margin-bottom: 8px;
            align-items: flex-start;
          }
          .cg-timeline-dot {
            width: 10px;
            height: 10px;
            border-radius: 50%;
            margin-top: 5px;
            flex-shrink: 0;
          }

          /* 空狀態卡片 */
          .cg-empty-state {
            background: #FFFFFF;
            border: 1px solid #D0D7DE;
            border-radius: 8px;
            padding: 36px 24px;
            text-align: center;
            color: #656D76;
          }
          .cg-empty-title {
            font-size: 15px;
            font-weight: 600;
            color: #1F2328;
            margin-bottom: 6px;
          }

          @media (max-width: 960px) {
            .cg-summary-bar {
              grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .cg-kpi {
              border-bottom: 1px solid #D0D7DE;
            }
          }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _init_session_state() -> None:
    default_cfg = LLMConfig.from_env()
    defaults: dict[str, object] = {
        "selected_provider": default_cfg.provider
        if default_cfg.provider in PROVIDER_PRESETS
        else "Ollama (本機 / 桌機區網)",
        "base_url": default_cfg.base_url,
        "api_key": default_cfg.api_key,
        "model_name": default_cfg.model,
        "num_ctx": int(os.getenv("OLLAMA_NUM_CTX", "16384")),
        "max_verify_retries": 2,
        "detected_models": [],
        "connection_status": None,
        "last_result": None,
        "selected_finding_id": None,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _on_provider_change() -> None:
    provider = st.session_state["selected_provider"]
    preset = PROVIDER_PRESETS[provider]
    st.session_state["base_url"] = preset["base_url"]
    st.session_state["api_key"] = preset["api_key"]
    st.session_state["model_name"] = preset["model"]
    st.session_state["detected_models"] = []
    st.session_state["connection_status"] = None


def _short_host(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.netloc:
        return parsed.netloc
    return base_url.strip()[:28]


def _render_top_header() -> LLMConfig:
    """頂部導覽列：左品牌識別，右即時連線狀態膠囊 + 模型設定 Popover。"""
    col_brand, col_status, col_settings = st.columns([0.50, 0.30, 0.20], vertical_alignment="center")

    with col_brand:
        st.markdown(
            """
            <div class="cg-wordmark">
              <span class="cg-brand">CodeGuard</span>
              <span class="cg-version">Hybrid AppSec</span>
            </div>
            <div class="cg-subtitle">Hybrid SAST + Agentic Code Security Reviewer</div>
            """,
            unsafe_allow_html=True,
        )

    conn_status = st.session_state.get("connection_status")
    current_model = str(st.session_state.get("model_name") or "未設定模型")
    current_url = str(st.session_state.get("base_url") or "")
    host_label = _short_host(current_url)

    with col_status:
        if conn_status is not None and conn_status.ok:
            dot_color = "#1A7F37"
            pill_text = f"已連線 · {current_model}"
        elif conn_status is not None and not conn_status.ok:
            dot_color = "#CF222E"
            pill_text = f"連線失敗 · {host_label}"
        else:
            dot_color = "#656D76"
            provider_short = "Ollama" if ":11434" in current_url or "Ollama" in str(st.session_state["selected_provider"]) else "API"
            pill_text = f"{provider_short} · {host_label} · {current_model}"

        st.markdown(
            f"""
            <div class="cg-status-pill" title="{html.escape(current_url)}">
              <span class="cg-dot" style="background:{dot_color};"></span>
              <span class="mono" style="font-size:12px;overflow:hidden;text-overflow:ellipsis;">{html.escape(pill_text)}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_settings:
        with st.popover("模型與連線設定", use_container_width=True):
            st.markdown("**LLM 端點與模型設定**")
            provider = st.selectbox(
                "服務提供者預設",
                options=list(PROVIDER_PRESETS.keys()),
                key="selected_provider",
                on_change=_on_provider_change,
            )
            preset = PROVIDER_PRESETS[provider]
            base_url = st.text_input(
                "Base URL",
                key="base_url",
                placeholder="http://桌機IP:11434/v1",
                help=preset["hint"],
            )
            if preset.get("is_ollama"):
                st.caption("連線區網桌機 Ollama 請改為 `http://<桌機IP>:11434/v1`")

            api_key = st.text_input(
                "API Key",
                key="api_key",
                type="password",
                help="本機或區網 Ollama 維持 `ollama` 即可。",
            )

            detected_models: list[str] = st.session_state.get("detected_models", [])
            if detected_models:
                curr = str(st.session_state.get("model_name", ""))
                opts = detected_models if curr in detected_models else [curr] + detected_models
                opts = [m for m in opts if m]
                selected_m = st.selectbox("已偵測模型", options=opts, index=0)
                st.session_state["model_name"] = selected_m
            else:
                st.text_input(
                    "模型名稱",
                    key="model_name",
                    placeholder="qwen2.5-coder:7b",
                )

            if st.button("測試連線並偵測模型", use_container_width=True):
                with st.spinner("測試連線中..."):
                    res = test_connection(
                        base_url=base_url,
                        api_key=api_key,
                        provider=provider,
                    )
                    st.session_state["connection_status"] = res
                    if res.ok and res.models:
                        st.session_state["detected_models"] = res.models
                        if st.session_state["model_name"] not in res.models:
                            coders = [m for m in res.models if "coder" in m.lower()]
                            st.session_state["model_name"] = coders[0] if coders else res.models[0]
                    st.rerun()

            latest_conn = st.session_state.get("connection_status")
            if latest_conn is not None:
                if latest_conn.ok:
                    st.success(latest_conn.message)
                else:
                    st.error(latest_conn.message)

            st.divider()
            st.markdown("**推論與驗證參數**")
            c_ctx, c_ret = st.columns(2)
            with c_ctx:
                st.number_input(
                    "Ollama num_ctx",
                    min_value=4096,
                    max_value=65536,
                    step=2048,
                    key="num_ctx",
                    help="避免多檔程式碼在預設 4096 tokens 時被靜默截斷。",
                )
            with c_ret:
                st.number_input(
                    "最大驗證重試次數",
                    min_value=0,
                    max_value=4,
                    step=1,
                    key="max_verify_retries",
                    help="自動修補未通過 AST/完整性/Bandit 複掃時的自我修正次數。",
                )

    return LLMConfig(
        provider=str(st.session_state["selected_provider"]),
        base_url=str(st.session_state["base_url"]).strip(),
        api_key=str(st.session_state["api_key"]).strip() or "ollama",
        model=str(st.session_state["model_name"]).strip(),
        num_ctx=int(st.session_state["num_ctx"]),
    )


def _render_workspace_input_and_actions() -> tuple[
    dict[str, str], Literal["hybrid", "pure_llm", "bandit_only"], bool, bool
]:
    """主畫面 2 步驟操作區：01 載入程式碼工作區 + 02 審查模式與執行動作列。"""
    loaded_files: dict[str, str] = {}

    with st.container(border=True):
        top_left, top_right = st.columns([0.45, 0.55], vertical_alignment="center")
        with top_left:
            st.markdown('<div class="cg-section-kicker">01 / 程式碼輸入工作區</div>', unsafe_allow_html=True)
        with top_right:
            selected_source = st.segmented_control(
                "程式碼來源",
                options=["範例專案", "上傳多個 .py 檔", "貼上程式碼"],
                default="範例專案",
                label_visibility="collapsed",
            )
            input_mode = selected_source or "範例專案"

        if input_mode == "範例專案":
            sample_names = list(SAMPLE_PROJECTS.keys())
            picked_sample = st.segmented_control(
                "選擇內建多檔範例",
                options=sample_names,
                default=sample_names[0],
                label_visibility="collapsed",
            )
            sample_key = picked_sample or sample_names[0]
            sample_meta = SAMPLE_PROJECTS[sample_key]
            loaded_files = load_sample_files(sample_meta["path"])  # type: ignore[arg-type]
            st.caption(str(sample_meta["desc"]))
        elif input_mode == "上傳多個 .py 檔":
            uploaded = st.file_uploader(
                "拖曳或選擇一個或多個 Python 檔案（支援多檔跨檔分析）",
                type=["py"],
                accept_multiple_files=True,
                label_visibility="collapsed",
            )
            if uploaded:
                for uf in uploaded:
                    loaded_files[uf.name] = uf.getvalue().decode("utf-8", errors="replace")
        else:
            c_name, c_hint = st.columns([0.35, 0.65], vertical_alignment="center")
            with c_name:
                snippet_name = st.text_input("檔案名稱", value="snippet.py", label_visibility="collapsed")
            with c_hint:
                st.caption("直接貼上單檔 Python 程式碼進行快速測試（如需跨檔 IDOR 分析請選擇範例專案或上傳多檔）")
            snippet_code = st.text_area(
                "Python 程式碼",
                value=DEFAULT_PASTE_SNIPPET,
                height=180,
                label_visibility="collapsed",
            )
            if snippet_code.strip():
                fname = snippet_name.strip() or "snippet.py"
                if not fname.endswith(".py"):
                    fname += ".py"
                loaded_files[fname] = snippet_code

        if loaded_files:
            pills_html = "".join(
                f"<span class='cg-file-pill'>{html.escape(name)}"
                f"<span class='cg-file-meta'>{len(code.splitlines())} 行</span></span>"
                for name, code in loaded_files.items()
            )
            st.markdown(f"<div class='cg-file-strip'>{pills_html}</div>", unsafe_allow_html=True)
            with st.expander(f"展開預覽原始碼（共 {len(loaded_files)} 檔）", expanded=False):
                code_tabs = st.tabs(
                    [f"{name} ({len(code.splitlines())} 行)" for name, code in loaded_files.items()]
                )
                for tab, (_, code) in zip(code_tabs, loaded_files.items()):
                    with tab:
                        st.code(code, language="python", line_numbers=True)
        else:
            st.info("尚未載入任何 `.py` 檔案，請選擇範例專案、上傳檔案或貼上程式碼。")

    # 動作列（獨立白底邊框條，模式選擇與主要按鈕一眼可見）
    with st.container(border=True):
        act_mode, act_toggle, act_btn = st.columns([0.52, 0.23, 0.25], vertical_alignment="center")
        with act_mode:
            st.markdown('<div class="cg-section-kicker">02 / 審查模式與執行</div>', unsafe_allow_html=True)
            mode_choice = st.segmented_control(
                "審查模式",
                options=list(SCAN_MODE_LABELS.keys()),
                default="Hybrid Agent (推薦)",
                label_visibility="collapsed",
            )
            scan_mode = SCAN_MODE_LABELS[mode_choice or "Hybrid Agent (推薦)"]
        with act_toggle:
            st.markdown("<div style='height:18px;'></div>", unsafe_allow_html=True)
            auto_patch = st.toggle(
                "自動修復並驗證",
                value=True,
                disabled=(scan_mode == "bandit_only"),
                help="對確認漏洞逐檔生成修補碼，並執行 AST 語法、函式完整性與 Bandit 複掃。",
            )
        with act_btn:
            st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
            run_clicked = st.button(
                "開始安全審查",
                type="primary",
                use_container_width=True,
                disabled=(len(loaded_files) == 0),
            )

    return loaded_files, scan_mode, bool(auto_patch), run_clicked


def _severity_pill_html(sev: Severity) -> str:
    fg, bg, bd = SEVERITY_COLORS.get(sev, ("#57606A", "#F6F8FA", "#D0D7DE"))
    return (
        f"<span class='cg-badge' style='color:{fg};background:{bg};border-color:{bd};'>"
        f"<span class='cg-dot' style='width:6px;height:6px;background:{fg};'></span>"
        f"{sev.value}</span>"
    )


def _source_short_label(src: FindingSource) -> str:
    if src == FindingSource.BANDIT_CONFIRMED:
        return "SAST + LLM"
    if src == FindingSource.BANDIT_DISMISSED_FP:
        return "誤報排除"
    return "LLM 跨檔"


def _source_pill_html(src: FindingSource) -> str:
    styles = {
        FindingSource.BANDIT_CONFIRMED: ("#0969DA", "#DDF4FF", "#54AEFF66", "SAST + LLM 確認"),
        FindingSource.LLM_SEMANTIC_ONLY: ("#6639BA", "#FBEFFF", "#D2A8FF80", "LLM 跨檔語意發現"),
        FindingSource.BANDIT_DISMISSED_FP: ("#57606A", "#F6F8FA", "#D0D7DE", "Bandit 誤報排除"),
    }
    fg, bg, bd, label = styles[src]
    return f"<span class='cg-badge' style='color:{fg};background:{bg};border-color:{bd};'>{label}</span>"


def _render_summary_bar(result: PipelineResult) -> None:
    """GitHub / Snyk 風格的 6 欄緊湊總覽指標條。"""
    confirmed = result.audit_report.confirmed_findings
    dismissed = result.audit_report.dismissed_findings
    semantic_only = result.audit_report.semantic_only_findings

    sev_counts = Counter(f.severity for f in confirmed)
    sev_pills: list[str] = []
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        cnt = sev_counts.get(sev, 0)
        if cnt > 0:
            fg, bg, bd = SEVERITY_COLORS[sev]
            sev_pills.append(
                f"<span style='color:{fg};background:{bg};border:1px solid {bd};"
                f"border-radius:999px;padding:0 6px;font-weight:600;'>{sev.value} {cnt}</span>"
            )
    sev_sub_html = "".join(sev_pills) if sev_pills else "<span>無確認漏洞</span>"

    total_patched = len(result.patch_results)
    passed_patched = sum(1 for pr in result.patch_results.values() if pr.passed)
    if total_patched > 0:
        patch_val = f"{passed_patched} / {total_patched}"
        patch_sub = f"驗證通過率 {passed_patched / total_patched * 100:.0f}%"
        patch_color = "#1A7F37" if passed_patched == total_patched else "#BC4C00"
    else:
        patch_val = "N/A"
        patch_sub = "未執行修補階段"
        patch_color = "#656D76"

    summary_html = f"""
    <div class="cg-summary-bar">
      <div class="cg-kpi">
        <div class="cg-kpi-label">掃描檔案</div>
        <div class="cg-kpi-value">{len(result.files)}</div>
        <div class="cg-kpi-sub">Bandit 原始警報 {len(result.bandit_findings)} 筆</div>
      </div>
      <div class="cg-kpi">
        <div class="cg-kpi-label">確認漏洞</div>
        <div class="cg-kpi-value" style="color:{'#CF222E' if confirmed else '#1A7F37'};">{len(confirmed)}</div>
        <div class="cg-kpi-sub">{sev_sub_html}</div>
      </div>
      <div class="cg-kpi">
        <div class="cg-kpi-label">排除誤報 (FP)</div>
        <div class="cg-kpi-value">{len(dismissed)}</div>
        <div class="cg-kpi-sub">由 Negative Rules 過濾</div>
      </div>
      <div class="cg-kpi">
        <div class="cg-kpi-label">LLM 跨檔新發現</div>
        <div class="cg-kpi-value" style="color:#6639BA;">{len(semantic_only)}</div>
        <div class="cg-kpi-sub">SAST 無法偵測之語意漏洞</div>
      </div>
      <div class="cg-kpi">
        <div class="cg-kpi-label">修補驗證通過</div>
        <div class="cg-kpi-value" style="color:{patch_color};">{patch_val}</div>
        <div class="cg-kpi-sub">{patch_sub}</div>
      </div>
      <div class="cg-kpi">
        <div class="cg-kpi-label">耗時 / Token</div>
        <div class="cg-kpi-value">{result.total_elapsed_sec:.1f}s</div>
        <div class="cg-kpi-sub">{result.token_usage.total_tokens:,} tokens</div>
      </div>
    </div>
    """
    st.markdown(summary_html, unsafe_allow_html=True)


def _render_highlighted_code_context(finding: SecurityFinding, source_files: dict[str, str]) -> str:
    """渲染漏洞周邊程式碼，於目標行號範圍套用 Primer Light 淺紅高亮 (#FFEBE9)。"""
    raw_code = source_files.get(finding.filename)
    if raw_code is None:
        snippet = finding.vulnerable_snippet or "# 無可用原始碼片段"
        escaped = html.escape(snippet)
        return (
            "<div class='cg-code-box'>"
            f"<div class='cg-code-header'><span>{html.escape(finding.filename)}</span>"
            f"<span>L{finding.line_start}-L{finding.line_end}</span></div>"
            f"<pre style='margin:0;padding:12px;font-size:12px;overflow-x:auto;'>{escaped}</pre>"
            "</div>"
        )

    all_lines = raw_code.splitlines()
    total = len(all_lines)
    start_ctx = max(1, finding.line_start - 3)
    end_ctx = min(total, finding.line_end + 3)

    rows: list[str] = []
    for lineno in range(start_ctx, end_ctx + 1):
        is_hit = finding.line_start <= lineno <= finding.line_end
        ln_cls = "ln ln-hit" if is_hit else "ln"
        src_cls = "src src-hit" if is_hit else "src"
        code_txt = html.escape(all_lines[lineno - 1])
        rows.append(f"<tr><td class='{ln_cls}'>{lineno}</td><td class='{src_cls}'>{code_txt}</td></tr>")

    return (
        "<div class='cg-code-box'>"
        f"<div class='cg-code-header'>"
        f"<span>{html.escape(finding.filename)}</span>"
        f"<span style='color:#CF222E;font-weight:600;'>Line {finding.line_start}"
        + (f"-{finding.line_end}" if finding.line_end != finding.line_start else "")
        + "</span></div>"
        f"<table class='cg-code-table'>{''.join(rows)}</table>"
        "</div>"
    )


def _render_tab_findings(result: PipelineResult) -> None:
    """Tab 1: Snyk / Semgrep / GitHub Code Scanning 風格 Master-Detail 漏洞審查台。"""
    f_col1, f_col2, f_col3, f_col4 = st.columns([0.30, 0.26, 0.26, 0.18], vertical_alignment="center")
    with f_col1:
        scope_choice = st.segmented_control(
            "檢視範圍",
            options=["全部確認漏洞", "含已排除誤報"],
            default="全部確認漏洞",
            label_visibility="collapsed",
        )
        include_fp = (scope_choice == "含已排除誤報")
    with f_col2:
        sev_filter = st.selectbox(
            "嚴重度篩選",
            options=["全部嚴重度", "Critical", "High", "Medium", "Low", "Info"],
            label_visibility="collapsed",
        )
    with f_col3:
        file_options = ["全部檔案"] + sorted(result.files.keys())
        file_filter = st.selectbox(
            "檔案篩選",
            options=file_options,
            label_visibility="collapsed",
        )

    base_list = result.audit_report.findings if include_fp else result.audit_report.confirmed_findings
    filtered: list[SecurityFinding] = []
    for item in base_list:
        if sev_filter != "全部嚴重度" and item.severity.value != sev_filter:
            continue
        if file_filter != "全部檔案" and item.filename != file_filter:
            continue
        filtered.append(item)

    with f_col4:
        st.markdown(
            f"<div style='text-align:right;font-size:12.5px;color:#656D76;'>"
            f"顯示 <strong>{len(filtered)}</strong> / {len(base_list)} 筆</div>",
            unsafe_allow_html=True,
        )

    if not filtered:
        st.markdown(
            """
            <div class="cg-empty-state">
              <div class="cg-empty-title">目前篩選條件下無安全發現</div>
              <div>此專案在現行掃描條件下未檢出符合篩選之漏洞，或可切換至「含已排除誤報」檢視 Bandit 分流紀錄。</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    # 確保選取 ID 有效
    valid_ids = [f.finding_id for f in filtered]
    if st.session_state.get("selected_finding_id") not in valid_ids:
        st.session_state["selected_finding_id"] = valid_ids[0]

    left_pane, right_pane = st.columns([0.38, 0.62], gap="medium")

    with left_pane:
        st.markdown('<div class="cg-section-kicker">Triage 清單（點選項目檢視詳情）</div>', unsafe_allow_html=True)
        for item in filtered:
            is_selected = item.finding_id == st.session_state["selected_finding_id"]
            sev_fg, _, _ = SEVERITY_COLORS.get(item.severity, ("#57606A", "#F6F8FA", "#D0D7DE"))
            src_short = _source_short_label(item.source)
            loc = f"{item.filename}:L{item.line_start}" + (
                f"-L{item.line_end}" if item.line_end != item.line_start else ""
            )
            btn_label = f"[{item.severity.value.upper()}] {item.finding_id} · {item.title}\n{loc} · {src_short}"

            # 選取項目上方顯示清晰的細色標示條
            border_color = sev_fg if is_selected else "#D0D7DE"
            bg_tint = "#F0F6FC" if is_selected else "#FFFFFF"
            st.markdown(
                f"<div style='height:4px;background:{border_color};border-radius:4px 4px 0 0;"
                f"margin-bottom:-6px;opacity:{'1' if is_selected else '0.35'};'></div>",
                unsafe_allow_html=True,
            )
            if st.button(
                btn_label,
                key=f"triage_btn_{item.finding_id}",
                use_container_width=True,
                type="secondary",
            ):
                st.session_state["selected_finding_id"] = item.finding_id
                st.rerun()
            _ = bg_tint

    selected_finding = next(
        f for f in filtered if f.finding_id == st.session_state["selected_finding_id"]
    )

    with right_pane:
        with st.container(border=True):
            # What & Where 標頭
            bandit_tag = (
                f"<span class='cg-mono-tag'>Bandit {html.escape(selected_finding.bandit_ref_id)}</span>"
                if selected_finding.bandit_ref_id
                else ""
            )
            loc_str = f"{selected_finding.filename}:L{selected_finding.line_start}-L{selected_finding.line_end}"
            st.markdown(
                f"""
                <div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-bottom:8px;">
                  {_severity_pill_html(selected_finding.severity)}
                  {_source_pill_html(selected_finding.source)}
                  <span class="cg-mono-tag">{html.escape(selected_finding.cwe_id.value)}</span>
                  <span class="cg-mono-tag">{html.escape(selected_finding.owasp_category.value)}</span>
                  {bandit_tag}
                </div>
                <div style="font-size:18px;font-weight:700;color:#1F2328;margin-bottom:4px;">
                  {html.escape(selected_finding.finding_id)} · {html.escape(selected_finding.title)}
                </div>
                <div class="mono" style="font-size:12px;color:#656D76;margin-bottom:6px;">
                  位置：{html.escape(loc_str)}
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Where: 漏洞程式碼上下文高亮
            st.markdown(
                _render_highlighted_code_context(selected_finding, result.files),
                unsafe_allow_html=True,
            )

            # Why: 跨檔追蹤與推理
            trace_block = (
                f"<div class='cg-trace-pill'>跨檔資料流：{html.escape(selected_finding.cross_file_trace)}</div>"
                if selected_finding.cross_file_trace
                else ""
            )
            st.markdown(
                f"""
                <div class="cg-callout">
                  <div class="cg-callout-title">跨檔追蹤與風險推理 (Why)</div>
                  {trace_block}
                  <div style="font-size:13.5px;line-height:1.65;color:#1F2328;">
                    {html.escape(selected_finding.reasoning)}
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # How to Fix: 安全修復建議
            st.markdown(
                f"""
                <div class="cg-callout-fix">
                  <div class="cg-callout-title">安全修復建議 (How to Fix)</div>
                  <div style="font-size:13.5px;line-height:1.65;color:#1F2328;">
                    {html.escape(selected_finding.remediation)}
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def _render_tab_diff(result: PipelineResult) -> None:
    """Tab 2: GitHub Pull Request 風格自動修復對照與驗證關卡條。"""
    if not result.patch_results:
        st.markdown(
            """
            <div class="cg-empty-state">
              <div class="cg-empty-title">本次執行未產生自動修復對照</div>
              <div>可能原因：專案無已確認漏洞、已關閉「自動修復並驗證」開關，或選擇了 Bandit Only 對照模式。</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    file_labels: dict[str, str] = {}
    # 優先將通過自動化驗證 ([PASS]) 的修補檔案排在最前面，方便開發者直接檢視可驗收 Diff
    ordered_patches = sorted(
        result.patch_results.items(),
        key=lambda kv: (not kv[1].passed, kv[0]),
    )
    for fname, pr in ordered_patches:
        add_n, del_n = compute_diff_stats(pr.original_code, pr.final_code)
        status_txt = "PASS" if pr.passed else "FAIL"
        file_labels[f"{fname}  (+{add_n} / -{del_n})  [{status_txt}]"] = fname

    h_col1, h_col2, h_col3 = st.columns([0.46, 0.34, 0.20], vertical_alignment="center")
    with h_col1:
        picked_label = st.selectbox(
            "選擇修復檔案",
            options=list(file_labels.keys()),
            label_visibility="collapsed",
        )
        selected_file = file_labels[picked_label]
    with h_col2:
        diff_mode_sel = st.segmented_control(
            "Diff 檢視模式",
            options=["並排對照 (Split Diff)", "合併對照 (Unified Diff)"],
            default="並排對照 (Split Diff)",
            label_visibility="collapsed",
        )
        diff_mode = diff_mode_sel or "並排對照 (Split Diff)"

    pr = result.patch_results[selected_file]
    with h_col3:
        st.download_button(
            label="下載此修復檔",
            data=pr.final_code.encode("utf-8"),
            file_name=Path(selected_file).name,
            mime="text/x-python",
            use_container_width=True,
        )

    # 驗證關卡條（Verification Gate Strip）
    attempts_cnt = len(pr.attempts)
    if pr.passed:
        attempt_text = (
            "第 1 次驗證通過"
            if attempts_cnt == 1
            else f"經 {attempts_cnt - 1} 次自我修正後通過"
        )
        attempt_color = "#1A7F37"
    else:
        attempt_text = f"未通過全部驗證（已嘗試 {attempts_cnt} 次，匯出 ZIP 將保留原碼）"
        attempt_color = "#CF222E"

    gate_pills_html = ""
    failed_details: list[str] = []
    if pr.attempts:
        last_att = pr.attempts[-1]
        for chk in last_att.checks:
            if chk.passed:
                dot_c, bg_c, bd_c, fg_c = "#1A7F37", "#E6FFEC", "#ACEEBB", "#116329"
            else:
                dot_c, bg_c, bd_c, fg_c = "#CF222E", "#FFEBE9", "#FF818266", "#82071E"
                failed_details.append(f"{chk.name}：{chk.details}")
            gate_pills_html += (
                f"<span class='cg-gate-pill' style='background:{bg_c};border-color:{bd_c};color:{fg_c};' "
                f"title='{html.escape(chk.details)}'>"
                f"<span class='cg-dot' style='background:{dot_c};'></span>"
                f"{html.escape(chk.name)}</span>"
            )

    st.markdown(
        f"""
        <div class="cg-gate-strip">
          <div class="cg-gate-pills">{gate_pills_html}</div>
          <div style="font-size:12.5px;font-weight:600;color:{attempt_color};">{html.escape(attempt_text)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if failed_details:
        st.error("驗證失敗明細：" + " ｜ ".join(failed_details))

    if pr.attempts and pr.attempts[-1].changes_summary:
        summary_str = " · ".join(pr.attempts[-1].changes_summary)
        st.caption(f"本次修補重點：{summary_str}")

    if diff_mode == "並排對照 (Split Diff)":
        html_diff = generate_side_by_side_html_diff(pr.original_code, pr.final_code, selected_file)
        components.html(html_diff, height=560, scrolling=True)
    else:
        unified = generate_unified_diff(pr.original_code, pr.final_code, selected_file)
        st.code(unified, language="diff")


def _render_tab_trace(result: PipelineResult) -> None:
    """Tab 3: 可觀測的 Agent 執行軌跡（垂直時間軸與重修明細）。"""
    st.markdown('<div class="cg-section-kicker">Pipeline Execution Timeline</div>', unsafe_allow_html=True)

    status_styles = {
        "success": ("#1A7F37", "#E6FFEC", "PASS"),
        "warning": ("#9A6700", "#FFF8C5", "RETRY"),
        "failed": ("#CF222E", "#FFEBE9", "FAIL"),
        "skipped": ("#656D76", "#F6F8FA", "SKIP"),
    }

    for idx, log in enumerate(result.step_logs, start=1):
        dot_c, bg_c, tag = status_styles[log.status]
        st.markdown(
            f"""
            <div class="cg-timeline-row">
              <span class="cg-timeline-dot" style="background:{dot_c};"></span>
              <div style="flex:1;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                  <div>
                    <span class="cg-mono-tag" style="background:{bg_c};color:{dot_c};border-color:transparent;margin-right:6px;">
                      {tag}
                    </span>
                    <strong style="font-size:13.5px;color:#1F2328;">{idx}. {html.escape(log.step)}</strong>
                  </div>
                  <span class="mono" style="font-size:12px;color:#656D76;">{log.elapsed_sec:.2f}s</span>
                </div>
                <div style="font-size:13px;color:#57606A;margin-top:4px;">{html.escape(log.message)}</div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if log.details:
            with st.expander(f"檢視步驟 {idx} 結構化紀錄", expanded=False):
                st.json(log.details)

    if result.patch_results:
        st.markdown(
            '<div class="cg-section-kicker" style="margin-top:16px;">Patch / Verify / Self-Refine 疊代紀錄</div>',
            unsafe_allow_html=True,
        )
        for fname, pr in result.patch_results.items():
            with st.container(border=True):
                st.markdown(
                    f"<div style='display:flex;justify-content:space-between;align-items:center;'>"
                    f"<span class='mono' style='font-weight:600;font-size:13px;'>{html.escape(fname)}</span>"
                    f"<span class='mono' style='font-size:12px;color:#656D76;'>處理漏洞：{html.escape(', '.join(pr.addressed_finding_ids))}</span>"
                    f"</div>",
                    unsafe_allow_html=True,
                )
                for att in pr.attempts:
                    state_txt = "通過驗證" if att.passed else "未通過驗證（進入重修或終止）"
                    with st.expander(
                        f"第 {att.attempt} 次嘗試 — {state_txt}（{att.elapsed_sec:.2f}s · {att.tokens_used} tokens）",
                        expanded=(not att.passed),
                    ):
                        for chk in att.checks:
                            mark = "PASS" if chk.passed else "FAIL"
                            st.markdown(f"- `[{mark}]` **{chk.name}**：{chk.details}")
                        if att.failure_feedback:
                            st.warning(f"回灌給下一次 Self-Refine 的錯誤回饋：\n{att.failure_feedback}")


def _render_tab_export(result: PipelineResult) -> None:
    """Tab 4: 3 欄式清爽匯出卡片（.zip / .md / .json）與報告全文預覽。"""
    md_report = generate_markdown_report(result)
    zip_bytes = build_patched_zip(result.patched_files)
    json_bytes = json.dumps(result.model_dump(mode="json"), ensure_ascii=False, indent=2).encode("utf-8")

    e1, e2, e3 = st.columns(3, gap="medium")
    with e1:
        with st.container(border=True):
            st.markdown("**修復後專案 (.zip)**")
            st.caption("打包完整專案檔案；驗證通過之檔案套用修補碼，其餘保留原碼確保可執行。")
            st.download_button(
                label="下載 patched_project.zip",
                data=zip_bytes,
                file_name="patched_project.zip",
                mime="application/zip",
                use_container_width=True,
            )
    with e2:
        with st.container(border=True):
            st.markdown("**資安審查報告 (.md)**")
            st.caption("完整繁體中文 Markdown 報告，含總覽指標、跨檔推理、修復建議與 Unified Diff。")
            st.download_button(
                label="下載 security_audit_report.md",
                data=md_report.encode("utf-8"),
                file_name="security_audit_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
    with e3:
        with st.container(border=True):
            st.markdown("**結構化數據 (.json)**")
            st.caption("完整 Pydantic 序列化 JSON（含 Bandit 警報、CoT 推理、驗證明細與 Token 統計）。")
            st.download_button(
                label="下載 security_audit_result.json",
                data=json_bytes,
                file_name="security_audit_result.json",
                mime="application/json",
                use_container_width=True,
            )

    with st.expander("展開預覽 Markdown 審查報告全文", expanded=False):
        st.markdown(md_report)


def _render_results_workbench(result: PipelineResult) -> None:
    """渲染審查結果工作台：總覽條 + 4 大乾淨分頁。"""
    if result.audit_report.project_summary:
        st.markdown(
            f"""
            <div style="background:#FFFFFF;border:1px solid #D0D7DE;border-left:3px solid #1F2328;
                        border-radius:8px;padding:10px 14px;margin-bottom:12px;font-size:13.5px;color:#1F2328;">
              <strong>審查摘要：</strong>{html.escape(result.audit_report.project_summary)}
            </div>
            """,
            unsafe_allow_html=True,
        )

    _render_summary_bar(result)

    if result.bandit_error:
        st.warning(f"Bandit 執行警告：{result.bandit_error}")

    tab_findings, tab_diff, tab_trace, tab_export = st.tabs(
        ["漏洞審查", "修復對照 (Diff)", "Agent 執行軌跡", "匯出報告"]
    )
    with tab_findings:
        _render_tab_findings(result)
    with tab_diff:
        _render_tab_diff(result)
    with tab_trace:
        _render_tab_trace(result)
    with tab_export:
        _render_tab_export(result)


def main() -> None:
    st.set_page_config(
        page_title="CodeGuard — Hybrid AppSec Reviewer",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    _init_session_state()
    _inject_custom_css()

    llm_cfg = _render_top_header()
    loaded_files, scan_mode, auto_patch, run_clicked = _render_workspace_input_and_actions()

    if run_clicked:
        if scan_mode != "bandit_only" and not llm_cfg.model:
            st.error("請先點擊右上角「模型與連線設定」填寫或偵測可用模型。")
        else:
            with st.status("正在執行多階段安全審查與自動修復工作流...", expanded=True) as status_box:
                def _on_progress(stage: str, msg: str) -> None:
                    status_box.write(f"`{stage.upper()}` {msg}")

                try:
                    client = None if scan_mode == "bandit_only" else LLMClient(llm_cfg)
                    pipeline = SecurityAuditPipeline(
                        llm_client=client,
                        scan_mode=scan_mode,
                        auto_patch=auto_patch,
                        max_verify_retries=int(st.session_state["max_verify_retries"]),
                        progress_callback=_on_progress,
                    )
                    result = pipeline.run(loaded_files)
                    st.session_state["last_result"] = result
                    st.session_state["selected_finding_id"] = None
                    status_box.update(
                        label=f"安全審查完成（模式：{scan_mode}，耗時 {result.total_elapsed_sec:.2f} 秒）",
                        state="complete",
                        expanded=False,
                    )
                except Exception as exc:  # noqa: BLE001
                    status_box.update(label="執行失敗，請檢查連線設定或模型回應。", state="error")
                    st.error(f"執行過程發生錯誤：{exc}")

    last_result: PipelineResult | None = st.session_state.get("last_result")
    if last_result is not None:
        _render_results_workbench(last_result)


if __name__ == "__main__":
    main()
