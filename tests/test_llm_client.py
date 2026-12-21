"""LLMClient 結構化 JSON 解析、Ollama num_ctx 參數與 Schema CoT 順序測試。"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

from src.llm_client import (
    LLMClient,
    LLMConfig,
    derive_ollama_root_url,
    extract_json_text,
    strip_think_blocks,
)
from src.schemas import AuditReport, SecurityFinding


def test_security_finding_cot_field_order() -> None:
    fields = list(SecurityFinding.model_fields.keys())
    assert fields.index("reasoning") < fields.index("is_vulnerable")
    assert fields.index("cross_file_trace") < fields.index("is_vulnerable")
    assert fields.index("reasoning") < fields.index("severity")
    assert fields.index("reasoning") < fields.index("remediation")


def test_strip_think_and_extract_json_variants() -> None:
    # 含 <think> 區塊與 markdown json 圍欄
    raw = """<think>
先推理一下跨檔 IDOR 路徑... {這裡有非法的 { 大括號也不該干擾}
</think>
這是我整理的結果：
```json
{
  "project_summary": "發現 1 筆 SQLi",
  "findings": []
}
```
"""
    stripped = strip_think_blocks(raw)
    assert "<think>" not in stripped
    extracted = extract_json_text(raw)
    obj = json.loads(extracted)
    assert obj["project_summary"] == "發現 1 筆 SQLi"

    # 無圍欄，文字夾雜 JSON，且字串內含大括號
    raw_prose = '分析如下：{"project_summary": "字串含 {brace} 正常", "findings": []} 以上完畢。'
    obj2 = json.loads(extract_json_text(raw_prose))
    assert obj2["project_summary"] == "字串含 {brace} 正常"


def test_derive_ollama_root_url() -> None:
    assert derive_ollama_root_url("http://192.168.1.50:11434/v1") == "http://192.168.1.50:11434"
    assert derive_ollama_root_url("http://localhost:11434/v1/") == "http://localhost:11434"


def test_llm_client_ollama_num_ctx_and_parse_retry() -> None:
    cfg = LLMConfig(
        provider="Ollama (本機 / 桌機區網)",
        base_url="http://192.168.1.100:11434/v1",
        api_key="ollama",
        model="qwen2.5-coder:7b",
        num_ctx=16384,
        temperature=0.1,
    )
    client = LLMClient(cfg)

    captured_kwargs: list[dict[str, Any]] = []
    responses = [
        # 第一次回傳壞掉的 JSON，測試自動帶錯誤重試
        "<think>oops</think> 這不是合法 JSON",
        # 第二次回傳合法的 AuditReport JSON
        json.dumps(
            {
                "project_summary": "專案安全審查完成。",
                "findings": [],
            },
            ensure_ascii=False,
        ),
    ]

    def fake_create(**kwargs: Any) -> Any:
        captured_kwargs.append(kwargs)
        content = responses.pop(0)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
            usage=SimpleNamespace(prompt_tokens=120, completion_tokens=45, total_tokens=165),
        )

    client._client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
    )

    resp = client.complete_structured(
        messages=[{"role": "user", "content": "audit"}],
        response_model=AuditReport,
        max_parse_retries=2,
    )

    assert resp.data.project_summary == "專案安全審查完成。"
    assert resp.retries_used == 1
    assert resp.total_tokens == 330
    assert len(captured_kwargs) == 2
    # 確認 Ollama 請求必定帶上 extra_body.options.num_ctx=16384
    assert captured_kwargs[0]["extra_body"]["options"]["num_ctx"] == 16384
