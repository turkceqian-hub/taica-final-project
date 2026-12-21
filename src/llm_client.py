"""統一的 OpenAI-Compatible LLM 用戶端（支援本機/區網 Ollama 與主流雲端模型）。"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Generic, Optional, Type, TypeVar

from openai import OpenAI
from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)

PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "Ollama (本機 / 桌機區網)": {
        "base_url": "http://localhost:11434/v1",
        "model": "qwen2.5-coder:7b",
        "api_key": "ollama",
        "is_ollama": True,
        "hint": "若連桌機請改成 http://桌機IP:11434/v1（桌機需設定 OLLAMA_HOST=0.0.0.0）",
    },
    "OpenRouter (Qwen3-Coder / DeepSeek)": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "qwen/qwen3-coder:free",
        "api_key": "",
        "is_ollama": False,
        "hint": "請填入 OpenRouter API Key（sk-or-...）",
    },
    "阿里雲國際版 DashScope (Qwen)": {
        "base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-coder-plus",
        "api_key": "",
        "is_ollama": False,
        "hint": "請填入阿里雲國際版 DashScope API Key",
    },
    "DeepSeek 官方": {
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "api_key": "",
        "is_ollama": False,
        "hint": "請填入 DeepSeek API Key（支援 deepseek-chat / deepseek-reasoner）",
    },
    "Google Gemini (OpenAI相容)": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "model": "gemini-2.5-flash",
        "api_key": "",
        "is_ollama": False,
        "hint": "請填入 Google AI Studio Gemini API Key",
    },
    "自訂 OpenAI-Compatible": {
        "base_url": "http://localhost:8000/v1",
        "model": "custom-model",
        "api_key": "none",
        "is_ollama": False,
        "hint": "適用 vLLM、LM Studio、LiteLLM 等任何相容 OpenAI Chat Completions 之端點",
    },
}


@dataclass
class LLMConfig:
    """LLM 連線與推論參數設定。"""

    provider: str = "Ollama (本機 / 桌機區網)"
    base_url: str = "http://localhost:11434/v1"
    api_key: str = "ollama"
    model: str = "qwen2.5-coder:7b"
    num_ctx: int = 16384
    temperature: float = 0.1
    timeout: float = 180.0

    @classmethod
    def from_env(cls) -> "LLMConfig":
        provider = os.getenv("LLM_PROVIDER", "Ollama (本機 / 桌機區網)")
        preset = PROVIDER_PRESETS.get(provider, PROVIDER_PRESETS["Ollama (本機 / 桌機區網)"])
        return cls(
            provider=provider,
            base_url=os.getenv("LLM_BASE_URL", preset["base_url"]),
            api_key=os.getenv("LLM_API_KEY", preset["api_key"]),
            model=os.getenv("LLM_MODEL", preset["model"]),
            num_ctx=int(os.getenv("OLLAMA_NUM_CTX", "16384")),
        )

    @property
    def is_ollama(self) -> bool:
        preset = PROVIDER_PRESETS.get(self.provider)
        if preset is not None and preset.get("is_ollama"):
            return True
        parsed = urllib.parse.urlparse(self.base_url)
        return parsed.port == 11434 or "ollama" in self.provider.lower()


@dataclass
class ConnectionTestResult:
    """API 連線測試與可用模型探索結果。"""

    ok: bool
    message: str
    models: list[str] = field(default_factory=list)


@dataclass
class StructuredLLMResponse(Generic[T]):
    """結構化 LLM 回應封裝，含解析結果、耗時與 Token 用量。"""

    data: T
    raw_text: str
    elapsed_sec: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    retries_used: int = 0


def strip_think_blocks(text: str) -> str:
    """移除推理模型（如 Qwen3、DeepSeek-R1）產生的 <think>...</think> 思考區塊。"""
    if not text:
        return ""
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL)
    # 若模型輸出未閉合的 <think> 標籤，移除至後續第一個 JSON 左大括號或結尾
    if re.search(r"<think>", cleaned, flags=re.IGNORECASE):
        cleaned = re.sub(r"<think>.*", "", cleaned, flags=re.IGNORECASE | re.DOTALL)
    return cleaned.strip()


def _extract_balanced_json(text: str) -> Optional[str]:
    """從文字中擷取最外層配對平衡的 JSON 物件 {...} 或陣列 [...]，正確略過字串內字元。"""
    start_idx = -1
    open_char = ""
    close_char = ""

    for idx, ch in enumerate(text):
        if ch in "{[":
            start_idx = idx
            open_char = ch
            close_char = "}" if ch == "{" else "]"
            break

    if start_idx == -1:
        return None

    depth = 0
    in_string = False
    escape_next = False

    for idx in range(start_idx, len(text)):
        ch = text[idx]
        if escape_next:
            escape_next = False
            continue
        if in_string:
            if ch == "\\":
                escape_next = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == open_char:
            depth += 1
        elif ch == close_char:
            depth -= 1
            if depth == 0:
                return text[start_idx : idx + 1]

    return None


def extract_json_text(raw_text: str) -> str:
    """
    強健的 JSON 文字萃取器：
    1. 移除 <think>...</think> 思考區塊。
    2. 優先嘗試解析 Markdown 程式碼圍欄（```json ... ``` 或 ``` ... ```）。
    3. 退回搜尋最外層平衡的 {...} 或 [...] 結構。
    """
    cleaned = strip_think_blocks(raw_text)
    if not cleaned:
        raise ValueError("模型回應為空，無法解析 JSON。")

    # 直接嘗試整段文字
    try:
        json.loads(cleaned)
        return cleaned
    except json.JSONDecodeError:
        pass

    # 搜尋 Markdown 程式碼圍欄
    fence_pattern = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)
    for match in fence_pattern.finditer(cleaned):
        candidate = match.group(1).strip()
        if not candidate:
            continue
        try:
            json.loads(candidate)
            return candidate
        except json.JSONDecodeError:
            balanced = _extract_balanced_json(candidate)
            if balanced:
                try:
                    json.loads(balanced)
                    return balanced
                except json.JSONDecodeError:
                    pass

    # 直接搜尋最外層平衡括號
    balanced = _extract_balanced_json(cleaned)
    if balanced:
        return balanced

    raise ValueError("無法在模型回應中找到有效的 JSON 結構。")


def derive_ollama_root_url(base_url: str) -> str:
    """由 OpenAI 相容的 base_url（如 http://192.168.1.10:11434/v1）推導 Ollama 根網址。"""
    parsed = urllib.parse.urlparse(base_url.strip())
    scheme = parsed.scheme or "http"
    netloc = parsed.netloc
    if not netloc:
        # 處理未加 scheme 的輸入
        parsed = urllib.parse.urlparse(f"http://{base_url.strip()}")
        scheme = parsed.scheme
        netloc = parsed.netloc
    return f"{scheme}://{netloc}"


def test_connection(
    base_url: str,
    api_key: str,
    provider: str = "",
    timeout: float = 6.0,
) -> ConnectionTestResult:
    """
    測試 LLM 端點連線並回傳可用模型清單，提供清楚的繁體中文排錯提示。
    """
    base_url = (base_url or "").strip()
    if not base_url:
        return ConnectionTestResult(ok=False, message="請先填寫 Base URL。")

    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    is_local = host in {"localhost", "127.0.0.1", "::1"}
    is_ollama = (
        "ollama" in provider.lower()
        or parsed.port == 11434
        or base_url.rstrip("/").endswith(":11434/v1")
    )

    if is_ollama:
        root_url = derive_ollama_root_url(base_url)
        tags_url = f"{root_url}/api/tags"
        req = urllib.request.Request(tags_url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [
                m["name"] for m in payload.get("models", []) if isinstance(m, dict) and m.get("name")
            ]
            if models:
                return ConnectionTestResult(
                    ok=True,
                    message=f"連線成功！於 {root_url} 偵測到 {len(models)} 個可用 Ollama 模型。",
                    models=models,
                )
            return ConnectionTestResult(
                ok=True,
                message=(
                    f"已連線至 Ollama ({root_url})，但尚未偵測到已下載的模型。"
                    "請在終端機執行 `ollama pull qwen2.5-coder:7b`。"
                ),
                models=[],
            )
        except urllib.error.URLError as exc:
            reason = str(exc.reason)
            if is_local:
                return ConnectionTestResult(
                    ok=False,
                    message=(
                        f"無法連線至本機 Ollama ({tags_url})：{reason}。\n"
                        "提示：請確認 Ollama Desktop 已啟動，或在終端機執行 `ollama serve`。"
                    ),
                )
            return ConnectionTestResult(
                ok=False,
                message=(
                    f"無法連線至區網桌機 Ollama ({tags_url})：{reason}。\n"
                    "區網排錯提示：\n"
                    "1. 桌機需設定系統環境變數 `OLLAMA_HOST=0.0.0.0` 並重啟 Ollama。\n"
                    "2. 檢查桌機 Windows 防火牆是否已允許 TCP Port 11434（且網路設定檔為「私人網路」）。\n"
                    "3. 確認筆電與桌機位於同一區網並核對桌機 IPv4 位址。"
                ),
            )
        except TimeoutError:
            return ConnectionTestResult(
                ok=False,
                message=(
                    f"連線逾時 ({tags_url})。\n"
                    "提示：通常是桌機 Windows 防火牆阻擋了 Port 11434，或網路設定檔為「公用網路」，"
                    "請改為「私人網路」並新增 11434 TCP 輸入規則。"
                ),
            )
        except Exception as exc:  # noqa: BLE001
            return ConnectionTestResult(ok=False, message=f"測試 Ollama 連線時發生錯誤：{exc}")

    # 非 Ollama：使用 OpenAI SDK 查詢 /models
    try:
        client = OpenAI(
            base_url=base_url,
            api_key=api_key or "not-provided",
            timeout=timeout,
        )
        models_page = client.models.list()
        model_ids = sorted([m.id for m in getattr(models_page, "data", []) if getattr(m, "id", None)])
        return ConnectionTestResult(
            ok=True,
            message=f"連線成功！共取得 {len(model_ids)} 個可用模型。",
            models=model_ids,
        )
    except Exception as exc:  # noqa: BLE001
        err_text = str(exc)
        if "401" in err_text or "403" in err_text or "Unauthorized" in err_text:
            return ConnectionTestResult(
                ok=False,
                message=f"API Key 驗證失敗（401/403），請檢查 API Key 是否正確或具使用權限。\n詳細資訊：{err_text}",
            )
        if "timeout" in err_text.lower() or "timed out" in err_text.lower():
            return ConnectionTestResult(
                ok=False,
                message=f"連線逾時，請確認網路連線與 Base URL ({base_url}) 是否正確。",
            )
        return ConnectionTestResult(
            ok=False,
            message=f"連線失敗：{err_text}",
        )


class LLMClient:
    """封裝 OpenAI-Compatible 介面，提供 Ollama num_ctx 控制與強健結構化 JSON 解析。"""

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self._client = OpenAI(
            base_url=config.base_url,
            api_key=config.api_key or "ollama",
            timeout=config.timeout,
        )

    @property
    def is_ollama(self) -> bool:
        return self.config.is_ollama

    def _raw_chat_completion(
        self,
        messages: list[dict[str, str]],
        temperature: float,
    ) -> tuple[str, int, int, int]:
        """呼叫底層 Chat Completions API，回傳 (文字內容, prompt_tokens, completion_tokens, total_tokens)。"""
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": temperature,
        }
        if self.is_ollama:
            kwargs["extra_body"] = {
                "options": {
                    "num_ctx": int(self.config.num_ctx),
                    "temperature": float(temperature),
                }
            }

        completion = self._client.chat.completions.create(**kwargs)
        content = ""
        if completion.choices and completion.choices[0].message:
            content = completion.choices[0].message.content or ""

        usage = getattr(completion, "usage", None)
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        total_tokens = int(getattr(usage, "total_tokens", 0) or (prompt_tokens + completion_tokens))
        return content, prompt_tokens, completion_tokens, total_tokens

    def complete_structured(
        self,
        messages: list[dict[str, str]],
        response_model: Type[T],
        max_parse_retries: int = 2,
        temperature: Optional[float] = None,
    ) -> StructuredLLMResponse[T]:
        """
        呼叫 LLM 並強制驗證輸出符合 Pydantic `response_model`。
        若 JSON 解析失敗或 Pydantic 欄位驗證失敗，會自動回傳精準錯誤訊息要求模型重試。
        """
        temp = self.config.temperature if temperature is None else temperature
        conversation = list(messages)
        start_time = time.perf_counter()

        total_prompt = 0
        total_completion = 0
        total_tokens = 0
        last_raw = ""
        last_error: Optional[Exception] = None

        for attempt in range(max_parse_retries + 1):
            raw_text, p_tok, c_tok, t_tok = self._raw_chat_completion(
                conversation,
                temperature=temp,
            )
            last_raw = raw_text
            total_prompt += p_tok
            total_completion += c_tok
            total_tokens += t_tok

            try:
                json_text = extract_json_text(raw_text)
                parsed_obj = json.loads(json_text)
                validated = response_model.model_validate(parsed_obj)
                elapsed = time.perf_counter() - start_time
                return StructuredLLMResponse(
                    data=validated,
                    raw_text=raw_text,
                    elapsed_sec=elapsed,
                    prompt_tokens=total_prompt,
                    completion_tokens=total_completion,
                    total_tokens=total_tokens,
                    retries_used=attempt,
                )
            except (ValueError, json.JSONDecodeError, ValidationError) as exc:
                last_error = exc
                if attempt >= max_parse_retries:
                    break
                schema_hint = json.dumps(
                    response_model.model_json_schema(),
                    ensure_ascii=False,
                )
                conversation.append({"role": "assistant", "content": raw_text})
                conversation.append(
                    {
                        "role": "user",
                        "content": (
                            "你上一次的輸出無法通過 JSON 結構驗證，錯誤訊息如下：\n"
                            f"{exc}\n\n"
                            "請嚴格依照以下 JSON Schema 重新輸出「單一合法 JSON 物件」，"
                            "不要加入多餘解說文字：\n"
                            f"{schema_hint}"
                        ),
                    }
                )

        raise RuntimeError(
            f"模型輸出連續 {max_parse_retries + 1} 次無法解析為 {response_model.__name__}。"
            f"最後錯誤：{last_error}\n原始輸出片段：{last_raw[:500]}"
        )
