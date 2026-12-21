"""以純 Python (numpy + wave) 合成無版權風險之溫和 Lo-Fi / Tech-Ambient 配樂 (submission/assets/bgm.wav)。"""

from __future__ import annotations

import math
import wave
from pathlib import Path

import numpy as np

OUTPUT_WAV = Path(__file__).resolve().parent / "assets" / "bgm.wav"
SAMPLE_RATE = 44100
BPM = 84.0
DURATION_SEC = 170.0  # 2 分 50 秒（涵蓋 3 分鐘內 Demo 影片）


def _midi_to_hz(midi: int) -> float:
    return 440.0 * (2.0 ** ((midi - 69) / 12.0))


def _rhodes_voice(freq: float, length: int, sr: int) -> np.ndarray:
    """柔和的電鋼琴 / Rhodes 音色（基頻 + 溫暖二次諧波 + 微量輕柔泛音）。"""
    t = np.arange(length, dtype=np.float64) / sr
    # 柔和起音與自然衰減包絡
    attack = np.minimum(1.0, t / 0.035)
    decay = np.exp(-t * 0.72)
    env = attack * decay

    # 些微慢速顫音增加溫度
    tremolo = 1.0 + 0.035 * np.sin(2.0 * math.pi * 3.8 * t)
    tone = (
        0.72 * np.sin(2.0 * math.pi * freq * t)
        + 0.20 * np.sin(2.0 * math.pi * (2.0 * freq) * t) * np.exp(-t * 1.4)
        + 0.08 * np.sin(2.0 * math.pi * (3.0 * freq) * t) * np.exp(-t * 2.8)
    )
    return tone * env * tremolo


def _pad_voice(freq: float, length: int, sr: int) -> np.ndarray:
    """微失諧溫暖合成鋪底（Ambient Pad）。"""
    t = np.arange(length, dtype=np.float64) / sr
    attack = np.minimum(1.0, t / 0.65)
    release = np.minimum(1.0, (t[-1] - t) / 0.65) if length > 1 else 1.0
    env = attack * release
    w1 = np.sin(2.0 * math.pi * freq * t)
    w2 = np.sin(2.0 * math.pi * (freq * 1.003) * t + 0.4)
    w3 = np.sin(2.0 * math.pi * (freq * 0.997) * t + 1.1)
    return (0.45 * w1 + 0.28 * w2 + 0.27 * w3) * env


def _soft_kick(length: int, sr: int) -> np.ndarray:
    t = np.arange(length, dtype=np.float64) / sr
    freq = 92.0 * np.exp(-t * 24.0) + 42.0
    phase = 2.0 * math.pi * np.cumsum(freq) / sr
    env = np.exp(-t * 14.0) * np.minimum(1.0, t / 0.004)
    return np.sin(phase) * env


def _soft_hat(length: int, sr: int, rng: np.random.Generator) -> np.ndarray:
    t = np.arange(length, dtype=np.float64) / sr
    noise = rng.standard_normal(length)
    # 簡易一階高通濾波讓節奏輕脆不刺耳
    hp = np.diff(noise, prepend=0.0)
    env = np.exp(-t * 55.0)
    return hp * env


def generate_bgm(output_path: Path = OUTPUT_WAV, duration_sec: float = DURATION_SEC) -> Path:
    rng = np.random.default_rng(2026)
    total_samples = int(duration_sec * SAMPLE_RATE)
    left = np.zeros(total_samples, dtype=np.float64)
    right = np.zeros(total_samples, dtype=np.float64)

    beat_sec = 60.0 / BPM
    bar_sec = 4.0 * beat_sec

    # 溫暖沉靜的科技感 Lo-Fi 和弦進行：Fmaj7 -> Em7 -> Dm7 -> Cmaj7
    chords = [
        (53, [65, 69, 72, 76]),  # Fmaj7 (bass F3)
        (52, [64, 67, 71, 74]),  # Em7   (bass E3)
        (50, [62, 65, 69, 72]),  # Dm7   (bass D3)
        (48, [60, 64, 67, 71]),  # Cmaj7 (bass C3)
    ]
    # 柔和五聲音階點綴旋律（不搶人聲與畫面）
    arp_patterns = [
        [(0.0, 76), (1.5, 79), (2.5, 76), (3.5, 72)],
        [(0.0, 74), (1.5, 76), (2.5, 74), (3.5, 71)],
        [(0.0, 72), (1.5, 76), (2.5, 72), (3.5, 69)],
        [(0.0, 71), (1.5, 72), (2.5, 76), (3.5, 79)],
    ]

    num_bars = int(math.ceil(duration_sec / bar_sec))
    kick_len = int(0.24 * SAMPLE_RATE)
    hat_len = int(0.06 * SAMPLE_RATE)
    kick_wave = _soft_kick(kick_len, SAMPLE_RATE)

    for bar_idx in range(num_bars):
        bar_start = int(bar_idx * bar_sec * SAMPLE_RATE)
        if bar_start >= total_samples:
            break
        bar_len = min(int(bar_sec * SAMPLE_RATE), total_samples - bar_start)
        bass_midi, notes = chords[bar_idx % len(chords)]

        # 1. 溫暖鋪底 Pad + Bass
        bass_sig = _pad_voice(_midi_to_hz(bass_midi - 12), bar_len, SAMPLE_RATE) * 0.22
        left[bar_start : bar_start + bar_len] += bass_sig
        right[bar_start : bar_start + bar_len] += bass_sig

        for n_idx, midi in enumerate(notes):
            pan = 0.35 + 0.10 * n_idx  # 輕微立體聲寬度
            pad = _pad_voice(_midi_to_hz(midi), bar_len, SAMPLE_RATE) * 0.085
            left[bar_start : bar_start + bar_len] += pad * (1.0 - pan * 0.35)
            right[bar_start : bar_start + bar_len] += pad * (0.65 + pan * 0.35)

            # 2. 電鋼琴每小節第一拍與第二拍半輕彈
            for hit_beat, vel in ((0.0, 0.14), (2.5, 0.085)):
                h_start = bar_start + int((hit_beat + n_idx * 0.028) * beat_sec * SAMPLE_RATE)
                if h_start >= total_samples:
                    continue
                h_len = min(int(2.2 * beat_sec * SAMPLE_RATE), total_samples - h_start)
                rh = _rhodes_voice(_midi_to_hz(midi), h_len, SAMPLE_RATE) * vel
                left[h_start : h_start + h_len] += rh * (0.95 - 0.15 * n_idx)
                right[h_start : h_start + h_len] += rh * (0.55 + 0.15 * n_idx)

        # 3. 每 2 小節加入輕柔點綴琶音（開場第 1 輪保持純鋪底更高級）
        if bar_idx >= 2:
            for beat_off, m_note in arp_patterns[bar_idx % len(arp_patterns)]:
                a_start = bar_start + int(beat_off * beat_sec * SAMPLE_RATE)
                if a_start >= total_samples:
                    continue
                a_len = min(int(1.4 * beat_sec * SAMPLE_RATE), total_samples - a_start)
                pl = _rhodes_voice(_midi_to_hz(m_note), a_len, SAMPLE_RATE) * 0.065
                left[a_start : a_start + a_len] += pl * 0.45
                right[a_start : a_start + a_len] += pl * 0.85

        # 4. 輕量 Lo-Fi 脈動（從第 2 小節進來，克制不搶戲）
        if bar_idx >= 1:
            for k_beat, k_gain in ((0.0, 0.15), (2.5, 0.10)):
                ks = bar_start + int(k_beat * beat_sec * SAMPLE_RATE)
                if ks < total_samples:
                    kl = min(kick_len, total_samples - ks)
                    left[ks : ks + kl] += kick_wave[:kl] * k_gain
                    right[ks : ks + kl] += kick_wave[:kl] * k_gain

            for sub_idx in range(8):
                hs = bar_start + int(sub_idx * 0.5 * beat_sec * SAMPLE_RATE)
                if hs < total_samples:
                    hl = min(hat_len, total_samples - hs)
                    hat = _soft_hat(hl, SAMPLE_RATE, rng) * (0.018 if sub_idx % 2 == 0 else 0.010)
                    left[hs : hs + hl] += hat * 0.7
                    right[hs : hs + hl] += hat * 0.9

    # 簡易三點平滑低通濾波，讓整體聽感溫暖柔和
    kernel = np.array([0.22, 0.56, 0.22], dtype=np.float64)
    left = np.convolve(left, kernel, mode="same")
    right = np.convolve(right, kernel, mode="same")

    # 頭尾順滑淡入 2.5 秒 / 淡出 4.0 秒
    fade_in = min(int(2.5 * SAMPLE_RATE), total_samples // 4)
    fade_out = min(int(4.0 * SAMPLE_RATE), total_samples // 4)
    left[:fade_in] *= np.linspace(0.0, 1.0, fade_in)
    right[:fade_in] *= np.linspace(0.0, 1.0, fade_in)
    left[-fade_out:] *= np.linspace(1.0, 0.0, fade_out)
    right[-fade_out:] *= np.linspace(1.0, 0.0, fade_out)

    # 正規化至 -6 dBFS 左右，適合當作 Demo 影片配樂
    peak = max(float(np.max(np.abs(left))), float(np.max(np.abs(right))), 1e-9)
    scale = 0.55 / peak
    stereo = np.stack([left * scale, right * scale], axis=1)
    pcm16 = np.clip(stereo * 32767.0, -32768, 32767).astype(np.int16)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(output_path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SAMPLE_RATE)
        wf.writeframes(pcm16.tobytes())

    return output_path


if __name__ == "__main__":
    out = generate_bgm()
    size_mb = out.stat().st_size / (1024 * 1024)
    print(f"已成功合成配樂：{out} ({size_mb:.2f} MB, {DURATION_SEC:.0f}s)")
