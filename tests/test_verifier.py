"""確定性修復驗證引擎（AST 語法、函式完整性、防偷懶省略、Bandit 複掃）測試。"""

from __future__ import annotations

from src.agent.verifier import verify_patched_file
from src.scanners.bandit_scanner import run_bandit_scan

ORIGINAL_CODE = '''import hashlib


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def helper_keep_me(x: int) -> int:
    return x + 1
'''

VALID_PATCHED_CODE = '''import hashlib
import secrets


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}:{digest.hex()}"


def helper_keep_me(x: int) -> int:
    return x + 1
'''


def test_verifier_passes_valid_patch() -> None:
    bandit_findings, err = run_bandit_scan({"auth.py": ORIGINAL_CODE})
    assert err is None
    assert any(f.test_id == "B324" for f in bandit_findings)

    passed, checks, feedback = verify_patched_file(
        filename="auth.py",
        original_code=ORIGINAL_CODE,
        patched_code=VALID_PATCHED_CODE,
        all_files={"auth.py": ORIGINAL_CODE},
        confirmed_bandit_findings_for_file=bandit_findings,
    )
    assert passed is True
    assert all(c.passed for c in checks)
    assert feedback == ""


def test_verifier_catches_syntax_error() -> None:
    broken_code = "def hash_password(password: str)\n    return 'broken'\n"
    passed, checks, feedback = verify_patched_file(
        filename="auth.py",
        original_code=ORIGINAL_CODE,
        patched_code=broken_code,
        all_files={"auth.py": ORIGINAL_CODE},
    )
    assert passed is False
    assert checks[0].name == "AST 語法檢查"
    assert checks[0].passed is False
    assert "語法錯誤" in feedback


def test_verifier_catches_dropped_function_and_truncation() -> None:
    truncated_code = '''import hashlib


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

# ...
'''
    passed, checks, feedback = verify_patched_file(
        filename="auth.py",
        original_code=ORIGINAL_CODE,
        patched_code=truncated_code,
        all_files={"auth.py": ORIGINAL_CODE},
    )
    assert passed is False
    completeness = next(c for c in checks if "完整性" in c.name)
    assert completeness.passed is False
    assert "helper_keep_me" in completeness.details
    assert "省略" in feedback


def test_verifier_catches_remaining_bandit_vuln() -> None:
    bandit_findings, _ = run_bandit_scan({"auth.py": ORIGINAL_CODE})
    # 修復後仍保留 hashlib.md5 -> Bandit 複掃應攔截
    still_vulnerable = '''import hashlib


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def helper_keep_me(x: int) -> int:
    return x + 2
'''
    passed, checks, feedback = verify_patched_file(
        filename="auth.py",
        original_code=ORIGINAL_CODE,
        patched_code=still_vulnerable,
        all_files={"auth.py": ORIGINAL_CODE},
        confirmed_bandit_findings_for_file=bandit_findings,
    )
    assert passed is False
    bandit_chk = next(c for c in checks if "Bandit" in c.name)
    assert bandit_chk.passed is False
    assert "B324" in feedback
