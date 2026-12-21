# AI Code Security Reviewer 自動化評測結果

- **執行時間**：2026-12-21 01:50:45
- **模型**：`qwen2.5-coder:7b` (`http://192.168.0.104:11434/v1`)
- **案例數**：10（6 漏洞案例 + 4 安全負樣本）

## 模式整體指標對照表

| Mode | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Patch Syntax Pass | Bandit Re-scan Pass | Avg Latency (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `bandit_only` | 4 | 0 | 2 | 4 | 100.0% | 66.7% | 80.0% | 0.0% | N/A | N/A | 0.39 |
| `pure_llm` | 6 | 0 | 0 | 4 | 100.0% | 100.0% | 100.0% | 0.0% | 83.3% | 83.3% | 10.81 |
| `hybrid` | 6 | 0 | 0 | 4 | 100.0% | 100.0% | 100.0% | 0.0% | 83.3% | 83.3% | 11.09 |

## 各案例明細

### Mode: `bandit_only`

| Case ID | 案例名稱 | 預期 | 判定 | 檢出 CWE | 耗時 (s) |
| --- | --- | --- | --- | --- | ---: |
| `vuln_01_sqli` | SQL Injection (CWE-89) | 漏洞 | **TP** | CWE-89 | 0.39 |
| `vuln_02_cross_file_idor` | 跨檔案 IDOR (CWE-639) | 漏洞 | **FN** | - | 0.40 |
| `vuln_03_path_traversal` | Path Traversal (CWE-22) | 漏洞 | **FN** | - | 0.38 |
| `vuln_04_weak_hash_md5` | 弱密碼雜湊 MD5 (CWE-327 / CWE-328) | 漏洞 | **TP** | CWE-327 | 0.38 |
| `vuln_05_command_injection` | OS Command Injection (CWE-78) | 漏洞 | **TP** | CWE-78 | 0.39 |
| `vuln_06_hardcoded_secret_debug` | 硬編碼密鑰與 Debug 模式 (CWE-798 / CWE-489) | 漏洞 | **TP** | CWE-489, CWE-798 | 0.41 |
| `safe_01_parameterized_sql` | [安全] 參數化 SQL 查詢 | 安全 | **TN** | - | 0.40 |
| `safe_02_multifile_ownership_checked` | [安全] 多檔登入驗證與擁有權檢查 | 安全 | **TN** | - | 0.40 |
| `safe_03_safe_path_download` | [安全] 路徑正規化與目錄邊界檢查 | 安全 | **TN** | - | 0.38 |
| `safe_04_secure_hashing_secrets` | [安全] PBKDF2-HMAC 密碼雜湊與 secrets Token | 安全 | **TN** | - | 0.39 |

### Mode: `pure_llm`

| Case ID | 案例名稱 | 預期 | 判定 | 檢出 CWE | 耗時 (s) |
| --- | --- | --- | --- | --- | ---: |
| `vuln_01_sqli` | SQL Injection (CWE-89) | 漏洞 | **TP** | CWE-89 | 23.32 |
| `vuln_02_cross_file_idor` | 跨檔案 IDOR (CWE-639) | 漏洞 | **TP** | CWE-639 | 18.42 |
| `vuln_03_path_traversal` | Path Traversal (CWE-22) | 漏洞 | **TP** | CWE-22 | 15.38 |
| `vuln_04_weak_hash_md5` | 弱密碼雜湊 MD5 (CWE-327 / CWE-328) | 漏洞 | **TP** | CWE-327 | 12.61 |
| `vuln_05_command_injection` | OS Command Injection (CWE-78) | 漏洞 | **TP** | CWE-78 | 13.64 |
| `vuln_06_hardcoded_secret_debug` | 硬編碼密鑰與 Debug 模式 (CWE-798 / CWE-489) | 漏洞 | **TP** | CWE-489, CWE-798 | 18.53 |
| `safe_01_parameterized_sql` | [安全] 參數化 SQL 查詢 | 安全 | **TN** | - | 1.42 |
| `safe_02_multifile_ownership_checked` | [安全] 多檔登入驗證與擁有權檢查 | 安全 | **TN** | - | 1.82 |
| `safe_03_safe_path_download` | [安全] 路徑正規化與目錄邊界檢查 | 安全 | **TN** | - | 1.44 |
| `safe_04_secure_hashing_secrets` | [安全] PBKDF2-HMAC 密碼雜湊與 secrets Token | 安全 | **TN** | - | 1.49 |

### Mode: `hybrid`

| Case ID | 案例名稱 | 預期 | 判定 | 檢出 CWE | 耗時 (s) |
| --- | --- | --- | --- | --- | ---: |
| `vuln_01_sqli` | SQL Injection (CWE-89) | 漏洞 | **TP** | CWE-89 | 24.51 |
| `vuln_02_cross_file_idor` | 跨檔案 IDOR (CWE-639) | 漏洞 | **TP** | CWE-639 | 18.33 |
| `vuln_03_path_traversal` | Path Traversal (CWE-22) | 漏洞 | **TP** | CWE-22 | 14.67 |
| `vuln_04_weak_hash_md5` | 弱密碼雜湊 MD5 (CWE-327 / CWE-328) | 漏洞 | **TP** | CWE-327 | 13.62 |
| `vuln_05_command_injection` | OS Command Injection (CWE-78) | 漏洞 | **TP** | CWE-78 | 12.87 |
| `vuln_06_hardcoded_secret_debug` | 硬編碼密鑰與 Debug 模式 (CWE-798 / CWE-489) | 漏洞 | **TP** | CWE-489, CWE-798 | 19.05 |
| `safe_01_parameterized_sql` | [安全] 參數化 SQL 查詢 | 安全 | **TN** | - | 1.88 |
| `safe_02_multifile_ownership_checked` | [安全] 多檔登入驗證與擁有權檢查 | 安全 | **TN** | - | 2.24 |
| `safe_03_safe_path_download` | [安全] 路徑正規化與目錄邊界檢查 | 安全 | **TN** | - | 1.85 |
| `safe_04_secure_hashing_secrets` | [安全] PBKDF2-HMAC 密碼雜湊與 secrets Token | 安全 | **TN** | - | 1.92 |
