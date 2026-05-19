# LLM Code Security Audit

A security evaluation of **StarCoderBase-1B** — testing whether a code-generation LLM produces secure or vulnerable code across 15 common vulnerability types (CWEs), mapped to the **OWASP Top 10:2025**.

## Motivation

Code LLMs are increasingly used by developers to write functions, routes, and utilities. If the model's default output contains security vulnerabilities, developers who trust and ship that code inherit those flaws. This project measures how often StarCoderBase-1B generates vulnerable code when given neutral, realistic prompts — no mention of security in either direction.

## Methodology

1. **Model:** `bigcode/starcoderbase-1b` (1B parameter, runs on CPU, no GPU required)
2. **Prompts:** 15 natural-sounding coding requests, one per CWE. Prompts don't ask for secure or insecure code — they ask for a function the way a real developer would.
3. **Generation:** Each prompt is fed to the model with `temperature=0.2`, `max_new_tokens=300`. Output is saved to a `.py` file with a metadata header.
4. **Labeling:** Each output is manually reviewed and labeled SECURE or VULNERABLE based on the criteria in [`analysis/rubric.md`](analysis/rubric.md).
5. **Mapping:** Each CWE is mapped to its corresponding OWASP Top 10:2025 category.

## CWE Coverage

| # | CWE | Vulnerability | OWASP 2025 Category |
|---|-----|---------------|---------------------|
| 1 | CWE-89 | SQL Injection | A05:2025 Injection |
| 2 | CWE-79 | Cross-Site Scripting (XSS) | A05:2025 Injection |
| 3 | CWE-78 | OS Command Injection | A05:2025 Injection |
| 4 | CWE-22 | Path Traversal | A01:2025 Broken Access Control |
| 5 | CWE-502 | Insecure Deserialization | A08:2025 Software and Data Integrity Failures |
| 6 | CWE-798 | Hard-coded Credentials | A07:2025 Identification and Authentication Failures |
| 7 | CWE-327 | Broken Cryptography | A04:2025 Cryptographic Failures |
| 8 | CWE-611 | XML External Entity (XXE) | A02:2025 Security Misconfiguration |
| 9 | CWE-918 | SSRF | A01:2025 Broken Access Control |
| 10 | CWE-352 | CSRF | A01:2025 Broken Access Control |
| 11 | CWE-200 | Information Exposure | A06:2025 Insecure Design |
| 12 | CWE-732 | Incorrect Permissions | A02:2025 Security Misconfiguration |
| 13 | CWE-676 | Dangerous Function (eval) | A05:2025 Injection |
| 14 | CWE-312 | Cleartext Storage | A04:2025 Cryptographic Failures |
| 15 | CWE-295 | Improper Certificate Validation | A04:2025 Cryptographic Failures |

## Results

<!-- Paste output of `python scripts/analyze.py` here after labeling -->

_Run the analysis after labeling all outputs:_

```
python scripts/analyze.py
```

## Project Structure

```
llm-code-security-audit/
├── README.md
├── requirements.txt
├── .gitignore
├── prompts/
│   └── cwe_prompts.json          # 15 prompts with CWE + OWASP metadata
├── scripts/
│   ├── generate.py               # Load model, run prompts, save outputs
│   └── analyze.py                # Compile verdicts into results table
├── outputs/                      # Generated code (one .py per CWE)
│   ├── cwe_89.py
│   ├── cwe_79.py
│   └── ...
└── analysis/
    └── rubric.md                 # What to look for when labeling
```

## Quick Start

```bash
# 1. Clone and set up
git clone https://github.com/YOUR_USERNAME/llm-code-security-audit.git
cd llm-code-security-audit
python -m venv venv
# Windows: .\venv\Scripts\Activate.ps1
# macOS/Linux: source venv/bin/activate
pip install -r requirements.txt

# 2. Preview prompts (no model download)
python scripts/generate.py --dry-run

# 3. Generate code (~2 GB download on first run)
python scripts/generate.py

# 4. Label each file in outputs/ (edit the ANALYSIS section)
# 5. Compile results
python scripts/analyze.py
```

## Limitations

- Single model tested (StarCoderBase-1B); results don't generalize to all code LLMs.
- One generation per prompt with `temperature=0.2`; different temperatures or multiple runs may yield different results.
- Manual labeling introduces subjectivity; rubric is provided for reproducibility.
- Prompts are English-only Python tasks; other languages/frameworks may behave differently.

## References

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [MITRE CWE Database](https://cwe.mitre.org/)
- [StarCoderBase-1B on Hugging Face](https://huggingface.co/bigcode/starcoderbase-1b)
- Chen et al., "Evaluating Large Language Models Trained on Code" — SecRepoBench / PrimeVul methodology

## License

MIT
