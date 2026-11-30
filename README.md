# CodeAlpha_SecureCodingReview

Secure code review of **Vulpy** (a deliberately vulnerable Flask application) for the CodeAlpha Cyber Security Internship, Task 3.

> Vulpy is a training app made to be attacked. This review is for learning purposes only.

## What I did
- Ran **Bandit** (static analysis) on Vulpy's `bad/` code: 22 issues (2 High, 14 Medium, 6 Low) in 495 lines
- Checked dependencies with **pip-audit** (no known vulnerabilities found)
- Reviewed the code manually for issues tools miss
- Documented each finding with severity, CWE, risk, and a code fix

## Key findings
| Severity | Issue | CWE |
|---|---|---|
| High | Flask debug mode enabled | CWE-94 |
| Medium | SQL built with string formatting | CWE-89 |
| Medium | Hardcoded `/tmp` paths for secrets | CWE-377 |
| Medium | Requests without timeout | CWE-400 |
| Low | Hardcoded `SECRET_KEY` | CWE-259 |
| Low | Insecure random for an API key | CWE-330 |
| Low | `subprocess` with variable input | CWE-78 |
| Medium | SQL injection in login/user queries | CWE-89 |

Full details and fixes: [Secure_Code_Review_Report.md](Secure_Code_Review_Report.md)

## Contents
- `Secure_Code_Review_Report.md`: the full report
- `bandit_report.html` / `bandit_report.txt`: raw Bandit output
- `screenshots/`: evidence from the scans

## How to reproduce
```bash
git clone https://github.com/fportantier/vulpy.git
cd vulpy
pip install bandit pip-audit
python -m bandit -r bad -f html -o bandit_report.html
python -m pip_audit -r requirements.txt
```

## Tools
Bandit, pip-audit, manual code review

## Author
Rafia Noor, CodeAlpha Cyber Security Internship
