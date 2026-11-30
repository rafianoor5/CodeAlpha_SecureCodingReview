# Secure Code Review Report: Vulpy (Flask, Python)

**Internship:** CodeAlpha Cyber Security, Task 3 (Secure Coding Review)
**Author:** Rafia Noor
**Date:** 30 November 2026

---

## 1. Scope

| Item | Detail |
|---|---|
| Application | [Vulpy](https://github.com/fportantier/vulpy), a deliberately vulnerable Flask app made for security training |
| Language / framework | Python, Flask |
| Code reviewed | The `bad/` folder (intentionally insecure version), 495 lines of code |
| Comparison | The `good/` folder (secure version), scanned for before/after comparison |
| Environment | Windows 10, Python 3.15, Bandit 1.9.4 |

Vulpy is built for learning, so reviewing it is authorized and the findings below are expected. The goal is to practice finding, explaining and fixing vulnerabilities.

## 2. Methodology

1. **Static analysis:** Bandit scanned the code (`python -m bandit -r bad`).
2. **Dependency check:** `pip-audit` checked `requirements.txt` for known CVEs. Result: *No known vulnerabilities found.*
3. **Manual review:** reading the code for logic flaws that tools miss (see section 5).
4. **Remediation:** each issue has a recommended fix with example code.

## 3. Summary of findings

| ID | Vulnerability | Bandit test | Severity | CWE | Location |
|---|---|---|---|---|---|
| F1 | Flask debug mode enabled | B201 | **High** | CWE-94 | `bad\vulpy.py:55`, `bad\vulpy-ssl.py:29` |
| F2 | SQL built with string formatting | B608 | Medium | CWE-89 | `bad\db.py:19`, `bad\db_init.py:20` |
| F3 | Insecure use of hardcoded `/tmp` paths | B108 | Medium | CWE-377 | `bad\api_post.py:6`, `bad\libapi.py:16` |
| F4 | HTTP requests without timeout | B113 | Medium | CWE-400 | `bad\api_list.py:10`, `bad\api_post.py:16`, `bad\api_post.py:30` |
| F5 | Hardcoded Flask `SECRET_KEY` | B105 | Low | CWE-259 | `bad\vulpy.py:16`, `bad\vulpy-ssl.py:13` |
| F6 | Predictable random numbers used for an API key | B311 | Low | CWE-330 | `bad\libapi.py:14` |
| F7 | `subprocess` call with variable input | B603 | Low | CWE-78 | `bad\brute.py:21` |
| F8 | SQL injection in login, user creation and password change | B608 | Medium | CWE-89 | `bad\libuser.py:12`, `:25`, `:53` |

**Bandit totals for `bad/`:** 22 issues in 495 lines of code. By severity: **2 High, 14 Medium, 6 Low**. By confidence: 4 High, 15 Medium, 3 Low. The table groups repeated findings by type. Bandit also reported a `try/except/pass` pattern (B110) and the import of the `subprocess` module (B404), which are in the raw report.

*Severity is the level assigned by Bandit.*

## 4. Detailed findings and fixes

### F1: Flask debug mode enabled (High, CWE-94)
**Location:** `bad\vulpy.py:55`, `bad\vulpy-ssl.py:29`

```python
app.run(debug=True, host='127.0.0.1', port=5000, extra_files='csp.txt')
```
**Risk:** With `debug=True`, Flask exposes the Werkzeug interactive debugger. If it is reachable, an attacker can run arbitrary Python code on the server, and error pages leak source code and paths.

**Fix:**
```python
import os
app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host='127.0.0.1', port=5000)
```
In production, run the app with a WSGI server such as Gunicorn instead of `app.run()`.

### F2: SQL built with string formatting (Medium, CWE-89)
**Location:** `bad\db.py:19`, `bad\db_init.py:20`

```python
c.execute("INSERT INTO users (user, password, failures) VALUES ('%s', '%s', '%d')" %(u, p, 0))
```
**Risk:** Values are inserted into the query text with `%`. If any of them came from a user, they could change the query (SQL injection). In these two lines the values come from seed data, so the immediate risk is low, but the pattern is dangerous and easy to copy into code that handles user input.

**Fix:** use parameterized queries:
```python
c.execute("INSERT INTO users (user, password, failures) VALUES (?, ?, ?)", (u, p, 0))
```

### F3: Hardcoded `/tmp` paths (Medium, CWE-377)
**Location:** `bad\api_post.py:6`, `bad\libapi.py:16`

```python
api_key_file = Path('/tmp/supersecret.txt')
...
for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
```
**Risk:** `/tmp` is shared and predictable. Other users or processes can read, replace or pre-create the files, so the API key can be stolen or swapped. In `libapi.py` the `username` is placed into a glob pattern, so special characters in it could match unintended files.

**Fix:** keep secrets out of `/tmp`. Use an environment variable or a protected location, validate usernames, and create temp files safely:
```python
import os, re, tempfile
api_key = os.environ["VULPY_API_KEY"]

if not re.fullmatch(r"[A-Za-z0-9_]+", username):
    raise ValueError("invalid username")

with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:   # created with owner-only permissions
    f.write(data)
```

### F4: Requests without timeout (Medium, CWE-400)
**Location:** `bad\api_list.py:10`, `bad\api_post.py:16`, `bad\api_post.py:30`

```python
r = requests.get('http://127.0.0.1:5000/api/post/{}'.format(username))
```
**Risk:** Without a timeout, a slow or unresponsive server makes the call hang forever, tying up resources and enabling denial of service. Line 16 also sends the username and password as JSON over plain `http://`, which is only acceptable on localhost.

**Fix:**
```python
r = requests.get(f'https://api.example.com/api/post/{quote(username)}', timeout=5)
```
Use HTTPS outside local testing and URL-encode values placed in paths.

### F5: Hardcoded `SECRET_KEY` (Low, CWE-259)
**Location:** `bad\vulpy.py:16`, `bad\vulpy-ssl.py:13`

```python
app.config['SECRET_KEY'] = 'aaaaaaa'
```
**Risk:** Flask signs session cookies with this key. A guessable, hardcoded key lets anyone who knows it forge session cookies and impersonate users. It is also visible to anyone who can read the repository.

**Fix:**
```python
import os
app.config['SECRET_KEY'] = os.environ["SECRET_KEY"]   # long random value, e.g. secrets.token_hex(32)
```

### F6: Predictable random number generator for an API key (Low, CWE-330)
**Location:** `bad\libapi.py:14`

```python
key = hashlib.sha256(str(random.getrandbits(2048)).encode()).hexdigest()
```
**Risk:** Python's `random` module is not cryptographically secure, so its output can be predicted. Hashing the number does not fix that. An attacker who can guess the generator's state could guess API keys.

**Fix:**
```python
import secrets
key = secrets.token_hex(32)
```

### F7: `subprocess` with variable arguments (Low, CWE-78)
**Location:** `bad\brute.py:21`

```python
result = subprocess.run([program, username, password], stdout=subprocess.DEVNULL)
```
**Risk:** The call uses a list without `shell=True`, which is the safer form, so Bandit rates it Low. It still needs checking: if `program`, `username` or `password` came from untrusted input, an attacker could run unintended programs or pass dangerous arguments.

**Fix:** validate and allow-list the inputs, and use a fixed absolute path for the program:
```python
ALLOWED = {"/usr/bin/su"}
if program not in ALLOWED:
    raise ValueError("program not allowed")
subprocess.run([program, username, password], stdout=subprocess.DEVNULL, check=False)
```

### F8: SQL injection in the login, user creation and password change code (Medium, CWE-89)
**Location:** `bad\libuser.py:12`, `bad\libuser.py:25`, `bad\libuser.py:53`

```python
user = c.execute("SELECT * FROM users WHERE username = '{}' and password = '{}'".format(username, password)).fetchone()
...
c.execute("UPDATE users SET password = '{}' WHERE username = '{}'".format(password, username))
```
**Risk:** Unlike the seed-data inserts in F2, these queries use values typed by the user (username and password). Because they are pasted into the SQL text, an attacker can change the query. For example, entering `' OR '1'='1' --` as the username can bypass the login check. The same pattern in the user-creation (line 25) and password-change (line 53) queries could let an attacker modify or read other users' data.

**Fix:** use parameterized queries so user input is always treated as data, and never store or compare plaintext passwords:
```python
from werkzeug.security import generate_password_hash, check_password_hash

row = c.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
ok = row is not None and check_password_hash(row[0], password)

c.execute("UPDATE users SET password = ? WHERE username = ?",
          (generate_password_hash(password), username))
```

## 5. Manual review findings

The code snippets in Bandit's report were reviewed to judge which findings can be reached with user input. The login query in `libuser.py` (F8) is the most serious: it uses user-supplied values directly in SQL, which makes it exploitable, unlike the seed-data inserts in F2.

> **[TODO: add your own manual findings before publishing.]**
> Open `bad\libuser.py`, `bad\mod_*.py` and `bad\templates\` and check for: plaintext password storage, cross-site scripting (`|safe` in templates), missing CSRF protection, and weak session handling (note the `try/except/pass` around the session cookie that Bandit flagged as B110). For each issue, use the same format as section 4.

## 6. Before/after comparison

> **[TODO: add after scanning `good\`]**
> Run `python -m bandit -r good -ll` and compare the number of issues with `bad\`.

| Folder | High | Medium | Low |
|---|---|---|---|
| `bad\` | | | |
| `good\` | | | |

## 7. Secure coding best practices

1. **Never run debug mode in production.** Disable Flask's `debug=True` and use a production WSGI server.
2. **Use parameterized queries** for all database access. Never build SQL with string formatting.
3. **Keep secrets out of code.** Load keys and passwords from environment variables or a secrets manager.
4. **Use cryptographically secure randomness** (`secrets`) for tokens and keys.
5. **Set timeouts** on all network calls and use HTTPS.
6. **Validate and sanitize input**, especially anything used in file paths, commands or queries.
7. **Avoid shared temp locations** for sensitive data. Use `tempfile` with restricted permissions.
8. **Run static analysis in CI** (for example Bandit) and keep dependencies updated (`pip-audit`).
9. **Apply least privilege** to the app's file, database and OS permissions.

## 8. Conclusion

Bandit reported 22 issues in the `bad/` code (2 High, 14 Medium, 6 Low). The most serious are the SQL injection pattern in the login and user queries, Flask debug mode, and hardcoded secrets. Dependency scanning with `pip-audit` found no known vulnerable packages, so the weaknesses are in the application's own code. Static analysis is a good first pass, but it should be combined with manual review, because logic flaws such as missing access checks or XSS are not always caught.

## 9. Tools and references

- Bandit: https://bandit.readthedocs.io
- pip-audit: https://pypi.org/project/pip-audit/
- Vulpy: https://github.com/fportantier/vulpy
- CWE database: https://cwe.mitre.org
- OWASP Top 10: https://owasp.org/Top10/
