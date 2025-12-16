# py-sec-scanner 🔎🔐

A **lightweight, defensive web vulnerability scanner** written in **Python**. The project focuses on **non-intrusive security checks**, making it suitable for **educational use**, **security labs**, and as a **portfolio project**.

The scanner performs basic crawling within scope, analyzes **security headers**, checks for **common exposed resources**, and runs **heuristic (safe) tests** for **reflected XSS** and **error-based SQL Injection signals**.

---

## 🎯 Project Objective

* Build a **defensive web vulnerability scanner** in Python
* Demonstrate understanding of **web application security fundamentals**
* Apply concepts from **OWASP Top 10** in a practical tool
* Showcase skills in:

  * Python
  * HTTP requests and responses
  * Web crawling
  * Secure and responsible testing
* Serve as a **GitHub portfolio project** for SOC, Blue Team, Pentest, and DevSecOps roles

---

## 🧠 How It Works

1. The scanner starts from a **base URL** provided by the user
2. Only **in-scope links** (same domain) are crawled
3. For each page, the scanner performs:

   * Security headers analysis
   * Lightweight HTML parsing (links and forms)
   * Heuristic reflected XSS checks (marker-based)
   * Heuristic SQL Injection checks (error pattern detection)
4. Common sensitive paths are checked separately (e.g. `.env`, `.git`, backups)
5. All findings are collected and exported into structured reports

The scanner is intentionally **non-aggressive** and does not attempt real exploitation.

---

## 🗂 Project Structure

```
py-sec-scanner/
├─ scanner.py          # Main scanner logic
├─ requirements.txt    # Project dependencies
└─ README.md           # Documentation
```

---

## ⚙️ Technologies Used

* **Python 3.10+**
* **requests** – HTTP communication
* **BeautifulSoup (bs4)** – HTML parsing
* **urllib.parse** – URL handling
* **JSON** – Structured report output

---

## ▶️ How to Run

### 1️⃣ Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/py-sec-scanner.git
cd py-sec-scanner
```

### 2️⃣ Install dependencies

```bash
pip install -r requirements.txt
```

### 3️⃣ Run the scanner

```bash
python scanner.py https://example.com
```

### Optional arguments

```bash
--max-pages 40        # Limit number of pages to crawl
--delay 0.5           # Delay between requests (seconds)
--timeout 15          # Request timeout
--out-json report.json
--out-txt report.txt
--insecure            # Disable TLS verification (not recommended)
```

---

## 📄 Output

The scanner generates two reports by default:

* **JSON report** – structured data for further analysis
* **TXT report** – human-readable summary

Each finding includes:

* Severity level (info / low / medium / high)
* Finding type
* Affected URL
* Evidence (when available)
* Mitigation recommendation

---

## 🔍 Checks Performed

### ✅ Security Headers

* Content-Security-Policy
* X-Content-Type-Options
* X-Frame-Options
* Referrer-Policy
* Permissions-Policy
* Strict-Transport-Security (HSTS)

### ✅ Cookie Flags (heuristic)

* Secure
* HttpOnly
* SameSite

### ✅ Common Exposures

* `robots.txt`
* `sitemap.xml`
* `.git/HEAD`
* `.env`
* Backup files (`.zip`, `.tar.gz`)
* `phpinfo.php`

### ✅ Heuristic Vulnerability Signals

* Reflected XSS (marker reflection)
* SQL Injection (database error messages)

---

## 🔒 Legal Disclaimer

This tool is **for educational and defensive purposes only**.

* Use **only on systems you own or have explicit permission to test**
* The scanner does **not perform exploitation**
* Results are **heuristic indicators**, not confirmed vulnerabilities

The author takes no responsibility for misuse of this tool.

---

## 🚀 Possible Improvements

* HTML report generation
* Executive summary by severity
* Open redirect detection
* CORS misconfiguration checks
* TLS and certificate analysis
* Authentication-aware scanning
* Modular plugin system

---

## 👨‍💻 Author

**Matheus Costa Silva**
Cybersecurity Student | Python | Automation | Offensive & Defensive Security

🔗 GitHub: https://github.com/math101101
---

⭐ If you find this project useful or inspiring, consider giving it a star!
