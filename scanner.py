import argparse
import json
import re
import time
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse

import requests
from bs4 import BeautifulSoup


DEFAULT_TIMEOUT = 12
UA = "py-sec-scanner/1.0 (defensive; educational)"


@dataclass
class Finding:
    type: str
    severity: str
    title: str
    url: str
    evidence: str = ""
    recommendation: str = ""


class Scanner:
    def __init__(
        self,
        base_url: str,
        timeout: int = DEFAULT_TIMEOUT,
        delay: float = 0.3,
        max_pages: int = 30,
        verify_tls: bool = True,
    ):
        self.base_url = self._normalize_base(base_url)
        self.timeout = timeout
        self.delay = delay
        self.max_pages = max_pages
        self.verify_tls = verify_tls
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA})

        self.scope_host = urlparse(self.base_url).netloc.lower()
        self.visited = set()
        self.findings: List[Finding] = []
        self.pages_scanned = 0

    def _normalize_base(self, url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        # Ensure trailing slash to make urljoin predictable
        parsed = urlparse(url)
        if not parsed.path:
            url = url + "/"
        return url

    def _in_scope(self, url: str) -> bool:
        try:
            return urlparse(url).netloc.lower() == self.scope_host
        except Exception:
            return False

    def _sleep(self):
        if self.delay > 0:
            time.sleep(self.delay)

    def _get(self, url: str) -> Optional[requests.Response]:
        try:
            self._sleep()
            resp = self.session.get(url, timeout=self.timeout, verify=self.verify_tls, allow_redirects=True)
            return resp
        except requests.RequestException as e:
            self.findings.append(Finding(
                type="request_error",
                severity="info",
                title="Request failed",
                url=url,
                evidence=str(e),
                recommendation="Check connectivity, DNS, TLS verification, or reduce scanning speed."
            ))
            return None

    def _head(self, url: str) -> Optional[requests.Response]:
        try:
            self._sleep()
            resp = self.session.head(url, timeout=self.timeout, verify=self.verify_tls, allow_redirects=True)
            return resp
        except requests.RequestException:
            return None

    # ---------------------------
    # Checks
    # ---------------------------

    def check_security_headers(self, url: str, resp: requests.Response):
        headers = {k.lower(): v for k, v in resp.headers.items()}

        required = {
            "content-security-policy": "Define uma CSP adequada (reduz XSS).",
            "x-content-type-options": "Use 'X-Content-Type-Options: nosniff'.",
            "x-frame-options": "Use 'DENY' ou 'SAMEORIGIN' (ou frame-ancestors via CSP).",
            "referrer-policy": "Defina uma Referrer-Policy apropriada.",
            "permissions-policy": "Restrinja APIs do browser (camera, geolocation etc.).",
            "strict-transport-security": "HSTS (somente se o site for HTTPS e pronto para isso).",
        }

        for h, rec in required.items():
            if h not in headers:
                sev = "medium" if h in {"content-security-policy", "strict-transport-security"} else "low"
                self.findings.append(Finding(
                    type="missing_header",
                    severity=sev,
                    title=f"Missing security header: {h}",
                    url=url,
                    evidence="Header not present in response.",
                    recommendation=rec
                ))

        # Cookie flags (heurístico)
        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie:
            if "secure" not in set_cookie.lower() and url.startswith("https://"):
                self.findings.append(Finding(
                    type="cookie_flag",
                    severity="low",
                    title="Cookie without Secure flag (heuristic)",
                    url=url,
                    evidence=set_cookie[:200],
                    recommendation="Set Secure on cookies served over HTTPS."
                ))
            if "httponly" not in set_cookie.lower():
                self.findings.append(Finding(
                    type="cookie_flag",
                    severity="low",
                    title="Cookie without HttpOnly flag (heuristic)",
                    url=url,
                    evidence=set_cookie[:200],
                    recommendation="Set HttpOnly on session/auth cookies."
                ))
            if "samesite" not in set_cookie.lower():
                self.findings.append(Finding(
                    type="cookie_flag",
                    severity="info",
                    title="Cookie without SameSite attribute (heuristic)",
                    url=url,
                    evidence=set_cookie[:200],
                    recommendation="Consider SameSite=Lax/Strict for session cookies."
                ))

    def check_common_exposures(self):
        # Defensive: only simple existence checks (GET) for common sensitive paths
        paths = [
            "robots.txt",
            "sitemap.xml",
            ".git/HEAD",
            ".env",
            "env",
            "backup.zip",
            "backup.tar.gz",
            "db.sql",
            "phpinfo.php",
            "admin/",
        ]
        for p in paths:
            url = urljoin(self.base_url, p)
            resp = self._get(url)
            if not resp:
                continue
            if resp.status_code in (200, 206):
                # Reduce false positives by checking tiny default responses
                evidence = (resp.text or "")[:200].replace("\n", " ")
                sev = "high" if p in {".git/HEAD", ".env", "db.sql"} else "medium" if p.endswith((".zip", ".tar.gz")) else "info"
                self.findings.append(Finding(
                    type="exposed_resource",
                    severity=sev,
                    title=f"Potentially exposed resource: /{p}",
                    url=url,
                    evidence=f"HTTP {resp.status_code} | {evidence}",
                    recommendation="Restrict access, remove from web root, or enforce authentication."
                ))

    def extract_links_and_forms(self, url: str, html: str) -> Tuple[List[str], List[dict]]:
        soup = BeautifulSoup(html, "html.parser")

        # Links
        links: List[str] = []
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            full = urljoin(url, href)
            if self._in_scope(full):
                links.append(full)

        # Forms
        forms = []
        for form in soup.find_all("form"):
            action = form.get("action") or url
            method = (form.get("method") or "get").lower()
            action_url = urljoin(url, action)

            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                itype = (inp.get("type") or "text").lower()
                inputs.append({"name": name, "type": itype})

            forms.append({"action": action_url, "method": method, "inputs": inputs})
        return links, forms

    def test_reflected_xss(self, page_url: str):
        """
        Heuristic reflected XSS check:
        - Only tests query parameters already present in the URL (non-invasive).
        - Injects a harmless marker and checks reflection in HTML.
        """
        parsed = urlparse(page_url)
        qs = parse_qs(parsed.query)
        if not qs:
            return

        marker = "XSS_MARKER_9f3a"
        new_qs = {k: [marker] for k in qs.keys()}
        new_query = urlencode({k: v[0] for k, v in new_qs.items()}, doseq=True)

        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        resp = self._get(new_url)
        if not resp or resp.status_code >= 400:
            return

        body = resp.text or ""
        if marker in body:
            # basic context check
            sev = "medium"
            context = "reflected in response"
            # If appears inside script tag, raise
            if re.search(rf"<script[^>]*>[^<]*{marker}", body, re.IGNORECASE):
                sev = "high"
                context = "reflected inside <script> context (heuristic)"
            self.findings.append(Finding(
                type="xss_reflection",
                severity=sev,
                title="Possible reflected XSS (heuristic)",
                url=new_url,
                evidence=context,
                recommendation="Use context-aware output encoding, validate inputs, and consider CSP."
            ))

    def test_sqli_heuristic(self, page_url: str):
        """
        Heuristic SQLi check:
        - Only tests query parameters already present in the URL.
        - Adds a harmless quote marker to see if DB error patterns appear.
        """
        parsed = urlparse(page_url)
        qs = parse_qs(parsed.query)
        if not qs:
            return

        payload = "'"
        new_qs = {k: [payload] for k in qs.keys()}
        new_query = urlencode({k: v[0] for k, v in new_qs.items()}, doseq=True)
        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

        resp = self._get(new_url)
        if not resp or resp.status_code >= 500:
            return

        body = (resp.text or "").lower()
        error_signals = [
            "sql syntax",
            "mysql",
            "postgresql",
            "sqlite",
            "odbc",
            "jdbc",
            "unterminated string",
            "warning: pg_",
            "you have an error in your sql",
            "ora-",
        ]
        if any(sig in body for sig in error_signals):
            self.findings.append(Finding(
                type="sqli_error",
                severity="high",
                title="Possible SQL Injection (error-based signal)",
                url=new_url,
                evidence="Database error patterns detected in response (heuristic).",
                recommendation="Use parameterized queries, input validation, least privilege, and proper error handling."
            ))

    # ---------------------------
    # Crawl
    # ---------------------------

    def crawl(self):
        queue = [self.base_url]

        while queue and self.pages_scanned < self.max_pages:
            url = queue.pop(0)
            if url in self.visited:
                continue
            if not self._in_scope(url):
                continue

            self.visited.add(url)

            resp = self._get(url)
            self.pages_scanned += 1

            if not resp:
                continue

            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                # still do header checks
                self.check_security_headers(url, resp)
                continue

            self.check_security_headers(url, resp)

            html = resp.text or ""
            links, forms = self.extract_links_and_forms(url, html)

            # Lightweight tests (only if URL has params)
            self.test_reflected_xss(url)
            self.test_sqli_heuristic(url)

            # Record forms as info findings (useful for future expansions)
            for f in forms:
                self.findings.append(Finding(
                    type="form_discovered",
                    severity="info",
                    title="Form discovered",
                    url=f.get("action", url),
                    evidence=f"method={f.get('method')} inputs={[i['name'] for i in f.get('inputs', [])]}",
                    recommendation="Review server-side validation, CSRF protections, and output encoding."
                ))

            for link in links:
                if link not in self.visited and link not in queue:
                    queue.append(link)

    def run(self) -> Dict:
        start = time.time()

        # Basic exposure checks (single requests)
        self.check_common_exposures()

        # Crawl pages
        self.crawl()

        elapsed = round(time.time() - start, 2)
        report = {
            "target": self.base_url,
            "scope_host": self.scope_host,
            "pages_scanned": self.pages_scanned,
            "findings_count": len(self.findings),
            "elapsed_seconds": elapsed,
            "findings": [asdict(f) for f in self.findings],
        }
        return report


def save_report(report: Dict, json_path: Optional[str], text_path: Optional[str]):
    if json_path:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    if text_path:
        lines = []
        lines.append(f"Target: {report.get('target')}")
        lines.append(f"Pages scanned: {report.get('pages_scanned')} | Findings: {report.get('findings_count')}")
        lines.append(f"Elapsed: {report.get('elapsed_seconds')}s")
        lines.append("")

        for i, fnd in enumerate(report.get("findings", []), 1):
            lines.append(f"[{i}] {fnd['severity'].upper()} - {fnd['title']}")
            lines.append(f"    Type: {fnd['type']}")
            lines.append(f"    URL:  {fnd['url']}")
            if fnd.get("evidence"):
                lines.append(f"    Evidence: {fnd['evidence']}")
            if fnd.get("recommendation"):
                lines.append(f"    Recommendation: {fnd['recommendation']}")
            lines.append("")

        with open(text_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))


def main():
    parser = argparse.ArgumentParser(description="py-sec-scanner - lightweight defensive web scanner")
    parser.add_argument("url", help="Target base URL (e.g., https://example.com)")
    parser.add_argument("--max-pages", type=int, default=30, help="Max pages to crawl (default: 30)")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests in seconds (default: 0.3)")
    parser.add_argument("--timeout", type=int, default=12, help="Request timeout in seconds (default: 12)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification (NOT recommended)")
    parser.add_argument("--out-json", default="report.json", help="Path to write JSON report (default: report.json)")
    parser.add_argument("--out-txt", default="report.txt", help="Path to write text report (default: report.txt)")

    args = parser.parse_args()

    scanner = Scanner(
        base_url=args.url,
        timeout=args.timeout,
        delay=args.delay,
        max_pages=args.max_pages,
        verify_tls=not args.insecure,
    )

    report = scanner.run()
    save_report(report, args.out_json, args.out_txt)

    print(f"✅ Done. Pages scanned: {report['pages_scanned']} | Findings: {report['findings_count']}")
    print(f"📄 JSON: {args.out_json}")
    print(f"📝 TXT:  {args.out_txt}")


if __name__ == "__main__":
    main()
