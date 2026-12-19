import argparse
import csv
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import dns.resolver
import requests

TRUST_SUBDOMAINS = ["trust", "security", "compliance", "safe"]
BLOCK_TERMS = ["soc 2 type i only", "in progress", "planned", "coming soon"]
MIME_SIGS = ["mimecast"]
PROOFPOINT_SIGS = ["pphosted.com", "proofpoint"]
GOOGLE_SIGS = ["google.com", "googlemail.com", "aspmx"]
MS_SIGS = ["outlook.com", "protection.outlook.com"]


def classify_mx(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(domain, "MX")
        hosts = " ".join(str(r.exchange).lower() for r in answers)
    except Exception:
        return "unknown"
    if any(s in hosts for s in MIME_SIGS):
        return "mimecast"
    if any(s in hosts for s in PROOFPOINT_SIGS):
        return "proofpoint"
    if any(s in hosts for s in GOOGLE_SIGS):
        return "google"
    if any(s in hosts for s in MS_SIGS):
        return "microsoft"
    return "other"


def check_trust_cname(domain: str) -> str:
    found = []
    for sub in TRUST_SUBDOMAINS:
        host = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(host, "CNAME")
            targets = ", ".join(str(r.target).rstrip(".") for r in answers)
            found.append(f"{host}->{targets}")
        except Exception:
            continue
    return " | ".join(found) if found else "none"


def fetch_text(url: str, fallback: str, timeout: int = 12) -> tuple[str, str]:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; GTMVerifier/1.0)"}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        text = re.sub(r"<[^>]+>", " ", resp.text)
        text = re.sub(r"\s+", " ", text).strip()
        if resp.status_code == 200 and len(text) >= 200:
            return text, "http"
    except Exception:
        pass

    if fallback == "jina":
        try:
            resp = requests.get(f"https://r.jina.ai/{url}", timeout=timeout + 8)
            if resp.status_code == 200 and len(resp.text.strip()) >= 200:
                return " ".join(resp.text.split()), "jina"
        except Exception:
            pass
    elif fallback == "olostep":
        api_key = os.getenv("OLOSTEP_API_KEY", "").strip()
        if api_key:
            try:
                resp = requests.post(
                    "https://api.olostep.com/v1/scrapes",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"url_to_scrape": url, "format": "markdown"},
                    timeout=timeout + 15,
                )
                if resp.status_code == 200:
                    body = resp.json()
                    md = (body.get("result") or {}).get("markdown", "")
                    if len(md.strip()) >= 200:
                        return " ".join(md.split()), "olostep"
            except Exception:
                pass

    return "", "failed"


def same_root_domain(source_url: str, company_domain: str) -> bool:
    host = (urlparse(source_url).hostname or "").lower()
    root = company_domain.lower().strip()
    return host == root or host.endswith(f".{root}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/target_accounts.csv")
    parser.add_argument("--output", default="data/verified_accounts.csv")
    parser.add_argument("--failed", default="data/failed_urls.csv")
    parser.add_argument("--fallback", choices=["none", "jina", "olostep"], default="none")
    args = parser.parse_args()

    start = time.time()
    input_path = Path(args.input)
    verified_rows = []
    failed_rows = []

    with input_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            company = (row.get("Company name") or "").strip()
            domain = (row.get("Domain") or "").strip().lower()
            soc_url = (row.get("SOC 2 Type II source URL") or "").strip()

            mx_provider = classify_mx(domain)
            trust_cname = check_trust_cname(domain)
            domain_ok = same_root_domain(soc_url, domain)
            text, method = fetch_text(soc_url, args.fallback)

            lower_text = text.lower()
            has_type_ii = ("soc 2 type ii" in lower_text) or ("soc 2 type 2" in lower_text)
            blocked = any(term in lower_text for term in BLOCK_TERMS)

            status = "PASS" if (domain_ok and has_type_ii and not blocked) else "REVIEW"
            out = dict(row)
            out["mx_provider"] = mx_provider
            out["trust_cname"] = trust_cname
            out["same_domain"] = str(domain_ok)
            out["fetch_method"] = method
            out["soc2_text_match"] = str(has_type_ii)
            out["verification_status"] = status
            verified_rows.append(out)

            if method == "failed" or status != "PASS":
                failed_rows.append({
                    "company": company,
                    "domain": domain,
                    "soc2_url": soc_url,
                    "fetch_method": method,
                    "status": status,
                })

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    if verified_rows:
        with Path(args.output).open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(verified_rows[0].keys()))
            writer.writeheader()
            writer.writerows(verified_rows)

    with Path(args.failed).open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["company", "domain", "soc2_url", "fetch_method", "status"])
        writer.writeheader()
        writer.writerows(failed_rows)

    elapsed = round(time.time() - start, 2)
    print(f"Checked {len(verified_rows)} accounts in {elapsed}s | Saved {args.output} | Flagged/failed: {len(failed_rows)}")


if __name__ == "__main__":
    main()