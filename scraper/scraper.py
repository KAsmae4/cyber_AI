"""
scraper.py
----------
Scrapes cybersecurity threat data from public sources:
  - URLhaus (malware URLs)
  - Feodo Tracker (botnet C2 IPs)
  - PhishTank feed (phishing URLs)
  - AbuseIPDB CSV export (simulated, structure provided)

Run:
    python scraper/scraper.py
"""

import requests
import csv
import json
import time
import logging
import os
from datetime import datetime
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent / "data" / "raw"
DATA_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {
    "User-Agent": "Mozilla/5.0 (CyberThreatMapResearch/1.0)"
}

# ─────────────────────────────────────────────
# Source 1 — URLhaus (MalwareBazaar / abuse.ch)
# ─────────────────────────────────────────────

def scrape_urlhaus() -> list[dict]:
    """
    Fetches recent malware URLs from URLhaus (abuse.ch).
    Public API, no key required.
    Returns list of dicts with: url, host, date_added, threat, tags, country.
    """
    log.info("Fetching URLhaus recent URLs...")
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    try:
        r = requests.post(url, data={"limit": 200}, headers=HEADERS, timeout=20)
        r.raise_for_status()
        data = r.json()
        urls = data.get("urls", [])
        rows = []
        for entry in urls:
            rows.append({
                "source":       "urlhaus",
                "attack_type":  "malware",
                "url":          entry.get("url", ""),
                "host":         entry.get("host", ""),
                "date_added":   entry.get("date_added", ""),
                "threat":       entry.get("threat", ""),
                "tags":         ",".join(entry.get("tags") or []),
                "country":      entry.get("country", ""),
                "status":       entry.get("url_status", ""),
            })
        log.info(f"  URLhaus: {len(rows)} records")
        return rows
    except Exception as e:
        log.warning(f"URLhaus fetch failed: {e}")
        return []


# ─────────────────────────────────────────────
# Source 2 — Feodo Tracker (botnet IPs)
# ─────────────────────────────────────────────

def scrape_feodo() -> list[dict]:
    """
    Downloads Feodo Tracker botnet C2 IP list (CSV format).
    Public feed, no key required.
    """
    log.info("Fetching Feodo Tracker C2 IPs...")
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
    try:
        r = requests.get(url, headers=HEADERS, timeout=20)
        r.raise_for_status()
        rows = []
        lines = r.text.splitlines()
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) >= 4:
                rows.append({
                    "source":       "feodo_tracker",
                    "attack_type":  "botnet_c2",
                    "ip":           parts[0].strip(),
                    "port":         parts[1].strip(),
                    "date_added":   parts[2].strip(),
                    "malware":      parts[3].strip(),
                    "country":      parts[4].strip() if len(parts) > 4 else "",
                    "host":         parts[5].strip() if len(parts) > 5 else "",
                })
        log.info(f"  Feodo Tracker: {len(rows)} records")
        return rows
    except Exception as e:
        log.warning(f"Feodo fetch failed: {e}")
        return []


# ─────────────────────────────────────────────
# Source 3 — Threat Intelligence (simulated)
# ─────────────────────────────────────────────

def generate_simulated_threats(n: int = 500) -> list[dict]:
    """
    Generates realistic simulated attack data for demonstration.
    Used when live sources are rate-limited or unavailable.
    Mirrors structure of real threat feeds.
    """
    import random
    from datetime import timedelta

    log.info(f"Generating {n} simulated threat records...")

    attack_types = ["exploit", "ddos", "malware", "phishing", "ransomware", "bruteforce", "sqli", "xss"]
    countries_src = ["RU", "CN", "US", "IR", "KP", "UA", "BR", "IN", "DE", "FR", "GB", "NL", "PL", "TR", "ID"]
    countries_tgt = ["US", "DE", "GB", "FR", "JP", "AU", "CA", "NL", "KR", "IT", "ES", "PL", "SE", "CH", "SG"]
    malware_families = ["Emotet", "TrickBot", "QakBot", "Cobalt Strike", "Ryuk", "LockBit", "BlackCat", "Conti"]
    sectors = ["Finance", "Healthcare", "Government", "Energy", "Retail", "Education", "Technology", "Defense"]
    severities = ["low", "medium", "high", "critical"]
    severity_weights = [0.2, 0.4, 0.25, 0.15]

    rows = []
    base_date = datetime.now()
    for i in range(n):
        atype = random.choice(attack_types)
        ts = base_date - timedelta(
            hours=random.randint(0, 72),
            minutes=random.randint(0, 59)
        )
        rows.append({
            "source":           "simulated",
            "attack_id":        f"ATK-{i+1:05d}",
            "attack_type":      atype,
            "timestamp":        ts.strftime("%Y-%m-%d %H:%M:%S"),
            "src_country":      random.choice(countries_src),
            "dst_country":      random.choice(countries_tgt),
            "src_ip":           f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
            "dst_ip":           f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
            "port":             random.choice([80, 443, 22, 3389, 8080, 445, 3306, 1433]),
            "malware_family":   random.choice(malware_families) if atype in ["malware","ransomware"] else "",
            "target_sector":    random.choice(sectors),
            "severity":         random.choices(severities, weights=severity_weights)[0],
            "packets":          random.randint(100, 500000) if atype == "ddos" else random.randint(1, 50),
            "bytes":            random.randint(1000, 50_000_000),
            "blocked":          random.choice([True, False]),
        })

    log.info(f"  Simulated: {len(rows)} records")
    return rows


# ─────────────────────────────────────────────
# Save helpers
# ─────────────────────────────────────────────

def save_csv(rows: list[dict], filename: str) -> Path:
    if not rows:
        log.warning(f"No data to save for {filename}")
        return None
    path = DATA_DIR / filename
    keys = rows[0].keys()
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)
    log.info(f"  Saved {len(rows)} rows → {path}")
    return path


def save_json(data: dict, filename: str) -> Path:
    path = DATA_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    log.info(f"  Saved JSON → {path}")
    return path


# ─────────────────────────────────────────────
# Main pipeline
# ─────────────────────────────────────────────

def run_scraper(use_live: bool = True) -> dict:
    """
    Runs all scrapers and saves raw data.
    Args:
        use_live: if True, attempts live sources before falling back to simulated.
    Returns:
        dict with paths to saved files.
    """
    log.info("=" * 50)
    log.info("CYBER THREAT SCRAPER — Starting")
    log.info("=" * 50)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    all_rows = []

    if use_live:
        # Live scraping
        urlhaus = scrape_urlhaus()
        feodo = scrape_feodo()
        all_rows.extend(urlhaus)
        all_rows.extend(feodo)
        save_csv(urlhaus, f"urlhaus_{ts}.csv")
        save_csv(feodo,   f"feodo_{ts}.csv")
        time.sleep(1)  # polite delay

    # Always add simulated for richer dataset
    simulated = generate_simulated_threats(n=500)
    all_rows.extend(simulated)
    save_csv(simulated, f"simulated_{ts}.csv")

    # Combined raw dump
    save_csv(all_rows, f"combined_raw_{ts}.csv")

    # Metadata
    meta = {
        "scrape_timestamp": ts,
        "total_records": len(all_rows),
        "sources": {
            "urlhaus":    len([r for r in all_rows if r.get("source") == "urlhaus"]),
            "feodo":      len([r for r in all_rows if r.get("source") == "feodo_tracker"]),
            "simulated":  len([r for r in all_rows if r.get("source") == "simulated"]),
        },
        "files": [str(p) for p in DATA_DIR.iterdir()]
    }
    save_json(meta, f"scrape_meta_{ts}.json")

    log.info("=" * 50)
    log.info(f"Scraping complete — {len(all_rows)} total records")
    log.info("=" * 50)
    return meta


if __name__ == "__main__":
    run_scraper(use_live=True)
