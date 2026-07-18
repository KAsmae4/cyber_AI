"""
run_pipeline.py
---------------
One-command runner: scrape → clean → launch dashboard.

Usage:
    python run_pipeline.py              # full pipeline + start dashboard
    python run_pipeline.py --skip-scrape  # clean + dashboard (reuse existing raw data)
    python run_pipeline.py --only-scrape  # scrape only
    python run_pipeline.py --only-clean   # clean only
"""

import argparse
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))


def banner(msg: str):
    print("\n" + "═" * 55)
    print(f"  {msg}")
    print("═" * 55)


def run_scraper(live: bool = True):
    banner("STEP 1 — SCRAPING THREAT DATA")
    from scraper.scraper import run_scraper as _scrape
    meta = _scrape(use_live=live)
    print(f"\n  ✔  {meta['total_records']} total records collected")
    return meta


def run_cleaner(input_path: str = None):
    banner("STEP 2 — CLEANING & PREPROCESSING")
    from cleaner.cleaner import run_pipeline
    result = run_pipeline(input_path)
    print(f"\n  ✔  {result['rows']} clean rows × {result['columns']} columns")
    print(f"  ✔  Clean CSV → {result['latest_csv']}")
    return result


def launch_dashboard():
    banner("STEP 3 — LAUNCHING STREAMLIT DASHBOARD")
    print("  ➜  Starting at:  http://localhost:8501\n")
    app_path = ROOT / "dashboard" / "app.py"
    subprocess.run(
        [sys.executable, "-m", "streamlit", "run", str(app_path),
         "--server.port", "8501",
         "--server.headless", "false",
         "--theme.base", "dark",
         "--theme.backgroundColor", "#050a14",
         "--theme.secondaryBackgroundColor", "#070f1e",
         "--theme.textColor", "#c8d8f0",
         "--theme.primaryColor", "#33aaff",
         ],
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description="Cyber Threat Pipeline Runner")
    parser.add_argument("--skip-scrape",  action="store_true", help="Skip scraping step")
    parser.add_argument("--only-scrape",  action="store_true", help="Only scrape, no clean or dashboard")
    parser.add_argument("--only-clean",   action="store_true", help="Only clean, no scrape or dashboard")
    parser.add_argument("--no-live",      action="store_true", help="Use simulated data only (no HTTP requests)")
    parser.add_argument("--no-dashboard", action="store_true", help="Skip dashboard launch")
    parser.add_argument("--input",        type=str, default=None, help="Path to specific raw CSV for cleaning")
    args = parser.parse_args()

    banner("CYBER THREAT DATA PIPELINE")
    print("  Scraper  → URLhaus, Feodo Tracker + simulated data")
    print("  Cleaner  → Pandas: dedup, types, encode, scale, validate")
    print("  Dashboard→ Streamlit + Plotly: maps, charts, live feed")

    if args.only_scrape:
        run_scraper(live=not args.no_live)
        return

    if args.only_clean:
        run_cleaner(args.input)
        return

    if not args.skip_scrape:
        run_scraper(live=not args.no_live)

    run_cleaner(args.input)

    if not args.no_dashboard:
        launch_dashboard()


if __name__ == "__main__":
    main()
