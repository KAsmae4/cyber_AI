"""
cleaner.py
----------
Full data cleaning & preprocessing pipeline using Pandas.
Implements every step from the architecture diagram:
  1. Handle missing values
  2. Remove duplicates
  3. Fix data types
  4. Handle inconsistent values
  5. Encode categorical variables
  6. Scaling / normalization
  7. Feature formatting
  8. Data validation
  9. Export clean CSV

Run:
    python cleaner/cleaner.py --input data/raw/combined_raw_YYYYMMDD_HHMMSS.csv
    python cleaner/cleaner.py          # auto-finds latest raw file
"""

import argparse
import logging
import json
import re
import os
import glob
from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, MinMaxScaler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

RAW_DIR   = Path(__file__).parent.parent / "data" / "raw"
CLEAN_DIR = Path(__file__).parent.parent / "data" / "clean"
CLEAN_DIR.mkdir(parents=True, exist_ok=True)


# ─────────────────────────────────────────────
# Step 0 — Load
# ─────────────────────────────────────────────

def load_latest_raw() -> pd.DataFrame:
    """Auto-detect and load the most recent combined_raw CSV."""
    files = sorted(RAW_DIR.glob("combined_raw_*.csv"))
    if not files:
        # Fall back to any CSV in raw dir
        files = sorted(RAW_DIR.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No raw CSV found in {RAW_DIR}. Run scraper first.")
    path = files[-1]
    log.info(f"Loading raw data: {path}")
    df = pd.read_csv(path, low_memory=False)
    log.info(f"  Loaded {len(df)} rows × {len(df.columns)} columns")
    return df, path


def load_csv(path: str) -> pd.DataFrame:
    log.info(f"Loading: {path}")
    df = pd.read_csv(path, low_memory=False)
    log.info(f"  {len(df)} rows × {len(df.columns)} columns")
    return df


# ─────────────────────────────────────────────
# Step 1 — Handle missing values
# ─────────────────────────────────────────────

def handle_missing(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 1: Handling missing values...")
    before = df.isnull().sum().sum()

    # String columns — fill with 'unknown'
    str_cols = df.select_dtypes(include="object").columns
    df[str_cols] = df[str_cols].fillna("unknown")

    # Numeric columns — fill with median (robust to outliers)
    num_cols = df.select_dtypes(include=[np.number]).columns
    for col in num_cols:
        median = df[col].median()
        df[col] = df[col].fillna(median)

    # Boolean columns
    bool_cols = df.select_dtypes(include="bool").columns
    df[bool_cols] = df[bool_cols].fillna(False)

    after = df.isnull().sum().sum()
    log.info(f"  Missing values: {before} → {after}")
    return df


# ─────────────────────────────────────────────
# Step 2 — Remove duplicates
# ─────────────────────────────────────────────

def remove_duplicates(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 2: Removing duplicates...")
    before = len(df)

    # Full row duplicates
    df = df.drop_duplicates()

    # IP+timestamp duplicates (if columns exist)
    if {"src_ip", "dst_ip", "timestamp"}.issubset(df.columns):
        df = df.drop_duplicates(subset=["src_ip", "dst_ip", "timestamp"], keep="first")

    after = len(df)
    log.info(f"  Rows: {before} → {after} (removed {before - after} duplicates)")
    return df


# ─────────────────────────────────────────────
# Step 3 — Fix data types
# ─────────────────────────────────────────────

def fix_dtypes(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 3: Fixing data types...")

    # Timestamps
    for col in ["timestamp", "date_added"]:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], errors="coerce")
            df[col] = df[col].fillna(pd.Timestamp.now())
            log.info(f"  '{col}' → datetime")

    # Numeric coercion
    for col in ["port", "packets", "bytes"]:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)

    # Boolean
    if "blocked" in df.columns:
        if df["blocked"].dtype == object:
            df["blocked"] = df["blocked"].map(
                {"True": True, "False": False, "true": True, "false": False}
            ).fillna(False).astype(bool)

    return df


# ─────────────────────────────────────────────
# Step 4 — Handle inconsistent values
# ─────────────────────────────────────────────

COUNTRY_ALIASES = {
    "united states": "US", "united states of america": "US", "usa": "US",
    "russia": "RU", "russian federation": "RU",
    "china": "CN", "people's republic of china": "CN",
    "united kingdom": "GB", "uk": "GB",
    "iran": "IR", "islamic republic of iran": "IR",
    "korea (democratic people's republic of)": "KP", "north korea": "KP",
    "korea, republic of": "KR", "south korea": "KR",
    "": "unknown",
}

ATTACK_TYPE_ALIASES = {
    "botnet_c2": "botnet", "bot": "botnet",
    "sql injection": "sqli", "sql_injection": "sqli",
    "cross-site scripting": "xss", "cross site scripting": "xss",
    "distributed denial of service": "ddos",
    "ransom": "ransomware",
    "phish": "phishing",
}

def fix_inconsistencies(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 4: Fixing inconsistent values...")

    # Normalize country codes
    for col in ["src_country", "dst_country", "country"]:
        if col in df.columns:
            df[col] = (
                df[col].astype(str)
                .str.strip()
                .str.upper()
                .replace({k.upper(): v for k, v in COUNTRY_ALIASES.items()})
            )
            # Validate ISO 2-letter; mark others as 'OT' (Other)
            df[col] = df[col].apply(
                lambda x: x if (isinstance(x, str) and len(x) == 2 and x.isalpha()) else "OT"
            )

    # Normalize attack types
    if "attack_type" in df.columns:
        df["attack_type"] = (
            df["attack_type"].astype(str)
            .str.strip()
            .str.lower()
            .replace(ATTACK_TYPE_ALIASES)
        )
        valid_types = {"exploit", "ddos", "malware", "phishing", "ransomware",
                       "bruteforce", "sqli", "xss", "botnet", "unknown"}
        df["attack_type"] = df["attack_type"].apply(
            lambda x: x if x in valid_types else "unknown"
        )

    # Normalize severity
    if "severity" in df.columns:
        df["severity"] = (
            df["severity"].astype(str).str.strip().str.lower()
        )
        valid_sev = {"low", "medium", "high", "critical"}
        df["severity"] = df["severity"].apply(lambda x: x if x in valid_sev else "medium")

    # Validate IPs (basic)
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    for col in ["src_ip", "dst_ip", "ip"]:
        if col in df.columns:
            df[col] = df[col].astype(str).apply(
                lambda x: x if ip_pattern.match(x) else "0.0.0.0"
            )

    # Trim all string columns
    str_cols = df.select_dtypes(include="object").columns
    for col in str_cols:
        df[col] = df[col].astype(str).str.strip()

    log.info("  Inconsistencies resolved")
    return df


# ─────────────────────────────────────────────
# Step 5 — Encode categorical variables
# ─────────────────────────────────────────────

def encode_categoricals(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 5: Encoding categorical variables...")
    encoders = {}

    cat_cols = ["attack_type", "severity", "target_sector", "source"]
    for col in cat_cols:
        if col in df.columns:
            le = LabelEncoder()
            df[f"{col}_enc"] = le.fit_transform(df[col].astype(str))
            encoders[col] = list(le.classes_)
            log.info(f"  '{col}' → {col}_enc ({len(le.classes_)} classes)")

    # One-hot for attack_type (useful for ML)
    if "attack_type" in df.columns:
        dummies = pd.get_dummies(df["attack_type"], prefix="type")
        df = pd.concat([df, dummies], axis=1)
        log.info(f"  One-hot encoded attack_type: {list(dummies.columns)}")

    # Save encoder mapping
    enc_path = CLEAN_DIR / "encoders.json"
    with open(enc_path, "w") as f:
        json.dump(encoders, f, indent=2)
    log.info(f"  Encoder mapping saved → {enc_path}")

    return df


# ─────────────────────────────────────────────
# Step 6 — Scaling / normalization
# ─────────────────────────────────────────────

def scale_features(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 6: Scaling numeric features...")
    scale_cols = [c for c in ["packets", "bytes"] if c in df.columns]
    if scale_cols:
        scaler = MinMaxScaler()
        scaled = scaler.fit_transform(df[scale_cols])
        for i, col in enumerate(scale_cols):
            df[f"{col}_scaled"] = scaled[:, i]
        log.info(f"  Min-Max scaled: {scale_cols}")

    # Log transform for skewed distributions
    for col in ["bytes", "packets"]:
        if col in df.columns:
            df[f"{col}_log"] = np.log1p(df[col])
    return df


# ─────────────────────────────────────────────
# Step 7 — Feature engineering
# ─────────────────────────────────────────────

def feature_engineering(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Step 7: Feature engineering...")

    # Time features
    if "timestamp" in df.columns:
        df["hour"]       = df["timestamp"].dt.hour
        df["day_of_week"]= df["timestamp"].dt.dayofweek
        df["is_weekend"] = df["day_of_week"].isin([5, 6]).astype(int)
        df["is_nighttime"]= df["hour"].between(22, 6).astype(int)  # 22:00–06:00
        log.info("  Time features: hour, day_of_week, is_weekend, is_nighttime")

    # Severity score (numeric)
    sev_map = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    if "severity" in df.columns:
        df["severity_score"] = df["severity"].map(sev_map).fillna(2)

    # Attack direction (if both countries available)
    if {"src_country", "dst_country"}.issubset(df.columns):
        df["same_country"] = (df["src_country"] == df["dst_country"]).astype(int)
        df["attack_pair"]  = df["src_country"] + "→" + df["dst_country"]

    # Port classification
    if "port" in df.columns:
        def classify_port(p):
            p = int(p)
            if p in [80, 443, 8080, 8443]: return "web"
            if p in [22, 23]: return "remote_access"
            if p in [3306, 5432, 1433, 27017]: return "database"
            if p in [445, 139, 137]: return "smb"
            if p in [3389]: return "rdp"
            if p < 1024: return "well_known"
            return "high_port"
        df["port_category"] = df["port"].apply(classify_port)
        log.info("  Port classification added")

    return df


# ─────────────────────────────────────────────
# Step 8 — Validation
# ─────────────────────────────────────────────

def validate(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    log.info("Step 8: Validating dataset...")
    report = {
        "total_rows": len(df),
        "total_columns": len(df.columns),
        "null_count": int(df.isnull().sum().sum()),
        "duplicate_rows": int(df.duplicated().sum()),
        "columns": list(df.columns),
        "dtypes": {col: str(dtype) for col, dtype in df.dtypes.items()},
        "value_counts": {}
    }

    for col in ["attack_type", "severity", "src_country", "dst_country"]:
        if col in df.columns:
            report["value_counts"][col] = df[col].value_counts().head(10).to_dict()

    # Assertions
    assert report["null_count"] == 0, f"Still have {report['null_count']} nulls!"
    assert report["duplicate_rows"] == 0, f"Still have {report['duplicate_rows']} duplicates!"
    log.info(f"  Validation PASSED — {report['total_rows']} rows, {report['total_columns']} columns")
    return df, report


# ─────────────────────────────────────────────
# Step 9 — Export
# ─────────────────────────────────────────────

def export(df: pd.DataFrame, report: dict) -> dict:
    log.info("Step 9: Exporting clean data...")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    csv_path  = CLEAN_DIR / f"clean_threats_{ts}.csv"
    json_path = CLEAN_DIR / f"validation_report_{ts}.json"
    # Also keep a 'latest' symlink-style file
    latest_path = CLEAN_DIR / "clean_threats_latest.csv"

    df.to_csv(csv_path, index=False)
    df.to_csv(latest_path, index=False)

    with open(json_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    log.info(f"  Clean CSV  → {csv_path}")
    log.info(f"  Report     → {json_path}")
    log.info(f"  Latest CSV → {latest_path}")

    return {
        "clean_csv": str(csv_path),
        "latest_csv": str(latest_path),
        "validation_report": str(json_path),
        "rows": len(df),
        "columns": len(df.columns),
    }


# ─────────────────────────────────────────────
# Full pipeline
# ─────────────────────────────────────────────

def run_pipeline(input_path: str = None) -> dict:
    log.info("=" * 50)
    log.info("DATA CLEANING PIPELINE — Starting")
    log.info("=" * 50)

    if input_path:
        df = load_csv(input_path)
    else:
        df, _ = load_latest_raw()

    df = handle_missing(df)
    df = remove_duplicates(df)
    df = fix_dtypes(df)
    df = fix_inconsistencies(df)
    df = encode_categoricals(df)
    df = scale_features(df)
    df = feature_engineering(df)
    df, report = validate(df)
    result = export(df, report)

    log.info("=" * 50)
    log.info(f"Pipeline complete: {result['rows']} rows, {result['columns']} columns")
    log.info("=" * 50)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cyber Threat Data Cleaning Pipeline")
    parser.add_argument("--input", type=str, default=None, help="Path to raw CSV (auto-detects latest if omitted)")
    args = parser.parse_args()
    run_pipeline(args.input)
