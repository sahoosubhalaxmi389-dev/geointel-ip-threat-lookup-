import csv
import hashlib
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

from lookup import lookup_ip

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
RESULTS_FILE = BASE_DIR / "results.csv"


def hash_file(path):
    """Calculate the SHA-256 fingerprint of a file."""
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            digest.update(chunk)

    return digest.hexdigest()


def read_logs(path):
    """Read log events from a CSV file and validate its structure."""
    with open(path, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        required = {"timestamp", "ip", "event"}

        if not required.issubset(reader.fieldnames or []):
            raise ValueError(
                "CSV must contain timestamp, ip and event columns."
            )

        for row_number, row in enumerate(reader, start=2):
            if any(row.get(key) is None for key in required):
                raise ValueError(f"Incomplete CSV row at line {row_number}.")

            timestamp = row["timestamp"].strip()
            ip = row["ip"].strip()
            event = row["event"].strip()

            if not ip or not event:
                raise ValueError(f"Empty IP or event at line {row_number}.")

            yield timestamp, ip, event


def analyse(path, cache):
    """Enrich log events with IP information and save the merged data."""
    rows = list(read_logs(path))

    if not rows:
        raise ValueError("The log file contains no events.")

    events = pd.DataFrame(
        rows,
        columns=["timestamp", "ip", "event"]
    )

    unique_ips = sorted(set(events["ip"]))
    lookup_records = [
        lookup_ip(ip, cache)
        for ip in unique_ips
    ]

    locations = pd.DataFrame(lookup_records)
    merged = events.merge(locations, on="ip", how="left")

    for field in ["country", "city", "network", "status"]:
        if field in merged.columns:
            merged[field] = merged[field].fillna("Unknown")

    merged["timestamp"] = pd.to_datetime(
        merged["timestamp"],
        errors="coerce"
    )

    merged.to_csv(RESULTS_FILE, index=False)
    print(f"Detailed results saved to: {RESULTS_FILE}")

    return merged


def summary(data):
    """Print event counts grouped by country and network."""
    country_counts = (
        data.groupby("country")
        .size()
        .sort_values(ascending=False)
    )
    network_counts = (
        data.groupby("network")
        .size()
        .sort_values(ascending=False)
    )

    print("\nEvents by country:\n", country_counts)
    print("\nEvents by network:\n", network_counts)

    return country_counts, network_counts


def charts(data):
    """Create country, coordinate and timeline charts."""
    OUTPUT_DIR.mkdir(exist_ok=True)
    country_counts, _ = summary(data)

    plt.figure(figsize=(9, 5))
    country_counts.plot(kind="bar")
    plt.title("Events by Country")
    plt.xlabel("Country")
    plt.ylabel("Event Count")
    plt.xticks(rotation=35, ha="right")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "country.png", dpi=150)
    plt.close()

    points = data.dropna(subset=["latitude", "longitude"]).copy()
    points["latitude"] = pd.to_numeric(points["latitude"], errors="coerce")
    points["longitude"] = pd.to_numeric(points["longitude"], errors="coerce")
    points = points.dropna(subset=["latitude", "longitude"])

    plt.figure(figsize=(8, 5))
    if points.empty:
        plt.text(
            0.5, 0.5, "No location data available",
            ha="center", va="center",
            transform=plt.gca().transAxes
        )
    else:
        plt.scatter(points["longitude"], points["latitude"])
    plt.xlabel("Longitude")
    plt.ylabel("Latitude")
    plt.title("Approximate IP Location Coordinates")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "locations.png", dpi=150)
    plt.close()

    valid_times = data["timestamp"].dropna()
    hourly_counts = (
        valid_times.dt.floor("h")
        .value_counts()
        .sort_index()
    )

    plt.figure(figsize=(9, 5))
    if hourly_counts.empty:
        plt.text(
            0.5, 0.5, "No valid timestamps",
            ha="center", va="center",
            transform=plt.gca().transAxes
        )
    else:
        hourly_counts.plot(marker="o")
    plt.title("Events Over Time")
    plt.xlabel("Hour")
    plt.ylabel("Event Count")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "timeline.png", dpi=150)
    plt.close()

    print(f"Charts saved in: {OUTPUT_DIR}")


def report(data, evidence_path, hash_before):
    """Write a summary report using the calculated results."""
    OUTPUT_DIR.mkdir(exist_ok=True)
    hash_after = hash_file(evidence_path)
    country_counts, network_counts = summary(data)

    lines = [
        "GEOINTEL FORENSIC SUMMARY",
        "=" * 30,
        f"Evidence file: {evidence_path}",
        f"Total events: {len(data)}",
        f"Distinct IP strings: {data['ip'].nunique()}",
        f"Invalid timestamps: {data['timestamp'].isna().sum()}",
        "",
        "Lookup statuses:",
        data["status"].value_counts().to_string(),
        "",
        "Country counts:",
        country_counts.to_string(),
        "",
        "Network counts:",
        network_counts.to_string(),
        "",
        "Event types:",
        data["event"].value_counts().to_string(),
        "",
        f"SHA-256 before analysis: {hash_before}",
        f"SHA-256 after analysis:  {hash_after}",
        f"Hashes match: {hash_before == hash_after}",
        "",
        "Limitations:",
        "- IP geolocation is approximate and may be inaccurate.",
        "- An IP address does not identify a specific person.",
        "- VPNs, proxies and shared networks can obscure origin.",
        "- Sample events are synthetic; API results may be unavailable.",
        "- This tool does not determine whether an IP is malicious."
    ]

    report_path = OUTPUT_DIR / "report.txt"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Report saved to: {report_path}")
