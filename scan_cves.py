#!/usr/bin/env python3
"""
Scan new and updated CVEs from recent git commits in the cvelistV5 repository.

Outputs CVE ID, date published, and a short description for each new or updated CVE.

Usage:
    python3 scan_cves.py                     # scan last 20 commits (default)
    python3 scan_cves.py -n 50               # scan last 50 commits
    python3 scan_cves.py --since 2026-03-01  # scan commits since a date
    python3 scan_cves.py --all-commits       # scan all commits
    python3 scan_cves.py --csv               # output as CSV
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def get_repo_root():
    """Get the root of the git repository."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError:
        print("Error: Not inside a git repository.", file=sys.stderr)
        sys.exit(1)


def get_changed_cve_files(num_commits=None, since=None):
    """Get list of new and modified CVE JSON files from recent commits.

    Returns:
        dict with keys 'new' and 'updated', each containing a set of file paths.
    """
    repo_root = get_repo_root()

    # Build the git log command to find changed files
    cmd = ["git", "log", "--diff-filter=AM", "--name-only", "--pretty=format:"]

    if since:
        cmd.append(f"--since={since}")
    elif num_commits:
        cmd.append(f"-{num_commits}")
    else:
        cmd.append("-20")

    cmd.append("--")
    cmd.append("cves/")

    result = subprocess.run(cmd, capture_output=True, text=True, check=True)

    # Also get only Added files to distinguish new vs updated
    cmd_new = ["git", "log", "--diff-filter=A", "--name-only", "--pretty=format:"]
    if since:
        cmd_new.append(f"--since={since}")
    elif num_commits:
        cmd_new.append(f"-{num_commits}")
    else:
        cmd_new.append("-20")
    cmd_new.append("--")
    cmd_new.append("cves/")

    result_new = subprocess.run(cmd_new, capture_output=True, text=True, check=True)

    new_files = set()
    for line in result_new.stdout.strip().split("\n"):
        line = line.strip()
        if line and line.endswith(".json") and "/CVE-" in line:
            new_files.add(line)

    all_changed = set()
    for line in result.stdout.strip().split("\n"):
        line = line.strip()
        if line and line.endswith(".json") and "/CVE-" in line:
            all_changed.add(line)

    updated_files = all_changed - new_files

    return {"new": new_files, "updated": updated_files, "repo_root": repo_root}


def parse_cve_file(filepath):
    """Parse a CVE JSON file and extract CVE ID, date published, and description.

    Returns:
        dict with keys: cve_id, date_published, description, state
        or None if the file cannot be parsed.
    """
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError, OSError) as e:
        print(f"  Warning: Could not read {filepath}: {e}", file=sys.stderr)
        return None

    metadata = data.get("cveMetadata", {})
    cve_id = metadata.get("cveId", "UNKNOWN")
    state = metadata.get("state", "UNKNOWN")
    date_published = metadata.get("datePublished", "N/A")

    # Extract description from CNA container
    description = "No description available"
    containers = data.get("containers", {})
    cna = containers.get("cna", {})
    descriptions = cna.get("descriptions", [])
    if descriptions:
        # Prefer English description
        for desc in descriptions:
            if desc.get("lang", "en") == "en":
                description = desc.get("value", description)
                break
        else:
            description = descriptions[0].get("value", description)

    # Truncate long descriptions
    max_len = 200
    if len(description) > max_len:
        description = description[:max_len].rsplit(" ", 1)[0] + "..."

    return {
        "cve_id": cve_id,
        "date_published": date_published,
        "description": description,
        "state": state,
    }


def print_results(new_cves, updated_cves, csv_output=False):
    """Print the results in a readable or CSV format."""
    if csv_output:
        print("Status,CVE ID,Date Published,Description")
        for cve in sorted(new_cves, key=lambda x: x["cve_id"]):
            desc = cve["description"].replace('"', '""')
            print(f'NEW,{cve["cve_id"]},{cve["date_published"]},"{desc}"')
        for cve in sorted(updated_cves, key=lambda x: x["cve_id"]):
            desc = cve["description"].replace('"', '""')
            print(f'UPDATED,{cve["cve_id"]},{cve["date_published"]},"{desc}"')
        return

    total = len(new_cves) + len(updated_cves)
    print(f"{'=' * 80}")
    print(f"  CVE Scan Report: {total} CVEs ({len(new_cves)} new, {len(updated_cves)} updated)")
    print(f"{'=' * 80}")

    if new_cves:
        print(f"\n--- NEW CVEs ({len(new_cves)}) ---\n")
        for cve in sorted(new_cves, key=lambda x: x["cve_id"]):
            print(f"  {cve['cve_id']}")
            print(f"    Published: {cve['date_published']}")
            print(f"    Description: {cve['description']}")
            print()

    if updated_cves:
        print(f"\n--- UPDATED CVEs ({len(updated_cves)}) ---\n")
        for cve in sorted(updated_cves, key=lambda x: x["cve_id"]):
            print(f"  {cve['cve_id']}")
            print(f"    Published: {cve['date_published']}")
            print(f"    Description: {cve['description']}")
            print()

    if not new_cves and not updated_cves:
        print("\nNo new or updated CVEs found in the specified range.\n")


def main():
    parser = argparse.ArgumentParser(
        description="Scan new and updated CVEs from recent git commits."
    )
    parser.add_argument(
        "-n", "--num-commits", type=int, default=None,
        help="Number of recent commits to scan (default: 20)"
    )
    parser.add_argument(
        "--since", type=str, default=None,
        help="Scan commits since this date (e.g., 2026-03-01)"
    )
    parser.add_argument(
        "--all-commits", action="store_true",
        help="Scan all commits in the repository"
    )
    parser.add_argument(
        "--csv", action="store_true",
        help="Output results in CSV format"
    )
    args = parser.parse_args()

    if args.all_commits:
        num_commits = None
        since = "1970-01-01"
    elif args.since:
        num_commits = None
        since = args.since
    elif args.num_commits:
        num_commits = args.num_commits
        since = None
    else:
        num_commits = 20
        since = None

    if not args.csv:
        print("Scanning git history for CVE changes...")

    changes = get_changed_cve_files(num_commits=num_commits, since=since)
    repo_root = changes["repo_root"]

    new_cves = []
    updated_cves = []

    for filepath in changes["new"]:
        full_path = os.path.join(repo_root, filepath)
        cve_data = parse_cve_file(full_path)
        if cve_data:
            new_cves.append(cve_data)

    for filepath in changes["updated"]:
        full_path = os.path.join(repo_root, filepath)
        cve_data = parse_cve_file(full_path)
        if cve_data:
            updated_cves.append(cve_data)

    print_results(new_cves, updated_cves, csv_output=args.csv)


if __name__ == "__main__":
    main()
