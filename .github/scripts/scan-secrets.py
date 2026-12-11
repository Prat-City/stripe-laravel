#!/usr/bin/env python3
"""Scan Git commits with TruffleHog; print locations, never credential values.

SCAN_BASE/SCAN_HEAD select the new commit range. Without a base, scan only
the latest commit. An unavailable explicit base fails instead of scanning history.
--local-binary allows using an installed TruffleHog.
No application dependencies, repository secrets, or provider verification needed.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


# Official TruffleHog 3.100.0 image, pinned to its immutable multi-platform digest.
IMAGE = (
    "ghcr.io/trufflesecurity/trufflehog@"
    "sha256:8fd07ea46a3f59583c4d50f006d8cf150530141b28969c3c34cc455cb9165a6b"
)


def git(*args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-binary", help="Use a local scanner instead of Docker")
    args = parser.parse_args()
    root = Path(git("rev-parse", "--show-toplevel"))
    head = git("rev-parse", "--verify", os.environ.get("SCAN_HEAD") or "HEAD")
    base = os.environ.get("SCAN_BASE", "")
    if base and set(base) != {"0"}:
        try:
            base = git("merge-base", base, head)
        except subprocess.CalledProcessError:
            print("Scan base unavailable; refusing to scan full history. Scan did not pass.")
            return 1
    else:
        try:
            base = git("rev-parse", "--verify", f"{head}^")
        except subprocess.CalledProcessError:
            # An initial commit has no parent: bound the scan to that one commit.
            base = ""

    if base == head:
        print("No new commits to scan.")
        return 0

    if args.local_binary:
        command = [args.local_binary, "git", root.as_uri()]
    else:
        command = [
            "docker", "run", "--rm", "--network", "none",
            "--volume", f"{root}:/repo:ro", IMAGE, "git", "file:///repo",
        ]
    command += [
        "--branch", head, "--json", "--no-verification", "--no-update",
        "--fail", "--fail-on-scan-errors", "--no-ignore-tag",
    ]
    if base:
        command += ["--since-commit", base]
    else:
        command += ["--max-depth", "1"]
    print(f"Scanning new additions at {head[:12]}.", flush=True)

    # Raw output can contain credentials, including in diagnostics. Keep both
    # streams in temporary private files; never upload them or print raw errors.
    with tempfile.TemporaryFile(mode="w+t") as findings, tempfile.TemporaryFile() as diagnostics:
        result = subprocess.run(command, stdout=findings, stderr=diagnostics)
        findings.seek(0)
        count = 0
        for line in findings:
            finding = json.loads(line)
            location = finding.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
            # JSON escaping prevents filenames from injecting workflow commands.
            print(json.dumps({
                "detector": finding.get("DetectorName", "unknown"),
                "file": location.get("file", "(commit metadata)"),
                "line": location.get("line"),
                "commit": location.get("commit"),
            }, ensure_ascii=True))
            count += 1

    if result.returncode not in (0, 183):
        print(f"Scanner failed (exit {result.returncode}); scan did not pass.")
        return 1
    if count or result.returncode == 183:
        print(f"Potential credentials detected ({count} findings). Review the listed commits locally.")
        return 1
    print("No credentials detected in the scanned commits.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError):
        # Exception text or subprocess output might contain raw credentials.
        print("Secret scan could not complete; scan did not pass.")
        raise SystemExit(1)
