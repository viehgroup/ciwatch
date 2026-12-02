"""Git history forensics for detecting wfx-style CI tampering and reverted backdoors."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ciwatch.models import Finding, Severity

SUSPICIOUS_COMMIT_MSG_RE = re.compile(
    r"(?:docs:\s*dependency\s+audit\s+notes|\bwfx\b|ci\s+secret\s+audit)",
    re.IGNORECASE,
)

REVERT_MSG_RE = re.compile(r"^Revert\s+\"(.+)\"$", re.IGNORECASE)
POSTINSTALL_DIFF_RE = re.compile(r"^\+.*\"(?:postinstall|preinstall|prepare)\"\s*:", re.MULTILINE)


def _run_git(repo: Path, args: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None


def hunt_git_tampering(repo_path: Path, limit: int = 100) -> list[Finding]:
    """Inspect git log for reverted workflow edits, wfx IOCs, and postinstall hooks."""
    findings: list[Finding] = []
    log_out = _run_git(
        repo_path,
        ["log", f"-n{limit}", "--name-only", "--pretty=format:__COMMIT__|%H|%ct|%an|%s"],
    )
    if log_out is None:
        return findings

    commits: list[dict[str, object]] = []
    current: dict[str, object] | None = None

    for line in log_out.splitlines():
        if line.startswith("__COMMIT__|"):
            if current is not None:
                commits.append(current)
            parts = line.split("|", 4)
            current = {
                "sha": parts[1] if len(parts) > 1 else "",
                "ts": int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0,
                "author": parts[3] if len(parts) > 3 else "",
                "subject": parts[4] if len(parts) > 4 else "",
                "files": [],
            }
        elif line.strip() and current is not None:
            files = current["files"]
            assert isinstance(files, list)
            files.append(line.strip())

    if current is not None:
        commits.append(current)

    reverted_subjects: set[str] = set()
    for c in commits:
        subj = str(c["subject"])
        sha = str(c["sha"])
        files = [str(f) for f in c["files"]]  # type: ignore[union-attr]

        # FOR001: Known campaign commit message IOCs
        if SUSPICIOUS_COMMIT_MSG_RE.search(subj):
            findings.append(
                Finding(
                    rule_id="FOR001",
                    title="Known CI Secret-Stealer Campaign Commit Indicator",
                    severity=Severity.CRITICAL,
                    category="forensics",
                    description=f"Commit {sha[:8]} matches a known CI stealer campaign pattern: '{subj}'.",
                    evidence=f"{sha[:8]}: {subj}",
                    location=f"git:{sha[:8]}",
                    remediation="Inspect commit diff, rotate all repo/cloud/AI secrets, and audit GitHub audit logs.",
                )
            )

        # Track reverted commits
        m_rev = REVERT_MSG_RE.match(subj)
        if m_rev:
            reverted_subjects.add(m_rev.group(1))
            if any(f.startswith(".github/workflows/") for f in files):
                findings.append(
                    Finding(
                        rule_id="FOR002",
                        title="Reverted GitHub Actions Workflow Commit Detected",
                        severity=Severity.HIGH,
                        category="forensics",
                        description=(
                            f"Commit {sha[:8]} reverted a workflow change ('{subj}'). "
                            "Attackers like wfx inject workflows, harvest CI secrets, and revert within minutes."
                        ),
                        evidence=f"{sha[:8]} ({', '.join(files[:3])})",
                        location=f"git:{sha[:8]}",
                        remediation="Inspect the original commit diff and rotate all GitHub/cloud/AI secrets if unauthorized.",
                    )
                )

    # FOR003: Check recent commits touching package.json for newly added postinstall hooks
    for c in commits[:30]:
        sha = str(c["sha"])
        files = [str(f) for f in c["files"]]  # type: ignore[union-attr]
        if any(f.endswith("package.json") for f in files):
            diff = _run_git(repo_path, ["show", "--pretty=format:", sha, "--", "*package.json"])
            if diff and POSTINSTALL_DIFF_RE.search(diff):
                findings.append(
                    Finding(
                        rule_id="FOR003",
                        title="Install-Time Hook Added to package.json in Recent History",
                        severity=Severity.HIGH,
                        category="forensics",
                        description=f"Commit {sha[:8]} added a preinstall/postinstall/prepare hook in package.json.",
                        evidence=f"{sha[:8]}: {c['subject']}",
                        location=f"git:{sha[:8]}",
                        remediation="Verify the install script is legitimate and not a credential stealer.",
                    )
                )

    return findings
