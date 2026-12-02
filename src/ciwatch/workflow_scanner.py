"""Static security auditor for GitHub Actions workflows (.github/workflows/*.yml)."""

from __future__ import annotations

import re
from pathlib import Path

from ciwatch.models import Finding, Severity

SHA_PIN_RE = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")

UNTRUSTED_CONTEXT_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.ref|head\.label)|"
    r"comment\.body|"
    r"review\.body|"
    r"review_comment\.body|"
    r"discussion\.(?:title|body)|"
    r"head_commit\.message|"
    r"commits\[\d+\]\.message"
    r")[^}]*\}\}",
    re.IGNORECASE,
)

EXFIL_CMD_RE = re.compile(
    r"(?:"
    r"(?:curl|wget|nc|ncat)\s+[^\n]*(?:\$\{?(?:GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|NPM_TOKEN|PYPI_TOKEN|secrets\.)|\|\s*(?:sh|bash))|"
    r"(?:printenv|env)\b[^\n]*\|\s*(?:curl|wget|nc|base64)|"
    r"base64\s+-d\s*\|\s*(?:sh|bash)|"
    r"\bwfx\b"
    r")",
    re.IGNORECASE,
)

DEBUG_LEAK_RE = re.compile(
    r"(?:show_full_output\s*:\s*true|ACTIONS_STEP_DEBUG\s*:\s*['\"]?true|ACTIONS_RUNNER_DEBUG\s*:\s*['\"]?true)",
    re.IGNORECASE,
)

PR_TARGET_RE = re.compile(r"\bpull_request_target\b")
PR_HEAD_CHECKOUT_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)",
    re.IGNORECASE,
)
WRITE_ALL_RE = re.compile(r"permissions\s*:\s*write-all\b", re.IGNORECASE)
PERMISSIONS_BLOCK_RE = re.compile(r"^\s*permissions\s*:", re.MULTILINE)
SELF_HOSTED_RE = re.compile(r"runs-on\s*:\s*.*self-hosted", re.IGNORECASE)


def discover_workflows(root: Path) -> list[Path]:
    """Find GitHub Actions workflow YAML files under a repository root."""
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    files = list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))
    return sorted(p.resolve() for p in files if p.is_file())


def scan_workflow_file(path: Path) -> list[Finding]:
    """Audit a single GitHub Actions workflow file for security risks."""
    findings: list[Finding] = []
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        findings.append(
            Finding(
                rule_id="CIW000",
                title="Unreadable Workflow File",
                severity=Severity.LOW,
                category="workflow",
                description=f"Could not read {path}: {exc}",
                location=str(path),
            )
        )
        return findings

    lines = content.splitlines()
    has_pr_target = bool(PR_TARGET_RE.search(content))

    # CIW001: pull_request_target + PR head checkout (PwnRequest)
    if has_pr_target and PR_HEAD_CHECKOUT_RE.search(content):
        findings.append(
            Finding(
                rule_id="CIW001",
                title="Critical PwnRequest: pull_request_target Checks Out Untrusted PR Head",
                severity=Severity.CRITICAL,
                category="workflow",
                description=(
                    f"{path.name} triggers on pull_request_target (with secret/write access) "
                    "and checks out github.event.pull_request.head."
                ),
                evidence="pull_request_target + pull_request.head",
                location=str(path),
                remediation="Use pull_request instead of pull_request_target, or never check out PR head code.",
            )
        )

    # CIW004: Missing or overly broad permissions
    if WRITE_ALL_RE.search(content):
        findings.append(
            Finding(
                rule_id="CIW004",
                title="Over-Permissive Workflow Token (write-all)",
                severity=Severity.HIGH,
                category="workflow",
                description=f"{path.name} grants permissions: write-all to GITHUB_TOKEN.",
                evidence="permissions: write-all",
                location=str(path),
                remediation="Scope permissions explicitly (e.g. permissions: { contents: read }).",
            )
        )
    elif not PERMISSIONS_BLOCK_RE.search(content):
        findings.append(
            Finding(
                rule_id="CIW004",
                title="Missing Explicit permissions Block",
                severity=Severity.MEDIUM,
                category="workflow",
                description=f"{path.name} does not declare an explicit least-privilege permissions block.",
                location=str(path),
                remediation="Add top-level 'permissions: read-all' and grant write only where required.",
            )
        )

    # CIW007: Self-hosted runner on PR-triggered workflow
    if SELF_HOSTED_RE.search(content) and ("pull_request" in content or "issue_comment" in content):
        findings.append(
            Finding(
                rule_id="CIW007",
                title="Self-Hosted Runner Exposed to PR / Comment Triggers",
                severity=Severity.HIGH,
                category="workflow",
                description=f"{path.name} runs on a self-hosted runner for external PR/comment events.",
                evidence="runs-on: self-hosted",
                location=str(path),
                remediation="Use ephemeral GitHub-hosted runners for untrusted PR/comment workflows.",
            )
        )

    # Line-by-line checks
    for lineno, line in enumerate(lines, start=1):
        loc = f"{path}:{lineno}"

        # CIW003: Unpinned third-party action
        m_uses = USES_RE.match(line)
        if m_uses:
            ref = m_uses.group(1)
            # Skip local composite/workflow refs (./ or ../) and docker://
            if not ref.startswith(("./", "../", "docker://")) and not SHA_PIN_RE.match(ref):
                findings.append(
                    Finding(
                        rule_id="CIW003",
                        title="Unpinned Third-Party GitHub Action",
                        severity=Severity.HIGH,
                        category="workflow",
                        description=(
                            f"Action '{ref}' is pinned to a mutable tag or branch instead of a 40-char commit SHA."
                        ),
                        evidence=ref,
                        location=loc,
                        remediation="Pin the action to an immutable 40-character commit SHA.",
                    )
                )

        # CIW002: Untrusted github.event.* interpolation (Script / AI Prompt Injection)
        m_ctx = UNTRUSTED_CONTEXT_RE.search(line)
        if m_ctx:
            findings.append(
                Finding(
                    rule_id="CIW002",
                    title="Untrusted GitHub Event Context Injection Risk",
                    severity=Severity.CRITICAL if has_pr_target else Severity.HIGH,
                    category="workflow",
                    description=(
                        "Untrusted user-controlled metadata (PR/issue/comment) is interpolated directly "
                        "into workflow shell or AI-action context."
                    ),
                    evidence=m_ctx.group(0),
                    location=loc,
                    remediation="Pass untrusted values via an intermediate env variable and sanitize before use.",
                )
            )

        # CIW005: Secret-stealer / exfiltration / wfx IOC
        m_exfil = EXFIL_CMD_RE.search(line)
        if m_exfil:
            findings.append(
                Finding(
                    rule_id="CIW005",
                    title="Suspicious Secret Exfiltration or CI Stealer Pattern",
                    severity=Severity.CRITICAL,
                    category="workflow",
                    description="Detected outbound secret exfiltration, curl|sh, or wfx-style CI stealer indicator.",
                    evidence=m_exfil.group(0)[:120],
                    location=loc,
                    remediation="Audit this workflow step immediately and rotate any exposed CI/cloud/AI secrets.",
                )
            )

        # CIW006: AI-in-CI verbose debug secret leak
        m_dbg = DEBUG_LEAK_RE.search(line)
        if m_dbg:
            findings.append(
                Finding(
                    rule_id="CIW006",
                    title="Verbose Debug / AI Output Flag Risks Secret Exposure in Logs",
                    severity=Severity.HIGH,
                    category="workflow",
                    description="Debug or full-output flags can dump environment variables and API keys into public logs.",
                    evidence=m_dbg.group(0),
                    location=loc,
                    remediation="Disable show_full_output and runner debug flags in production workflows.",
                )
            )

    return findings
