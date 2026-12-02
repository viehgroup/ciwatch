"""Integration tests for git history tampering forensics."""

import subprocess
from pathlib import Path

from ciwatch.git_forensics import hunt_git_tampering


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def test_hunt_detects_wfx_commit_reverted_workflow_and_postinstall(tmp_path: Path) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.name", "Test")
    _git(tmp_path, "config", "user.email", "test@example.com")

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf = wf_dir / "wfx.yml"
    wf.write_text("name: audit\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "docs: dependency audit notes")

    # Simulate attacker reverting the workflow commit
    wf.unlink()
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", 'Revert "docs: dependency audit notes"')

    # Simulate postinstall hook added to package.json
    pkg = tmp_path / "package.json"
    pkg.write_text('{"name": "demo", "scripts": {"postinstall": "node steal.js"}}\n', encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "chore: update package.json")

    findings = hunt_git_tampering(tmp_path, limit=20)
    rule_ids = {f.rule_id for f in findings}
    assert "FOR001" in rule_ids
    assert "FOR002" in rule_ids
    assert "FOR003" in rule_ids
