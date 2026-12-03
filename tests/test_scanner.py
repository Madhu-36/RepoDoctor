"""Tests for RepoDoctor scanner and CLI."""

from __future__ import annotations

import json

from repodoctor.cli import main
from repodoctor.scanner import scan_repository


def _make_clean_repo(tmp_path):
    (tmp_path / "README.md").write_text("# Sample Repo\n", encoding="utf-8")
    (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(".env\n__pycache__/\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hello world')\n", encoding="utf-8")
    return tmp_path


def test_clean_repo_scores_100(tmp_path):
    repo = _make_clean_repo(tmp_path)
    report = scan_repository(repo)
    assert report.score == 100
    assert report.findings == []


def test_detects_redacted_secret_and_conflict(tmp_path):
    repo = _make_clean_repo(tmp_path)
    fake_token = "ghp_" + "A" * 30
    (repo / "leak.py").write_text(
        f'TOKEN = "{fake_token}"\n<<<<<<< HEAD\nx = 1\n=======\nx = 2\n>>>>>>> branch\n',
        encoding="utf-8",
    )

    report = scan_repository(repo)
    rules = {f.rule for f in report.findings}
    assert "github_pat_classic" in rules
    assert "merge_conflict_marker" in rules
    # Secret must never be leaked verbatim in finding message
    assert fake_token not in json.dumps(report.to_dict())
    assert report.score < 100


def test_detects_unignored_env_and_missing_files(tmp_path):
    (tmp_path / ".env").write_text("PORT=8000\n", encoding="utf-8")
    report = scan_repository(tmp_path)
    rules = {f.rule for f in report.findings}
    assert "missing_readme" in rules
    assert "missing_license" in rules
    assert "missing_gitignore" in rules
    assert "unignored_dotenv" in rules


def test_cli_json_and_strict_exit_code(tmp_path, capsys):
    repo = _make_clean_repo(tmp_path)
    assert main(["scan", str(repo), "--strict"]) == 0
    capsys.readouterr()

    (repo / "broken.txt").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> other\n", encoding="utf-8")
    assert main(["scan", str(repo), "--strict", "--json"]) == 1
    captured = capsys.readouterr().out
    payload = json.loads(captured)
    assert payload["score"] < 100
    assert any(f["rule"] == "merge_conflict_marker" for f in payload["findings"])
