"""Core repository hygiene, secret-pattern, and CI audit checks."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path


SKIP_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
}

SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("github_pat_classic", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub classic Personal Access Token"),
    ("github_pat_fine", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained Personal Access Token"),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private key PEM block"),
)

CONFLICT_PATTERN = re.compile(r"^(<{7}\s|={7}$|>{7}\s)")
DEPRECATED_ACTIONS = ("actions/checkout@v4", "actions/setup-python@v5", "actions/setup-node@v4")


@dataclass
class Finding:
    """Single audit finding emitted by RepoDoctor."""

    severity: str  # "high", "medium", "low"
    rule: str
    message: str
    file: str = ""
    line: int = 0


@dataclass
class ScanReport:
    """Aggregated scan result across all RepoDoctor checks."""

    root: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalties = {"high": 25, "medium": 10, "low": 4}
        total = sum(penalties.get(f.severity, 5) for f in self.findings)
        return max(0, 100 - total)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "findings": [asdict(f) for f in self.findings],
        }


def _redact_match(value: str) -> str:
    """Mask sensitive token bodies while keeping short prefix context."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}...{value[-2:]}"


def _iter_text_files(root: Path) -> list[Path]:
    """Walk repository skipping vendor/build directories and obvious binary extensions."""
    binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".mp3", ".mp4", ".zip", ".exe", ".dll", ".pyc"}
    collected: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            path = Path(dirpath) / fname
            if path.suffix.lower() in binary_exts:
                continue
            collected.append(path)
    return collected


def _check_file_contents(path: Path, rel_path: str, findings: list[Finding]) -> None:
    """Scan one text file for secrets, conflict markers, and workflow notices."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    is_workflow = ".github/workflows/" in rel_path.replace("\\", "/")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, pattern, desc in SECRET_RULES:
            match = pattern.search(line)
            if match:
                redacted = _redact_match(match.group(0))
                findings.append(Finding(
                    severity="high",
                    rule=rule_id,
                    message=f"Potential {desc} detected ({redacted})",
                    file=rel_path,
                    line=lineno,
                ))

        if CONFLICT_PATTERN.match(line):
            findings.append(Finding(
                severity="high",
                rule="merge_conflict_marker",
                message="Unresolved Git merge conflict marker",
                file=rel_path,
                line=lineno,
            ))

        if is_workflow:
            for old_action in DEPRECATED_ACTIONS:
                if old_action in line:
                    findings.append(Finding(
                        severity="low",
                        rule="deprecated_action_node20",
                        message=f"Workflow references {old_action} (targets Node 20 runtime)",
                        file=rel_path,
                        line=lineno,
                    ))


def _check_repo_hygiene(root: Path, findings: list[Finding]) -> None:
    """Verify baseline documentation, license, and .env hygiene files."""
    if not (root / "README.md").is_file():
        findings.append(Finding(severity="medium", rule="missing_readme", message="Missing README.md at repository root"))
    if not any((root / name).is_file() for name in ("LICENSE", "LICENSE.md", "LICENSE.txt")):
        findings.append(Finding(severity="low", rule="missing_license", message="Missing LICENSE file"))

    gitignore_path = root / ".gitignore"
    gitignore_text = gitignore_path.read_text(encoding="utf-8", errors="ignore") if gitignore_path.is_file() else ""
    if not gitignore_path.is_file():
        findings.append(Finding(severity="low", rule="missing_gitignore", message="Missing .gitignore"))

    if (root / ".env").is_file() and ".env" not in gitignore_text:
        findings.append(Finding(
            severity="medium",
            rule="unignored_dotenv",
            message=".env exists but is not listed in .gitignore",
            file=".env",
        ))


def scan_repository(target_dir: str | Path) -> ScanReport:
    """Scan a local repository directory and return a structured ScanReport."""
    root = Path(target_dir).resolve()
    files = _iter_text_files(root)
    findings: list[Finding] = []

    _check_repo_hygiene(root, findings)
    for file_path in files:
        rel_path = str(file_path.relative_to(root))
        _check_file_contents(file_path, rel_path, findings)

    return ScanReport(root=str(root), files_scanned=len(files), findings=findings)
