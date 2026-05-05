from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator


EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".next", "dist",
    "build", "coverage", ".idea", ".vscode", ".tox", ".ruff_cache",
    # Reduce noise and runtime on large repos (tests/vendor often contain irrelevant strings)
    "test", "tests", "vendor", "fixtures"
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".md", ".txt", ".sh", ".bash",
    ".zsh", ".ps1", ".bat", ".cmd", ".sql", ".go", ".rs", ".java",
    ".rb", ".php", ".html", ".css", ".dockerfile"
}

IMPORTANT_NAMES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml",
    "compose.yaml", "requirements.txt", "pyproject.toml", "package.json",
    "pnpm-lock.yaml", "yarn.lock", "package-lock.json", "readme.md",
    "readme", "makefile", "install.sh", "setup.sh", "run.sh", "start.sh",
    ".env", ".env.example", ".env.sample", ".env.local", ".env.template",
    "mcp_servers.json", "scope.yaml", "scope.yml"
}


def is_relevant_text_file(path: Path) -> bool:
    name = path.name.lower()
    if name in IMPORTANT_NAMES:
        return True
    if name.startswith(".env"):
        return True
    if name.startswith("dockerfile"):
        return True
    if "docker-compose" in name:
        return True
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    return False


def iter_repo_files(repo: Path, max_file_size: int = 2_000_000) -> Iterator[Path]:
    repo = repo.resolve()
    for current, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
        base = Path(current)
        for name in files:
            path = base / name
            try:
                if not is_relevant_text_file(path):
                    continue
                if path.stat().st_size > max_file_size:
                    continue
                yield path
            except OSError:
                continue


def read_text_safely(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def relative_to_repo(path: Path, repo: Path) -> str:
    try:
        return str(path.resolve().relative_to(repo.resolve())).replace("\\", "/")
    except ValueError:
        return str(path)
