"""MCP server リポジトリから監査対象ファイルを収集する。

MCP server は README/package.json/pyproject.toml/mcp.json のような「宣言面」
（tool の description 等が書かれる場所）と、実際に処理を行うスクリプトからなる。
これらを text として読み、1 ファイル = 1 ServerFile にまとめる。

SkillOrigin の collectors.py と同一設計（自プロジェクト間の再利用、vendored）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

TEXT_SUFFIXES = {
    ".md", ".markdown", ".txt",
    ".py", ".js", ".mjs", ".cjs", ".ts",
    ".json", ".yaml", ".yml", ".toml",
}
# 拡張子が無くても宣言面として対象にするファイル名。
DECLARATION_NAMES = {"readme.md", "package.json", "pyproject.toml", "mcp.json", "manifest.json"}

MAX_BYTES = 512 * 1024  # 512KiB を超えるファイルは中身を読まない。


def _kind(path: Path) -> str:
    name = path.name.lower()
    suf = path.suffix.lower()
    if name in DECLARATION_NAMES:
        return "declaration"
    if suf in {".py", ".js", ".mjs", ".cjs", ".ts"}:
        return "script"
    if suf in {".json", ".yaml", ".yml", ".toml"}:
        return "config"
    return "text"


@dataclass
class ServerFile:
    path: Path
    rel: str
    kind: str
    text: str
    truncated: bool = False


@dataclass
class McpServer:
    root: Path
    files: list[ServerFile] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def has_declaration(self) -> bool:
        return any(f.kind == "declaration" for f in self.files)


def collect(root: str | Path) -> McpServer:
    """root 以下の対象ファイルを収集して McpServer を返す。"""
    root = Path(root).resolve()
    if root.is_file():
        base = root.parent
        candidates = [root]
    else:
        base = root
        candidates = sorted(p for p in root.rglob("*") if p.is_file())

    server = McpServer(root=root)
    for p in candidates:
        if p.suffix.lower() not in TEXT_SUFFIXES and p.name.lower() not in DECLARATION_NAMES:
            continue
        if any(part in {"node_modules", ".git", "__pycache__", ".venv"} for part in p.parts):
            continue
        try:
            size = p.stat().st_size
        except OSError:
            continue
        rel = str(p.relative_to(base)) if p != base else p.name
        if size > MAX_BYTES:
            server.files.append(ServerFile(p, rel, _kind(p), "", truncated=True))
            server.skipped.append(f"{rel} (>{MAX_BYTES // 1024}KiB)")
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            server.skipped.append(f"{rel} (read error)")
            continue
        server.files.append(ServerFile(p, rel, _kind(p), text))
    return server
