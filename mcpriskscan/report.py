"""検出結果を markdown / JSON で整形する。--redact でローカルパス/ユーザー名を匿名化。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import __version__
from .audit import Finding
from .collectors import McpServer

_SEV_LABEL = {"high": "🔴 high", "medium": "🟠 medium", "low": "🟡 low"}


def redact(text: str, root: Path) -> str:
    home = str(Path.home())
    text = text.replace(str(root), "<mcp-server>")
    text = text.replace(home, "~")
    text = re.sub(r"[A-Za-z]:\\Users\\[^\\/:*?\"<>|\r\n]+", r"<user>", text)
    text = re.sub(r"/(?:home|Users)/[^/\s]+", "<user>", text)
    return text


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.rule != "undisclosed_capability":
            continue
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def to_json(server: McpServer, score: int, declared: str, findings: list[Finding],
            inventory: list[str], do_redact: bool = False) -> str:
    def r(s: str) -> str:
        return redact(s, server.root) if do_redact else s

    payload = {
        "mcpriskscan_version": __version__,
        "server": r(str(server.root)),
        "declared_text": r(declared),
        "capability_score": score,
        "counts": summarize(findings),
        "tool_inventory": [r(t) for t in inventory],
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity,
                "category": f.category,
                "file": r(f.file),
                "line": f.line,
                "excerpt": r(f.excerpt),
                "message": r(f.message),
            }
            for f in findings
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def to_markdown(server: McpServer, score: int, declared: str, findings: list[Finding],
                 inventory: list[str], do_redact: bool = False) -> str:
    def r(s: str) -> str:
        return redact(s, server.root) if do_redact else s

    counts = summarize(findings)
    undisclosed = [f for f in findings if f.rule == "undisclosed_capability"]
    lines: list[str] = []
    lines.append("# MCPRiskScan レポート")
    lines.append("")
    lines.append(f"- server: `{r(str(server.root))}`")
    lines.append(f"- 宣言テキスト（README/description 集約）: "
                  f"{'あり（' + str(len(declared)) + '文字）' if declared.strip() else '(見つかりませんでした)'}")
    lines.append(f"- capability score: **{score}/100**")
    lines.append(f"- 未開示 capability 検出: 🔴 high {counts['high']} / "
                  f"🟠 medium {counts['medium']} / 🟡 low {counts['low']}")
    lines.append("")
    lines.append(
        "> このツールは「危険」を断定しません。実装に検出された capability を事実として"
        "提示するだけです。正当な自動テスト・開発用途の MCP server も同じパターンに"
        "ヒットしうるため、判定は必ず人間のレビューを経てください。")
    lines.append("")

    if inventory:
        lines.append("## 検出された tool description（参考情報）")
        lines.append("")
        for t in inventory[:20]:
            lines.append(f"- {r(t)}")
        if len(inventory) > 20:
            lines.append(f"- …他 {len(inventory) - 20} 件")
        lines.append("")

    if not undisclosed:
        lines.append(
            "✅ 実装内で検出された capability は、いずれも README/description から"
            "読み取れる範囲でした（ヒューリスティクスのため万全ではありません）。")
    else:
        verdict = (
            "🔴 README/description からは読み取れない capability がある — "
            "接続前に実装の意図を確認することを推奨"
            if counts["high"] else
            "🟠 一部の capability が説明不足 — 内容を確認のうえ判断")
        lines.append(f"**判定: {verdict}**")
        lines.append("")
        lines.append("| sev | category | file:line | 内容 |")
        lines.append("|---|---|---|---|")
        for f in undisclosed:
            message = r(f.message).replace("|", "\\|")
            excerpt = r(f.excerpt).replace("|", "\\|") if f.excerpt else ""
            cell = f"{message}<br>`{excerpt}`" if excerpt else message
            loc = f"{r(f.file)}:{f.line}" if f.line else r(f.file)
            lines.append(
                f"| {_SEV_LABEL.get(f.severity, f.severity)} | {f.category} | "
                f"`{loc}` | {cell} |")
    lines.append("")
    lines.append(f"---\n<sub>MCPRiskScan v{__version__} · 静的ヒューリスティック監査 · 防御目的のみ</sub>")
    return "\n".join(lines)
