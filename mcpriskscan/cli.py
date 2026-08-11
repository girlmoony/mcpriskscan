"""MCPRiskScan CLI.

  python -m mcpriskscan scan <server_dir> [--format md|json] [--redact] [--fail-on high|medium|low]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .audit import SEVERITY_ORDER, audit
from .collectors import collect
from .report import summarize, to_json, to_markdown


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"パスが存在しません: {root}", file=sys.stderr)
        return 2
    server = collect(root)
    findings, score, declared, inventory = audit(server)

    if args.format == "json":
        out = to_json(server, score, declared, findings, inventory, do_redact=args.redact)
    else:
        out = to_markdown(server, score, declared, findings, inventory, do_redact=args.redact)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"レポートを書き出しました: {args.output}", file=sys.stderr)
    else:
        print(out)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        counts = summarize(findings)
        if any(SEVERITY_ORDER[sev] >= threshold and n > 0 for sev, n in counts.items()):
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpriskscan",
        description="MCP server の実装が持つ capability（OTP/SMS認証バイパス、"
                     "別ツールの認証情報アクセス、破壊的操作等）を README/description "
                     "と突き合わせ、宣言されていない capability を検出する。"
                     "agent に接続する前の導入前審査を想定。")
    p.add_argument("--version", action="version", version=f"mcpriskscan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="MCP server ディレクトリを走査してレポートを出す")
    p_scan.add_argument("path", help="MCP server のディレクトリ（または単一ファイル）")
    p_scan.add_argument("--format", choices=["md", "json"], default="md",
                         help="出力形式（既定 md）")
    p_scan.add_argument("-o", "--output", help="レポートの書き出し先パス")
    p_scan.add_argument("--redact", action="store_true",
                         help="ローカルパス/ユーザー名を匿名化（公開レポート向け）")
    p_scan.add_argument("--fail-on", choices=["high", "medium", "low"],
                         help="指定severity以上の未開示capabilityを検出したらexit 1（CI用）")
    p_scan.set_defaults(func=cmd_scan)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
