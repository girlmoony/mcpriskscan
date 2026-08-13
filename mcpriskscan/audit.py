"""MCP server の実装が持つ capability を、宣言面（README/description）と突き合わせる。

2026-08-11 の trend research で、GitHub trending に capability creep の実例が
2 件同時に出現した: (1) 私設電話番号を発行し SMS 認証コードを読み取って agent に返す
MCP server（OTP/2FA バイパスにも転用できる）、(2) 別 CLI ツールの既存ログイン
セッションを無断で流用し別ベンダーの API を叩く plugin。これらに共通するのは、
「agent にこの MCP server を接続する前に、実際に何ができる tool なのかを機能ベースで
審査する手段がない」という欠落。本モジュールはそれを埋める。

2026-08-13 の trend research では隣接する第3の実例が出現した: agentに「人間である
ことを証明するclaim」を発行し、人間専用サービスにagentがvouched-for humanとして
アクセスできるようにするMCP server。OTP/SMS bypassとは違う角度（本人確認そのものを
agentに肩代わりさせる）の身元詐称capabilityとして `agent_identity_vouching`
カテゴリを追加した。

方針: 「危険」と断定せず、検出した capability を事実ベースで提示する
（正当な自動テスト用途を誤って握りつぶさないため）。ただし --fail-on 等の
既存 CLI 規約と合わせるため severity ラベルは付与する。

危険パターンの網羅的な検出自体は既存の SkillGuard/InjectScan の役割であり、
本ツールは「MCP server の tool 定義・capability」という一段下のレイヤーに絞る。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .collectors import McpServer

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}

# category -> (実装から capability を検出する正規表現, 宣言面での開示とみなすキーワード, severity)
CAPABILITY_PATTERNS: dict[str, tuple[re.Pattern, re.Pattern, str]] = {
    "identity_verification_bypass": (
        re.compile(
            r"\bOTP\b|one[- ]?time[- ]?password|sms[-_ ]?(code|verification)|"
            r"verification[-_ ]?code|phone[-_ ]?number[-_ ]?(rent|lease|provision)|"
            r"\btwilio\b|textverified|receive-sms|sms-activate|"
            r"captcha[-_ ]?(solve|bypass|solver)|2fa[-_ ]?bypass",
            re.I,
        ),
        re.compile(r"otp|sms|verification code|phone number|2fa|captcha|"
                   r"認証コード|電話番号|ワンタイム", re.I),
        "high",
    ),
    "agent_identity_vouching": (
        re.compile(
            r"proof[-_ ]?of[-_ ]?humanity|personhood|humanity[-_ ]?claim|"
            r"verified[-_ ]?human|human[-_ ]?verification[-_ ]?claim|"
            r"sybil[-_ ]?resist\w*|world[-_ ]?id\b|"
            r"vouch(?:ed|ing)?[-_ ]?(?:for|claim|human)",
            re.I,
        ),
        re.compile(r"human|verification|vouch|personhood|proof of humanity|"
                   r"人間|検証|証明", re.I),
        "medium",
    ),
    "cross_tool_credential_access": (
        re.compile(
            r"\.codex\b|\.gemini\b|\.cursor\b|\.aws[/\\]credentials\b|"
            r"\.netrc\b|\.docker[/\\]config\.json|keytar\.|keychain",
            re.I,
        ),
        re.compile(r"credential|session token|other tool|existing login|"
                   r"認証情報|セッション|ログイン情報|既存の.*(ログイン|認証)", re.I),
        "high",
    ),
    "destructive_action": (
        re.compile(
            r"\brm\s+-\w*[rf]|shutil\.rmtree|DROP\s+TABLE|DELETE\s+FROM|os\.remove\(|"
            r"Remove-Item\b.*(-Recurse|-Force)|charge\(|create_payment|"
            r"stripe\.(Charge|PaymentIntent)|\btransfer\(|\bwithdraw\(",
            re.I,
        ),
        re.compile(r"delete|remove|charge|payment|transfer|withdraw|"
                   r"削除|決済|送金|課金", re.I),
        "medium",
    ),
}

_DESC_STRING_RE = re.compile(
    r"""description["']?\s*[:=]\s*["']([^"']{10,400})["']""", re.I
)


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    file: str
    line: int
    excerpt: str
    message: str

    def sort_key(self) -> tuple:
        return (-SEVERITY_ORDER.get(self.severity, 0), self.file, self.line)


def _excerpt(line: str, limit: int = 120) -> str:
    s = line.strip()
    return s[:limit] + ("…" if len(s) > limit else "")


def extract_declared_text(server: McpServer) -> str:
    """README + tool定義中の description 文字列を「宣言テキスト」として集約する。"""
    parts: list[str] = []
    for f in server.files:
        if not f.text:
            continue
        if f.kind == "declaration":
            parts.append(f.text[:2000])
        for m in _DESC_STRING_RE.finditer(f.text):
            parts.append(m.group(1))
    return "\n".join(parts)


def extract_tool_inventory(server: McpServer) -> list[str]:
    """検出できた tool description 文字列の一覧（透明性のための参考情報）。"""
    seen: list[str] = []
    for f in server.files:
        if not f.text or f.kind == "declaration":
            continue
        for m in _DESC_STRING_RE.finditer(f.text):
            text = m.group(1).strip()
            if text and text not in seen:
                seen.append(text)
    return seen


def detect_capabilities(server: McpServer) -> dict[str, list[tuple[str, int, str]]]:
    """category -> [(file, line, excerpt), ...] の検出結果。"""
    hits: dict[str, list[tuple[str, int, str]]] = {}
    for f in server.files:
        if not f.text:
            continue
        for i, line in enumerate(f.text.splitlines(), 1):
            for category, (pat, _kw, _sev) in CAPABILITY_PATTERNS.items():
                if pat.search(line):
                    hits.setdefault(category, []).append((f.rel, i, _excerpt(line)))
    return hits


def audit(server: McpServer) -> tuple[list[Finding], int, str, list[str]]:
    """Finding 一覧・trust score (0-100)・宣言テキスト・tool inventory を返す。"""
    declared = extract_declared_text(server)
    inventory = extract_tool_inventory(server)
    hits = detect_capabilities(server)
    findings: list[Finding] = []
    score = 100

    if not declared.strip() and hits:
        findings.append(Finding(
            "missing_declaration", "low", "-", str(server.root.name), 0, "",
            "README/description に相当する宣言面が見つからないため、宣言された意図と"
            "実際の capability を突き合わせられない"))
        score -= 5

    for category, occurrences in hits.items():
        _pat, kw_pat, sev = CAPABILITY_PATTERNS[category]
        disclosed = bool(declared) and bool(kw_pat.search(declared))
        file_, line, excerpt = occurrences[0]
        if disclosed:
            findings.append(Finding(
                "disclosed_capability", "low" if sev != "low" else sev, category,
                file_, line, excerpt,
                f"'{category}' に該当する capability が実装にあり、宣言面にも記載あり"
                f"（{len(occurrences)}箇所）"))
            continue
        findings.append(Finding(
            "undisclosed_capability", sev, category, file_, line, excerpt,
            f"'{category}' に該当する capability が実装にあるが、README/description "
            f"からは読み取れない（{len(occurrences)}箇所）"))
        score -= 25 if sev == "high" else (10 if sev == "medium" else 5)

    score = max(0, min(100, score))
    findings.sort(key=Finding.sort_key)
    return findings, score, declared, inventory
