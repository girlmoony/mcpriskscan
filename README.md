# MCPRiskScan

**MCP server の実装が持つ capability を、README/description と突き合わせる CLI。**

MCP server は誰でも公開でき、agent 側には「接続する前にこの server が実際に何を
できるのか」を機能ベースで審査する標準的な手段がありません。2026-08-11 の trend research
では、それを裏付ける実例が GitHub trending に同時に 2 件出現しました:
私設電話番号を発行し SMS 認証コードを読み取る MCP server（OTP/2FA バイパスにも
転用できる dual-use tool）と、別 CLI ツールの既存ログインセッションを無断で流用して
別ベンダーの API を叩く plugin です。2026-08-13 には隣接する第3の実例（agentに
「人間であることを証明するclaim」を発行し、人間専用サービスへのアクセスを
肩代わりさせる MCP server）も trending に出現し、`agent_identity_vouching`
カテゴリとして追加しました。

本ツールは MCP server のコード（`.py`/`.js`/`.ts`）と宣言面（README/package.json/
pyproject.toml/mcp.json や `description=` 文字列）を静的に突き合わせ、
**README/description からは読み取れない capability（undisclosed capability）** を
報告します。

> 防御・監査目的のツールです。「危険」とは断定しません。検出した capability を
> 事実として提示するだけで、正当な自動テスト・開発用途の MCP server も同じ
> パターンにヒットしうるため、判定は必ず人間のレビューを経てください。
> ヒューリスティック検出のため誤検知・見逃しはありえます。実行・install はせず、
> コードを読むだけです。

## 使い方

```bash
python -m mcpriskscan scan <mcp_server_dir>
python -m mcpriskscan scan ./some-mcp-server --format json -o report.json
python -m mcpriskscan scan ./some-mcp-server --redact          # ローカルパスを匿名化
python -m mcpriskscan scan ./some-mcp-server --fail-on high     # high 検出で exit 1（CI 用）
```

## 検出カテゴリ

| category | 内容 | severity |
|---|---|---|
| `identity_verification_bypass` | OTP/SMS認証コード取得、電話番号の発行・貸与、CAPTCHA回避 | high |
| `cross_tool_credential_access` | 別CLIツール（Codex/Claude/AWS等）の認証情報・セッションファイルの読み取り | high |
| `agent_identity_vouching` | agentに「人間であることを証明するclaim」を発行し人間専用サービスへの アクセスを肩代わりさせる（proof of humanity, personhood, verified human等） | medium |
| `destructive_action` | ファイル/ディレクトリの削除、DB削除、決済・送金の実行 | medium |

実装にこれらのパターンが見つかっても、README/description に該当キーワードの記載が
あれば「開示済み(disclosed_capability)」として低severityで別掲されるだけで、
capability score の減点対象にはなりません（意図的な機能として扱う）。

## capability score

100点満点から `undisclosed_capability` は severity に応じて -25(high) / -10(medium) /
-5(low)、宣言面が全く見つからない `missing_declaration` は -5 を減点します
（0未満にはなりません）。

## 出力

`scan` サブコマンドは markdown（既定）または JSON を返します。`--redact` を付けると
ローカルパス・ユーザー名を匿名化します（監査結果を公開・共有する場合に使用）。
出力には検出した tool description の一覧（参考情報）も含まれます。

## 既存ツールとの役割分担

- [SkillGuard](../skillguard) — Claude Skill の危険パターンの網羅的なランタイム監視
- [InjectScan](../injectscan) — 実行時テキストに対する injection 検出
- [SkillOrigin](../skillorigin) — Claude Skill の説明文と実装の乖離検出（同じ手法を
  MCP server 向けに再構成したのが本ツール）

MCPRiskScan はこれらとは異なり、**MCP server そのものの capability** という
一段下のレイヤーを対象にします。

## 制限・未解決の課題

- MCP server の manifest 形式（tool 定義の書き方）は実装依存でばらつくため、
  静的解析の網羅性には限界があります。
- 宣言テキストはサーバー単位で集約しており、tool ごとの個別突合はしていません
  （複数 tool を持つ server では粒度が粗くなります）。
