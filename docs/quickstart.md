# Quick Start Guide

Querycop を最速で起動するためのガイドです。3つの方法を紹介します。

> Querycop は Community（無料）でローカル評価・1 インスタンス運用ができます。
> このガイドの手順はすべて Community でそのまま動きます。
>
> Pro 機能 (JIT / masking / Slack approval / persistent audit など) は有料
> サブスクリプション（チーム単位・**30 日間の返金保証**つき・いつでも解約可）
> です。購入すると公式 Pro バイナリとライセンスが発行され、`querycop` 起動時に
> ライセンスが自動 pickup されて Pro が有効化されます。料金プランと購入は
> [querycop.com](https://querycop.com)、設定は [configuration.md §11](configuration.md)
> / [entitlements.md](entitlements.md) を参照。
>
> コンテナ（Docker / Kubernetes）で Pro を動かす場合は、専用レジストリからの
> pull と Helm 設定を [pro-container.md](pro-container.md) にまとめています。

## システム要件

| 項目 | 最小要件 | 推奨 |
|---|---|---|
| OS | Linux (x86_64/arm64), macOS, Windows | Ubuntu 22.04+ / Alpine 3.19+ |
| Go | 1.25+ | 1.25+ |
| CPU | 1 vCPU | 2+ vCPU |
| メモリ | 128MB（AI無効時） | 512MB〜1GB（AI有効時） |
| ディスク | 50MB（バイナリのみ） | 1GB+（ログ永続化時） |
| 同時接続数目安 | 〜50 | 〜500 |
| Docker | 24.0+ | 24.0+ |

> **注意**: AI リスク評価を有効にする場合、AI プロバイダーの API 呼び出しにより追加のメモリとネットワーク帯域が必要です。ローカル Ollama を使用する場合は、モデルサイズに応じて追加の VRAM/RAM が必要です。

---

## Option 1: Docker Compose（推奨）

最も簡単な方法です。Docker と Docker Compose がインストールされていれば、1コマンドで起動できます。

### 起動

```bash
docker compose up -d
```

これにより以下が起動します：

- **PostgreSQL** (ポート 5433) - テスト用バックエンドDB
- **Querycop プロキシ** (ポート 15432) - クライアント接続用
- **管理ダッシュボード** (http://localhost:8080) - 承認/却下操作用

### ビルドと起動

```bash
go build -o querycop ./cmd/querycop/
./querycop
```

### 接続テスト

```bash
psql -h 127.0.0.1 -p 15432 -U testuser -d testdb
```

パスワード: `testpassword`

### 動作確認

1. `SELECT 1;` を実行 → 正常に通過
2. `DELETE FROM users WHERE id=1;` を実行 → ブロックされ、ダッシュボードに承認待ちとして表示
3. ブラウザで http://localhost:8080 を開き、Approve/Reject をクリック

---

> **本番環境の注意**: Querycop プロキシは TLS 終端を行いません。本番環境ではクライアント-プロキシ間に TLS 終端ロードバランサ（HAProxy, pgbouncer with TLS 等）を配置してください。`ADMIN_API_KEY` の設定も必須です。

## Option 2: バイナリ直接実行

### インストール

Community 版は Go のツールチェインから直接インストールできます（Go 1.25+）:

```bash
go install github.com/hundkraft/querycop/cmd/querycop@latest
go install github.com/hundkraft/querycop/cmd/querycop-cli@latest
```

`$(go env GOPATH)/bin` に `querycop` / `querycop-cli` が入ります。PATH が通って
いなければ追加してください。ソースからビルドしたい場合は Option 3 を参照。

> **Pro をお使いの場合**: Pro は公式バイナリ / コンテナイメージで配布されます。
> 購入後の取得手順は [configuration.md §11.3](configuration.md)、コンテナ運用は
> [pro-container.md](pro-container.md) を参照してください。

### バックエンドDB準備

テスト用のPostgreSQLをDockerで起動します：

```bash
docker run -d --name test-db \
  -e POSTGRES_USER=testuser \
  -e POSTGRES_PASSWORD=testpassword \
  -e POSTGRES_DB=testdb \
  -p 5433:5432 \
  postgres:15-alpine
```

### 起動

```bash
GATEKEEPER_LISTEN_PORT=5432 ./querycop
```

デフォルトではバックエンドに `localhost:5433` を、管理APIに `8080` ポートを使用します。

### 環境変数での設定

```bash
export GATEKEEPER_BACKEND_HOST=localhost
export GATEKEEPER_BACKEND_PORT=5433
export AI_PROVIDER=ollama
./querycop
```

Ollamaを使用する場合、APIキーは不要です。他のプロバイダー（OpenAI, Anthropic, Gemini）を使用する場合は `AI_API_KEY` の設定が必要です。

---

## Option 3: ソースからビルド

### 前提条件

- Go 1.25以上

### ビルド

```bash
# プロキシサーバー
go build -o querycop ./cmd/querycop

# CLIツール（CI/CDレビュー用）
go build -o querycop-cli ./cmd/querycop-cli
```

### テストの実行

```bash
go test ./cmd/... ./pkg/...
# または Makefile / Docker 経由
make test            # ホストの go ツールチェイン
make test-docker     # CI と同じ Linux コンテナ (Windows AppControl 回避)
```

> **注意**: `./...` ではなく `./cmd/... ./pkg/...` を使ってください。
> ローカルに `landing-page/` を vendoring していると、その `node_modules/`
> 配下に紛れ込んだ `flatted` パッケージの Go ファイルを `go list` が拾います。
> Querycop の本体コードは `cmd/` と `pkg/` のみなので、明示するのが安全です。
> Makefile / `scripts/test-docker.{sh,ps1}` のデフォルトは既にこの形に揃えています。

---

## Windows + Git Bash / MSYS 利用時の注意

Windows の Git Bash (MSYS2 / MINGW) を使って `docker run` や `kubectl` に Unix 風のパス
(`/var/log/audit.jsonl`, `/tmp/foo` など) を渡すと、MSYS が自動的に Windows パス
(例: `C:/Program Files/Git/var/log/audit.jsonl`) に変換します。Querycop 自身は変換後の
パスを受け取るためファイルが見つからず、以下のような起動エラーになります:

```
ERROR audit file logger init: open C:/Program Files/Git/var/log/audit.jsonl: no such file or directory
```

回避策は 3 つ:

1. **環境変数で抑止** (最も簡単):
   ```bash
   MSYS_NO_PATHCONV=1 docker run -e GATEKEEPER_AUDIT_FILE=/var/log/audit.jsonl ...
   ```
2. **二重スラッシュ**: パスの先頭を `//` にすると変換されません。
   ```bash
   docker run -e "GATEKEEPER_AUDIT_FILE=//tmp/audit.jsonl" ...
   ```
3. **PowerShell or WSL2 で実行**: いずれもパス変換は発生しません。

`-v` (volume mount) も同じ罠があります。コンテナ内パスを `//data` のように二重スラッシュ
で書くか、`MSYS_NO_PATHCONV=1` を付けてください。

> **影響範囲**: Querycop の Docker / Kubernetes 設定例 (`GATEKEEPER_AUDIT_FILE`,
> `GATEKEEPER_POLICY_FILE`, `GATEKEEPER_MASKING_FILE`, `GATEKEEPER_WEBHOOK_FILE`,
> `GATEKEEPER_PROXY_TLS_CERT/KEY`, `GATEKEEPER_TLS_CERT/KEY` など、ファイルパスを
> 受け取る全ての env / フラグ) に該当します。

### Windows + Defender Application Control / Smart App Control でテスト exe がブロックされる場合

`go test` 実行時に以下のエラーで一部パッケージのテストが失敗することがあります：

```
fork/exec C:\Users\<user>\AppData\Local\Temp\go-build*\b00*\api.test.exe:
An Application Control policy has blocked this file.
```

これは Windows Defender Application Control (WDAC) や Smart App Control が、
`go test` が動的に生成する一時 exe を未署名コードとしてブロックするためです。
**Defender 設定を変更しなくても**、Linux コンテナ内でテストを走らせれば
完全に回避できます (CI が走らせている環境と同等)：

```bash
# Bash / Git Bash
./scripts/test-docker.sh
./scripts/test-docker.sh ./pkg/api/...

# PowerShell
.\scripts\test-docker.ps1
.\scripts\test-docker.ps1 ./pkg/api/...

# make 経由 (Makefile 同梱)
make test-docker
```

これらは `golang:1.25.10` イメージに `pwd` をマウントして `go test` を実行する
ラッパーで、ホストの Defender / Smart App Control の設定を一切変更しません。

> **macOS / Linux ユーザー**: 通常は `go test ./...` (or `make test`) で十分です。
> Docker 経由は CI と同じ環境で再現確認したい時の補助として使います。

---

## 次のステップ

- [configuration.md](configuration.md) - 全環境変数の詳細設定
- [rbac-policy-guide.md](rbac-policy-guide.md) - RBACポリシーの設定ガイド
- [api.md](api.md) - API リファレンス
