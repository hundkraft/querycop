# Contributing to Querycop

Querycop（Community Edition）への貢献に興味を持っていただきありがとうございます！

このリポジトリは Querycop の **Community Edition**（Apache License 2.0）のソースです。
Pro / Enterprise の機能は商用ライセンスで提供され、ソースはこのリポジトリには
含まれません（詳細は [README.md](README.md) と [`docs/entitlements.md`](docs/entitlements.md)）。
貢献は Community のコード・ドキュメント・Helm チャートが対象です。

## 開発環境のセットアップ

### 必要なツール
- Go 1.25 以上
- Docker / Docker Compose
- Git

### セットアップ手順

```bash
git clone https://github.com/hundkraft/querycop.git
cd querycop
go build ./cmd/... ./pkg/...
```

## Pull Request の出し方

1. このリポジトリをフォーク
2. フィーチャーブランチを作成 (`git checkout -b feature/amazing-feature`)
3. 変更をコミット (`git commit -m 'Add amazing feature'`)
4. ブランチにプッシュ (`git push origin feature/amazing-feature`)
5. Pull Request を作成

## コーディング規約

- **フォーマット**: `gofmt -s` でフォーマット済みであること
- **Linting**: `go vet ./cmd/... ./pkg/...` がエラーなしで通ること
- **テスト**: 新しい機能には必ずテストを追加すること
- **テスト実行**: `go test ./cmd/... ./pkg/...` が全パスすること
- **外部依存**: Go 標準ライブラリのみを使用（外部パッケージの追加は要相談）
- **コミットメッセージ**: 簡潔で説明的なメッセージを記載

## テストの実行

```bash
# 全テスト
go test ./cmd/... ./pkg/...

# 特定パッケージ
go test ./pkg/proxy/...

# E2E テスト（Docker 必要）
docker compose -f e2e/docker-compose.e2e.yml up -d
go test -tags e2e ./e2e/...
```

> **Windows 利用者向け**: Windows Defender Application Control / Smart App
> Control が有効なホストでは、`go test` が生成する `*.test.exe` がブロック
> され "An Application Control policy has blocked this file" で失敗する
> ことがあります。その場合は Linux コンテナ内でテストを実行するラッパーを
> 使ってください:
>
> ```bash
> ./scripts/test-docker.sh          # Bash / Git Bash
> .\scripts\test-docker.ps1         # PowerShell
> ```

## Issue の報告

- バグ報告: GitHub Issues を使用
- 機能要望: GitHub Issues に "enhancement" ラベルを付けて作成
- セキュリティ脆弱性: [SECURITY.md](SECURITY.md) の手順に従ってください

## ライセンス

本プロジェクト（Community Edition）への貢献は Apache License 2.0 の下で
ライセンスされます。
