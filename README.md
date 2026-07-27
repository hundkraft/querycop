# 🛡️ Querycop

**AI-Powered Database Firewall** — Stop dangerous queries before they hit your production database.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8.svg)](https://go.dev)
[![CI](https://github.com/hundkraft/querycop/actions/workflows/ci.yml/badge.svg)](https://github.com/hundkraft/querycop/actions)

Querycop is an autonomous database security proxy that intercepts SQL queries, evaluates risk using AI (OpenAI / Claude / Gemini / Ollama), and enforces approval workflows — all with **zero external dependencies**.

## Open-core model

Querycop is **open-core**:

- **Community Edition** — this repository. Licensed under **Apache License 2.0**,
  full source. Everything you can build from this repo (`go build ./cmd/...`)
  is the Community feature set: the PostgreSQL proxy, RBAC, manual approval,
  in-memory audit, AI risk scoring (BYOK / Ollama), rate limiting, and the
  live dashboard. **This is a complete, self-contained product** for local
  evaluation and single-instance guardrails.
- **Pro / Enterprise** — commercial license. Features like Slack approval,
  persistent audit, data masking, JIT access, MySQL, SSO, and HA clustering
  are unlocked at runtime by an Ed25519-signed license token. **Their source
  is not in this repository.** Official Pro/Enterprise binaries are built
  and distributed by us from [querycop.com](https://querycop.com) (gated
  download); the Community source here does not contain or build them.

The Pro/Enterprise tiers are listed below for transparency (the proxy shows
locked features in the dashboard with an upgrade CTA rather than hiding
them), and so you know exactly where the Community/commercial boundary is.
The canonical Feature/Limit matrix is [`docs/entitlements.md`](docs/entitlements.md).

## Features

> **What's in this repo:** the **Core (Community)** features below build from
> this source. **Pro** and **Enterprise** features are listed for transparency
> and as the upgrade path — their implementation ships only in the official
> commercial binaries from [querycop.com](https://querycop.com).

### Core (Community — Apache 2.0, builds from this repo)

- **PostgreSQL Wire Protocol Proxy** — drop-in psql/DBeaver-compatible TCP frontend, no driver changes
- **Manual Query Approval** — pending-queries dashboard with Approve / Reject / Why-Blocked
- **AI Risk Scoring (BYOK + Ollama)** — every destructive query scored 0-100 by GPT-4 / Claude / Gemini / local Ollama. Community includes BYOK / Ollama basic scoring with **100 requests/day**; the proxy never blocks on quota — over-quota requests fall back to a deterministic static rule scorer
- **In-Memory Audit Log** — last 10,000 events, dashboard tail + filter (persistent file/JSONL export is Pro)
- **RBAC Policy Engine** — fine-grained role-based access control (`read_only` / `junior_dev` / `senior_dev` / `admin`)
- **Rate Limiting** — token-bucket per-IP throttling for both TCP and HTTP surfaces
- **WebSocket Real-time** — live dashboard updates with auto-reconnect
- **Ed25519 License Validation** — offline signature check with 7-day grace period

### Pro (commercial — official binary from querycop.com)

- **Slack Approval Workflow** — Webhook mode (URL buttons) and Interactive mode (action_id callbacks with HMAC verification)
- **Webhook Integrations** — PagerDuty, Jira, Zapier, custom HTTP endpoints
- **Persistent Audit (JSONL + HMAC chain)** — file-backed audit with optional tamper-evidence chain (`GATEKEEPER_AUDIT_HMAC_KEY`); compliance-ready filtering. **In-memory audit is included in Community; persistent audit requires Pro.**
- **Session Recording** — per-connection query / response / approval timeline; JSONL persistence via `GATEKEEPER_SESSION_FILE`
- **Dynamic Data Masking** — column-level PII redaction at the proxy layer (RowDescription/DataRow-based for text columns; binary format passed through)
- **JIT Access Management** — time-limited elevated privileges with automatic revocation; PostgreSQL provider creates real temp users with `VALID UNTIL` TTL
- **Break-Glass Emergency Access** — audited emergency bypass with auto-expiry
- **MySQL Wire Protocol** — text protocol (COM_QUERY) with packet-framed handshake; binary protocol / prepared statements not yet covered
- **Higher AI quota (5,000 requests/day)** — Pro raises the per-day AI risk-scoring cap from 100 to 5,000; the static rule-based fallback still kicks in if the cap is exhausted, so the proxy never blocks on quota
- **Custom AI Prompt** — operator-supplied system prompt for the risk scorer via `AI_SYSTEM_PROMPT` (or chart `ai.systemPrompt`); gated by the `custom_ai_prompt` feature key, ignored on Community (built-in default used)
- **Advanced AI Provider Config** *(partially shipped)* — custom model selection via `AI_MODEL` (or chart `ai.model`), gated by `advanced_ai_provider` and ignored on Community (provider default used); multi-provider / fallback remains on the roadmap
- **Prometheus Metrics** — `/metrics` endpoint for Grafana dashboards
- **CI/CD Migration Gate** — `querycop-cli` and `POST /api/v1/review` for pre-deploy schema review
- **GitOps Policy File** — declarative policy bundles applied via `GATEKEEPER_POLICY_FILE`

### Enterprise (commercial — official binary from querycop.com)

- **OIDC / SSO** — RS256 JWT + JWKS with OIDC discovery; browser login at `/auth/oidc/login`; group-to-role mapping
- **Redis HA Clustering** — RESP + Pub/Sub state store; cross-node approval completion; distributed locks + CAS
- **SIEM / S3 / Datadog Audit Export** — long-haul audit shipping
- **Advanced RBAC + Group Mapping** — directory-driven role assignment beyond the 4 built-in roles
- **Offline License** — no phone-home heartbeat for air-gapped deployments
- **Audit Retention Controls** — configurable retention window via `GATEKEEPER_AUDIT_RETENTION_DAYS`; the `audit_retention_days` limit (Pro: 30 days) is enforced by a fail-safe, self-auditing prune pass on every tier with a persistent audit file
- **Compliance Docs / Policy Packs / AI Compliance Review** — SOC 2 / ISO questionnaires, PCI / HIPAA policy packs, audit-ready signed AI scoring reports
- **Managed AI Safety Controls**, **Multi-Tenant**, **Plugin SDK**

### Dashboard locked-feature UI

Pro and Enterprise tabs that aren't licensed render a 🔒 lock card with an
"Upgrade to Pro" / "Contact sales" CTA — **unavailable features appear
locked in the dashboard with an upgrade CTA**, not hidden, so the
conversion path is visible. License downgrades from a heartbeat
revocation propagate to the UI within 60 seconds.

### Operational

- **Zero External Dependencies** — pure Go standard library
- **Stripe Metered Billing** — async flush with idempotency keys; enable with
  `GATEKEEPER_BILLING_PROVIDER=stripe`. Bring your own Stripe account to meter
  usage of the databases you front; **not license-gated** (available on every
  tier) and unrelated to how Querycop itself is licensed.

## Quick Start

> **Just want to see it work?** [`demo/`](demo/) is a one-command stack (seeded
> database + proxy + dashboard) that walks you through a dangerous query being
> blocked and approved, in about 90 seconds.

### Docker Compose (Recommended)

```bash
git clone https://github.com/hundkraft/querycop.git
cd querycop
docker compose up -d
```

This builds the Community image from this repo and starts:
- **PostgreSQL** on port 5433 (backend)
- **Querycop Proxy** on port 15432
- **Admin Dashboard** at http://localhost:8080

### Connect via psql

```bash
psql -h 127.0.0.1 -p 15432 -U testuser -d testdb
# Password: testpassword
```

### Enable AI Risk Scoring (Free, No API Key!)

Use [Ollama](https://ollama.com) for free, local AI — no OpenAI key required:

```bash
# 1. Start Ollama
docker run -d --name ollama -p 11434:11434 ollama/ollama
docker exec ollama ollama pull llama3

# 2. Restart Querycop with AI enabled
AI_PROVIDER=ollama AI_ENDPOINT=http://host.docker.internal:11434 docker compose up -d
```

Now every `UPDATE` / `DELETE` / `DROP` query gets an AI risk score (0-100) with a reason — completely free and offline.

> 💡 **Want to use OpenAI, Claude, or Gemini instead?** Just set `AI_PROVIDER` and `AI_API_KEY`. See [Configuration](#configuration).

### Try it

```sql
SELECT * FROM users;          -- ✅ Passes through
DELETE FROM users WHERE id=1; -- ⚠️ Blocked! AI Score: 95 — Approve at http://localhost:8080
```

### Helm Chart (Kubernetes)

```bash
helm install querycop ./charts/querycop \
  --set backend.host=my-postgres \
  --set api.adminApiKey=your-secret-key
```

> Note: The release name above (`querycop`) is arbitrary — use whatever you like. If you are upgrading an existing release that was installed from the old `charts/queryguard/` path, see [`docs/configuration.md` §9.4](docs/configuration.md) — you must pass `--set nameOverride=queryguard` to keep the in-place upgrade safe.
>
> The chart can deploy either the Community image (built from this repo) or an
> official Pro/Enterprise image. Pro/Enterprise features additionally require a
> valid license token.

See `charts/querycop/values.yaml` for all configuration options.

## Architecture

```
┌──────────┐     ┌─────────────────────────────────────────────┐     ┌────────────┐
│  Client   │────▶│               Querycop                      │────▶│  Database   │
│  (psql,   │     │                                             │     │ (PostgreSQL │
│  DBeaver) │◀────│  ┌────────┐  ┌────────┐  ┌──────────────┐  │◀────│  / MySQL)   │
└──────────┘     │  │  TCP   │─▶│ Policy │─▶│ AI Analyzer  │  │     └────────────┘
                 │  │ Proxy  │  │ (RBAC) │  │ (Multi-LLM)  │  │
                 │  └────────┘  └────────┘  └──────────────┘  │
                 │       │                        │            │
                 │       ▼                        ▼            │
                 │  ┌──────────────────────────────────────┐   │
                 │  │  Admin API + Dashboard (HTTP :8080)  │   │
                 │  │  /healthz  /readyz  /metrics  /ws    │   │
                 │  └──────────────────────────────────────┘   │
                 └─────────────────────────────────────────────┘
```

> The MySQL backend and `/metrics` shown above are Pro features, available in
> the official commercial binary. The Community build serves the PostgreSQL
> path.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `GATEKEEPER_LISTEN_PORT` | `5432` | Proxy listen port |
| `GATEKEEPER_LISTEN_ADDR` | `127.0.0.1` | Bind address (`0.0.0.0` for Docker) |
| `GATEKEEPER_BACKEND_HOST` | `localhost` | Backend database host |
| `GATEKEEPER_BACKEND_PORT` | `5433` | Backend database port |
| `GATEKEEPER_API_PORT` | `8080` | Admin API / Dashboard port |
| `GATEKEEPER_DB_TYPE` | `postgresql` | Database type — `postgresql` or `mysql`. `mysql` requires a Pro license (`FeatureMySQL`); the proxy refuses to start with `mysql` on Community. |
| `GATEKEEPER_BACKEND_TLS_MODE` | DBType-specific: **`prefer`** (PostgreSQL), **`disable`** (MySQL) | Proxy→backend TLS mode, libpq-compatible: `disable` / `prefer` / `require` / `verify-ca` / `verify-full`. PostgreSQL and MySQL backends are both supported; see [docs/configuration.md §1.5](docs/configuration.md) for sslmode behavior and managed-DB recommendations. |
| `GATEKEEPER_BACKEND_TLS_CA_FILE` | — | PEM CA bundle for backend cert verification. **Required** with `verify-ca` / `verify-full` (implicit system roots are deliberately not used). |
| `GATEKEEPER_BACKEND_TLS_SERVER_NAME` | — | SNI / hostname-verification override for backend TLS. Required for endpoints that route based on SNI (e.g. Neon compute). |
| `GATEKEEPER_BACKEND_TOKEN_CMD` | — | Shell command that mints a backend IAM token per connection (e.g. `aws rds generate-db-auth-token …`). Querycop substitutes stdout into the PG `PasswordMessage` (cleartext / MD5) or MySQL `mysql_clear_password` auth-data. **Requires** `GATEKEEPER_BACKEND_TLS_MODE=require\|verify-ca\|verify-full` (no plaintext fallback path for tokens). SASL/SCRAM and non-cleartext MySQL plugins are fail-closed. See [docs/configuration.md §1.6](docs/configuration.md). |
| `GATEKEEPER_BACKEND_POOLER` | — | Observability hint for the backend pooler topology. One of `none` (default, silent), `pgbouncer-txn`, `pgbouncer-session`, `vitess`. Emits a single INFO startup log line describing the pool's session-mode constraints; does NOT inspect or filter client SQL. Invalid values are fail-fast at startup. See [docs/configuration.md §1.7](docs/configuration.md) and [docs/cloud-db/index.md](docs/cloud-db/index.md) for per-provider recommendations. |
| `GATEKEEPER_EXTERNAL_URL` | — | Admin API base URL for notification links (e.g. `https://querycop.example.com:8080`) |
| `GATEKEEPER_APPROVAL_TIMEOUT` | `30` | Approval timeout in seconds |
| `AI_PROVIDER` | `openai` | AI provider (`openai` / `anthropic` / `gemini` / `ollama`) |
| `AI_API_KEY` | — | API key for AI provider (not needed for Ollama) |
| `AI_ENDPOINT` | — | Custom AI API endpoint |
| `AI_MODEL` | — | AI model name override (Pro+ `FeatureAdvancedAIProvider`). Ignored on Community (provider default model used). See [docs/configuration.md](docs/configuration.md). |
| `AI_SYSTEM_PROMPT` | — | Override the risk-scoring system prompt (Pro+ `FeatureCustomAIPrompt`). Ignored on Community (built-in default used). See [docs/configuration.md](docs/configuration.md). |
| `GATEKEEPER_ROLES` | — | Role assignments (e.g. `junior_dev:user1;admin:dba`) |
| `GATEKEEPER_POLICY_FILE` | — | JSON policy file path |
| `ADMIN_API_KEY` | — | Bearer token for API authentication |
| `GATEKEEPER_TLS_CERT` | — | TLS certificate file for HTTPS |
| `GATEKEEPER_TLS_KEY` | — | TLS private key file |
| `GATEKEEPER_LOG_FORMAT` | `text` | Log format (`text` or `json`) |
| `GATEKEEPER_RATE_LIMIT` | `100` | TCP connections per second per IP |
| `GATEKEEPER_RATE_BURST` | `200` | TCP burst allowance |
| `GATEKEEPER_HTTP_RATE_LIMIT` | `10` | HTTP API requests per second per IP |
| `GATEKEEPER_HTTP_RATE_BURST` | `30` | HTTP API burst allowance |
| `GATEKEEPER_AUDIT_FILE` | — | JSONL audit log file path (persistent audit is Pro) |
| `GATEKEEPER_AUDIT_RETENTION_DAYS` | — (license limit) | Audit/session retention window override (Enterprise `FeatureAuditRetentionControls`; `0` = never prune). Non-Enterprise tiers follow the license limit — **Pro prunes at 30 days**. See [docs/configuration.md §10.4](docs/configuration.md). |
| `GATEKEEPER_MAX_RESPONSE_MB` | `100` | Max single query response size (MB) |
| `GATEKEEPER_MAX_WINDOW_MB` | `500` | Max transfer per 60s window (MB) |
| `GATEKEEPER_MASKING_FILE` | — | Data masking rules JSON file (Pro) |
| `GATEKEEPER_WEBHOOK_FILE` | — | Webhook endpoints JSON file (Pro) |
| `GATEKEEPER_SLACK_WEBHOOK_URL` | — | Slack Incoming Webhook URL (Pro) |
| `GATEKEEPER_BREAKGLASS_MAX_TTL` | `3600` | Break-glass max TTL (seconds) (Pro) |
| `GATEKEEPER_JIT_MAX_TTL` | `28800` | JIT access max TTL (seconds) (Pro) |
| `GATEKEEPER_CORS_ORIGIN` | `*` | CORS allowed origin |
| `QUERYGUARD_LICENSE_KEY` | — | License token (Pro/Enterprise) |
| `QUERYGUARD_LICENSE_PUBLIC_KEY` | — | Ed25519 public key for license verification |

> ⚠️ **Production Requirements**:
> - **`ADMIN_API_KEY` is mandatory** in production. Without it, all management endpoints (approve, reject, break-glass, policy update) are unauthenticated.
> - **TLS termination**: Set `GATEKEEPER_PROXY_TLS_CERT` and `GATEKEEPER_PROXY_TLS_KEY` for proxy-side TLS, or place a TLS-terminating load balancer in front.
> - **`GATEKEEPER_EXTERNAL_URL`** should be set to the externally reachable admin API URL for Slack/webhook notification links to work correctly.
> - The `/debug/pprof/` endpoints are only registered when `ADMIN_API_KEY` is set or `GATEKEEPER_ENABLE_PPROF=1` is explicitly configured.
> - See [Known Limitations](docs/known-limitations.md) for accepted risks and operational guidance.

## Pricing

> Source of truth: [`docs/entitlements.md`](docs/entitlements.md). When in doubt
> about whether a feature is Core / Pro / Enterprise, that doc is canonical
> — this table is a reflection of it. **Community is in this repo (Apache 2.0);
> Pro/Enterprise ship as official binaries from [querycop.com](https://querycop.com).**

|  | Community | Pro | Enterprise |
|---|---|---|---|
| **Price** | Free forever | **$50 / mo per team** | Contact sales |
| **Tagline** | Free for local evaluation and single-instance guardrails | $50/mo per team, includes 5 proxy instances and 10 developer seats | Contact sales, for SSO, HA, compliance export, offline licensing |
| Proxy instances | 1 | 5 | Unlimited |
| Dashboard developer seats | 1 | 10 | Unlimited |
| AI requests / day | 100 (BYOK + static fallback) | 5,000 (BYOK) | Unlimited + managed controls |
| PostgreSQL proxy + RBAC + manual approval | ✅ | ✅ | ✅ |
| In-memory audit log | ✅ | ✅ | ✅ |
| Persistent audit (file/JSONL + HMAC chain) | — | ✅ | ✅ |
| Session recording | — | ✅ | ✅ |
| Slack approval workflow | — | ✅ | ✅ |
| Webhook integrations (PagerDuty / Jira / Zapier) | — | ✅ | ✅ |
| Dynamic data masking | — | ✅ | ✅ |
| JIT access + Break-glass | — | ✅ | ✅ |
| MySQL wire protocol | — | ✅ | ✅ |
| Custom AI prompt | — | ✅ | ✅ |
| Advanced AI provider config (custom model) | — | ✅ | ✅ |
| Prometheus metrics export | — | ✅ | ✅ |
| CI/CD migration gate (`querycop-cli`) | — | ✅ | ✅ |
| GitOps policy file | — | ✅ | ✅ |
| OIDC / SSO | — | — | ✅ |
| Redis HA clustering | — | — | ✅ |
| SIEM / S3 / Datadog audit export | — | — | ✅ |
| Advanced RBAC + group mapping | — | — | ✅ |
| Offline license (no phone-home) | — | — | ✅ |
| Audit retention controls (configurable window) | — | — | ✅ |
| Compliance policy packs (PCI / HIPAA / SOC 2) | — | — | ✅ |
| Priority / contracted support | — | — | ✅ |

**AI feature notes**: Custom AI prompt and Advanced AI provider config's
custom-model selection are fully shipped and license-gated. The remaining
piece of "Advanced AI provider config" — multi-provider / fallback — is on
the roadmap (its `advanced_ai_provider` key already gates custom-model today).

**Audit semantics**: in-memory audit (last 10,000 events, lost on restart)
is Core. Persistent file-backed audit with optional HMAC tamper-evidence
chain is Pro. The dashboard's Audit Log tab works on every tier.
**Retention**: the `audit_retention_days` limit is enforced — Pro prunes
file-backed audit/session records older than 30 days (fail-safe,
self-auditing); Enterprise configures or disables the window via
`GATEKEEPER_AUDIT_RETENTION_DAYS`.

**AI quota semantics**: Community gets BYOK / Ollama basic scoring at
100 requests/day. Pro raises the cap to 5,000/day and unlocks advanced
AI controls (custom prompt, multi-provider, fallback) as they ship.
The proxy **never blocks on AI quota** — when the cap is exhausted, the
risk scorer falls back to a deterministic static rule scorer so traffic
keeps flowing.

### Get Pro

Pro is a paid subscription. After purchasing, redeem your license with the
order number and purchase email:

```bash
querycop-cli license claim --order=<order-number> --email=<purchase-email>
querycop
```

The CLI stores the signed token in the same OS user-config path that
`querycop` reads at startup, so it is picked up automatically. Not ready to
commit? Every Pro plan includes a **30-day money-back guarantee** and you
can cancel anytime. See
[`docs/configuration.md` § 11.3](docs/configuration.md) for the token
resolution order and activation details.

Running Pro in Docker or Kubernetes? See
[`docs/pro-container.md`](docs/pro-container.md) for pulling the Pro image
from the private registry and wiring the license into the Helm chart.

## Roadmap

- [ ] MSSQL / MariaDB Wire Protocol support
- [ ] Terraform Provider for policy-as-code
- [ ] Kubernetes Operator (Helm chart)
- [ ] VS Code extension for CI/CD review
- [ ] SOC 2 Type II compliance documentation

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding standards, and PR guidelines.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting procedures.

## License

Apache License 2.0 — See [LICENSE](LICENSE) for details.
