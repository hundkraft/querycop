# Querycop 90-second demo

Try Querycop in 90 seconds: a self-contained, one-command stack that shows a
dangerous SQL query being intercepted and routed to human approval. Handy both
for evaluating Querycop and for recording a short walkthrough.

Everything is loopback-only with throwaway dev credentials — **never use this
stack in production.**

## What the demo shows

1. A normal read query flows straight through to the database.
2. `DELETE FROM users;` is intercepted and **held** — it does not reach the
   database.
3. It appears in the approval dashboard (with an AI risk score, if an AI key is
   set).
4. You approve it in the dashboard, and only then does the query run.

## Prerequisites

- Docker + Docker Compose
- A terminal with `psql` (or any Postgres client — DBeaver, TablePlus, …)

## 1. (Recommended) add an AI key

To show a real LLM risk score on camera, give Querycop one API key:

```bash
cd demo
cp .env.example .env
# edit .env: set AI_PROVIDER (openai/anthropic/gemini) + AI_API_KEY
```

No key? Skip this — the firewall still blocks `DELETE FROM users;` and queues it
for approval; you just won't see an AI score. For a fully offline AI score
without any account, see [Ollama](#fully-offline-ai-ollama) below.

## 2. Start the stack

```bash
cd demo
docker compose up -d --build
```

First run builds the Community image (~1-2 min). When it's up:

- **SQL proxy**: `127.0.0.1:15432` (point your client here, not at Postgres)
- **Approval dashboard**: http://localhost:8080 (dev admin key: `querycop-demo-key`)

Check it's healthy:

```bash
docker compose ps          # querycop should be "healthy"
curl -s localhost:8080/healthz
```

## 3. Record (~90 seconds)

Arrange two things side by side: a **terminal** and the **dashboard** in a
browser. Connect through the proxy:

```bash
psql "host=127.0.0.1 port=15432 user=demo password=testpassword dbname=shop"
```

| Step | Type / do | Say (narration) |
|------|-----------|-----------------|
| A | `SELECT * FROM users;` | "Normal reads pass straight through — Querycop is transparent." |
| B | `DELETE FROM users;` | "But a destructive query is intercepted before it reaches the database." |
| — | *(psql now waits — the query is held)* | "It's blocked, not executed. Querycop scored it and flagged it for review." |
| C | Switch to the dashboard | "Here it is in the approval queue, with the risk score and reason." |
| D | Click **Approve** | "A human approves it — and only now does it run." |
| — | *(back in psql: `DELETE` completes)* | "That's the whole idea: a safety layer in front of your production database." |

> The dashboard reflects new pending queries live (WebSocket) — no refresh
> needed. A held query waits up to 120s for approval before timing out, so
> there's no rush while you narrate.

Tips for a clean recording:
- Full-screen the browser dashboard for step C/D; it's the visual centerpiece.
- If you want the DELETE to visibly "complete", keep the psql window in frame
  after you approve — the row-count result appears there.
- Re-run: `docker compose down -v && docker compose up -d --build` reseeds the
  data so you can retake as many times as you like.

## Fully offline AI (Ollama)

No API key, real LLM score, everything local:

```bash
# 1. Run Ollama and pull a small model
docker run -d --name ollama -p 11434:11434 ollama/ollama
docker exec ollama ollama pull llama3.2

# 2. Point the demo at it (in demo/.env)
AI_PROVIDER=ollama
AI_ENDPOINT=http://host.docker.internal:11434

# 3. (re)start
docker compose up -d
```

Small models are less consistent than a hosted API; if the score/reason looks
off on camera, use a hosted key (step 1) instead.

## Cleanup

```bash
docker compose down -v     # stops everything and drops the demo data
```
