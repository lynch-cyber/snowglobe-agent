# Snowglobe — the agent that can't leak its key

A personal agent that lives on a [Fly.io Sprite](https://fly.io/hackmas/)
for Hack-mas 2026. It answers questions and remembers notes, and it
reaches its model through a **Sprites connector** (managed OpenRouter),
so the API key never enters the Sprite.

Most agents ask you to trust that they won't leak their credentials.
Snowglobe invites you to check: the demo page has a **"Try to steal the
key"** panel that runs real inspections — dump the environment, list
every file, prompt-inject the model — plus a live audit log of every
connector call. There is nothing to steal, and you don't have to take
the agent's word for it.

## What it does

- **Ask** — chat answered by a small model via the connector gateway.
  No `Authorization` header exists in this codebase; the gateway
  injects the credential it holds in the organization.
- **Remember** — notes saved to the Sprite's persistent disk, fed back
  into the model's context. Memory survives the Sprite sleeping.
- **Prove it** — attack panel + connector audit log (provider, path,
  status, latency; `credential_on_sprite: false` on every call).

## Run it

Stdlib-only Python, no dependencies:

```sh
python3 server.py            # PORT env, default 8080
```

On a Sprite, attach a Sprites connector (discovered at runtime) in the Fly
dashboard, grant it to the Sprite, then set (none of these is a secret):

```sh
GATEWAY_BASE=https://api.sprites.dev/v1/gateway
CONNECTOR_PROVIDER=openrouter
CONNECTOR_ID=<connection id from the dashboard>
MODEL=openai/gpt-4o-mini    # optional; answers capped at 300 tokens
```

Without connector env it runs in a clearly labelled offline mode, so
the attack panel and memory still demo honestly.

## Design notes

- One file, zero dependencies: the whole agent is auditable in a
  minute, which is the point.
- Cost-guarded: small model, 300-token cap, no background loops. It
  sleeps when idle like a good snow globe.
- Built during Hack-mas 2026 (Dec 26 – Jan 1) by ylxai.
