# Keyhound 🐕🔑 — the agent that can't leak its key, hunting leaked keys

A personal agent living on a [Fly.io Sprite](https://fly.io/hackmas/) for
Hack-mas 2026. It reaches GitHub through a **Sprites connector**, so no
credential ever enters the machine. Most agents stop at proving that.
Keyhound spends the access on real work: **patrolling its owner's repos
for leaked secrets.**

**Live demo:** https://snowglobe-cartm.sprites.app — press
**Patrol my repos**. In a few seconds it scans the owner's most recently
updated repos through the connector and reports masked, evidence-linked
findings, diffed against the previous patrol (new / fixed).

## What it does

- **Patrol** — git-trees scan for secret-bearing filenames (`.env`,
  `id_rsa`, `*.pem`, `credentials.json`, …; `.env.example` and docs are
  whitelisted), then content patterns in suspicious small files: AWS
  access keys, GitHub tokens/PATs, private-key headers, Slack and
  Google keys, OpenAI-style keys, generic secret assignments.
  Placeholder lines (`example`, `your-key`, `os.environ`, …) are
  filtered; findings are **masked** — the agent never echoes a secret.
- **Write-back** — files a remediation issue with a checklist into its
  own repo through the same connector, deduplicated by findings hash.
- **Memory that is used** — notes + tasks with due dates on the Sprite's
  persistent disk, folded into a deterministic daily brief
  (`/brief`) with one concrete next move. A new leaked key outranks
  everything except an overdue task.
- **Proof, not promises** — `/api/evidence` makes every claim checkable
  live (connector calls, patrols, reports filed, attacks survived), and
  the **"Try to steal its key"** panel runs real inspections: dump the
  environment, list every file, prompt-inject it. There is nothing to
  steal, and you don't have to take the agent's word for it.
- **Model-ready** — grant a Gemini/OpenRouter/OpenAI Sprites connector
  and `/ask` answers through it automatically (300-token cap); with
  only GitHub it answers from live patrol + memory state.

## Run it

Stdlib-only Python, zero dependencies:

```sh
python3 server.py            # PORT env, default 8080
python3 -m unittest -v       # pattern/brief tests
```

On a Sprite: grant a GitHub Sprites connector to the Sprite in the Fly
dashboard; the agent discovers it at runtime via the gateway list. No
secret is configured anywhere in this codebase — there is no
`Authorization` header to find.

## Design notes

- Deterministic core: patrol and brief need no model credits and every
  finding traces to repo + path + line + pattern.
- Bounded: 12 repos, 40 content fetches per patrol; sleeps when idle.
- Honest failure: connector errors surface as errors, never faked.
- Built during Hack-mas 2026 (Dec 26 – Jan 1) by lynch-cyber.
  (First submitted as "Snowglobe"; renamed after field research showed
  two other Snowglobes — and upgraded from proof-of-concept to patrol.)
