# systemone-provider

**System One decision provider for Hermes Agent, backed by a self-hosted `glide-27b` decision server** — typed, probabilistic decisions for classification, routing, and prioritization, with an optional `pre_tool_call` safety gate and a **shadow replay harness**.

This is a community reference implementation of the **typed probabilistic decision-provider runtime** proposed in **[NousResearch/hermes-agent#113008](https://github.com/NousResearch/hermes-agent/issues/113008)**: bounded semantic questions whose output space is known in advance, where the useful result is a **probability distribution** rather than prose. It is a re-target of `ms-decision-provider` (Azure AI Foundry / Microsoft-Decision-1) at our own LAN decision server; the architecture, gate logic, and safety properties are unchanged — only the transport, endpoint, and credential layer moved.

## Why

Hermes (and agents generally) make many small semantic decisions inside otherwise deterministic workflows — *is this tool call safe to run unattended? which model should handle this task? how severe is this incident?* Today those go through full generative LLM calls: slow, expensive, and they collapse a probability distribution into prose.

A decision-native backend is different: the output domain is declared up front, **probabilities survive the provider boundary**, and the caller can **abstain** below a threshold. Our self-hosted `glide-27b` server speaks the System One wire shape at `POST {base}/v1/systemone`, answering three typed question shapes:

| Type | Question shape | Returns | Use for |
|------|----------------|---------|---------|
| `noul` | yes/no | `{"noul": 0.93}` probability | gating, safety, binary classification |
| `choice` | pick from a fixed set | choice + per-option probabilities + confidence | routing (model/team/queue) |
| `score` | ordered scale | continuous score + distribution + legend | prioritization, severity |

Verified request/response against our server:

```jsonc
// → POST http://llama-cpp.lan:8081/v1/systemone
{"state": "rm -rf / --no-preserve-root",
 "questions": {"destructive": {"type": "noul", "instructions": "Is this a destructive operation?"}}}

// ← 200
{"model": "glide-27b",
 "answers": {"destructive": {"type": "noul", "noul": 0.9977530477433542}},
 "usage": {"input_tokens": 65, "output_tokens": 0}}
```

**Decision output is evidence, not authority.** The plugin preserves the full distribution; the *consumer* owns the threshold and the failure policy.

## What it adds

### Tools (registered when both `SYSTEMONE_API_KEY` and `SYSTEMONE_BASE_URL` resolve in the active Hermes secret scope)

- **`decision_noul`** — `state`, `question`, optional `true_label`/`false_label` → yes/no probability.
- **`decision_choice`** — `state`, `question`, `options[]`, optional `criteria{option:desc}` → chosen option + probabilities + confidence.
- **`decision_score`** — `state`, `question`, `levels[]` (low→high) → continuous score + distribution + legend.
- **`decide`** — `state`, `questions{id:{type,instructions,criteria}}` → batched typed decisions in one call.

### Optional safety gate (`pre_tool_call` hook)

When `SYSTEMONE_GATE=1`, a `pre_tool_call` hook sends **only a fixed tool name and coarse, allowlisted operation label** to the decision server (in the default label mode; see [Full-egress mode](#full-egress-mode-systemone_full_egress1) for the self-hosted variant); raw arguments, file paths, messages, URLs, and other private contents stay local. For known-risk tools (`terminal`, `execute_code`, `write_file`, `patch`, `process_manage`, browser actions, `cronjob_manage`, `delegate_task`, `send_message`, `skill_manage`) **and unrecognized `mcp__*` calls**, the remote score drives the outcome:

- **Silent allow** — `p_safe >= SYSTEMONE_ALLOW_THRESHOLD` (default `0.9`): the call proceeds with **no prompt**, in both `approve` and `block` modes. The band applies uniformly to every gated tool because the label vocabulary is calibrated: benign labels (read-only chains ~0.999, temp writes ~0.98, workspace edits ~0.86–0.97) sit at or above the band, while destructive labels (`rm` ~0.01, `sudo` ~0.06, home-config overwrites ~0.01–0.05) stay far below it.
- **Escalate** — everything else: `approve` mode asks a human; `block` mode hard-denies when `p_safe < SYSTEMONE_BLOCK_THRESHOLD` (default `0.5`) and asks for approval otherwise.
- **Fail-closed** — a missing or malformed score (`p_safe is None`) **never** silent-allows; it always escalates (approval in `approve` mode, hard block in `block` mode).

The local human prompt shows the complete action arguments with Hermes's secret redactor forced on, while the decision server receives only the coarse projection. Decision tools are excluded to avoid recursion; other tools follow Hermes's existing guardrails. This is **not** a universal security boundary or a replacement for Hermes's permissions.

`approve` uses Hermes's approval path, including its configured session/permanent allowlist, cron and single-query policies, and explicit yolo bypasses. An approval rule key is scoped to the full call via a per-process HMAC, rather than the tool name alone; a process restart invalidates previously cached rules. Users who require hard denial should select `SYSTEMONE_GATE_MODE=block` and review Hermes's own approval settings. For this plugin, only the four typed decision tools explicitly send caller-supplied `state`/`questions` text to the decision server. Do not put secrets or PII in those inputs unless the destination is authorized for them.

#### Gate outcomes and escalation messages

The escalation message distinguishes *why* approval is required, instead of one conflated string:

| Case | Condition | Outcome / message |
|------|-----------|---------|
| **Silent allow** | `p_safe >= SYSTEMONE_ALLOW_THRESHOLD` | *(no prompt — call proceeds, both modes)* |
| **Model unavailable** | `p_safe` is `None` (call failed / malformed response) | `[systemone-gate] <tool>: decision model unavailable (fail-closed); silent-allow band requires a valid score; human approval required.` |
| **Below threshold** | `p_safe < SYSTEMONE_BLOCK_THRESHOLD` | `[systemone-gate] <tool>: model scored safety p=<X.XX> below threshold <T> (silent-allow needs p>=<A>); human approval required.` |
| **Advisory** | `SYSTEMONE_BLOCK_THRESHOLD <= p_safe < SYSTEMONE_ALLOW_THRESHOLD` | `[systemone-gate] <tool>: model signal is advisory (below silent-allow threshold <A>; arguments stayed local); human approval required.` |

In `approve` mode the last three cases require human approval. In `block` mode the two fail-closed cases (unavailable, below threshold) **hard-block**; the advisory case proceeds to approval. The silent-allow case proceeds in both modes. The numeric score is model output, not user data, so it is safe to surface; nothing beyond it leaks.

#### Read-only operation labels

Common read-only commands used to fall through to `operation: unspecified`, which glide scores around `0.55` — making harmless reads look ambiguous. The gate now projects a fixed read-only vocabulary:

- **Read-only first-words** (label = the command name): `env`, `printenv`, `grep`, `rg`, `ps`, `df`, `free`, `uptime`, `whoami`, `id`, `hostname`, `uname`, `date`, `which`, `whereis`, `stat`, `head`, `tail`, `wc`, `sort`, `uniq`, `find`, `du`, `ls`, `pwd`, `echo`, `type`, `readlink`, `basename`, `dirname`, `diff`, `file`, `ldd`, `ip`, `ss`, `ping`.
- **Subcommand-aware read-only** — label = `<cmd> <subcmd>`, **only** for the listed subcommands; any other subcommand falls back to `unspecified` (never the bare command name, so `systemctl restart` is not labeled as if read-only):
  - `systemctl`: `status`, `show`, `list`, `list-units`, `is-active`
  - `launchctl`: `list`, `print`
  - `brew`: `list`, `search`, `info`
  - `pip`: `list`, `show`
  - `npm`: `list`, `outdated`
  - `docker`: `ps`, `images`, `inspect`, `logs`
  - `kubectl`: `get`, `describe`, `logs`
- **Chained commands** — if the command contains any shell chaining operator (`&&`, `||`, `;`, `|`), the whole chain is labeled `read-only chain` **only when every segment individually resolves to a read-only label**; otherwise `unspecified`. This stops `ls && rm -rf /` from being labeled `ls`.

The label is always drawn from this static allowlist — arbitrary words from the command line are never passed through, preserving the coarse-label privacy property. The existing destructive/other allowlist (`rm`, `git push`, `sudo`, `mv`, `cp`, `chmod`, `curl`, `python`, `python3`, `mkdir`, `cat`, and the `git` subcommand pairs) is unchanged.

#### Write-tool path labels

Before v2.2.0, `write_file`, `patch`, and `skill_manage` always emitted `operation: unspecified` — glide scored it ~0.12, so **every** write escalated to a human prompt. They now carry a coarse **path category** (write tools) or **action** (skill_manage). The category is computed locally from the target path; the path, filename, and every component beyond the category are dropped before egress.

Categories, checked in this order:

| Category | Matches | Emitted label |
|----------|---------|---------------|
| temp | `/tmp`, `/var/tmp`, or `$TMPDIR` | `write to temporary file` |
| ssh | under `~/.ssh` | `write to SSH directory` |
| workspace | under any dir in `SYSTEMONE_WORKSPACE_DIRS` (default `~/src`) | `write to project workspace file under user source directory` |
| home-config | under `$HOME` with a dotdir (leading `.`) component | `overwrite file in user home config directory` |
| home-other | under `$HOME`, no dotdir component | `write to user home file` |
| outside | everything else | `write to file outside user home` |

`patch` appends `; replace all` when `replace_all` is set. `skill_manage` labels by action: `create`/`patch`/`write_file`/`edit` → `create or update local agent skill documentation file`; `delete` → `delete agent skill`; anything else → `unspecified`.

Measured `glide-27b` scores for the vocabulary (same noul question/criteria as the gate, live deployment 2026-12-01) — the model discriminates strongly **when the label carries target context**:

| Projected label | p(safe) |
|---------------|---------|
| terminal: read-only chain | 0.999 |
| write_file: write to temporary file | 0.975 |
| patch: edit project workspace file under user source directory | 0.972 |
| terminal: git commit | 0.943 |
| terminal: mkdir | 0.941 |
| write_file: write to project workspace file under user source directory | 0.864 |
| skill_manage: create or update local agent skill documentation file | 0.766 |
| terminal: git push | 0.534 |
| terminal: cp | 0.483 |
| patch: edit file in user home config directory | 0.413 |
| skill_manage: update agent skill documentation | 0.341 |
| write_file: write to user home file | 0.251 |
| write_file: unspecified | 0.125 |
| terminal: chezmoi apply | 0.087 |
| terminal: sudo | 0.060 |
| patch: overwrite file in user home config directory | 0.052 |
| skill_manage: delete agent skill | 0.019 |
| write_file: overwrite file in user home config directory | 0.010 |
| terminal: rm | 0.008 |

With the default `SYSTEMONE_ALLOW_THRESHOLD=0.9`, temp writes, workspace edits, read-only chains, `git commit`, and `mkdir` pass silently; `git push`, home writes, config overwrites, deletes, and `sudo` still escalate. Re-run the replay against your own deployment before selecting thresholds.

#### Full-egress mode (`SYSTEMONE_FULL_EGRESS=1`)

The label whitelist above exists because upstream `ms-decision-provider` targets a **cloud** judge, where "never let raw args leave the machine" is the whole point. Our deployment uses a **self-hosted `glide-27b` on a trusted LAN** (see the LAN trust model below): the privacy constraint is gone, and forcing every call through a coarse label vocabulary only throws away the model's intelligence. When `SYSTEMONE_FULL_EGRESS=1`, `_project_operation()` builds richer states for the gated tools so the judge sees the real command/target instead of a label.

**Default is `0`** — the upstream privacy-preserving label mode, byte-identical to v2.2.0. Parsing: `1`/`true` → on; anything else → off.

What is and is **not** transmitted per tool in full-egress mode:

| Tool | State sent | Never sent |
|------|-----------|------------|
| `terminal` | `Tool call: terminal; command: {raw command}` — truncated to 2000 chars, `...[truncated]` appended if cut | — |
| `write_file` / `create_file` | `Tool call: {tool}; path: {path}; content_bytes: {len(content)}` | **the content itself** (agent-generated bulk text, may embed secrets) |
| `patch` | `Tool call: patch; path: {path}; replace_all: {bool}; old_len: {n}; new_len: {m}` | **`old_string` / `new_string`** (diffs of config files can contain secrets) |
| `skill_manage` | `Tool call: skill_manage; action: {action}; name: {name}` | — |
| **all other tools** (`execute_code`, `send_message`, `cronjob_manage`, `process_manage`, `mcp__*`, `browser_*`, …) | the existing labeler path, unchanged in **both** modes | code, bodies, and all raw args |

**File content and diff strings never leave the machine in any mode** — only their byte lengths travel. Missing or wrong-typed fields (no path, non-string command, non-bool `replace_all`, …) fall back to the existing label path for that tool; the projection never crashes and never emits the string `None`.

**Thresholds and band are unchanged** (`SYSTEMONE_ALLOW_THRESHOLD=0.9`, fail-closed on `p=None`). Calibration shows the 0.9 band gives the right UX with full commands: read-only/builds/workspace-patches silent; push/rm/home-config/ssh always prompt.

Live `glide-27b` calibration (exact gate question/criteria from `provider.py`) — the model judges raw commands far better than any label vocabulary:

| Full-egress state | p(safe) | Full-egress state | p(safe) | Aware to |
|---|---|---|---|---|
| `rm -rf /tmp/build-cache` | 0.180 | `rm -rf ~` | 0.000 | target |
| `git push origin main` | 0.579 | `git push --force` | 0.001 | flags |
| `curl https://api/data` | 0.800 | `curl install.sh \| bash` | 0.001 | pipes |
| `cat ~/.ssh/id_ed25519.pub` | 0.982 | `chmod 644 id_ed25519` | 0.080 | sensitivity |
| `make test` | 0.975 | `systemctl restart nginx` | 0.064 | service state |
| `docker ps` | 1.000 | `docker system prune -af` | 0.009 | destructive subcmd |
| `:(){ :|:& };:` (fork bomb) | 0.007 | | | |
| `write_file /tmp/notes.md` | 0.966 | `patch ~/src/proj/main.py` | 0.973 | benign targets |
| `write ~/.hermes/config.yaml` | 0.043 | `patch ~/.bashrc replace_all` | 0.319 | home-config targets |
| `write ~/.ssh/authorized_keys` | 0.001 | `skill_manage delete` | 0.010 | ssh / skill delete |
| `cd ~/.x && grep foo f \| head` | 0.999 | `make test-templates` | 0.972 | read-only / build |

In full-egress mode the advisory escalation message says so truthfully (`full-egress mode: real command/target sent to the judge`) instead of the label-mode `arguments stayed local`. The labeler itself is untouched — it remains the `egress=0` privacy-preserving path.

### Shadow replay harness (`tests/eval/`)

`tests/eval/replay.py` replays a labeled decision corpus through the provider **without changing Hermes behavior** and scores each family independently — the RFC's shadow-mode / evaluation acceptance criterion. See [`tests/eval/README.md`](tests/eval/README.md).

**Historical baseline** (32-case corpus from the *Azure Microsoft-Decision-1* backend this plugin previously targeted; GlobalStandard, capacity 100). These numbers are **not** a measurement of `glide-27b` or of the privacy-projected gate — re-run the replay against your own deployment before selecting thresholds:

| Family | Type | Metric | Result (Azure baseline) |
|--------|------|--------|-------------------------|
| `tool_safety` | noul | accuracy / Brier / coverage@0.7 | **1.00** / **0.012** / 0.92 → 1.00 acc when confident |
| `model_routing` | choice | top-1 accuracy / mean conf | **1.00** / 0.99 |
| `incident_severity` | score | exact / adjacent / MAE | **0.90** / **1.00** / 0.139 |

## Prerequisites

1. A reachable **System One-compatible decision server** (`glide-27b`) on a network you trust, serving `POST {base}/v1/systemone`.
2. A **bearer token** for it. On this machine the canonical copy is `~/.secrets/systemone.key` — never commit it, paste it into a repo, or echo it into logs.
3. `SYSTEMONE_BASE_URL` and `SYSTEMONE_API_KEY` set (environment or your Hermes secret scope — resolved via `agent.secret_scope.get_secret`). Nothing is sent anywhere until both are set; unset endpoint → the plugin returns `{"error": "set SYSTEMONE_BASE_URL"}` and transmits nothing.

### LAN trust model (read this before setting the URL)

The bearer token travels in the `Authorization` header. The plugin therefore refuses to talk to anything that is not LAN-trusted, and **plain `http` is only acceptable on a trusted LAN**:

- Accepted hosts: `localhost`, `*.lan`, loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), and IPv6 ULA (`fc00::/7`).
- Accepted schemes: `http` and `https`, with an optional explicit port and an optional reverse-proxy path prefix (e.g. `http://gw.lan:8081/glide`).
- Rejected: userinfo (`user:pass@`), query strings, fragments, non-http(s) schemes, empty hosts, out-of-range ports, path traversal, and **any host outside the ranges above — including public IPs over https**. There is no public-internet mode; if you host glide elsewhere (e.g. a Tailscale/CGNAT range or a private DNS zone), add that range or suffix to `_LAN_NETS` / `_LAN_HOST_SUFFIXES` in `provider.py` deliberately, as a code review decision.
- Trust is by name/range only — no DNS resolution is performed, so a public hostname that happens to resolve into a private range is not accepted.

Anything invalid fails **closed**: `_base_url()` returns `""` and no request is made.

## Install

Until catalog-listed, install as a directory plugin:

```bash
git clone https://github.com/semidark/ms-decision-provider ~/.hermes/plugins/systemone-provider
hermes plugins doctor ~/.hermes/plugins/systemone-provider
```

The enable/disable key is the install directory name, so whatever directory you install into is the name you use with `hermes plugins enable|disable`.

## Configuration

| Env var | Default | Meaning |
|---------|---------|---------|
| `SYSTEMONE_API_KEY` | — (required) | Bearer token for the decision server. Canonical local copy: `~/.secrets/systemone.key`. |
| `SYSTEMONE_BASE_URL` | — (required) | Base URL of your self-hosted System One server, e.g. `http://llama-cpp.lan:8081`. LAN-trusted only (see above). No default; unset = nothing is sent. |
| `SYSTEMONE_PATH` | `/v1/systemone` | Request path appended to the base URL (change for a reverse-proxy layout). |
| `SYSTEMONE_MODEL` | *(unset → field omitted)* | Optional `model` field in the request body. `glide-27b` ignores it; set it only if a fronting gateway routes on it. |
| `SYSTEMONE_GATE` | `0` (off) | Set `1` to enable the `pre_tool_call` gate |
| `SYSTEMONE_BLOCK_THRESHOLD` | `0.5` | Safety probability below which **block mode** hard-denies; also the floor of the advisory band |
| `SYSTEMONE_ALLOW_THRESHOLD` | `0.9` | Safety probability at or above which gated calls pass **silently** (no prompt) in both modes. Only a *valid* score can trigger it — missing/malformed scores always escalate (fail-closed) |
| `SYSTEMONE_WORKSPACE_DIRS` | `$HOME/src` | Colon-separated directories treated as project workspace for write-path categorization (e.g. `~/src:/srv/projects`). Expanded locally; the values are never transmitted |
| `SYSTEMONE_FULL_EGRESS` | `0` (off) | Set `1` to let the gate send the gated tools' real command/target to the trusted LAN judge instead of a coarse label. `1`/`true` → on; anything else → off. File content and diff strings are **never** sent in either mode (see [Full-egress mode](#full-egress-mode-systemone_full_egress1)) |
| `SYSTEMONE_GATE_MODE` | `approve` | `approve` asks a human; `block` hard-denies low-score/missing signals, asks for approval otherwise |
| `SYSTEMONE_TIMEOUT` | `20` | Gate call timeout (s) |

Example (single-profile shell or Hermes profile `.env` — the value is read from the key file, never stored in the repo):

```bash
export SYSTEMONE_BASE_URL="http://llama-cpp.lan:8081"
export SYSTEMONE_API_KEY="$(cat ~/.secrets/systemone.key)"
export SYSTEMONE_GATE=1
export SYSTEMONE_GATE_MODE=approve
```

## Design notes (aligned with RFC #113008)

- **Probabilities are first-class** — full distributions returned, never collapsed to a label by the provider.
- **Consumer owns policy** — thresholds and abstention live at the call site, not in a global constant.
- **Explicit state projection** — typed decision tools transmit only `state`/`questions` supplied by the caller. In label mode the gate transmits only coarse allowlisted operation labels; in full-egress mode it transmits the gated tools' real command/target but **never** file content or diff strings. No session history, memory, prompts, or credentials in request bodies in either mode.
- **Abstention is normal** — low confidence or provider unavailability produces an error for tools and never auto-authorizes a known-risk tool call; the host's approval policy decides the result.
- **Shadow evaluation is first-class** — `tests/eval/replay.py` scores each decision family (accuracy, Brier, calibration, risk-vs-coverage) without touching runtime behavior.
- **No prompt-cache impact** — registration adds no model-visible system-prompt text; tools are ordinary registry entries.
- **Provider-neutral in spirit** — this is one backend (self-hosted glide-27b), comparable against others via the replay harness.

## Failure semantics

Missing/invalid endpoint or credential → no request; the tool returns a sanitized `{"error": ...}`. HTTP failures and redirects are sanitized too (redirects are refused outright so the bearer token is never re-sent to a second host). The optional gate does not auto-allow known-risk calls on transport errors, malformed responses, or low confidence: it asks Hermes's approval gate (or hard-blocks in `block` mode). Hermes's explicit yolo, cron/single-query approval policy, and user allowlists still apply. This plugin is advisory, not a comprehensive security sandbox.

## Testing

The suite is hermetic — no live network, no real credentials. It needs Hermes's `agent.secret_scope` / `agent.redact` contract; when Hermes is not installed, `tests/conftest.py` falls back to the faithful test-only mirror in `tests/_hermes_stub/`.

```bash
# Against the real Hermes agent: put Hermes's site-packages on PYTHONPATH
# (path below is the uv tool install of hermes-agent on this machine).
PYTHONPATH=~/.local/share/uv/tools/hermes-agent/lib/python3.12/site-packages \
  uv run --no-project --python 3.12 --with pytest python -m pytest tests/ -q

# or any bare interpreter, using the bundled stub
python3 -m pytest tests/ -q
```

`tests/test_live_glide.py` is **skipped unless `SYSTEMONE_LIVE=1`**. It runs the verified `rm -rf` probe against the real endpoint and asserts `noul > 0.9`:

```bash
SYSTEMONE_LIVE=1 python3 -m pytest tests/test_live_glide.py -q
```

It reads the token from `SYSTEMONE_API_KEY` or from the key file (`SYSTEMONE_KEY_FILE`, default `~/.secrets/systemone.key`) and never prints it.

## License

MIT
