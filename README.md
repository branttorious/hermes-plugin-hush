<p align="center">
  <img src="docs/images/banner.jpg" alt="hermes-plugin-hush — Local Privacy Firewall & Alias Sessions for Hermes Agent" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/branttorious/hermes-plugin-hush/actions/workflows/ci.yml"><img src="https://github.com/branttorious/hermes-plugin-hush/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Hermes%20Agent-Plugin-5865F2" alt="Hermes Agent Plugin" />
  <img src="https://img.shields.io/badge/dependencies-zero-2ea44f" alt="Zero Dependencies" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
</p>

A local privacy firewall, memory-only alias-session manager, opt-in selective rehydration engine, and batch file/directory PII & secret auditor plugin for **Hermes Agent**, adapted from Hush.

All detection, masking, and aliasing run **strictly locally** with **zero third-party runtime dependencies**.

---

## Features

- **Transparent Privacy Firewall**
  - **User prompts (`pre_llm_call` / `llm_request`):** Blocks prompts containing sensitive data before inference by default (`prompt_policy: block`), with options to auto-redact (`prompt_policy: redact`), audit-log (`prompt_policy: audit`), or disable (`off`).
  - **Tool & terminal outputs (`transform_terminal_output` / `transform_tool_result`):** Automatically scrubs secrets and PII from command output, file reads, DB queries, and other tool results before they enter conversation history.
- **Session-Consistent Aliasing (Level A — Default On)**
  - Memory-only exact-identity placeholders (`[EMAIL_1]`, `[SECRET_1]`, `[CARD_1]`) scoped per Hermes session so the model can correlate entities across files and turns without ever seeing raw values.
  - Uses Hermes's suspend-aware `deadline_clock()` for idle expiry (15 minutes by default) and automatically wipes mappings on `on_session_finalize`, `on_session_reset`, and `on_session_delete`.
- **Selective Rehydration (Level B — Opt-In, Default Off)**
  - When `rehydrate_enabled: true`, `tool_request` middleware swaps `[ALIAS_N]` tokens back to raw values **only** for tools explicitly listed in `rehydrate_allowlist`.
  - Fails closed via `pre_tool_call` if an alias expired/is unknown or if an active alias is passed to a non-allow-listed tool.
- **Batch File & Directory Assessment (`hush_audit`, `hush_scan_text`, `hush_session`)**
  - Recursively audits files or repositories locally, respecting `.gitignore`, binary detection, and file-size caps.
  - Returns a structured, secret-free JSON report with line/column spans and masked context snippets.

---

## Architecture

All scanning, masking, and alias management run **inside your local Hermes process** before outbound requests reach a model provider and before tool output is returned to the model.

### High-Level Overview

```mermaid
flowchart LR
    subgraph LOCAL["Local Machine (Trusted)"]
        direction LR
        USER["User & Local Workspace
        Files · Terminal · Tools"]
        HUSH["Hush Privacy Firewall
        RuleDetector + Memory-Only AliasSession"]
        USER <-->|"Raw data stays local"| HUSH
    end

    LLM(["External LLM Provider
    Sees ONLY [EMAIL_1], [SECRET_1], [CARD_1]"])

    HUSH -->|"Redacted prompts & tool results"| LLM
    LLM -->|"Replies & placeholder tool calls"| HUSH

    classDef local fill:#0f172a,stroke:#475569,color:#f8fafc
    classDef hush fill:#1e293b,stroke:#38bdf8,color:#f8fafc
    classDef llm fill:#422006,stroke:#f59e0b,color:#fffbeb

    class USER local
    class HUSH hush
    class LLM llm
```

---

### Granular Policy Flows

#### 1. Outbound User Prompt Policies (`pre_llm_call` → `llm_request`)

Controls what happens when `RuleDetector` detects PII or secrets in a user message (`prompt_policy`):

```mermaid
flowchart LR
    PROMPT["User Prompt"] --> SCAN["pre_llm_call
    RuleDetector + Profile"]
    SCAN -->|"No findings"| PASS["Send to LLM"]
    SCAN -->|"block (default)"| BLK["BLOCKED Locally
    Counts & rules only · zero raw values"]
    SCAN -->|"redact"| RES["Reserve Aliases in RAM
    + Inject Placeholder Hint"]
    RES --> MW["llm_request Middleware
    Scrubs messages (optional localhost bypass)"]
    MW --> LLM(["External LLM
    Sees [EMAIL_1], [SECRET_1]"])
    SCAN -->|"audit"| LOG["Log Local Warning"] --> PASS
    SCAN -->|"off"| PASS

    classDef neutral fill:#0f172a,stroke:#475569,color:#f8fafc
    classDef hook fill:#1e293b,stroke:#38bdf8,color:#f8fafc
    classDef mem fill:#064e3b,stroke:#10b981,color:#ecfdf5
    classDef blk fill:#7f1d1d,stroke:#ef4444,color:#fef2f2
    classDef llm fill:#422006,stroke:#f59e0b,color:#fffbeb

    class PROMPT,PASS,LOG neutral
    class SCAN,MW hook
    class RES mem
    class BLK blk
    class LLM llm
```

#### 2. Inbound Tool & Terminal Output Policies — Level A (`transform_terminal_output` / `transform_tool_result`)

Controls how raw file reads, logs, and command outputs are handled before entering model context (`tool_output_policy`). Hush's own tools (`hush_audit`, `hush_scan_text`, `hush_session`) return secret-free reports directly and are never double-scrubbed.

```mermaid
flowchart LR
    RAW["Raw Terminal / Tool Output"] --> HOOK["transform_terminal_output
    & transform_tool_result"]
    HOOK -->|"No findings"| CLEAN["Return Output to Model"]
    HOOK -->|"redact (default)"| MASK["Mask with AliasSession
    raw ↔ [EMAIL_1], [SECRET_1]
    + Redaction Footer"]
    MASK --> MODEL(["Model Sees Consistent
    Session Placeholders"])
    HOOK -->|"block"| WITHHOLD["Withhold Output
    [hush: withheld ... findings]"]
    HOOK -->|"audit"| WARN["Log Local Warning"] --> CLEAN
    HOOK -->|"off"| CLEAN

    classDef neutral fill:#0f172a,stroke:#475569,color:#f8fafc
    classDef hook fill:#1e293b,stroke:#38bdf8,color:#f8fafc
    classDef mem fill:#064e3b,stroke:#10b981,color:#ecfdf5
    classDef blk fill:#7f1d1d,stroke:#ef4444,color:#fef2f2
    classDef llm fill:#422006,stroke:#f59e0b,color:#fffbeb

    class RAW,CLEAN,WARN neutral
    class HOOK hook
    class MASK mem
    class WITHHOLD blk
    class MODEL llm
```

#### 3. Selective Rehydration & Exfiltration Guard — Level B (`tool_request` → `pre_tool_call`)

Disabled by default (`rehydrate_enabled: false`). When enabled, only tools explicitly named in `rehydrate_allowlist` receive raw values; everything else fails closed.

```mermaid
flowchart LR
    CALL["LLM Tool Call
    Args contain [EMAIL_1]"] --> ALLOW{"Tool in
    rehydrate_allowlist?"}

    ALLOW -->|"Yes (e.g. write_file)"| MW["tool_request Middleware
    Lookup in AliasSession"]
    MW -->|"All tokens active"| REHYD["Swap [EMAIL_1] → Raw Value"] --> GATE_OK["pre_tool_call Gate
    Verified Clean"] --> EXEC["Execute Local Tool
    Real value on disk"]
    MW -->|"Expired or unknown token"| UNTOUCHED["Leave Args Untouched"] --> BLK_EXP["pre_tool_call: BLOCKED
    Never writes literal [EMAIL_1]"]

    ALLOW -->|"No (e.g. terminal)"| CHECK{"block_alias_in_
    disallowed_tools?"}
    CHECK -->|"true (default)"| BLK_EXFIL["pre_tool_call: BLOCKED
    Exfiltration Guard"]
    CHECK -->|"false"| EXEC_LIT["Execute with Literal Token"]

    classDef neutral fill:#0f172a,stroke:#475569,color:#f8fafc
    classDef hook fill:#1e293b,stroke:#38bdf8,color:#f8fafc
    classDef mem fill:#064e3b,stroke:#10b981,color:#ecfdf5
    classDef blk fill:#7f1d1d,stroke:#ef4444,color:#fef2f2

    class CALL,EXEC,EXEC_LIT,UNTOUCHED neutral
    class ALLOW,CHECK,MW,GATE_OK hook
    class REHYD mem
    class BLK_EXP,BLK_EXFIL blk
```

#### 4. Memory-Only Session Lifecycle & Fail-Closed Guarantees

```mermaid
flowchart LR
    SEED["Detected Sensitive Value"] --> RAM["In-Memory AliasSession
    Scoped per session_id
    Never written to disk"]
    RAM --> CORR["Exact-Identity Correlation
    Same value → same [EMAIL_1]
    across files & turns"]

    WIPE["Auto-Wipe Triggers
    on_session_finalize · on_session_reset
    on_session_delete · 15m idle TTL
    hush_session clear"] -->|"Zeroes mappings"| RAM

    classDef neutral fill:#0f172a,stroke:#475569,color:#f8fafc
    classDef mem fill:#064e3b,stroke:#10b981,color:#ecfdf5
    classDef blk fill:#7f1d1d,stroke:#ef4444,color:#fef2f2

    class SEED,CORR neutral
    class RAM mem
    class WIPE blk
```

- **Fail closed on errors (`fail_closed_on_error: true`):** If the local scanner ever raises an unexpected error, Hush blocks prompts and withholds tool/outbound output rather than leaking raw text.
- **Suspend-aware idle TTL:** Uses Hermes's `deadline_clock()` so idle timers expire accurately even across laptop sleep/suspend.

---

## See It in Action

### 1. Prompt Firewall — Default `block` Policy
Prompts containing detected secrets or PII are stopped **before reaching the LLM** without echoing any raw values.

<p align="center"><img src="docs/images/01-prompt-block.png" alt="Prompt blocked before reaching the LLM" width="100%" /></p>

### 2. Tool & Terminal Scrubbing + Cross-File Alias Correlation (Level A)
File reads and command outputs are masked locally with consistent session tokens (`[EMAIL_1]`, `[SECRET_1]`, `[CARD_1]`), so the model can accurately correlate entities across files without ever seeing the underlying values.

<p align="center"><img src="docs/images/02-tool-redaction.png" alt="Tool output redaction and cross-file alias correlation" width="100%" /></p>

### 3. Prompt Auto-Redact Mode (`prompt_policy: redact`)
Switch **User prompt policy** to `redact` to scrub prompts transparently on the way out — even the model's reasoning only ever sees `[EMAIL_1]`, `[CARD_1]`, and `[SECRET_1]`.

<p align="center"><img src="docs/images/03-prompt-redact.png" alt="Prompt auto-redaction mode" width="100%" /></p>

### 4. Live Memory-Only Session Status (`hush_session`)
Inspect active policies, mapping counts, byte usage, and idle TTL at any time — or wipe mappings on demand.

<p align="center"><img src="docs/images/04-session-status.png" alt="Session status showing active alias mappings" width="100%" /></p>

### 5. Exfiltration Guard — Disallowed Tools Blocked (Level B)
With Level B enabled (`rehydrate_allowlist: ["write_file"]`), non-allow-listed tools like `terminal` are blocked from receiving active alias tokens.

<p align="center"><img src="docs/images/05-exfil-guard.png" alt="Terminal tool blocked from receiving active alias tokens" width="100%" /></p>

### 6. Selective Rehydration — Allow-Listed Local Tools Only (Level B)
Allow-listed tools (`write_file`) receive real values on disk locally while the model's conversation history and read-backs remain completely redacted.

<p align="center"><img src="docs/images/06-selective-rehydration.png" alt="Selective rehydration with write_file" width="100%" /></p>

### 7. Fail-Closed Safety on Cleared / Expired Aliases
Once a session is cleared or its idle TTL expires, Hush refuses to write unresolved literal placeholders like `[EMAIL_1]` to disk.

<p align="center"><img src="docs/images/07-fail-closed.png" alt="Fail-closed block after session clear" width="100%" /></p>

---

## Installation

### Hermes GUI (Desktop / Web Dashboard)

1. Open **Plugins** in Hermes Desktop or the Web Dashboard.
2. Click **Install** (custom Git source) and enter:
   ```text
   https://github.com/branttorious/hermes-plugin-hush
   ```
   *(or shorthand `branttorious/hermes-plugin-hush`)*
3. Enable **Hush** and adjust settings under **Settings → Plugins → Hush**.

### Hermes CLI

```bash
hermes plugins install branttorious/hermes-plugin-hush --enable
```

Configure anytime via CLI or Hermes GUI:

```bash
hermes plugins config hush
```

---

## Auto-Updates

When installed from GitHub via the Hermes GUI or `hermes plugins install` (unpinned), Hermes tracks the repository's `main` branch automatically:

- **Enable automatic background updates:** Toggle **Auto-update** on in the Hermes GUI Plugins tab, run `/plugins auto-update on` in chat, or run:
  ```bash
  hermes plugins auto-update on
  ```
- **Manual update check / apply:**
  ```bash
  hermes plugins check-updates
  hermes plugins update hush
  ```

> **Note:** Unattended auto-updates apply automatically when a new commit passes Hermes's static security scan (`safe`) and does not add new tools, hooks, or capabilities. If a future release adds new capabilities, Hermes holds it for one-click review.

---

## Try It Yourself (`tests/demo/`)

This repository ships with a 100% fake mock dataset in [`tests/demo/`](tests/demo/) (`app.log`, `customer_support.txt`, `deploy.env`, `clean_notes.md`, plus a `.gitignore` + `ignored_secret.env`) so you can verify every firewall mode safely right after installing:

1. **Test tool scrubbing & correlation:** Ask Hermes to read `tests/demo/app.log` and `tests/demo/customer_support.txt` and identify which email appears in both files — Hush correlates `[EMAIL_1]` across both files without exposing the raw address.
2. **Test batch auditing:** Ask Hermes to run `hush_audit` on `tests/demo/` — returns a secret-free JSON report (`12` findings across `3` files, with `ignored_secret.env` skipped via `.gitignore`).
3. **Test prompt blocking / auto-redact:** Copy any fake value from `tests/demo/customer_support.txt` into a prompt under `prompt_policy: block` (blocked before inference) or `prompt_policy: redact` (masked transparently).
4. **Test Level B rehydration:** Enable `rehydrate_enabled: true` with `rehydrate_allowlist: ["write_file"]`, read `tests/demo/customer_support.txt`, verify `terminal` is blocked from echoing `[EMAIL_1]`, and verify `write_file` rehydrates `[EMAIL_1]` on disk.

---

## Configuration

All settings are exposed in **Settings → Plugins → Hush** and `hermes plugins config hush`:

| Setting | Default | Description |
| --- | --- | --- |
| `prompt_policy` | `block` | Action on sensitive user prompts (`block`, `redact`, `audit`, `off`) |
| `tool_output_policy` | `redact` | Action on sensitive tool/terminal output (`redact`, `block`, `audit`, `off`) |
| `profile` | `ai_prompts` | Detection category preset (`ai_prompts`, `secrets_only`, `strict`, `support_tickets`, `public_sharing`) |
| `ssn_policy` | `conservative` | `conservative` requires formatting/labels; `possible` flags unlabeled 9-digit numbers |
| `alias_idle_minutes` | `15` | Wipe in-memory alias mappings after idle timeout |
| `rehydrate_enabled` | `false` | Opt-in Level B selective alias rehydration for allow-listed local tools |
| `rehydrate_allowlist` | `[]` | Exact tool names permitted to receive rehydrated raw values |
| `block_alias_in_disallowed_tools` | `true` | Block active alias tokens passed to tools outside `rehydrate_allowlist` |
| `custom_terms` | `[]` | List of `{term, label, case_sensitive}` custom sensitive values |
| `fail_closed_on_error` | `true` | Block/withhold output if the local scanner raises an error |
| `local_provider_bypass` | `false` | Skip outbound `llm_request` scrubbing for `localhost` / `127.0.0.1` / `::1` providers |

---

## Local Development & Testing

```bash
python -m unittest discover -s tests -v
# or with pytest:
pytest
```

Validate against your local Hermes installation:

```bash
hermes plugins validate .
hermes plugins doctor .
```

*(Note: Symlinked local checkouts under `~/.hermes/plugins/hush` are great for development, but Hermes only auto-updates git-installed copies.)*

## License

[MIT](LICENSE)
