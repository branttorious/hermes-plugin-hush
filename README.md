# hermes-plugin-hush

A local privacy firewall, memory-only alias-session manager, and batch file/directory PII & secret auditor plugin for **Hermes Agent**, adapted from Hush.

All detection and masking run strictly locally with zero third-party runtime dependencies.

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
