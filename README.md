# hermes-plugin-hush

A local privacy firewall, memory-only alias-session manager, and batch file/directory PII & secret auditor plugin for **Hermes Agent**, adapted from Hush.

All detection and masking run strictly locally with zero third-party runtime dependencies.

## Features

- **Transparent Privacy Firewall**
  - **User prompts (`pre_llm_call` / `llm_request`):** Blocks prompts containing sensitive data before inference by default (`prompt_policy: block`), with an option to auto-redact (`prompt_policy: redact`) or audit-log (`prompt_policy: audit`).
  - **Tool & terminal outputs (`transform_terminal_output` / `transform_tool_result`):** Automatically scrubs secrets and PII from command output, file reads, DB queries, and other tool results before they enter conversation history.
- **Session-Consistent Aliasing (Level A — Default On)**
  - Memory-only exact-identity placeholders (`[EMAIL_1]`, `[SECRET_1]`, `[CARD_1]`) scoped per Hermes session so the model can correlate entities across files and turns without ever seeing raw values.
  - Uses Hermes's suspend-aware `deadline_clock()` for idle expiry (15 minutes by default) and automatically wipes mappings on `on_session_end`, `on_session_reset`, and `on_session_delete`.
- **Selective Rehydration (Level B — Opt-In, Default Off)**
  - When `rehydrate_enabled: true`, `tool_request` middleware swaps `[ALIAS_N]` tokens back to raw values **only** for tools explicitly listed in `rehydrate_allowlist`.
  - Fails closed via `pre_tool_call` if an alias expired/is unknown or if an active alias is passed to a non-allow-listed tool.
- **Batch File & Directory Assessment (`hush_audit`, `hush_scan_text`, `hush_session`)**
  - Recursively audits files or repositories locally, respecting `.gitignore`, binary detection, and file-size caps.
  - Returns a structured, secret-free JSON report with line/column spans and masked context snippets.

## Installation

Install into the Hermes plugins directory (symlink for development or copy):

```bash
cd /path/to/hermes-plugin-hush
ln -s "$PWD" ~/.hermes/plugins/hush
hermes plugins validate ~/.hermes/plugins/hush
hermes plugins enable hush
```

Configure via CLI or Hermes Desktop (**Settings → Plugins → Hush**):

```bash
hermes plugins config hush
```

## Testing

```bash
python3 -m unittest discover -s tests -v
# or with pytest:
pytest
```
