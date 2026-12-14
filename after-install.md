# Hush Privacy Firewall Installed

Hush runs 100% locally with zero third-party runtime dependencies.

## Defaults
- **User prompts (`prompt_policy`)**: `block` — stops prompts containing detected PII or secrets before they are sent to an LLM. Switch to `redact` to auto-mask with session placeholders (`[EMAIL_1]`, `[SECRET_1]`).
- **Tool & terminal output (`tool_output_policy`)**: `redact` — automatically scrubs secrets and PII from command output and tool results using memory-only, session-scoped aliases.
- **Selective rehydration (`rehydrate_enabled`)**: `false` (opt-in) — enable only for explicitly allow-listed local tools via `rehydrate_allowlist`.

## Configure
- **Hermes GUI**: Open **Settings → Plugins → Hush**
- **CLI**: `hermes plugins config hush`

## Tools Added
- `hush_audit` — recursively audit a file or directory for PII and secrets (returns a secret-free JSON report)
- `hush_scan_text` — scan text locally and optionally mask with active session aliases
- `hush_session` — inspect status, clear alias mappings, or switch the session detection profile

## Auto-Updates
Enable **Auto-update** in the Hermes GUI Plugins tab (or run `hermes plugins auto-update on`) so Hermes automatically pulls new commits from `main`.
