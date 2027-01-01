# Buildsitter Engine (`buildsitter` CLI & Local Stdio MCP)

Open-source (`MIT`), zero-dependency, local-first security scanner, live deployment probe, SARIF 2.1.0 generator, and zero-token-burn stdio MCP server for AI-built web and Python apps.

## Quickstart

```bash
# Pinned non-interactive scan (zero source code leaves your machine)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 check --json --include-patches

# 100% air-gapped offline scan (zero network calls)
buildsitter check --offline --json

# One list across your projects: what to fix now, what to confirm, and package updates
buildsitter list ./app-one ./app-two
buildsitter list --dir ~/Projects --active 30d

# Check table access in the live Supabase database, not only the migration files.
# This prints a read-only query. Run it in the Supabase SQL editor and save the result.
buildsitter database . > query.sql
buildsitter check . --database result.json

# Apply ONLY safe non-DB patches atomically (exits 0 with verdict "pass_partial_safe" when human-gated patches are skipped)
buildsitter apply --safe --json --with-post-steps

# Apply an explicitly human-approved patchId with git commit guard
buildsitter apply <patchId> --write --expect-sha <shortSha> --expect-branch main

# Verify live production deployment (auto-reads local migrations & .buildsitterignore)
buildsitter probe https://yourapp.com --root . --json

# Export SARIF 2.1.0 for GitHub Code Scanning
buildsitter check --format sarif > buildsitter.sarif

# Install lightweight <3s offline pre-push hook (respects git push --no-verify)
buildsitter hook install

# Discover recently active repos locally before choosing GitHub App repo scope
buildsitter repos --active 30d
```

## Local Stdio MCP (Zero Token Burn)

Connect Claude Code, Cursor, or Antigravity to `buildsitter mcp` so the server reads `rootPath` directly from disk instead of serializing files into LLM context:

```json
{
  "mcpServers": {
    "buildsitter": {
      "command": "npx",
      "args": ["--yes", "github:hodgen-ai/buildsitter-scanner#v5.2.0", "mcp"]
    }
  }
}
```

Exposes strictly 4 tools: `check_repo`, `probe_live_url`, `get_rule_guide`, and `add_ignore_rule`.

## What A Finding Means

Every finding has `confirmed: true` or `confirmed: false`. A problem worked out from files alone is not confirmed, and it is never rated critical. Migration files can be out of date, so use `buildsitter database` to check table access in the live database.

The database query reads settings only: table names, access rights and rule types. It reads no rows, and Buildsitter never needs a database key.

Package names and versions are sent to OSV.dev. If something matches, the public list from CISA of flaws used in attacks is downloaded too. A package that your lockfile gets from a private registry, a file or a Git address is not sent. Use `--offline` to make no requests.

## Exit Codes

- `0`: Pass (`pass` or `pass_partial_safe`)
- `1`: Block (Critical/High security finding or confirmed live exposure)
- `2`: Warning (`unverified_empty`, `auth_gated`, `needs_key`, or medium/low findings)
- `list` exits 1 only for a confirmed problem or a package update, and 2 when something needs a person to confirm it
- `3`: Execution or input error (invalid args, `GIT_STATE_MISMATCH`, `BASE_SHA256_MISMATCH`, existing file collision)
