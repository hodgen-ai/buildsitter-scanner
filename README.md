# Buildsitter Scanner (`v5.2.0`)

Formerly Buildrig, then Flightworthy. The `buildrig` command, `.buildrigignore` files, `buildrig-ignore` comments and the `buildrig-api-key` and `buildrig-api-url` Action inputs still work. The website is still at buildrig.app.

Open-source (`MIT`), zero-dependency, local-first deterministic security engine, live deployment verifier, SARIF 2.1.0 generator, zero-egress GitHub Action, and zero-token-burn local stdio MCP server for AI-built web and Python apps.

Website & Hosted Stateless API: https://buildrig.app
Agent Discovery: https://buildrig.app/llms.txt | https://buildrig.app/.well-known/mcp.json | https://buildrig.app/.well-known/openapi.json

## 1. Run Locally (Zero Source Egress, Zero Dependencies)

```bash
# Pinned non-interactive scan (Node 20+)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 check --json --include-patches

# 100% offline air-gapped scan
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 check --offline --json

# One list across your projects: what to fix now, what to confirm, and package updates
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 list ./app-one ./app-two
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 list --dir ~/Projects --active 30d

# Check table access in the live Supabase database, not only the migration files.
# This prints a read-only query. Run it in the Supabase SQL editor and save the result.
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 database . > query.sql
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 check . --database result.json

# Apply ONLY safe non-DB patches atomically (exits 0 with pass_partial_safe when human-gated patches are skipped)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 apply --safe --json --with-post-steps

# Verify live production deployment (headers, CORS, /.env, FastAPI/Django/Flask, client JS secrets, honest Supabase table checks)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 probe https://yourapp.com --root . --json

# Export SARIF 2.1.0 for GitHub Code Scanning
npx --yes github:hodgen-ai/buildsitter-scanner#v5.2.0 check --format sarif > buildsitter.sarif
```

## 2. Local Stdio MCP (Zero LLM Token Burn)

Reads `rootPath` directly from disk instead of serializing repository files into LLM context. Exposes strictly 4 tools: `check_repo`, `probe_live_url`, `get_rule_guide`, and `add_ignore_rule`.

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

## 3. Zero-Egress GitHub Action (`hodgen-ai/buildsitter-scanner@v5`)

Runs 100% inside your own GitHub Actions runner with zero cloud source fetching:

```yaml
name: Buildsitter Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  buildsitter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Buildsitter Scanner
        id: buildsitter
        uses: hodgen-ai/buildsitter-scanner@v5
        with:
          sarif-file: buildsitter.sarif
          fail-on-block: "true"

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.buildsitter.outputs.sarif-file }}
```

## What A Finding Means

Every finding has `confirmed: true` or `confirmed: false`. A problem worked out from files alone is not confirmed, and it is never rated critical. Migration files can be out of date, so use the `database` command to check table access in the live database.

The database query reads settings only: table names, access rights and rule types. It reads no rows, and Buildsitter never needs a database key.

Package names and versions are sent to OSV.dev. If something matches, the public list from CISA of flaws used in attacks is downloaded too. A package that your lockfile gets from a private registry, a file or a Git address is not sent. Use `--offline` to make no requests.

## Exit Codes

- `0`: Pass (`pass` or `pass_partial_safe`)
- `1`: Block (Critical/High security finding or confirmed live exposure)
- `2`: Warning (`unverified_empty`, `auth_gated`, `needs_key`, or medium/low findings)
- `list` exits 1 only for a confirmed problem or a package update, and 2 when something needs a person to confirm it
- `3`: Execution or input error (`GIT_STATE_MISMATCH`, `BASE_SHA256_MISMATCH`, invalid args, unreachable)

## Changed in 5.2.0

- `list` shows one list across several projects. `database` prints a read-only query, and `check --database <file>` uses its result to check table access in the live database.
- Findings say whether they are confirmed. A problem worked out from files alone is no longer rated critical. A high one still blocks `check` and the GitHub Action.
- Installed packages get one entry each, with a version to move to that was looked up again. Flaws that CISA lists as used in attacks come first. Development-only packages are counted separately.
- The scanner follows an app's own login helpers and site-wide login before it reports a missing login check.
- A blank `.env.local.example` or similar template is no longer called a committed secrets file. A real key inside any template is now reported.
- Table and login findings now name one table or route. An older ignore entry may need to be added again.
- For code that imports the package: `parseManifestDependencies` is replaced by `readDependencies`.

## Changed in 5.1.0

- Checks every package version it can read from your lockfiles, and says so when an advisory lookup fails or a file could not be read. The GitHub Action fails on an incomplete review unless `fail-on-block` is `"false"`.
- The GitHub Action now reads settings with hyphens in their names, such as `fail-on-block` and `sarif-file`. Version 5.0.0 ignored them.
- The default report file is `buildsitter.sarif`.

## License

MIT
