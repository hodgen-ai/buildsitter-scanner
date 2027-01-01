#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  applyLocalPatches,
  applySafeAuthHardening,
  checkLocalRepo,
  collectLiveSupabasePosture,
  databaseQuery,
  discoverLocalRepos,
  formatBuildsitterIgnoreLine,
  formatList,
  getRuleGuide,
  listExitCode,
  listProjects,
  listRuleGuides,
  liveSupabaseFindings,
  planSafeAuthHardening,
  probeLiveUrl,
  startStdioMcpServer,
  summarizeSupabaseChecklist,
  toSarif210,
  walkLocalRepo,
} from "../src/index.mjs";

const VERSION = "5.3.0";

function printHelp() {
  console.log(`Buildsitter CLI v${VERSION} (MIT) - Local-first deterministic security & live verification

Commands:
  buildsitter check [path] [flags]        Scan one project: code, migration files and package versions
    --json                             Emit compact JSON output
    --format text|json|sarif           Output format (default: text)
    --include-patches                  Include deterministic line-anchored patches (default: true)
    --no-patches                       Omit patches array
    --max-patches <n>                  Cap returned patches (default: 20)
    --database <file|->                Use the result of the live database query (- reads standard input)
    --supabase <file|->                Use the result of \`buildsitter supabase <ref> --json\` (- reads stdin)
    --offline                          Make no network requests
    --verbose-network                  Print each request to stderr. Package names and versions go to OSV.dev.
                                       If something matches, CISA's public list is downloaded too

  buildsitter list [path...] [flags]      One list across projects: what to fix, and what to confirm
    --dir <folder>                     Check every git project directly inside this folder. Extra working copies
                                       of one project count once
    --active <days>                    With --dir, only projects with a commit in the last <days>, such as 30d
    --database <project>=<file>        Live database result for one project (repeat for more)
    --offline, --verbose-network, --json

  buildsitter database [path]             Print a read-only query for your Supabase SQL editor
                                       Save its result, then run: buildsitter check --database <file>

  buildsitter supabase [ref|--all]        Read-only Supabase 5-minute security checks (Auth, MFA, Advisor, SSL)
    --json                             Emit secret-free buildsitter-supabase-1 JSON for --supabase or web UI
    --harden-safe [--apply]            Preview (default dry-run) or apply zero-lockout Auth defaults with readback receipt

  buildsitter apply [patchId...] [flags]  Apply deterministic patches atomically (defaults to --dry-run)
    --safe                             Apply all autoApplySafe=true patches (skips human-gated cleanly, exit 0)
    --write                            Write explicit <patchId> edits to disk (implies human approval)
    --dry-run                          Preview changes without touching disk
    --expect-sha <shortSha>            Abort with exit 3 (GIT_STATE_MISMATCH) if HEAD mismatches
    --expect-branch <branch>           Abort with exit 3 (GIT_STATE_MISMATCH) if branch mismatches
    --with-post-steps                  Run allowlisted lockfile refresh after dependency bumps
    --root <path>                      Target repository root (default: cwd)
    --json                             Emit JSON apply summary

  buildsitter probe <url> [flags]         Read-only live URL verification (headers, CORS, secrets, Supabase)
    --root <path>                      Auto-read local migrations and .buildsitterignore
    --key <publishableKey>             Optional public anon/publishable key (never service_role)
    --auth-gated                       Treat clean login-protected app as passing (exit 0)
    --json                             Emit JSON probe output

  buildsitter ignore <ruleId> <target> --reason "<reason>" [--root <path>]
                                       Append a canonical line to .buildsitterignore (human approval required)

  buildsitter repos [--active 30d] [--dir <path>] [--gh] [--json]
                                       List recently active local or gh repositories before installing GitHub App

  buildsitter hook install|uninstall [--root <path>]
                                       Install/remove lightweight <3s offline git pre-push hook

  buildsitter rules [ruleId] [--json]     List rule IDs or print a compact remediation guide
  buildsitter mcp                         Start zero-token-burn local stdio MCP server (4 tools)

Exit codes:
  0 = pass (or apply --safe partial pass)
  1 = block (Critical/High security finding or confirmed live exposure). For list: a confirmed one
  2 = warn (unverified_empty, auth_gated, needs_key, or medium/low findings)
  3 = error (invalid args, git drift, sha/hunk mismatch, unreachable)`);
}

function getFlagValue(args, name) {
  const idx = args.indexOf(name);
  if (idx < 0 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

/** One folder for each project in here: the main copy, or the copy with the latest commit when the main one is elsewhere. */
function projectsIn(baseDir, active) {
  const days = active ? Number.parseInt(active, 10) : 0;
  if (active && !(days > 0)) throw new Error("Use --active with a number of days, such as --active 30d.");
  const projects = new Map();
  // Newest commit first, so the first copy says when the project was last worked on.
  for (const r of discoverLocalRepos({ baseDir, activeDays: 0 })) projects.set(r.commonDir, [...(projects.get(r.commonDir) ?? []), r]);
  return [...projects.values()]
    .filter(([latest]) => !days || Date.parse(latest.pushedAt ?? "") >= Date.now() - days * 86_400_000)
    .map((copies) => (copies.find((r) => !r.isWorktree) ?? copies[0]).path);
}

function getFlagValues(args, name) {
  return args.flatMap((a, i) => (a === name && args[i + 1] !== undefined ? [args[i + 1]] : []));
}

function hasFlag(args, name) {
  return args.includes(name);
}

function positionalArgs(args, valueFlags = []) {
  const valueSet = new Set(valueFlags);
  const out = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (valueSet.has(a)) {
      i += 1;
      continue;
    }
    if (a.startsWith("--")) continue;
    out.push(a);
  }
  return out;
}

function installPrePushHook(rootDir, uninstall = false) {
  const absRoot = path.resolve(rootDir);
  const gitHooksDir = path.join(absRoot, ".git", "hooks");
  if (!fs.existsSync(gitHooksDir)) {
    throw new Error(`No .git/hooks directory found at ${absRoot}. Run inside a git repository.`);
  }
  const hookPath = path.join(gitHooksDir, "pre-push");
  const marker = "# buildsitter-pre-push-hook";
  const isOurs = () => /^# (?:buildsitter|buildrig)-pre-push-hook$/m.test(fs.readFileSync(hookPath, "utf8"));

  if (uninstall) {
    if (fs.existsSync(hookPath) && isOurs()) {
      fs.unlinkSync(hookPath);
      return { action: "uninstalled", hookPath };
    }
    return { action: "not_installed", hookPath };
  }

  if (fs.existsSync(hookPath) && !isOurs()) {
    throw new Error(`Existing pre-push hook found at ${hookPath}. Add 'buildsitter check --offline' manually to avoid overwriting.`);
  }

  const script = `#!/usr/bin/env sh
${marker}
# Runs offline static Buildsitter security checks (<3s). Bypass anytime with standard: git push --no-verify
buildsitter check --offline
code=$?
# 2 means questions to read, not a reason to stop the push.
[ "$code" -eq 2 ] && exit 0
exit "$code"
`;
  fs.writeFileSync(hookPath, script, { mode: 0o755 });
  return { action: "installed", hookPath };
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    process.exit(0);
  }

  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(VERSION);
    process.exit(0);
  }

  const rest = argv.slice(1);

  if (cmd === "mcp") {
    startStdioMcpServer();
    return;
  }

  if (cmd === "check") {
    const pos = positionalArgs(rest, ["--format", "--max-patches", "--database", "--supabase"]);
    const targetPath = pos[0] || process.cwd();
    const format = hasFlag(rest, "--json") ? "json" : (getFlagValue(rest, "--format") || "text").toLowerCase();
    const includePatches = !hasFlag(rest, "--no-patches");
    const maxPatchesRaw = getFlagValue(rest, "--max-patches");
    const maxPatches = maxPatchesRaw ? Number.parseInt(maxPatchesRaw, 10) : 20;
    const offline = hasFlag(rest, "--offline");
    const verboseNetwork = hasFlag(rest, "--verbose-network");

    const databaseFile = getFlagValue(rest, "--database");
    if (hasFlag(rest, "--database") && !databaseFile) throw new Error("--database needs the file that holds the query result, or - for standard input.");
    const supabaseFile = getFlagValue(rest, "--supabase");
    if (hasFlag(rest, "--supabase") && !supabaseFile) throw new Error("--supabase needs the file that holds the posture JSON, or - for standard input.");
    if (databaseFile === "-" && supabaseFile === "-") throw new Error("Only one of --database or --supabase may read from standard input (-).");

    const res = await checkLocalRepo({
      rootPath: targetPath,
      ...(databaseFile ? { databaseResult: fs.readFileSync(databaseFile === "-" ? 0 : databaseFile, "utf8") } : {}),
      ...(supabaseFile ? { supabaseResult: fs.readFileSync(supabaseFile === "-" ? 0 : supabaseFile, "utf8") } : {}),
      includePatches,
      maxPatches: Number.isFinite(maxPatches) ? maxPatches : 20,
      offline,
      verboseNetwork,
    });

    if (format === "sarif") {
      console.log(JSON.stringify(toSarif210(res, VERSION), null, 2));
    } else if (format === "json") {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `Buildsitter v${VERSION} | ${res.repoName} | ${res.verdict.toUpperCase()} | ${res.filesScanned}/${res.fileCoverage?.listed ?? "?"} files, ${res.packagesChecked}/${res.packagesListed} package versions (${res.advisoryStatus}, ${res.durationMs}ms)`,
      );
      if (res.coverageStatus === "incomplete") console.error("Not finished. The notes below say what is missing.");
      if (res.findings.length === 0) {
        console.log("  0 security findings.");
      } else {
        for (const f of res.findings) {
          console.log(`  [${f.severity.toUpperCase()}${f.confirmed ? "" : ", not confirmed"}] ${f.ruleId} ${f.path}${f.line ? `:${f.line}` : ""}`);
          console.log(`    ${f.message}`);
          if (f.patchId) {
            console.log(
              `    patchId: ${f.patchId} (${f.autoApplySafe ? "autoApplySafe" : "requiresHumanApproval"})`,
            );
          }
        }
      }
      if (res.developmentOnly.length) console.log(`  Packages with known flaws used only for development: ${res.developmentOnly.map((p) => `${p.name} ${p.version}`).join(", ")}.`);
      for (const note of res.notes) console.log(`  Note: ${note}`);
    }
    process.exit(res.exitCode);
  }

  if (cmd === "database") {
    console.log(databaseQuery(walkLocalRepo(positionalArgs(rest)[0] || process.cwd()).files));
    return;
  }

  if (cmd === "supabase") {
    const pos = positionalArgs(rest);
    const all = hasFlag(rest, "--all") || !pos[0];
    const projectRef = all ? undefined : pos[0];
    const jsonOut = hasFlag(rest, "--json");
    const hardenSafe = hasFlag(rest, "--harden-safe");
    const applyFlag = hasFlag(rest, "--apply");
    const tokenPath = path.join(os.homedir(), ".supabase", "access-token");
    const accessToken = (process.env.SUPABASE_ACCESS_TOKEN || (fs.existsSync(tokenPath) ? fs.readFileSync(tokenPath, "utf8") : "")).trim();
    if (hardenSafe) {
      const receipt = await applySafeAuthHardening({
        projectRef,
        accessToken,
        dryRun: !applyFlag,
      });
      if (jsonOut) {
        console.log(JSON.stringify(receipt, null, 2));
        return;
      }
      console.log(
        `\nSupabase Safe Auth Hardening (${receipt.applied ? "APPLIED + VERIFIED" : "DRY RUN"}) | ${receipt.project_name || receipt.project_ref} (${receipt.project_ref})`,
      );
      if (receipt.planned_changes.length === 0) {
        console.log("  Already meets all zero-lockout Auth defaults.");
      } else {
        for (const ch of receipt.planned_changes) {
          console.log(`  - ${ch.field}: ${String(ch.from)} -> ${String(ch.to)}`);
        }
        if (!receipt.applied) {
          console.log(`  Re-run with --apply to write these changes and verify readback.`);
        }
      }
      for (const sk of receipt.skipped) console.log(`  Note: ${sk}`);
      return;
    }
    const result = await collectLiveSupabasePosture({ projectRef, accessToken });
    if (jsonOut) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    const items = Array.isArray(result) ? result : [result];
    for (const p of items) {
      console.log(`\nSupabase 5-Minute Security Check | ${p.project_name || p.project_ref} (${p.project_ref})`);
      for (const row of summarizeSupabaseChecklist(p)) {
        console.log(`  [${row.status.toUpperCase().padEnd(4)}] ${row.label}: ${row.detail}`);
      }
      const findings = liveSupabaseFindings(p);
      if (findings.length) {
        console.log(`  Findings (${findings.length}):`);
        for (const f of findings) console.log(`    - [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`);
      }
      const plan = planSafeAuthHardening(p);
      if (plan.changes.length) {
        console.log(`  Zero-lockout hardening ready: buildsitter supabase ${p.project_ref} --harden-safe --apply`);
      }
    }
    return;
  }

  if (cmd === "list") {
    const dirs = getFlagValues(rest, "--dir");
    const paths = [...positionalArgs(rest, ["--dir", "--database", "--active"]), ...dirs.flatMap((d) => projectsIn(d, getFlagValue(rest, "--active")))];
    if (!paths.length && !dirs.length) paths.push(process.cwd());
    const names = paths.map((p) => path.basename(path.resolve(p)));
    const results = new Map(getFlagValues(rest, "--database").map((pair) => {
      const at = pair.indexOf("=");
      if (at < 1 || !names.includes(pair.slice(0, at))) throw new Error(`Use --database <project>=<file>. Projects: ${names.join(", ")}.`);
      return [pair.slice(0, at), fs.readFileSync(pair.slice(at + 1), "utf8")];
    }));
    const checks = [], waiting = [...paths.entries()];
    // Four at a time: most of the wait is for the public advisory list.
    await Promise.all(Array.from({ length: 4 }, async () => {
      for (let next = waiting.shift(); next; next = waiting.shift()) {
        const [i, rootPath] = next;
        checks[i] = await checkLocalRepo({
          rootPath, databaseResult: results.get(names[i]), includePatches: false,
          offline: hasFlag(rest, "--offline"), verboseNetwork: hasFlag(rest, "--verbose-network"),
        });
      }
    }));
    const list = listProjects(checks);
    console.log(hasFlag(rest, "--json") ? JSON.stringify(list, null, 2) : formatList(list));
    process.exitCode = listExitCode(list);
    return;
  }

  if (cmd === "apply") {
    const pos = positionalArgs(rest, ["--expect-sha", "--expect-branch", "--root"]);
    const safe = hasFlag(rest, "--safe");
    const explicitWrite = hasFlag(rest, "--write");
    const explicitDryRun = hasFlag(rest, "--dry-run");
    const dryRun = explicitDryRun ? true : !(safe || explicitWrite);
    const jsonOut = hasFlag(rest, "--json");

    const res = await applyLocalPatches({
      rootPath: getFlagValue(rest, "--root") || process.cwd(),
      patchIds: pos,
      safe,
      dryRun,
      expectSha: getFlagValue(rest, "--expect-sha"),
      expectBranch: getFlagValue(rest, "--expect-branch"),
      withPostSteps: hasFlag(rest, "--with-post-steps"),
      offline: !hasFlag(rest, "--online"),
    });

    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.error === "GIT_STATE_MISMATCH") {
      console.error(`GIT_STATE_MISMATCH: expected ${JSON.stringify(res.expected)}, actual ${JSON.stringify(res.actual)}`);
      console.error(`Next step: ${res.nextStep}`);
    } else {
      console.log(
        `Buildsitter apply (${res.dryRun ? "dry-run" : res.verdict}): ${res.applied.length} applied, ${res.skippedHumanApproval.length} skipped (human approval), ${res.failed.length} failed.`,
      );
    }
    process.exit(res.exitCode);
  }

  if (cmd === "probe") {
    const pos = positionalArgs(rest, ["--root", "--key"]);
    const url = pos[0];
    if (!url) {
      console.error("Usage: buildsitter probe <https://yourapp.com> [--root .] [--json]");
      process.exit(3);
    }
    const res = await probeLiveUrl(url, {
      rootPath: getFlagValue(rest, "--root") || undefined,
      supabasePublishableKey: getFlagValue(rest, "--key") || undefined,
      authGatedExpected: hasFlag(rest, "--auth-gated"),
    });
    if (hasFlag(rest, "--json")) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Buildsitter Live Probe | ${res.url} | ${res.probeState} (${res.verdict.toUpperCase()})`);
      if (res.missingHeaders.length > 0) console.log(`  Missing headers: ${res.missingHeaders.join(", ")}`);
      if (res.exposedPaths.length > 0) console.log(`  Exposed paths: ${res.exposedPaths.join(", ")}`);
      if (res.leakedBundleSecrets.length > 0) console.log(`  Leaked bundle secrets: ${res.leakedBundleSecrets.length}`);
      if (res.corsIssues.length > 0) console.log(`  CORS issues: ${res.corsIssues.length}`);
      if (res.debugExposures.length > 0) console.log(`  Debug exposures: ${res.debugExposures.length}`);
      for (const t of res.exposedTables) {
        console.log(`  Table ${t.table}: ${t.status}${t.note ? ` (${t.note})` : ""}`);
      }
    }
    process.exit(res.exitCode);
  }

  if (cmd === "ignore") {
    const pos = positionalArgs(rest, ["--reason", "--root"]);
    const [ruleId, target] = pos;
    const reason = getFlagValue(rest, "--reason");
    const rootDir = path.resolve(getFlagValue(rest, "--root") || process.cwd());
    if (!ruleId || !target || !reason) {
      console.error('Usage: buildsitter ignore <ruleId> <target> --reason "<human-confirmed reason>"');
      process.exit(3);
    }
    const formatted = formatBuildsitterIgnoreLine({ ruleId, target, reason });
    const ignorePath = path.join(rootDir, ".buildsitterignore");
    const existing = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, "utf8") : "";
    const prefix = existing && !existing.endsWith("\n") ? "\n" : "";
    fs.writeFileSync(ignorePath, `${existing}${prefix}${formatted.line}\n`, "utf8");
    console.log(`Appended to ${ignorePath}:\n  ${formatted.line}`);
    process.exit(0);
  }

  if (cmd === "repos") {
    const activeRaw = getFlagValue(rest, "--active") || "30d";
    const activeDays = Number.parseInt(activeRaw.replace(/d$/i, ""), 10);
    const baseDir = getFlagValue(rest, "--dir") || process.cwd();
    const list = discoverLocalRepos({
      baseDir,
      activeDays: Number.isFinite(activeDays) ? activeDays : 30,
      includeGh: hasFlag(rest, "--gh"),
    });
    if (hasFlag(rest, "--json")) {
      console.log(JSON.stringify({ repos: list }, null, 2));
    } else {
      console.log(`Found ${list.length} active repo(s) (last ${Number.isFinite(activeDays) ? activeDays : 30}d):`);
      for (const r of list) {
        console.log(`  ${r.name} (${r.language || "unknown"}) ${r.pushedAt ? `- ${r.pushedAt.slice(0, 10)}` : ""}`);
      }
    }
    process.exit(0);
  }

  if (cmd === "hook") {
    const sub = rest[0];
    const rootDir = getFlagValue(rest, "--root") || process.cwd();
    if (sub !== "install" && sub !== "uninstall") {
      console.error("Usage: buildsitter hook install|uninstall [--root <path>]");
      process.exit(3);
    }
    const out = installPrePushHook(rootDir, sub === "uninstall");
    console.log(`Pre-push hook ${out.action}: ${out.hookPath}`);
    process.exit(0);
  }

  if (cmd === "rules") {
    const pos = positionalArgs(rest);
    const id = pos[0];
    if (!id) {
      const all = listRuleGuides();
      if (hasFlag(rest, "--json")) console.log(JSON.stringify({ rules: all }, null, 2));
      else for (const r of all) console.log(`  ${r.ruleId} [${r.severity}] ${r.title}`);
      process.exit(0);
    }
    const guide = getRuleGuide(id);
    if (!guide) {
      console.error(`Rule '${id}' not found.`);
      process.exit(3);
    }
    console.log(JSON.stringify(guide, null, 2));
    process.exit(0);
  }

  console.error(`Unknown command '${cmd}'. Run 'buildsitter --help'.`);
  process.exit(3);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(3);
});
