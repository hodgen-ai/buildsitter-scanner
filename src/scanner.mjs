import crypto from "node:crypto";
import { isFindingIgnored, parseBuildsitterIgnore } from "./ignore.mjs";
import { checkAccess } from "./access.mjs";
import { SEVERITY_RANK } from "./attention.mjs";
import { liveDatabaseFindings, readDatabaseResult, databaseFingerprint } from "./database-live.mjs";
import { checkDatabaseFiles, protectTableSql, tablesInFiles } from "./database.mjs";
import { checkPackages, packageGaps } from "./packages.mjs";
import {
  checkSupabaseHardeningFiles,
  liveSupabaseFindings,
  readSupabasePosture,
  summarizeSupabaseChecklist,
} from "./supabase-posture.mjs";
import { walkLocalRepo } from "./walker.mjs";

export const EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export function sha256Hex(content) {
  return crypto.createHash("sha256").update(String(content), "utf8").digest("hex");
}

/**
 * Catch #2: Timestamp-free deterministic patchId hashed strictly from (ruleId, semanticTarget)
 * so patchId stays identical between check_repo and apply runs.
 */
export function computeDeterministicPatchId(ruleId, semanticTarget) {
  const normRule = String(ruleId).trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
  const normTarget = String(semanticTarget).trim().toLowerCase();
  const shortHash = sha256Hex(`${normRule}::${normTarget}`).slice(0, 6);
  const targetSlug = normTarget.replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 24);
  return `${normRule.slice(0, 20)}_${targetSlug || "patch"}_${shortHash}`;
}

function lineOfIndex(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function isTestOrFixturePath(p) {
  return /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|mocks?|examples?|stories)\/|\.(?:test|spec)\.[jt]sx?$|_test\.py$|test_[^/]+\.py$/i.test(
    p,
  );
}

// =========================================================================
// 1. SUPABASE SERVICE KEY IN BROWSER CODE
// =========================================================================
function detectClientServiceKey(files) {
  const findings = [];
  // Browser-exposed service_role key
  for (const f of files) {
    if (isTestOrFixturePath(f.path) || !/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) continue;
    if (/(?:^|\/)(?:evals|scanner)\//i.test(f.path) || f.path.endsWith("packages/engine/src/scanner.mjs")) continue;
    const isClientComponent = /^\s*["']use client["']/.test(f.content);
    const hasPublicServiceEnv = /(?:process\.env|import\.meta\.env)\.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE/i.test(f.content);
    const hasClientServiceEnv = isClientComponent && /(?:process\.env|import\.meta\.env)\.[A-Z0-9_]*SERVICE_ROLE/i.test(f.content);
    if (hasPublicServiceEnv || hasClientServiceEnv) {
      const idx = f.content.search(/SERVICE_ROLE/i);
      findings.push({
        ruleId: "SUPA-CLIENT-SERVICE-KEY",
        severity: "critical",
        category: "secrets",
        path: f.path,
        line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
        message: "Supabase service_role key referenced in client-exposed code. Move to server-only handler and rotate key.",
      });
    }
  }

  return findings;
}

// =========================================================================
// 2. FRONTEND AND CONFIG HARDENING
// =========================================================================
function detectWebHardening(files) {
  const findings = [];
  for (const f of files) {
    if (isTestOrFixturePath(f.path)) continue;

    if (/(^|\/)(package|vercel|manifest|deno|turbo)\.json$/i.test(f.path)) {
      try {
        JSON.parse(f.content);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Invalid JSON";
        findings.push({
          ruleId: "CODE-SYNTAX-ERROR",
          severity: "high",
          category: "headers-config",
          path: f.path,
          line: 1,
          message: `Invalid JSON in manifest ${f.path}: ${msg}`,
        });
      }
      continue;
    }

    if (!/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) continue;

    const httpScriptMatch = /<script\b[^>]*\bsrc\s*=\s*["']http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^"']+["']/i.exec(f.content);
    if (httpScriptMatch) {
      findings.push({
        ruleId: "FRONTEND-INSECURE-SCRIPT",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, httpScriptMatch.index),
        message: "External <script> loads over unencrypted http://. Upgrade to https://.",
      });
    }

    if (/(^|\/)next\.config\.[cm]?[jt]s$/i.test(f.path)) {
      const disabledMatch = /\b(?:ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/.exec(f.content);
      if (disabledMatch) {
        findings.push({
          ruleId: "CONFIG-BUILD-CHECKS-DISABLED",
          severity: "medium",
          category: "headers-config",
          path: f.path,
          line: lineOfIndex(f.content, disabledMatch.index),
          message: "Next.js config disables TypeScript or ESLint build checks in production.",
        });
      }
    }

    if (/Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/i.test(f.content) && /Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true/i.test(f.content)) {
      const idx = f.content.search(/Access-Control-Allow-Origin/i);
      findings.push({
        ruleId: "CORS-WILDCARD-CREDENTIALS",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
        message: "Wildcard CORS Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true.",
      });
    }

    if (/(^|\/)(?:(?:src\/)?(?:app\/.*\/route|pages\/api\/.*|middleware|proxy)|api\/.*)\.[cm]?[jt]sx?$/i.test(f.path)) {
      const failOpenIf =
        /\bif\s*\(\s*process\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|PASS|PASSWORD|PASSCODE|API_KEY|AUTH_KEY|SIGNING_KEY))\s*&&\s*[^)\n]{1,180}(?:!==|!=)/.exec(
          f.content,
        );
      const bearerUndef = /(!==|!=|===|==)\s*\x60Bearer\s+\$\{\s*process\.env\.([A-Z0-9_]+)\s*\}\x60/.exec(f.content);
      if (failOpenIf && !new RegExp(`!\\s*process\\.env\\.${failOpenIf[1]}\\b`).test(f.content)) {
        findings.push({
          ruleId: "AUTH-FAIL-OPEN-SECRET",
          severity: "high",
          category: "rls-auth",
          path: f.path,
          line: lineOfIndex(f.content, failOpenIf.index),
          message: `Fail-open secret check: skips auth when process.env.${failOpenIf[1]} is unset. Reject when missing.`,
        });
      } else if (bearerUndef) {
        const op = bearerUndef[1];
        const envVar = bearerUndef[2];
        const hasNegated = new RegExp(`!\\s*process\\.env\\.${envVar}\\b`).test(f.content);
        const hasTruthyAllow = (op === "===" || op === "==") && new RegExp(`process\\.env\\.${envVar}\\s*&&`).test(f.content);
        if (!hasNegated && !hasTruthyAllow) {
          findings.push({
            ruleId: "AUTH-FAIL-OPEN-SECRET",
            severity: "high",
            category: "rls-auth",
            path: f.path,
            line: lineOfIndex(f.content, bearerUndef.index),
            message: `Fail-open Bearer template: compares against "Bearer undefined" when process.env.${envVar} is unset. Reject when missing.`,
          });
        }
      }
    }
  }
  return findings;
}

// =========================================================================
// 3. PYTHON (FASTAPI / DJANGO / FLASK) SECURITY DETECTOR
// =========================================================================
function detectPythonSecurity(files) {
  const findings = [];
  for (const f of files) {
    if (isTestOrFixturePath(f.path) || !/\.py$/i.test(f.path)) continue;

    const debugMatch = /\b(?:app|application)\.run\s*\([^)\n]*?\bdebug\s*=\s*True\b/.exec(f.content);
    if (debugMatch) {
      findings.push({
        ruleId: "PY-DEBUG-TRUE",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, debugMatch.index),
        message: "Python web server runs with debug=True unconditionally. Gate behind an env var defaulting to false.",
      });
    }

    const djangoDebugMatch = /^\s*DEBUG\s*=\s*True\b/m.exec(f.content);
    if (djangoDebugMatch && /settings\.py$/i.test(f.path)) {
      findings.push({
        ruleId: "PY-DEBUG-TRUE",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, djangoDebugMatch.index),
        message: "Django settings.py hardcodes DEBUG = True. Load from environment variable defaulting to False.",
      });
    }

    const yamlMatch = /\byaml\.load\s*\([^,)\n]+\)/.exec(f.content);
    if (yamlMatch) {
      findings.push({
        ruleId: "PY-UNSAFE-YAML",
        severity: "high",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, yamlMatch.index),
        message: "Unsafe yaml.load() without SafeLoader can execute arbitrary Python objects. Use yaml.safe_load().",
      });
    }

    const isOfflineTool = /(^|\/)(?:scripts|tools)\/[^/]+\.py$/i.test(f.path);
    const shellMatch = !isOfflineTool && /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)\n]*\bshell\s*=\s*True\b/.exec(f.content);
    if (shellMatch) {
      findings.push({
        ruleId: "PY-SUBPROCESS-SHELL",
        severity: "high",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, shellMatch.index),
        message: "subprocess called with shell=True. Pass an argv list with shell=False to prevent command injection.",
      });
    }

    const isSafeStaticPySqlFString = (src, execIndex, quote, bodyStart) => {
      let end = -1;
      if (quote.length === 3) {
        end = src.indexOf(quote, bodyStart);
      } else {
        for (let i = bodyStart; i < src.length; i += 1) {
          if (src[i] === "\\") { i += 1; continue; }
          if (src[i] === quote) { end = i; break; }
        }
      }
      if (end < 0) return false;
      const body = src.slice(bodyStart, end).replace(/\{\{|\}\}/g, "");
      if (!/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(body)) return true;
      const exprs = [...body.matchAll(/\{([^{}]+)\}/g)].map((em) => em[1].trim());
      if (exprs.length === 0) return true;
      const prefix = src.slice(0, execIndex);
      const staticStrRx = /^(?:[rR])?(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*')$/;
      const placeholderJoinRx = /^["']\s*,\s*["']\.join\s*\(\s*(?:\[\s*["'](?:\?|%s)["']\s*\]\s*\*\s*[^)]+|["'](?:\?|%s)["']\s+for\s+[^)]+)\)$/;
      for (const expr of exprs) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(expr)) return false;
        const assignRx = new RegExp(`^\\s*${expr}\\s*(?::[^=\\n]+)?(?:\\+=|=(?!=))\\s*(.+)$`, "gm");
        const rhsList = [];
        let am;
        while ((am = assignRx.exec(prefix)) !== null) rhsList.push(am[1].trim());
        if (rhsList.length === 0) return false;
        for (const rhs of rhsList) {
          if (!staticStrRx.test(rhs) && !placeholderJoinRx.test(rhs)) return false;
        }
      }
      return true;
    };

    const sqliRx = /\.execute\s*\(\s*[rRfF]*f("""|'''|"|')/gi;
    let sqliMatch = null;
    let sm;
    while ((sm = sqliRx.exec(f.content)) !== null) {
      const bodyStart = sm.index + sm[0].length;
      if (isSafeStaticPySqlFString(f.content, sm.index, sm[1], bodyStart)) continue;
      sqliMatch = sm;
      break;
    }
    if (sqliMatch) {
      findings.push({
        ruleId: "PY-SQL-INJECTION",
        severity: "critical",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, sqliMatch.index),
        message: "Dynamic f-string interpolation inside SQL execute(). Use parameterized query arguments instead.",
      });
    }

    const pyCorsMatch = /CORSMiddleware[\s\S]{0,260}?allow_origins\s*=\s*\[\s*["']\*["']\s*\][\s\S]{0,200}?allow_credentials\s*=\s*True/i.exec(
      f.content,
    );
    if (pyCorsMatch) {
      findings.push({
        ruleId: "PY-CORS-WILDCARD-CREDS",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, pyCorsMatch.index),
        message: 'FastAPI CORSMiddleware allows wildcard allow_origins=["*"] with allow_credentials=True.',
      });
    }
  }
  return findings;
}

// =========================================================================
// 4. PROVIDER SECRET SCANNER (ZERO FALSE POSITIVES ON .env.example / TESTS)
// =========================================================================
const SECRET_PATTERNS = [
  { ruleId: "SECRET-STRIPE-LIVE", rx: /\b(?:sk_live_|rk_live_)[0-9a-zA-Z]{16,}\b/g, msg: "Hardcoded Stripe live secret key detected. Rotate key in Stripe and move to process.env.STRIPE_SECRET_KEY." },
  { ruleId: "SECRET-STRIPE-WEBHOOK", rx: /\bwhsec_[0-9a-zA-Z]{24,}\b/g, msg: "Hardcoded Stripe webhook signing secret detected. Rotate and move to server env." },
  { ruleId: "SECRET-ANTHROPIC", rx: /\bsk-ant-api03-[A-Za-z0-9_-]{24,}\b/g, msg: "Hardcoded Anthropic API key detected. Rotate and move to server env." },
  { ruleId: "SECRET-OPENAI", rx: /\bsk-proj-[A-Za-z0-9_-]{32,}\b/g, msg: "Hardcoded OpenAI API key detected. Rotate and move to server env." },
  { ruleId: "SECRET-AWS-KEY", rx: /\bAKIA[0-9A-Z]{16}\b/g, msg: "Hardcoded AWS access key ID detected. Rotate in IAM immediately." },
  { ruleId: "SECRET-SHOPIFY", rx: /\b(?:shpat|shpss|shpca|shppa)_[a-fA-F0-9]{32,}\b/g, msg: "Hardcoded Shopify API token or client secret detected. Remove from source control and rotate in Shopify immediately." },
  { ruleId: "SECRET-GITHUB", rx: /\b(?:ghp|gho|ghs)_[A-Za-z0-9]{30,}\b/g, msg: "Hardcoded GitHub token detected. Revoke and rotate immediately." },
  // The header alone is also in code that reads keys, so the key itself has to follow it.
  { ruleId: "SECRET-PRIVATE-KEY", rx: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:\\+[nr]|[\s"'`+,]|(?:Proc-Type|DEK-Info):[^\n\\]*)*[A-Za-z0-9+/]{32,}/g, msg: "Private key material committed in source file. Rotate key and remove from git." },
];

function detectSecrets(files) {
  const findings = [];
  for (const f of files) {
    if (isTestOrFixturePath(f.path)) continue;
    // A template is meant to be shared, so only a real key inside it is a problem.
    const template = /\.(?:example|sample|template|dist)$/i.test(f.path);

    if (!template && /(^|\/)\.env(?:\.[^/]+)?$/i.test(f.path) && /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(f.content)) {
      findings.push({
        ruleId: "ENV-COMMITTED-IN-REPO",
        severity: "critical",
        category: "secrets",
        path: f.path,
        line: 1,
        message: `Tracked environment file ${f.path} appears committed in repository. Remove from git and rotate all live secrets.`,
      });
      continue;
    }

    for (const pat of SECRET_PATTERNS) {
      pat.rx.lastIndex = 0;
      const m = pat.rx.exec(f.content);
      if (m) {
        if (/(?:example|placeholder|changeme|dummy|your[_-]|test[_-]?key|stand[_-]?in|fake[_-]?key|stub[_-]?key|mock[_-]?key|redacted|xxxx|\*\*\*|0{6,}$)/i.test(m[0])) continue;
        findings.push({
          ruleId: pat.ruleId,
          severity: "critical",
          category: "secrets",
          path: f.path,
          line: lineOfIndex(f.content, m.index),
          message: pat.msg,
        });
      }
    }
  }
  return findings;
}

// =========================================================================
// 5. PROBE HINTS & AFFECTED ROUTES EXTRACTOR
// =========================================================================
export function extractProbeHints(files) {
  let supabaseUrl = null;
  const tables = new Set();
  const rlsConfirmedTables = new Set();
  let apiFramework = "unknown";
  for (const t of tablesInFiles(files)) {
    tables.add(t.name);
    if (t.protected) rlsConfirmedTables.add(t.name);
  }

  for (const f of files) {
    if (!supabaseUrl) {
      const m = /https:\/\/([a-z0-9]{16,24})\.supabase\.co/i.exec(f.content);
      if (m) supabaseUrl = m[0];
    }
    if (apiFramework === "unknown") {
      if (/(^|\/)next\.config\./i.test(f.path) || /"next"\s*:/.test(f.content)) apiFramework = "nextjs";
      else if (/\bFastAPI\s*\(/i.test(f.content)) apiFramework = "fastapi";
      else if (/\bDJANGO_SETTINGS_MODULE\b|\bfrom\s+django\b/i.test(f.content)) apiFramework = "django";
      else if (/\bFlask\s*\(/i.test(f.content)) apiFramework = "flask";
    }
    if (/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) {
      for (const m of f.content.matchAll(/\.from\(\s*["']([a-zA-Z0-9_]+)["']\s*\)/g)) {
        tables.add(m[1].toLowerCase());
      }
    }
  }

  return {
    supabaseUrl,
    tables: Array.from(tables).slice(0, 25),
    rlsConfirmedTables: Array.from(rlsConfirmedTables).slice(0, 25),
    apiFramework,
  };
}

function detectAffectedRoutes(files, tableName) {
  const routes = [];
  const escaped = tableName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tableRx = new RegExp(`\\.from\\(\\s*["']${escaped}["']\\s*\\)`, "i");
  for (const f of files) {
    const isApi = /(^|\/)(?:src\/)?app\/.*\/route\.[jt]sx?$/.test(f.path);
    const isAction = /^\s*["']use server["']/.test(f.content);
    if (!isApi && !isAction) continue;
    if (!tableRx.test(f.content)) continue;

    const usesServiceRole = /SERVICE_ROLE|supabaseAdmin|createAdminClient/i.test(f.content);
    const usesSsrAuth = /@supabase\/ssr|createServerClient|auth\.getUser\s*\(/i.test(f.content);
    const supabaseClient = usesServiceRole
      ? "service_role"
      : usesSsrAuth
        ? "ssr_authenticated"
        : "anon_unauthenticated";
    const rlsImpact =
      supabaseClient === "service_role"
        ? "safe_bypasses_rls"
        : supabaseClient === "ssr_authenticated"
          ? "enforces_auth_uid_policy"
          : "blocked_without_anon_insert_policy";
    routes.push({ path: f.path, kind: isAction ? "server_action" : "api_route", supabaseClient, rlsImpact });
  }
  return routes;
}

// =========================================================================
// 6. CANONICAL LINE-ANCHORED PATCH PLANNER (ZERO unifiedDiff BLOAT)
// =========================================================================
function buildPatchForFinding(f, findingId, files, fileMap, timestampSlug) {
  if (f.ruleId === "SUPA-RLS-0013" && f.tableName) {
    const schema = f.schema ?? "public";
    const full = `${schema}.${f.tableName}`;
    const patchId = computeDeterministicPatchId(f.ruleId, `table:${schema === "public" ? f.tableName : full}`);
    const affectedRoutes = detectAffectedRoutes(files, f.tableName);
    const anonRoutes = affectedRoutes.filter((r) => r.supabaseClient === "anon_unauthenticated");
    const breakingRiskNote =
      anonRoutes.length > 0
        ? `Unauthenticated route(s) (${anonRoutes.map((r) => r.path).join(", ")}) write/read ${f.tableName}; add an explicit policy before pushing.`
        : !f.ownerColumn
          ? `No one but your server can use ${full} after this. Add a policy first if your app's pages read or change it.`
          : `Enabling RLS blocks unauthenticated PostgREST reads on ${full}; verify public forms still work.`;

    const folder = /^(?:.*\/)?supabase\/migrations\//.exec(f.path)?.[0] ?? "supabase/migrations/";
    const migrationPath = `${folder}${timestampSlug}_lock_${f.tableName.replace(/[^\w-]/g, "_")}.sql`;
    const sqlBody = protectTableSql({ schema, table: f.tableName, ownerColumn: f.ownerColumn });

    return {
      patchId,
      findingId,
      category: "rls-auth",
      path: migrationPath,
      baseSha256: EMPTY_FILE_SHA256,
      format: "new_file",
      hunks: [{ startLine: 1, endLine: 1, find: "", replace: sqlBody, occurrence: "unique" }],
      autoApplySafe: false,
      requiresHumanApproval: true,
      affectedRoutes,
      breakingRiskNote,
      postApplySteps: [
        `Apply SQL via 'supabase db push' (or if pasted in Supabase SQL Editor, run 'supabase migration repair --status applied ${timestampSlug}')`,
        "Run 'buildsitter probe <your-live-url>' to verify table protection",
      ],
    };
  }

  const content = fileMap.get(f.path);
  if (content === undefined || !f.line) return null;
  const lines = content.split("\n");
  const idx = f.line - 1;
  const orig = lines[idx];
  if (orig === undefined) return null;

  const makeLinePatch = (updated, autoApplySafe, postApplySteps = []) => {
    if (!updated || updated === orig) return null;
    return {
      patchId: computeDeterministicPatchId(f.ruleId, `${f.path}:${f.line}`),
      findingId,
      category: f.category,
      path: f.path,
      baseSha256: sha256Hex(content),
      format: "edit",
      hunks: [{ startLine: f.line, endLine: f.line, find: orig, replace: updated, occurrence: "unique" }],
      autoApplySafe,
      requiresHumanApproval: !autoApplySafe,
      postApplySteps,
    };
  };

  if (f.ruleId === "FRONTEND-INSECURE-SCRIPT") {
    return makeLinePatch(orig.replace(/(src\s*=\s*["'])http:\/\//i, "$1https://"), true);
  }
  if (f.ruleId === "CONFIG-BUILD-CHECKS-DISABLED") {
    return makeLinePatch(orig.replace(/\b(ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/g, "$1: false"), true, [
      "Run typecheck and build to verify zero regressions",
    ]);
  }
  if (f.ruleId === "PY-DEBUG-TRUE") {
    if (/\bdebug\s*=\s*True\b/.test(orig)) {
      return makeLinePatch(orig.replace(/\bdebug\s*=\s*True\b/, 'debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"'), true, [
        "Verify `import os` is present and run pytest",
      ]);
    }
    if (/^\s*DEBUG\s*=\s*True\b/.test(orig)) {
      return makeLinePatch(orig.replace(/\bDEBUG\s*=\s*True\b/, 'DEBUG = os.getenv("DJANGO_DEBUG", "false").lower() == "true"'), true, [
        "Verify `import os` is present in settings.py",
      ]);
    }
  }
  if (f.ruleId === "PY-UNSAFE-YAML") {
    return makeLinePatch(orig.replace(/\byaml\.load\s*\(([^,)\n]+)\)/g, "yaml.safe_load($1)"), true);
  }

  return null;
}

/** Files say what someone meant to run. A result from the live database replaces them. */
function checkDatabase(files, resultText) {
  const tables = tablesInFiles(files);
  const fromFiles = checkDatabaseFiles(files);
  const counts = { tablesInFiles: tables.length };
  if (resultText !== undefined && resultText !== null) {
    const live = readDatabaseResult(resultText, { files });
    if (live.status === "ok") {
      // One result covers one database. Keep the file checks when the project has more.
      const several = new Set(tables.map((t) => t.project)).size > 1;
      const answered = new Set(live.database.attention.map((t) => `${t.schema}.${t.name}`));
      return {
        findings: [...liveDatabaseFindings(live.database, files), ...fromFiles.findings.filter((f) => f.ruleId === "SUPA-RLS-0015" || (several && !answered.has(f.table)))],
        notes: [live.message, ...(several ? ["This project has more than one database. That result covers one of them."] : [])],
        summary: { status: "ok", ...counts, tablesChecked: live.database.tables_checked, fingerprint: databaseFingerprint(live.database), unsure: [] },
      };
    }
    const message = live.message.includes("not checked") ? live.message : `${live.message} The live database was not checked.`;
    return { findings: fromFiles.findings, notes: [message], failed: true, summary: { status: live.status, ...counts, unsure: fromFiles.unsure } };
  }
  const notes = [];
  if (tables.length) notes.push(`We read ${tables.length} database table${tables.length === 1 ? "" : "s"} from your migration files, not from the live database. Run \`buildsitter database\` for a read-only query that checks it.`);
  if (fromFiles.unsure.length) notes.push(`The files don't show whether ${fromFiles.unsure.length} of them ${fromFiles.unsure.length === 1 ? "is" : "are"} protected.`);
  return { findings: fromFiles.findings, notes, summary: { status: tables.length ? "not_checked" : "none", ...counts, unsure: fromFiles.unsure } };
}

function packageFinding(p) {
  const { name, version, scope, title, effect, action, level, isMalware, isExploited, upgrade } = p;
  return {
    ruleId: p.advisories[0].id, severity: p.severity, confirmed: p.confirmed, category: "deps", path: p.file, line: null,
    message: `${title}. ${effect} ${action}`,
    package: { name, version, scope, title, effect, action, level, isMalware, isExploited, upgrade,
      advisories: p.advisories.map((a) => ({ id: a.id, title: a.title, severity: a.severity, exploited: a.exploited, ...(a.fixedVersion ? { fixedVersion: a.fixedVersion } : {}) })) },
  };
}

/** For --verbose-network: say what goes out before it goes. */
const announced = (fetchImpl) => (url, init) => {
  const { host, pathname } = new URL(String(url));
  const sends = init?.body ? "package names and versions, no source code" : "nothing sent";
  process.stderr.write(`[buildsitter network] ${init?.method ?? "GET"} ${host}${pathname} (${sends})\n`);
  return fetchImpl(url, init);
};

// =========================================================================
// MAIN LOCAL CHECK ENTRYPOINT
// =========================================================================
export async function checkLocalRepo(options = {}) {
  const t0 = Date.now();
  let files = options.files ?? null;
  let fileCoverage = null;
  let git = options.git ?? null;
  let allPaths = options.allPaths;
  let repoName = options.repoName ?? "workspace";
  let buildsitterignore = options.buildsitterignore ?? "";

  if (!files && options.rootPath) {
    const walked = walkLocalRepo(options.rootPath, { maxFiles: options.maxFiles });
    fileCoverage = walked.fileCoverage;
    files = walked.files;
    allPaths = walked.allPaths;
    git = walked.git;
    repoName = options.repoName ?? walked.repoName;
    buildsitterignore = [walked.buildsitterignore, buildsitterignore].filter(Boolean).join("\n");
  }

  files = files ?? [];
  const fileMap = new Map(files.map((f) => [f.path, f.content]));
  const ignoreEntries = parseBuildsitterIgnore(buildsitterignore);
  const probeHints = extractProbeHints(files);

  const database = checkDatabase(files, options.databaseResult);
  const supabaseStatic = checkSupabaseHardeningFiles(files);
  const supabaseLive = options.supabaseResult ? readSupabasePosture(options.supabaseResult) : null;
  const supabaseLiveFindings = supabaseLive?.status === "ok" ? liveSupabaseFindings(supabaseLive.posture) : [];
  const access = checkAccess(files);
  const packages = await checkPackages({
    files, allPaths, ignoreEntries, liveNetwork: !options.offline,
    fetchImpl: options.verboseNetwork ? announced(options.fetchImpl ?? fetch) : options.fetchImpl ?? fetch,
  });

  const rawFindings = [
    ...detectSecrets(files),
    ...detectClientServiceKey(files),
    ...database.findings.map((f) => ({ ...f, category: "rls-auth" })),
    ...supabaseStatic,
    ...supabaseLiveFindings,
    ...access.findings.map((f) => ({ ...f, category: f.ruleId === "STRIPE-RAW-BODY" ? "payments" : "rls-auth" })),
    ...detectPythonSecurity(files),
    ...detectWebHardening(files),
    ...packages.results.map(packageFinding),
  ].map((f) => ({ ...f, confirmed: f.confirmed !== false, severity: f.confirmed === false && f.severity === "critical" ? "high" : f.severity }));

  rawFindings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || Number(b.confirmed) - Number(a.confirmed));

  let ignoredCount = packages.ignored.length;
  const active = [];
  for (const f of rawFindings) {
    // The package check already took ignored advisories out, one id at a time.
    const ig = f.package ? { ignored: false } : isFindingIgnored(f, ignoreEntries, fileMap.get(f.path));
    if (ig.ignored) {
      ignoredCount += 1;
    } else {
      active.push(f);
    }
  }

  const includePatches = options.includePatches !== false;
  const maxPatches = Math.max(1, Math.min(100, options.maxPatches ?? 20));
  const timestampSlug = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);

  const findings = [];
  const allPatches = [];
  const unpatchableCriticalFindingIds = [];

  for (const f of active) {
    const anchor = f.package ? `${f.package.name}@${f.package.version}:${f.path}` : f.tableName ? `${f.schema === "public" ? "" : `${f.schema}.`}${f.tableName}${f.policyName ? `:${f.policyName}` : ""}` : `${f.path}${f.line ? `:${f.line}` : ""}`;
    const findingId = `${f.ruleId.toLowerCase()}:${anchor}`;
    const patch = includePatches ? buildPatchForFinding(f, findingId, files, fileMap, timestampSlug) : null;

    if (patch) {
      allPatches.push(patch);
    } else if (f.severity === "critical") {
      unpatchableCriticalFindingIds.push(findingId);
    }

    findings.push({
      findingId,
      ruleId: f.ruleId,
      severity: f.severity,
      confirmed: f.confirmed,
      category: f.category,
      path: f.path,
      line: f.line ?? null,
      message: f.message,
      ...(f.package ? { package: f.package } : {}),
      patchId: patch?.patchId ?? null,
      autoApplySafe: patch ? patch.autoApplySafe : false,
      requiresHumanApproval: patch ? patch.requiresHumanApproval : true,
    });
  }

  const patches = allPatches.slice(0, maxPatches);
  const truncatedPatchesCount = Math.max(0, allPatches.length - patches.length);

  const hasBlocker = findings.some((f) => f.severity === "critical" || f.severity === "high");
  const missingFiles = !files.length || (fileCoverage && (fileCoverage.unreadableDirs > 0 || fileCoverage.read !== fileCoverage.listed));
  const gaps = options.offline ? [] : packageGaps(packages);
  const supabaseFailed = Boolean(supabaseLive && supabaseLive.status !== "ok");
  const incomplete = Boolean(missingFiles || gaps.length || database.failed || supabaseFailed);
  const notes = [
    ...(!files.length ? ["We found no files to check."] : missingFiles ? [`We read ${fileCoverage.read} of ${fileCoverage.listed} files${fileCoverage.unreadableDirs ? ` and couldn't open ${fileCoverage.unreadableDirs} folders` : ""}.`] : []),
    ...gaps,
    ...database.notes,
    ...(supabaseLive ? [supabaseLive.message] : []),
    ...(access.unsure.length ? [`We couldn't follow the login check in ${access.unsure.length === 1 ? "one place" : `${access.unsure.length} places`}: ${access.unsure.slice(0, 5).map((u) => `${u.path} (${u.name})`).join(", ")}${access.unsure.length > 5 ? " and more" : ""}.`] : []),
  ];
  const verdict = hasBlocker ? "block" : incomplete ? "error" : findings.length > 0 ? "warn" : "pass";
  const exitCode = hasBlocker ? 1 : incomplete ? 3 : findings.length > 0 ? 2 : 0;

  return {
    verdict,
    exitCode,
    git,
    repoName,
    filesScanned: files.length,
    fileCoverage,
    packagesChecked: packages.checkedCount,
    packagesListed: packages.listedCount,
    advisoryStatus: options.offline ? "offline" : gaps.length ? "partial" : "complete",
    coverageStatus: incomplete ? "incomplete" : !fileCoverage ? "provided_files" : options.offline ? "offline" : "full",
    notes,
    findings,
    developmentOnly: packages.developmentOnly.map((p) => ({ name: p.name, version: p.version, severity: p.severity, path: p.file, advisories: p.advisories.length })),
    database: database.summary,
    supabasePosture: supabaseLive?.status === "ok"
      ? { status: "ok", projectRef: supabaseLive.posture.project_ref, projectName: supabaseLive.posture.project_name, checkedAt: supabaseLive.posture.checked_at, checklist: summarizeSupabaseChecklist(supabaseLive.posture) }
      : supabaseLive ? { status: supabaseLive.status } : { status: "not_checked" },
    access: { entryPoints: access.entryPoints, checkedInCode: access.checkedInCode, behindSiteLogin: access.behindSiteLogin, unsure: access.unsure },
    patches,
    unpatchableCriticalFindingIds,
    probeHints,
    ignoredCount,
    truncatedPatchesCount,
    durationMs: Math.max(1, Date.now() - t0),
  };
}
