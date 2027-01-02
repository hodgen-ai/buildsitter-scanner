// Supabase 5-minute security checks: static file signals plus opt-in read-only live posture ingestion.
// Never persists tokens, JWTs, passwords, member emails, or database rows.

import { splitSql } from "./database.mjs";

export const SUPABASE_POSTURE_FORMAT = "buildsitter-supabase-1";
const MAX_AGE_MS = 7 * 24 * 3600 * 1000;

const NOT_LIVE =
  /(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?|examples?|_?archived?|backups?|rollbacks?|undo|old[^/]*)\/|(?:^|\/)seeds?(?:\/|[^/]*\.sql$)|(?:\.|_|-)(?:test|down|undo|rollback)\.sql$/i;
const ONE_OFF = /(?:^|\/)(?:scripts?|reports?|docs?|tools?|content|data)\//i;
const MIGRATION = /(?:^|\/)(?:migrations|drizzle|supabase)\//i;
const SYSTEM_SCHEMA =
  /^(?:pg_.*|information_schema|auth|storage|realtime|vault|extensions|graphql.*|supabase_.*|cron|net|pgsodium.*)$/;

const NAME = String.raw`(?:"[^"]+"|[a-zA-Z_][\w$]*)`;
const QUALIFIED = String.raw`(?:${NAME}\s*\.\s*)?${NAME}`;

const plain = (name) => (name.trim().startsWith('"') ? name.trim().slice(1, -1) : name.trim().toLowerCase());
const parts = (qualified) => (qualified.match(new RegExp(NAME, "g")) ?? []).map(plain);
const lineAt = (text, index) => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) n += 1;
  return n;
};

function isSupabaseRepo(files) {
  return files.some(
    (f) =>
      /(?:^|\/)supabase\//i.test(f.path) ||
      (/(?:^|\/)package\.json$/i.test(f.path) && f.content.includes("@supabase/")) ||
      (/\.(?:[cm]?[jt]sx?|py)$/i.test(f.path) && /\.supabase\.co\b|@supabase\//.test(f.content)) ||
      (/\.sql$/i.test(f.path) && /\bauth\s*\.\s*uid\s*\(|\bto\s+(?:anon|authenticated)\b/i.test(f.content)),
  );
}

/** Parse a minimal subset of supabase/config.toml (sections + scalar booleans/ints). */
function parseSimpleToml(text) {
  const sections = { root: {} };
  let current = "root";
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const clean = lines[i].replace(/#.*$/, "").trim();
    if (!clean) continue;
    const sec = /^\[([a-zA-Z0-9_.-]+)\]$/.exec(clean);
    if (sec) {
      current = sec[1].toLowerCase();
      sections[current] ??= {};
      continue;
    }
    const kv = /^([a-zA-Z0-9_-]+)\s*=\s*(.+)$/.exec(clean);
    if (!kv) continue;
    const key = kv[1].toLowerCase();
    const raw = kv[2].trim();
    let val = raw;
    if (raw === "true") val = true;
    else if (raw === "false") val = false;
    else if (/^-?\d+$/.test(raw)) val = Number.parseInt(raw, 10);
    else if (/^["'].*["']$/.test(raw)) val = raw.slice(1, -1);
    sections[current][key] = { value: val, line: i + 1 };
  }
  return sections;
}

/** Static checks mapped to Supabase's 5-minute security checks (all confirmed: false, non-blocking noise discipline). */
export function checkSupabaseHardeningFiles(files) {
  const findings = [];
  if (!isSupabaseRepo(files)) return findings;

  // 1. SQL views created without security_invoker = true (mirrors Security Advisor security_definer_view)
  // Order baseline schema files (e.g. supabase/schema.sql) before timestamped migrations/* so
  // forward migrations altering views or RLS always apply after the baseline definition.
  const isTimestampedMigration = (p) => /(?:^|\/)(?:migrations|drizzle)\//i.test(p);
  const compareSqlOrder = (a, b) => {
    const am = isTimestampedMigration(a.path) ? 1 : 0;
    const bm = isTimestampedMigration(b.path) ? 1 : 0;
    if (am !== bm) return am - bm;
    return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  };
  let sql = files.filter((f) => /\.sql$/i.test(f.path) && !NOT_LIVE.test(f.path));
  const migrations = sql.filter((f) => MIGRATION.test(f.path));
  sql = (migrations.length ? migrations : sql.filter((f) => !ONE_OFF.test(f.path))).sort(compareSqlOrder);

  const views = new Map();
  for (const f of sql) {
    for (const stmt of splitSql(f.content)) {
      const mCreate = new RegExp(
        String.raw`^\s*create\s+(?:or\s+replace\s+)?view\s+(${QUALIFIED})\b([\s\S]*?)\bas\b`,
        "i",
      ).exec(stmt.masked);
      if (mCreate) {
        const p = parts(mCreate[1]);
        const schema = p.length > 1 ? p[0] : "public";
        const name = p.at(-1);
        if (!name || SYSTEM_SCHEMA.test(schema)) continue;
        const head = mCreate[2] ?? "";
        const invoker = /\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(head);
        const key = `${schema}.${name}`;
        views.set(key, {
          schema,
          name,
          invoker,
          revokedAnon: false,
          revokedAuth: false,
          path: f.path,
          line: lineAt(f.content, stmt.start + (stmt.code.length - stmt.code.trimStart().length)),
        });
        continue;
      }

      const mAlter = new RegExp(
        String.raw`^\s*alter\s+view\s+(?:if\s+exists\s+)?(${QUALIFIED})\s+set\s*\(([\s\S]*?)\)`,
        "i",
      ).exec(stmt.masked);
      if (mAlter) {
        const p = parts(mAlter[1]);
        const key = `${p.length > 1 ? p[0] : "public"}.${p.at(-1)}`;
        const v = views.get(key);
        if (v && /\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(mAlter[2])) v.invoker = true;
        continue;
      }

      const mDrop = new RegExp(
        String.raw`^\s*drop\s+view\s+(?:if\s+exists\s+)?(${QUALIFIED})\b`,
        "i",
      ).exec(stmt.masked);
      if (mDrop) {
        const p = parts(mDrop[1]);
        views.delete(`${p.length > 1 ? p[0] : "public"}.${p.at(-1)}`);
        continue;
      }

      const mRevoke = new RegExp(
        String.raw`^\s*revoke\s+[\s\S]+?\bon\s+(?:table\s+)?(${QUALIFIED})\s+from\s+([\s\S]+?)$`,
        "i",
      ).exec(stmt.masked);
      if (mRevoke) {
        const p = parts(mRevoke[1]);
        const key = `${p.length > 1 ? p[0] : "public"}.${p.at(-1)}`;
        const v = views.get(key);
        if (v) {
          const roles = mRevoke[2].toLowerCase();
          if (/\b(?:anon|public)\b/.test(roles)) v.revokedAnon = true;
          if (/\b(?:authenticated|public)\b/.test(roles)) v.revokedAuth = true;
        }
      }
    }
  }

  for (const v of views.values()) {
    if (v.invoker || (v.revokedAnon && v.revokedAuth)) continue;
    const table = `${v.schema}.${v.name}`;
    findings.push({
      ruleId: "SUPA-VIEW-DEFINER",
      severity: "medium",
      confirmed: false,
      category: "rls-auth",
      path: v.path,
      line: v.line,
      table,
      tableName: v.name,
      schema: v.schema,
      message: `View ${table} is created without security_invoker = true. Postgres views run with the view owner's privileges by default and can bypass row-level security on underlying tables. Set WITH (security_invoker = true) or revoke access from anon and authenticated.`,
    });
  }

  // 2. supabase/config.toml auth hardening signals (low + confirmed: false so local dev defaults never block CI)
  for (const f of files) {
    if (!/(?:^|\/)supabase\/config\.toml$/i.test(f.path) || NOT_LIVE.test(f.path)) continue;
    const cfg = parseSimpleToml(f.content);
    const auth = cfg.auth ?? {};
    const authEmail = cfg["auth.email"] ?? {};
    const authCaptcha = cfg["auth.captcha"] ?? {};
    const notes = [];
    let firstLine = 1;
    const addNote = (msg, line) => {
      if (notes.length === 0 && line) firstLine = line;
      notes.push(msg);
    };

    if (auth.enable_anonymous_sign_ins?.value === true) {
      addNote("anonymous sign-ins are enabled", auth.enable_anonymous_sign_ins.line);
    }
    if (auth.enable_manual_linking?.value === true) {
      addNote("manual account linking is enabled", auth.enable_manual_linking.line);
    }
    if (authEmail.enable_confirmations?.value === false && auth.enable_signup?.value !== false) {
      addNote("email confirmation is disabled (enable_confirmations = false)", authEmail.enable_confirmations.line);
    }
    if (typeof auth.minimum_password_length?.value === "number" && auth.minimum_password_length.value < 8) {
      addNote(`minimum_password_length is ${auth.minimum_password_length.value} (recommend >= 8)`, auth.minimum_password_length.line);
    }
    if (authCaptcha.enabled?.value === false && auth.enable_signup?.value !== false) {
      addNote("auth CAPTCHA is disabled", authCaptcha.enabled.line);
    }

    if (notes.length > 0) {
      findings.push({
        ruleId: "SUPA-CONFIG-AUTH",
        severity: "low",
        confirmed: false,
        category: "rls-auth",
        path: f.path,
        line: firstLine,
        message: `Local Supabase config sets ${notes.join("; ")}. Verify your hosted Supabase Auth dashboard requires email verification, leaked-password protection, and Passkeys or CAPTCHA (run \`buildsitter supabase\` to check live settings).`,
      });
    }
  }

  // 3. Public auth forms calling signUp or resetPasswordForEmail with no CAPTCHA or Passkey integration in the repo
  const appCode = files.filter(
    (f) => /\.(?:[cm]?[jt]sx?)$/i.test(f.path) && !NOT_LIVE.test(f.path) && !ONE_OFF.test(f.path),
  );
  let firstAuthCall = null;
  let hasBotOrPasskeyControl = false;
  for (const f of appCode) {
    if (/\bcaptchaToken\b|turnstile|hcaptcha|passkey|webauthn/i.test(f.content)) {
      hasBotOrPasskeyControl = true;
    }
    if (!firstAuthCall) {
      const m = /\.auth\.(?:signUp|resetPasswordForEmail)\s*\(/.exec(f.content);
      if (m) {
        firstAuthCall = { path: f.path, line: lineAt(f.content, m.index) };
      }
    }
  }
  if (firstAuthCall && !hasBotOrPasskeyControl) {
    findings.push({
      ruleId: "SUPA-AUTH-CAPTCHA-MISSING",
      severity: "low",
      confirmed: false,
      category: "rls-auth",
      path: firstAuthCall.path,
      line: firstAuthCall.line,
      message:
        "This app calls Supabase signUp or resetPasswordForEmail, and no Passkey or CAPTCHA token wiring was found in code. Supabase recommends Passkeys or CAPTCHA on sign-up, sign-in, and password reset to blunt automated credential attacks.",
    });
  }

  // 4. Duplicate parallel migration directories alongside supabase/migrations/ (causes policy drift & stale findings)
  const supaMigFiles = files.filter((f) => /(?:^|\/)supabase\/migrations\/[^/]+\.sql$/i.test(f.path) && !NOT_LIVE.test(f.path));
  const altMigFiles = files.filter(
    (f) => /(?:^|\/)(?:db|database)\/migrations\/[^/]+\.sql$/i.test(f.path) && !NOT_LIVE.test(f.path),
  );
  if (supaMigFiles.length > 0 && altMigFiles.length > 0) {
    const extractTables = (list) => {
      const set = new Set();
      for (const f of list) {
        for (const m of f.content.matchAll(/create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:(?:"[^"]+"|[a-zA-Z_][\w$]*)\s*\.\s*)?("[^"]+"|[a-zA-Z_][\w$]*)/gi)) {
          set.add(plain(m[1]));
        }
      }
      return set;
    };
    const supaTables = extractTables(supaMigFiles);
    const altTables = extractTables(altMigFiles);
    const overlap = [...altTables].filter((t) => supaTables.has(t));
    if (overlap.length > 0) {
      const firstAlt = [...altMigFiles].sort((a, b) => (a.path < b.path ? -1 : 1))[0];
      const altDir = firstAlt.path.slice(0, firstAlt.path.lastIndexOf("/") + 1);
      findings.push({
        ruleId: "SUPA-MIGRATION-DUPLICATE",
        severity: "low",
        confirmed: false,
        category: "rls-auth",
        path: firstAlt.path,
        line: 1,
        message: `Found ${altMigFiles.length} SQL file(s) in ${altDir} creating ${overlap.length} table(s) also defined in supabase/migrations/ (${overlap.slice(0, 4).join(", ")}). Parallel migration folders drift from production and confuse AI agents. Confirm which folder deploys and remove the duplicate copy.`,
      });
    }
  }

  return findings;
}

const NOTIFICATION_KEYS = [
  "mailer_notifications_password_changed_enabled",
  "mailer_notifications_email_changed_enabled",
  "mailer_notifications_phone_changed_enabled",
  "mailer_notifications_mfa_factor_enrolled_enabled",
  "mailer_notifications_mfa_factor_unenrolled_enabled",
  "mailer_notifications_identity_linked_enabled",
  "mailer_notifications_identity_unlinked_enabled",
];

function sanitizePosture(raw) {
  if (!raw || typeof raw !== "object" || raw.format !== SUPABASE_POSTURE_FORMAT) return null;
  if (typeof raw.checked_at !== "string" || typeof raw.project_ref !== "string") return null;
  if (!raw.auth || typeof raw.auth !== "object") return null;
  const a = raw.auth;
  const org = raw.org && typeof raw.org === "object" ? raw.org : null;
  const advisor = raw.advisor && typeof raw.advisor === "object" ? raw.advisor : null;
  const network = raw.network && typeof raw.network === "object" ? raw.network : null;

  const bool = (v) => (typeof v === "boolean" ? v : null);
  const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  const str = (v, max = 120) => (typeof v === "string" ? v.slice(0, max) : null);

  return {
    format: SUPABASE_POSTURE_FORMAT,
    checked_at: raw.checked_at,
    project_ref: raw.project_ref.slice(0, 64),
    project_name: str(raw.project_name, 120),
    org: org
      ? {
          member_count: num(org.member_count),
          owner_admin_count: num(org.owner_admin_count),
          members_without_mfa: num(org.members_without_mfa),
        }
      : null,
    auth: {
      disable_signup: bool(a.disable_signup),
      email_enabled: bool(a.email_enabled),
      phone_enabled: bool(a.phone_enabled),
      anonymous_enabled: bool(a.anonymous_enabled),
      mailer_autoconfirm: bool(a.mailer_autoconfirm),
      password_hibp_enabled: bool(a.password_hibp_enabled),
      password_min_length: num(a.password_min_length),
      passkey_enabled: bool(a.passkey_enabled),
      captcha_enabled: bool(a.captcha_enabled),
      captcha_provider: str(a.captcha_provider, 32),
      mfa_totp_enabled: bool(a.mfa_totp_enabled),
      mfa_webauthn_enabled: bool(a.mfa_webauthn_enabled),
      security_notifications_enabled_count: num(a.security_notifications_enabled_count),
      security_notifications_total: num(a.security_notifications_total) ?? NOTIFICATION_KEYS.length,
      custom_smtp: bool(a.custom_smtp),
      rate_limit_email_sent: num(a.rate_limit_email_sent),
      rate_limit_sms_sent: num(a.rate_limit_sms_sent),
      rate_limit_verify: num(a.rate_limit_verify),
      rate_limit_otp: num(a.rate_limit_otp),
      rate_limit_token_refresh: num(a.rate_limit_token_refresh),
    },
    ssl_enforced: bool(raw.ssl_enforced),
    legacy_keys_enabled: bool(raw.legacy_keys_enabled),
    network: network
      ? {
          entitlement: str(network.entitlement, 32),
          status: str(network.status, 32),
          open_to_world: bool(network.open_to_world),
        }
      : null,
    advisor: advisor
      ? {
          error_count: num(advisor.error_count) ?? 0,
          warn_count: num(advisor.warn_count) ?? 0,
          errors: Array.isArray(advisor.errors)
            ? advisor.errors.slice(0, 50).map((e) => ({
                name: str(e?.name, 80) ?? "unknown",
                title: str(e?.title, 160) ?? "",
                detail: str(e?.detail, 320) ?? "",
              }))
            : [],
          warn_counts_by_name:
            advisor.warn_counts_by_name && typeof advisor.warn_counts_by_name === "object"
              ? Object.fromEntries(
                  Object.entries(advisor.warn_counts_by_name)
                    .filter(([k, v]) => typeof k === "string" && typeof v === "number" && Number.isFinite(v))
                    .slice(0, 50),
                )
              : {},
        }
      : null,
  };
}

function unwrapPosture(value, depth = 0) {
  if (depth > 6 || value === null || value === undefined) return null;
  if (typeof value === "string") {
    if (!value.includes(SUPABASE_POSTURE_FORMAT)) return null;
    for (const [open, close] of [
      ["{", "}"],
      ["[", "]"],
    ]) {
      const from = value.indexOf(open);
      const to = value.lastIndexOf(close);
      if (from < 0 || to <= from) continue;
      try {
        const found = unwrapPosture(JSON.parse(value.slice(from, to + 1)), depth + 1);
        if (found) return found;
      } catch {
        // try next wrapper
      }
    }
    return null;
  }
  if (typeof value !== "object") return null;
  if (value.format === SUPABASE_POSTURE_FORMAT) return value;
  for (const inner of Object.values(value)) {
    const found = unwrapPosture(inner, depth + 1);
    if (found) return found;
  }
  return null;
}

/** Validate and sanitize a pasted or piped buildsitter-supabase-1 posture payload. */
export function readSupabasePosture(text, { now = Date.now() } = {}) {
  let raw = null;
  try {
    raw = unwrapPosture(JSON.parse(text));
  } catch {
    raw = unwrapPosture(String(text));
  }
  const posture = sanitizePosture(raw);
  const at = Date.parse(posture?.checked_at ?? "");
  if (!posture || !Number.isFinite(at) || at > now + 3600_000) {
    return {
      status: "unreadable",
      message: "This is not a valid Buildsitter Supabase posture result (buildsitter-supabase-1).",
    };
  }
  if (now - at > MAX_AGE_MS) {
    return {
      status: "old",
      message: `This Supabase posture result is from ${posture.checked_at.slice(0, 10)}. Run \`buildsitter supabase\` again.`,
    };
  }
  return {
    status: "ok",
    message: `Checked live Supabase settings for ${posture.project_name || posture.project_ref} on ${posture.checked_at.slice(0, 10)}.`,
    posture,
  };
}

/** Read-only collector using the Supabase Management API (token stays in memory; zero secrets returned). */
export async function collectLiveSupabasePosture({ projectRef, accessToken, fetchImpl = fetch }) {
  if (!accessToken || !String(accessToken).startsWith("sbp_")) {
    throw new Error("Supabase access token unavailable. Set SUPABASE_ACCESS_TOKEN or run `supabase login`.");
  }
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/json",
    "User-Agent": "buildsitter-supabase-check/1.0",
  };
  const get = async (apiPath) => {
    const res = await fetchImpl(`https://api.supabase.com/v1${apiPath}`, { headers });
    if (!res.ok) return null;
    try {
      return await res.json();
    } catch {
      return null;
    }
  };

  const projects = await get("/projects");
  const list = Array.isArray(projects) ? projects : [];
  const targets = projectRef ? list.filter((p) => p.id === projectRef || p.ref === projectRef) : list;
  if (projectRef && targets.length === 0) {
    throw new Error(`Supabase project '${projectRef}' was not found in your accessible organizations.`);
  }

  const orgCache = new Map();
  const loadOrg = async (orgId) => {
    if (!orgId) return null;
    if (orgCache.has(orgId)) return orgCache.get(orgId);
    const members = await get(`/organizations/${encodeURIComponent(orgId)}/members`);
    const summary = Array.isArray(members)
      ? {
          member_count: members.length,
          owner_admin_count: members.filter((m) => /owner|admin/i.test(String(m.role_name || m.role || ""))).length,
          members_without_mfa: members.filter((m) => m.mfa_enabled === false).length,
        }
      : null;
    orgCache.set(orgId, summary);
    return summary;
  };

  const checkedAt = new Date().toISOString();
  const out = [];
  for (const p of targets) {
    const ref = p.id || p.ref;
    const [auth, adv, ssl, net, legacy, org] = await Promise.all([
      get(`/projects/${encodeURIComponent(ref)}/config/auth`),
      get(`/projects/${encodeURIComponent(ref)}/advisors/security`),
      get(`/projects/${encodeURIComponent(ref)}/ssl-enforcement`),
      get(`/projects/${encodeURIComponent(ref)}/network-restrictions`),
      get(`/projects/${encodeURIComponent(ref)}/api-keys/legacy`),
      loadOrg(p.organization_id),
    ]);

    const lints = Array.isArray(adv?.lints) ? adv.lints : [];
    const errors = lints
      .filter((l) => l.level === "ERROR")
      .map((l) => ({ name: l.name, title: l.title, detail: l.detail }));
    const warnCounts = {};
    for (const l of lints) {
      if (l.level === "WARN") warnCounts[l.name] = (warnCounts[l.name] ?? 0) + 1;
    }
    const notifOn = auth ? NOTIFICATION_KEYS.filter((k) => auth[k] === true).length : null;
    const cidrs = Array.isArray(net?.config?.dbAllowedCidrs) ? net.config.dbAllowedCidrs : [];

    const posture = sanitizePosture({
      format: SUPABASE_POSTURE_FORMAT,
      checked_at: checkedAt,
      project_ref: ref,
      project_name: p.name ?? ref,
      org,
      auth: {
        disable_signup: auth?.disable_signup ?? null,
        email_enabled: auth?.external_email_enabled ?? null,
        phone_enabled: auth?.external_phone_enabled ?? null,
        anonymous_enabled: auth?.external_anonymous_users_enabled ?? null,
        mailer_autoconfirm: auth?.mailer_autoconfirm ?? null,
        password_hibp_enabled: auth?.password_hibp_enabled ?? null,
        password_min_length: auth?.password_min_length ?? null,
        passkey_enabled: auth?.passkey_enabled ?? null,
        captcha_enabled: auth?.security_captcha_enabled ?? null,
        captcha_provider: auth?.security_captcha_provider ?? null,
        mfa_totp_enabled: Boolean(auth?.mfa_totp_enroll_enabled && auth?.mfa_totp_verify_enabled),
        mfa_webauthn_enabled: Boolean(auth?.mfa_web_authn_enroll_enabled && auth?.mfa_web_authn_verify_enabled),
        security_notifications_enabled_count: notifOn,
        security_notifications_total: NOTIFICATION_KEYS.length,
        custom_smtp: auth ? Boolean(auth.smtp_host) : null,
        rate_limit_email_sent: auth?.rate_limit_email_sent ?? null,
        rate_limit_sms_sent: auth?.rate_limit_sms_sent ?? null,
        rate_limit_verify: auth?.rate_limit_verify ?? null,
        rate_limit_otp: auth?.rate_limit_otp ?? null,
        rate_limit_token_refresh: auth?.rate_limit_token_refresh ?? null,
      },
      ssl_enforced: ssl?.currentConfig?.database ?? null,
      legacy_keys_enabled: legacy?.enabled ?? null,
      network: net
        ? {
            entitlement: net.entitlement ?? null,
            status: net.status ?? null,
            open_to_world: cidrs.includes("0.0.0.0/0"),
          }
        : null,
      advisor: {
        error_count: errors.length,
        warn_count: Object.values(warnCounts).reduce((a, b) => a + b, 0),
        errors,
        warn_counts_by_name: warnCounts,
      },
    });
    if (posture) out.push(posture);
  }
  return projectRef ? out[0] : out;
}

/** Convert a validated live buildsitter-supabase-1 posture payload into confirmed findings. */
export function liveSupabaseFindings(posture) {
  const findings = [];
  const target = `supabase:${posture.project_ref}`;
  const add = (ruleId, severity, message) => {
    findings.push({
      ruleId,
      severity,
      confirmed: true,
      category: "rls-auth",
      path: target,
      line: null,
      message,
    });
  };

  if (posture.org && (posture.org.members_without_mfa ?? 0) > 0) {
    add(
      "SUPA-ORG-MFA",
      "critical",
      `${posture.org.members_without_mfa} Supabase organization member(s) do not have MFA enabled. Turn on MFA for every member and require it in org settings.`,
    );
  }

  const a = posture.auth;
  const emailActive = a.email_enabled !== false;

  if (emailActive && a.mailer_autoconfirm === true) {
    add(
      "SUPA-AUTH-CONFIRM",
      "high",
      "Email verification on sign-up is disabled (mailer_autoconfirm = true). Require email verification unless your app has a specific reason not to.",
    );
  }

  if (a.passkey_enabled === false && a.captcha_enabled === false) {
    const publicSignup = a.disable_signup === false && emailActive;
    add(
      "SUPA-AUTH-BOT",
      publicSignup ? "high" : "low",
      publicSignup
        ? "Public sign-up is open with neither Passkeys nor CAPTCHA enabled. Wire Passkeys or CAPTCHA into sign-up, sign-in, and password reset before enabling in production."
        : "Neither Passkeys nor CAPTCHA is enabled on Supabase Auth. Public sign-up is off or email auth is disabled, so credential stuffing risk is lower, but Passkeys or CAPTCHA still protects sign-in and password reset.",
    );
  }

  if (emailActive && a.password_hibp_enabled === false) {
    add(
      "SUPA-AUTH-HIBP",
      "medium",
      "Leaked-password protection (HaveIBeenPwned) is disabled on Supabase Auth. Enable it so compromised passwords cannot be used on sign-up or password reset.",
    );
  }

  if (emailActive && typeof a.password_min_length === "number" && a.password_min_length < 8) {
    add(
      "SUPA-AUTH-PASSWORD",
      "low",
      `Supabase Auth minimum password length is ${a.password_min_length}. Raise it to at least 8 characters.`,
    );
  }

  if (a.security_notifications_enabled_count === 0) {
    const smtpNote =
      a.custom_smtp === false
        ? " Custom SMTP is not configured yet (built-in email is limited to 2/hr)."
        : "";
    add(
      "SUPA-AUTH-NOTIF",
      "low",
      `Security Notification Emails are disabled (0/${a.security_notifications_total}). Enable alerts for password, email, MFA, and identity changes.${smtpNote}`,
    );
  }

  if (posture.ssl_enforced === false) {
    add(
      "SUPA-DB-SSL",
      "medium",
      "Database SSL enforcement is disabled on this Supabase project. Check active connections for plaintext clients, then enforce TLS.",
    );
  }

  if (posture.legacy_keys_enabled === true) {
    add(
      "SUPA-KEYS-LEGACY",
      "low",
      "Legacy anon and service_role JWT API keys are still enabled. Verify every active consumer has moved to publishable/secret keys before disabling legacy keys.",
    );
  }

  if (posture.advisor) {
    for (const err of posture.advisor.errors) {
      add(
        "SUPA-ADVISOR-ERROR",
        "high",
        `Supabase Security Advisor ERROR (${err.name}): ${err.detail || err.title}`,
      );
    }
    const anonRpcCount = posture.advisor.warn_counts_by_name.anon_security_definer_function_executable ?? 0;
    const authRpcCount = posture.advisor.warn_counts_by_name.authenticated_security_definer_function_executable ?? 0;
    if (anonRpcCount > 0 || authRpcCount > 0) {
      add(
        "SUPA-ADVISOR-RPC",
        anonRpcCount > 0 ? "medium" : "low",
        `Supabase Security Advisor flags ${anonRpcCount} anon-executable and ${authRpcCount} authenticated-executable SECURITY DEFINER RPC function(s). Revoke unnecessary EXECUTE privileges or verify caller checks inside each function.`,
      );
    }
  }

  return findings;
}

/** Build a compact 8-row checklist matching Supabase's 5-minute security checks guide. */
export function summarizeSupabaseChecklist(posture) {
  const a = posture.auth;
  const emailActive = a.email_enabled !== false;
  return [
    {
      id: "org_mfa",
      label: "Org member MFA",
      status: !posture.org ? "unknown" : (posture.org.members_without_mfa ?? 0) === 0 ? "pass" : "fail",
      detail: !posture.org
        ? "Org member data unavailable"
        : `${posture.org.member_count} member(s), ${posture.org.members_without_mfa} without MFA`,
    },
    {
      id: "bot_protection",
      label: "Passkeys or CAPTCHA",
      status: a.passkey_enabled || a.captcha_enabled ? "pass" : a.disable_signup === false && emailActive ? "fail" : "warn",
      detail: a.passkey_enabled
        ? "Passkeys enabled"
        : a.captcha_enabled
          ? `CAPTCHA enabled (${a.captcha_provider || "configured"})`
          : a.disable_signup
            ? "Off (public sign-up disabled)"
            : "Off while public sign-up is open",
    },
    {
      id: "hibp",
      label: "Leaked-password protection",
      status: !emailActive ? "na" : a.password_hibp_enabled ? "pass" : "warn",
      detail: !emailActive ? "Email/password auth disabled" : a.password_hibp_enabled ? "Enabled" : "Disabled",
    },
    {
      id: "email_confirm",
      label: "Email verification on sign-up",
      status: !emailActive ? "na" : a.mailer_autoconfirm === false ? "pass" : "fail",
      detail: !emailActive ? "Email/password auth disabled" : a.mailer_autoconfirm === false ? "Required" : "Disabled (autoconfirm on)",
    },
    {
      id: "sec_notifications",
      label: "Security notification emails",
      status: (a.security_notifications_enabled_count ?? 0) > 0 ? "pass" : "warn",
      detail: `${a.security_notifications_enabled_count ?? 0}/${a.security_notifications_total} enabled${a.custom_smtp === false ? " (no custom SMTP)" : ""}`,
    },
    {
      id: "advisor",
      label: "Supabase Security Advisor",
      status: !posture.advisor ? "unknown" : posture.advisor.error_count > 0 ? "fail" : posture.advisor.warn_count > 0 ? "warn" : "pass",
      detail: !posture.advisor
        ? "Unavailable"
        : `${posture.advisor.error_count} error(s), ${posture.advisor.warn_count} warning(s)`,
    },
    {
      id: "db_ssl",
      label: "Database SSL enforcement",
      status: posture.ssl_enforced === true ? "pass" : posture.ssl_enforced === false ? "warn" : "unknown",
      detail: posture.ssl_enforced === true ? "Enforced" : posture.ssl_enforced === false ? "Off" : "Unavailable",
    },
    {
      id: "legacy_keys",
      label: "Legacy JWT API keys",
      status: posture.legacy_keys_enabled === false ? "pass" : posture.legacy_keys_enabled === true ? "warn" : "unknown",
      detail: posture.legacy_keys_enabled === false ? "Disabled" : posture.legacy_keys_enabled === true ? "Still enabled" : "Unavailable",
    },
  ];
}

/**
 * Pure zero-lockout Auth hardening planner (Phase 0.5 recipe).
 * Only plans changes that never lock out existing users:
 * - Enable HIBP leaked-password protection (applies only on new sign-ups / resets / changes)
 * - Raise password_min_length to 10 (applies only on new sign-ups / resets / changes)
 * - Enable all 7 security notification emails ONLY when custom SMTP is configured
 * Never auto-changes disable_signup, CAPTCHA, DB SSL, or legacy API keys.
 */
export function planSafeAuthHardening(posture, { minPasswordLength = 10 } = {}) {
  const a = posture?.auth ?? {};
  const emailActive = a.email_enabled !== false;
  const patch = {};
  const changes = [];
  const skipped = [];

  if (emailActive && a.password_hibp_enabled === false) {
    patch.password_hibp_enabled = true;
    changes.push({ field: "password_hibp_enabled", from: false, to: true });
  }
  if (emailActive && typeof a.password_min_length === "number" && a.password_min_length < minPasswordLength) {
    patch.password_min_length = minPasswordLength;
    changes.push({ field: "password_min_length", from: a.password_min_length, to: minPasswordLength });
  }
  if (a.security_notifications_enabled_count !== null && a.security_notifications_enabled_count < NOTIFICATION_KEYS.length) {
    if (a.custom_smtp === true) {
      for (const k of NOTIFICATION_KEYS) patch[k] = true;
      changes.push({
        field: "mailer_notifications_*_enabled",
        from: `${a.security_notifications_enabled_count}/${NOTIFICATION_KEYS.length}`,
        to: `${NOTIFICATION_KEYS.length}/${NOTIFICATION_KEYS.length}`,
      });
    } else {
      skipped.push("Skipped security notification emails because custom SMTP is not configured.");
    }
  }

  return {
    project_ref: posture?.project_ref ?? "",
    project_name: posture?.project_name ?? null,
    patch,
    changes,
    skipped,
  };
}

/**
 * Guarded Supabase Auth hardening executor with mandatory before/after readback receipt.
 * Defaults to dryRun = true; only sends PATCH when dryRun === false.
 */
export async function applySafeAuthHardening({
  projectRef,
  accessToken,
  dryRun = true,
  minPasswordLength = 10,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!projectRef) throw new Error("Provide a specific Supabase project ref for --harden-safe.");
  const token = String(accessToken ?? "").trim();
  if (!token) throw new Error("Set SUPABASE_ACCESS_TOKEN or run `supabase login` first.");

  const before = await collectLiveSupabasePosture({ projectRef, accessToken: token, fetchImpl });
  const plan = planSafeAuthHardening(before, { minPasswordLength });

  if (dryRun || plan.changes.length === 0) {
    return {
      format: "buildsitter-supabase-hardening-1",
      applied: false,
      dry_run: Boolean(dryRun),
      checked_at: new Date().toISOString(),
      project_ref: before.project_ref,
      project_name: before.project_name,
      planned_changes: plan.changes,
      skipped: plan.skipped,
      before: before.auth,
      after: before.auth,
    };
  }

  const res = await fetchImpl(`https://api.supabase.com/v1/projects/${encodeURIComponent(projectRef)}/config/auth`, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(plan.patch),
  });
  if (!res.ok) {
    throw new Error(`Supabase Auth PATCH failed (${res.status}).`);
  }

  const after = await collectLiveSupabasePosture({ projectRef, accessToken: token, fetchImpl });
  return {
    format: "buildsitter-supabase-hardening-1",
    applied: true,
    dry_run: false,
    checked_at: new Date().toISOString(),
    project_ref: after.project_ref,
    project_name: after.project_name,
    planned_changes: plan.changes,
    skipped: plan.skipped,
    before: before.auth,
    after: after.auth,
  };
}
