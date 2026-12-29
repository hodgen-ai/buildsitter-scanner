// Ask the live database who can use each table. The founder or their agent runs one read-only query
// and hands back its result, so Buildsitter never holds a key to the database.
import { createHash } from "node:crypto";
import { openWrites, tablesInFiles } from "./database.mjs";

const FORMAT = "buildsitter-database-1";
const MAX_AGE_MS = 7 * 24 * 3600 * 1000;
const ROLES = ["anon", "authenticated"];

/** A few table names from the project, so a result from another database can be recognized. */
function sampleNames(files) {
  const names = [...new Set(tablesInFiles(files).map((t) => t.name))].sort();
  const step = Math.max(1, names.length / 40);
  return Array.from({ length: Math.min(40, names.length) }, (_, i) => names[Math.floor(i * step)]);
}

/** Marks which project a query was made for. Several projects can share one database. */
const madeFor = (files) => createHash("sha256").update(sampleNames(files).join("\n")).digest("hex").slice(0, 12);

/**
 * One SELECT over the system catalog. It reads settings only: no rows, and no rule text.
 * @param {Array<{path: string, content: string}>} files
 */
export function databaseQuery(files = []) {
  const sample = sampleNames(files).map((n) => `'${n.replace(/'/g, "''")}'`).join(",");
  const test = (column) => `case when p.${column} is null then null
      when pg_get_expr(p.${column}, p.polrelid) ~* '^[( ]*true[) ]*$' then 'open'
      when regexp_replace(pg_get_expr(p.${column}, p.polrelid), '[()\\s]', '', 'g') ~* '^(select)?auth\\.(uid(asuid)?isnotnull|role(asrole)?=''authenticated''(::text)?)$' then 'signed_in'
      else 'limited' end`;
  return `with who as (select oid, rolname::text as role, rolbypassrls as skips from pg_roles where rolname in ('anon','authenticated')),
rel as (
  select c.oid, n.oid as nsp, n.nspname::text as schema, c.relname::text as name, c.relrowsecurity as rls,
    case when c.relkind in ('v','m') then 'view' else 'table' end as kind,
    coalesce((select o.option_value::boolean from pg_options_to_table(c.reloptions) o where o.option_name = 'security_invoker'), false) as invoker
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r','p','v','m','f') and n.nspname !~ '^(pg_|supabase_|graphql|pgsodium|_)'
    and n.nspname not in ('information_schema','auth','storage','realtime','vault','extensions','cron','net')
    and not exists (select 1 from pg_depend d where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'e')
),
access as (
  select r.oid, w.role, array_remove(array[
    case when has_table_privilege(w.oid, r.oid, 'select') or has_any_column_privilege(w.oid, r.oid, 'select') then 'select' end,
    case when has_table_privilege(w.oid, r.oid, 'insert') or has_any_column_privilege(w.oid, r.oid, 'insert') then 'insert' end,
    case when has_table_privilege(w.oid, r.oid, 'update') or has_any_column_privilege(w.oid, r.oid, 'update') then 'update' end,
    case when has_table_privilege(w.oid, r.oid, 'delete') then 'delete' end], null) as can
  from rel r cross join who w where has_schema_privilege(w.oid, r.nsp, 'usage')
),
rules as (
  select p.polrelid as oid, p.polname::text as name, not p.polpermissive as restrictive,
    case p.polcmd when 'r' then 'select' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end as command,
    array(select w.role from who w where 0 = any(p.polroles) or exists (select 1 from unnest(p.polroles) x where x <> 0 and pg_has_role(w.oid, x, 'usage'))) as roles,
    ${test("polqual")} as using_test, ${test("polwithcheck")} as check_test
  from pg_policy p
),
reachable as (select r.* from rel r where exists (select 1 from access a where a.oid = r.oid and cardinality(a.can) > 0)),
attention as (
  select r.* from reachable r where (r.kind = 'view' and not r.invoker) or (r.kind = 'table' and (not r.rls
    or exists (select 1 from who where skips)
    or exists (select 1 from rules u where u.oid = r.oid and not u.restrictive and cardinality(u.roles) > 0 and ('open' in (u.using_test, u.check_test) or 'signed_in' in (u.using_test, u.check_test)))))
)
select json_build_object(
  'format', '${FORMAT}', 'checked_at', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'tables_checked', (select count(*) from rel where kind = 'table'),
  'tables_reachable', (select count(*) from reachable where kind = 'table'),
  'exposed_schemas', (select split_part(s, '=', 2) from pg_roles, unnest(rolconfig) s where rolname = 'authenticator' and s like 'pgrst.db_schemas=%' limit 1),
  'made_for', '${madeFor(files)}', 'expected', ${sampleNames(files).length}, 'matched', (select count(distinct name) from rel where name = any(array[${sample}]::text[])),
  'attention', coalesce((select json_agg(json_build_object('schema', t.schema, 'name', t.name, 'kind', t.kind, 'rls', t.rls,
      'access', (select json_object_agg(a.role, a.can) from access a where a.oid = t.oid),
      'rules', coalesce((select json_agg(json_build_object('name', u.name, 'command', u.command, 'restrictive', u.restrictive, 'roles', u.roles, 'using', u.using_test, 'check', u.check_test))
        from rules u where u.oid = t.oid and cardinality(u.roles) > 0), '[]'::json)) order by t.schema, t.name) from attention t), '[]'::json)
) as buildsitter_database`;
}

/** Find our result inside whatever the SQL editor, command line or connector wrapped around it. */
function unwrap(value, depth = 0) {
  if (depth > 6 || value === null || value === undefined) return null;
  if (typeof value === "string") {
    if (!value.includes(FORMAT)) return null;
    for (const [open, close] of [["[", "]"], ["{", "}"]]) {
      const from = value.indexOf(open), to = value.lastIndexOf(close);
      if (from < 0 || to <= from) continue;
      try { const found = unwrap(JSON.parse(value.slice(from, to + 1)), depth + 1); if (found) return found; } catch { /* try the other bracket */ }
    }
    return null;
  }
  if (typeof value !== "object") return null;
  if (value.format === FORMAT) return value;
  for (const inner of Object.values(value)) { const found = unwrap(inner, depth + 1); if (found) return found; }
  return null;
}

/**
 * @param {string} text
 * @param {{ files?: Array<{path: string, content: string}>, now?: number }} [options]
 * @returns {{ status: "ok"|"unreadable"|"old"|"wrong_database", message: string, database?: any }}
 */
export function readDatabaseResult(text, { files = [], now = Date.now() } = {}) {
  let d = null;
  try { d = unwrap(JSON.parse(text)); } catch { d = unwrap(String(text)); }
  const at = Date.parse(d?.checked_at ?? "");
  const complete = d && Number.isInteger(d.tables_checked) && Array.isArray(d.attention) && Number.isFinite(at) && at <= now + 3600_000
    && d.attention.every((t) => typeof t?.schema === "string" && typeof t.name === "string" && Array.isArray(t.rules) && t.access && typeof t.access === "object");
  if (!complete) return { status: "unreadable", message: "This is not a complete result from the Buildsitter database query. The live database was not checked." };
  if (now - at > MAX_AGE_MS) return { status: "old", message: `This database result is from ${d.checked_at.slice(0, 10)}. Run the query again.` };
  const expected = sampleNames(files).length;
  if (expected && d.made_for !== madeFor(files)) {
    return { status: "wrong_database", message: "This result came from a query made for another project, or from before this project's tables changed. Run `buildsitter database` for this project and use its own query. The live database was not checked." };
  }
  if (expected && d.matched * 3 < expected) {
    return { status: "wrong_database", message: `Only ${d.matched} of ${expected} sample tables from this project exist in that database. Check that you picked the right project, then run a fresh query. The live database was not checked.` };
  }
  return { status: "ok", message: `Checked ${d.tables_checked} live tables on ${d.checked_at.slice(0, 10)}.`, database: d };
}

/** Two projects with the same fingerprint share one database, so its problems are only listed once. */
export const databaseFingerprint = (d) => createHash("sha256").update(JSON.stringify([d.tables_checked, d.tables_reachable, d.attention])).digest("hex").slice(0, 12);

/**
 * @param {any} database a result accepted by readDatabaseResult
 * @param {Array<{path: string, content: string}>} files
 * @returns {Array<{ruleId: string, severity: "critical"|"high"|"medium"|"low", confirmed: true, path: string, line: number|null, table: string, tableName: string, schema: string, policyName?: string, message: string}>}
 */
export function liveDatabaseFindings(database, files = []) {
  const made = new Map();
  for (const t of tablesInFiles(files)) { made.set(`${t.schema}.${t.name}`, t); if (!made.has(t.name)) made.set(t.name, t); }
  const exposed = typeof database.exposed_schemas === "string" ? database.exposed_schemas.split(",").map((s) => s.trim()) : null;
  const findings = [];
  for (const t of database.attention) {
    if (exposed && !exposed.includes(t.schema)) continue;
    const table = `${t.schema}.${t.name}`, from = made.get(table) ?? made.get(t.name);
    const can = (role, command) => (t.access[role] ?? []).includes(command);
    const add = (ruleId, severity, message, extra = {}) => findings.push({
      ruleId, severity, confirmed: true, path: from?.path ?? "live database", line: from?.line ?? null, table, tableName: t.name, schema: t.schema, message, ...extra,
    });
    // Outside `public`, the API settings decide whether a schema is reachable, and SQL cannot always see them.
    const maybe = exposed || t.schema === "public" ? "" : ` This applies if the ${t.schema} schema is switched on in your Supabase API settings.`;
    const any = (role) => ["select", "insert", "update", "delete"].filter((c) => can(role, c));
    if (t.kind === "view") {
      if (can("anon", "select")) add("SUPA-PUBLIC-VIEW", "medium", `Anyone with your public key can read the view ${table}, and it skips the row rules on the tables behind it. Confirm it shows only public information.${maybe}`);
      continue;
    }
    if (!t.rls) {
      const role = ROLES.find((r) => any(r).length);
      if (!role) continue;
      const level = role === "anon" ? "critical" : "high";
      add("SUPA-RLS-0013", maybe ? (level === "critical" ? "high" : "medium") : level,
        `Row Level Security is off for ${table} in the live database. ${role === "anon" ? "Anyone with your public key" : "Any signed-in user"} can ${any(role).join(", ")} every row.${maybe}`);
      continue;
    }
    const opens = (test, role) => test === "open" || (test === "signed_in" && role === "authenticated");
    const byRule = new Map();
    for (const w of openWrites(t.rules, can, opens)) {
      const e = byRule.get(w.policy) ?? { roles: new Set(), commands: new Set() };
      e.roles.add(w.role); e.commands.add(w.command); byRule.set(w.policy, e);
    }
    for (const [rule, { roles, commands }] of byRule) {
      const strangers = roles.has("anon"), changes = commands.has("update") || commands.has("delete");
      const who = strangers ? "Anyone with your public key" : "Any signed-in user";
      if (changes) add("SUPA-RLS-0024", strangers ? (maybe ? "high" : "critical") : "medium", `${who} can ${[...commands].join(", ")} any row in ${table}, under the live rule "${rule.name}".${maybe}`, { policyName: rule.name });
      else add("SUPA-RLS-0024", "low", `${who} can add rows to ${table}, under the live rule "${rule.name}". That is normal for a public form. Confirm it is meant to be one.${maybe}`, { policyName: rule.name });
    }
    const reads = t.rules.some((r) => !r.restrictive && r.roles.includes("anon") && ["all", "select"].includes(r.command) && r.using === "open");
    const held = t.rules.some((r) => r.restrictive && r.roles.includes("anon") && ["all", "select"].includes(r.command) && r.using !== "open");
    if (reads && !held && can("anon", "select") && ![...byRule.values()].some((e) => e.roles.has("anon") && e.commands.has("update"))) {
      add("SUPA-PUBLIC-READ", "low", `Anyone with your public key can read every row in ${table}. Confirm it holds only public information.${maybe}`);
    }
  }
  return findings;
}
