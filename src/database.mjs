// Who may use each database table, worked out from migration files.
// Files show what someone meant to run. They cannot prove what the live database does, so nothing here is "confirmed".

const ROLES = ["anon", "authenticated"];
const COMMANDS = ["select", "insert", "update", "delete"];
const NAME = String.raw`(?:"[^"]+"|[a-zA-Z_][\w$]*|\u0000)`;
const QUALIFIED = String.raw`(?:${NAME}\s*\.\s*)?${NAME}`;
const SYSTEM_SCHEMA = /^(?:pg_.*|information_schema|auth|storage|realtime|vault|extensions|graphql.*|supabase_.*|cron|net|pgsodium.*)$/;
const NOT_LIVE = /(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?|examples?|_?archived?|backups?|rollbacks?|undo|old[^/]*)\/|(?:^|\/)seeds?(?:\/|[^/]*\.sql$)|(?:\.|_|-)(?:test|down|undo|rollback)\.sql$/i;
const ONE_OFF = /(?:^|\/)(?:scripts?|reports?|docs?|tools?|content|data)\//i;
const MIGRATION = /(?:^|\/)(?:migrations|drizzle|supabase)\//i;

/** Split SQL on `;` outside quotes and dollar bodies. Comments become spaces so positions still match the file. */
export function splitSql(text) {
  const out = [];
  let code = "", masked = "", start = 0;
  const push = (end) => {
    if (code.trim()) out.push({ code, masked, start });
    code = ""; masked = ""; start = end;
  };
  const blank = (s) => s.replace(/[^\n]/g, " ");
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    let end = i + 1, keep = true, hide = false;
    if (c === "-" && text[i + 1] === "-") {
      end = text.indexOf("\n", i); if (end < 0) end = text.length; keep = false;
    } else if (c === "/" && text[i + 1] === "*") {
      let depth = 1; end = i + 2;
      while (end < text.length && depth) {
        if (text.startsWith("/*", end)) { depth++; end += 2; } else if (text.startsWith("*/", end)) { depth--; end += 2; } else end++;
      }
      keep = false;
    } else if (c === "'") {
      const escapes = /[eE]/.test(text[i - 1] ?? "") && !/\w/.test(text[i - 2] ?? "");
      while (end < text.length) {
        if (escapes && text[end] === "\\") end += 2;
        else if (text[end] === "'" && text[end + 1] === "'") end += 2;
        else if (text[end++] === "'") break;
      }
      hide = true;
    } else if (c === '"') {
      end = text.indexOf('"', i + 1) + 1 || text.length;
    } else if (c === "$" && !/\w/.test(text[i - 1] ?? "")) {
      const tag = /^\$(?:[a-zA-Z_]\w*)?\$/.exec(text.slice(i, i + 80))?.[0];
      if (tag) { const close = text.indexOf(tag, i + tag.length); end = close < 0 ? text.length : close + tag.length; hide = true; }
    } else if (c === ";") { push(i + 1); i++; continue; }
    const piece = text.slice(i, end);
    code += keep ? piece : blank(piece);
    masked += keep && !hide ? piece : blank(piece);
    i = end;
  }
  push(text.length);
  return out;
}

const plain = (name) => name.trim().startsWith('"') ? name.trim().slice(1, -1) : name.trim().toLowerCase();
const parts = (qualified) => (qualified.match(new RegExp(NAME, "g")) ?? []).map(plain);
const SIGNED_IN = /^(?:select)?auth\.(?:uid(?:asuid)?isnotnull|role(?:asrole)?='authenticated'(?:::text)?)$/i;
/** Does this test let every caller with the role through? */
const letsIn = (expr, role) => {
  const bare = (expr ?? "").replace(/[()\s]/g, "");
  return /^true$/i.test(bare) || (role === "authenticated" && SIGNED_IN.test(bare));
};
const literals = (text) => [...text.matchAll(/'((?:[^']|'')*)'/g)].map((m) => m[1].replace(/''/g, "'"));

/** The text inside the brackets that open at `from`. */
function bracketed(text, from) {
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")" && --depth === 0) return text.slice(from + 1, i);
  }
  return null;
}
function clause(stmt, word) {
  const m = new RegExp(String.raw`\b${word}\s*\(`, "i").exec(stmt.masked);
  return m ? bracketed(stmt.code, m.index + m[0].length - 1) : null;
}
function splitTop(text, separator) {
  const out = []; let depth = 0, quote = false, last = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "'") quote = !quote;
    else if (quote) continue;
    else if ("([".includes(text[i])) depth++;
    else if (")]".includes(text[i])) depth--;
    else if (!depth && text.startsWith(separator, i)) { out.push(text.slice(last, i)); last = i + separator.length; i = last - 1; }
  }
  out.push(text.slice(last));
  return out;
}

/** Work out the text a dynamic EXECUTE would run. Unknown parts become \0. */
function evaluate(expr, env) {
  const pieces = splitTop(expr, "||");
  if (pieces.length > 1) return pieces.map((p) => evaluate(p, env)).join("");
  const e = expr.trim().replace(/::\s*\w+(?:\[\])?$/, "");
  const text = /^[eE]?'((?:[^']|'')*)'$/.exec(e) ?? /^\$(\w*)\$([\s\S]*)\$\1\$$/.exec(e);
  if (text) return (text[2] ?? text[1]).replace(text[2] === undefined ? /''/g : /$^/, "'");
  const call = /^(format|quote_ident|lower|trim)\s*\(/i.exec(e);
  if (call) {
    const args = splitTop(bracketed(e, call[0].length - 1) ?? "", ",");
    if (call[1].toLowerCase() !== "format") return evaluate(args[0], env);
    let next = 1;
    return evaluate(args[0], env).replace(/%(?:(\d+)\$)?([ILs%])/g, (_m, position, kind) => {
      if (kind === "%") return "%";
      const arg = args[position ? Number(position) : next++];
      const value = arg === undefined ? "\u0000" : evaluate(arg, env);
      return kind === "L" ? `'${value}'` : kind === "I" && /[^\w\u0000]/.test(value) ? `"${value}"` : value;
    });
  }
  const id = /^([a-z_]\w*)(?:\.([a-z_]\w*))?$/i.exec(e);
  const row = id && env[id[1].toLowerCase()];
  if (row === undefined || row === null) return "\u0000";
  if (typeof row === "string") return row;
  if (row.columns) return row.columns[(id[2] ?? "").toLowerCase()] ?? "\u0000";
  return /schema|nspname/i.test(id[2] ?? "") ? row.schema : /table|relname|name/i.test(id[2] ?? "") ? row.name : "\u0000";
}

class Database {
  tables = new Map();
  usage = new Map([["public", new Set(ROLES)]]);
  defaults = new Map([["public", Object.fromEntries(ROLES.map((r) => [r, new Set(COMMANDS)]))]]);
  protectors = new Set();
  automatic = false;
  path = ["public"];

  key(schema, name) { return `${schema}.${name}`; }
  /** Resolve a written name to a table key, using search_path the way Postgres does. */
  resolve(written) {
    const p = parts(written);
    if (p.length > 1) return { schema: p[0], name: p[1] };
    const schema = this.path.find((s) => this.tables.has(this.key(s, p[0]))) ?? this.path[0];
    return { schema, name: p[0] ?? "\u0000" };
  }
  find(written) { const { schema, name } = this.resolve(written); return this.tables.get(this.key(schema, name)); }
  /** Every table a written name could mean when part of it is unknown. */
  matching(written) {
    const { schema, name } = this.resolve(written);
    return [...this.tables.values()].filter((t) => (schema.includes("\u0000") || t.schema === schema) && (name.includes("\u0000") || t.name === name));
  }

  run(text, file, offset = 0, body = false, env = {}) {
    const statements = splitSql(text);
    for (const [index, s] of statements.entries()) {
      const at = { file, index: offset + s.start + (s.code.length - s.code.trimStart().length) };
      if (body) {
        const dynamic = /\bexecute\b(?!\s+(?:function|procedure)\b)/i.exec(s.masked);
        if (dynamic) { this.execute(s, dynamic, statements.slice(0, index + 1), at, env); continue; }
        const ddl = /\b(?:create|alter|drop|grant|revoke)\b/i.exec(s.masked);
        if (!ddl || !/(?:^|\b(?:begin|then|else|loop)\s*)$/i.test(s.masked.slice(0, ddl.index).trimEnd())) continue;
        this.apply({ code: s.code.slice(ddl.index), masked: s.masked.slice(ddl.index) }, at);
      } else if (/^\s*do\b/i.test(s.masked)) {
        const m = /\$(\w*)\$([\s\S]*)\$\1\$/.exec(s.code);
        if (m) this.run(m[2], file, offset + s.start + m.index + m[1].length + 2, true);
      } else this.apply(s, at);
    }
  }

  /** Expand a loop that runs built-up SQL. When the names cannot be worked out, say so instead of guessing. */
  execute(s, dynamic, before, at) {
    const expr = s.code.slice(dynamic.index + dynamic[0].length).replace(/\b(?:using|into)\b(?![\s\S]*['$])[\s\S]*$/i, "");
    const body = before.map((b) => b.code).join(";"), masked = before.map((b) => b.masked).join(";");
    const loops = [...masked.matchAll(/\b(?:foreach|for)\s+(\w+)(?:\s+slice\s+\d+)?\s+in\s+(?:array\s+)?/gi)];
    let runs = [{}];
    for (const loop of loops) {
      const from = loop.index + loop[0].length;
      const stop = /\bloop\b/i.exec(masked.slice(from));
      if (!stop) continue;
      // A loop that already ended does not apply here.
      const rest = masked.slice(from + stop.index);
      if ((rest.match(/\bend\s+loop\b/gi) ?? []).length >= (rest.match(/(?<!end\s+)\bloop\b/gi) ?? []).length) continue;
      const values = this.loopValues(body.slice(from, from + stop.index), body);
      runs = runs.flatMap((env) => (values ?? [null]).map((v) => ({ ...env, [loop[1].toLowerCase()]: v })));
      if (runs.length > 5000) return;
    }
    for (const env of runs) for (const inner of splitSql(evaluate(expr, env))) this.apply(inner, at);
  }

  loopValues(source, body) {
    const text = source.trim();
    const list = (t) => {
      const array = /array\s*\[([\s\S]*?)\]/i.exec(t);
      if (array) return literals(array[1]);
      const braces = /'\{([^}]*)\}'/.exec(t);
      return braces ? braces[1].split(",").map((x) => x.trim().replace(/^"|"$/g, "")).filter(Boolean) : null;
    };
    if (/^\w+$/.test(text)) {
      const set = new RegExp(String.raw`\b${text}\b[^;]*?(?::=|\bdefault\b|=)([^;]*)`, "i").exec(body);
      return set ? list(set[1]) : null;
    }
    const pairs = /\(\s*values\b([\s\S]*)\)\s*(?:as\s+)?\w+\s*\(([\w\s,]+)\)/i.exec(text);
    if (pairs) {
      const names = pairs[2].split(",").map((n) => n.trim().toLowerCase());
      return splitTop(pairs[1], ",").map((row) => {
        const values = literals(row);
        return { columns: Object.fromEntries(names.map((n, i) => [n, values[i]])) };
      });
    }
    const catalog = /\b(?:pg_tables|pg_class|information_schema\s*\.\s*tables)\b/i.test(text);
    if (!catalog) return list(text) ?? (/\bvalues\b/i.test(text) && !/\bfrom\s+(?!\()/i.test(text) ? literals(text) : null);
    const test = (columns) => new RegExp(String.raw`(?:${columns})(?:::\w+)?\s*(?:=\s*any\s*\(|=|in\s*\()\s*([\s\S]*?)(?=\band\b|\border\b|\)\s*$|$)`, "i").exec(text);
    const schemaTest = test("schemaname|nspname|table_schema|relnamespace"), nameTest = test("tablename|relname|table_name");
    const schemas = schemaTest ? literals(schemaTest[1]) : null;
    if (nameTest) { const names = literals(nameTest[1]); return names.length ? names.map((name) => ({ schema: schemas?.[0] ?? "public", name })) : null; }
    if (!schemas?.length || /\b(?:not|like|ilike)\b|~|<>|!=|starts_with|\bleft\s*\(/i.test(text)) return null;
    return [...this.tables.values()].filter((t) => schemas.includes(t.schema)).map(({ schema, name }) => ({ schema, name }));
  }

  apply(s, at) {
    const m = (rx) => new RegExp(rx, "i").exec(s.masked);
    let hit;
    if ((hit = m(String.raw`^\s*(?:set\s+(?:local\s+|session\s+)?search_path\s*(?:=|to)\s*)([\s\S]+)$`))) {
      const path = (hit[1].match(new RegExp(NAME, "g")) ?? []).map(plain).filter((n) => !/^pg_/.test(n));
      if (path.length) this.path = path;
    } else if ((hit = /set_config\s*\(\s*'search_path'\s*,\s*'([^']+)'/i.exec(s.code))) {
      this.path = parts(hit[1].replace(/,/g, " ")).filter((n) => !/^pg_/.test(n));
    } else if ((hit = m(String.raw`^\s*create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QUALIFIED})`))) {
      const p = parts(hit[1]), schema = p.length > 1 ? p[0] : this.path[0], name = p.at(-1);
      if (name.includes("\u0000") || schema.includes("\u0000") || this.tables.has(this.key(schema, name))) return;
      const grants = this.defaults.get(schema);
      this.tables.set(this.key(schema, name), {
        schema, name, at, rls: this.automatic ? "on" : "off", policies: new Map(), policiesUnsure: false,
        columns: s.code.slice(hit[0].length), access: Object.fromEntries(ROLES.map((r) => [r, new Set(grants?.[r])])),
      });
    } else if ((hit = m(String.raw`^\s*drop\s+table\s+(?:if\s+exists\s+)?([\s\S]+?)(?:\s+(?:cascade|restrict))?\s*$`))) {
      for (const n of hit[1].split(",")) { const t = this.find(n); if (t) this.tables.delete(this.key(t.schema, t.name)); }
    } else if ((hit = m(String.raw`^\s*drop\s+schema\s+(?:if\s+exists\s+)?(${NAME})`))) {
      for (const [key, t] of this.tables) if (t.schema === plain(hit[1])) this.tables.delete(key);
    } else if ((hit = m(String.raw`^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QUALIFIED})\s*\*?\s+([\s\S]+)$`))) {
      const action = hit[2], row = /\b(enable|disable)\s+row\s+level\s+security\b/i.exec(action), exact = this.find(hit[1]);
      if (row && !exact) for (const t of this.matching(hit[1])) { if (t.rls === "off" && /enable/i.test(row[1])) t.rls = "unsure"; }
      if (!exact) return;
      if (row) exact.rls = /enable/i.test(row[1]) ? "on" : "off";
      const moved = new RegExp(String.raw`^(rename\s+to|set\s+schema)\s+(${NAME})`, "i").exec(action);
      if (moved) {
        this.tables.delete(this.key(exact.schema, exact.name));
        if (/^rename/i.test(moved[1])) exact.name = plain(moved[2]); else exact.schema = plain(moved[2]);
        this.tables.set(this.key(exact.schema, exact.name), exact);
      }
    } else if ((hit = m(String.raw`^\s*(create|alter)\s+policy\s+(${NAME})\s+on\s+(${QUALIFIED})`))) this.policy(hit, s, at);
    else if ((hit = m(String.raw`^\s*drop\s+policy\s+(?:if\s+exists\s+)?(${NAME})\s+on\s+(${QUALIFIED})`))) {
      const name = plain(hit[1]), exact = this.find(hit[2]);
      if (exact && !name.includes("\u0000")) exact.policies.delete(name);
      else for (const t of exact ? [exact] : this.matching(hit[2])) t.policiesUnsure = true;
    } else if (/^\s*create\s+(?:or\s+replace\s+)?function\b/i.test(s.masked)) {
      hit = m(String.raw`function\s+(${QUALIFIED})`);
      if (hit && /enable\s+row\s+level\s+security/i.test(s.code)) this.protectors.add(parts(hit[1]).at(-1));
    } else if ((hit = m(String.raw`^\s*create\s+event\s+trigger\b[\s\S]*\bexecute\s+(?:function|procedure)\s+(${QUALIFIED})`))) {
      if (this.protectors.has(parts(hit[1]).at(-1))) this.automatic = true;
    } else if (/^\s*drop\s+event\s+trigger\b/i.test(s.masked)) this.automatic = false;
    else if (/^\s*(?:grant|revoke|alter\s+default\s+privileges)\b/i.test(s.masked)) this.privilege(s);
  }

  policy([, verb, rawName, target], s, at) {
    const exact = this.find(target), name = plain(rawName);
    if (!exact) return;
    const old = /alter/i.test(verb) ? exact.policies.get(name) : null;
    if (/alter/i.test(verb) && !old) return;
    // Read the options before the expressions, so a column called "to" or "for" cannot be mistaken for one.
    const head = s.masked.split(/\b(?:using|with\s+check)\s*\(/i)[0];
    const roles = /\bto\s+([\s\S]+)$/i.exec(head)?.[1].split(",").map((r) => plain(r));
    exact.policies.set(name, {
      name, at,
      restrictive: old?.restrictive ?? /\bas\s+restrictive\b/i.test(head),
      command: old?.command ?? (/\bfor\s+(all|select|insert|update|delete)\b/i.exec(head)?.[1] ?? "all").toLowerCase(),
      roles: roles ?? old?.roles ?? ["public"],
      using: clause(s, "using") ?? old?.using ?? null,
      check: clause(s, String.raw`with\s+check`) ?? old?.check ?? null,
    });
  }

  privilege(s) {
    const text = s.masked;
    const roles = (/\b(?:to|from)\s+((?:[\w"]+\s*,\s*)*[\w"]+)\s*(?:with\s+grant\s+option|cascade|restrict|granted\b[\s\S]*)?\s*$/i.exec(text)?.[1] ?? "").split(",").map((r) => plain(r));
    const grant = /\bgrant\b/i.test(text) && !/\brevoke\b/i.test(text);
    // Taking access from PUBLIC does not remove what a role was given by name.
    const who = ROLES.filter((r) => roles.includes(r) || (grant && roles.includes("public")));
    if (!who.length) return;
    const verbs = /\b(?:grant|revoke)\s+(?:grant\s+option\s+for\s+)?([\s\S]*?)\s+on\b/i.exec(text)?.[1] ?? "";
    const commands = /\ball\b/i.test(verbs) ? COMMANDS : COMMANDS.filter((c) => new RegExp(`\\b${c}\\b`, "i").test(verbs));
    const change = (access) => { for (const r of who) for (const c of commands) grant ? access[r].add(c) : access[r].delete(c); };
    const defaults = /^\s*alter\s+default\s+privileges\b/i.test(text);
    const schemas = (/\bin\s+schema\s+([\s\S]*?)\s+(?:to|from|grant|revoke)\b/i.exec(text)?.[1] ?? "").split(",").filter(Boolean).map(plain);
    if (defaults) {
      if (!/\bon\s+tables\b/i.test(text)) return;
      for (const schema of schemas.length ? schemas : ["public"]) {
        if (!this.defaults.has(schema)) this.defaults.set(schema, Object.fromEntries(ROLES.map((r) => [r, new Set()])));
        change(this.defaults.get(schema));
      }
    } else if (schemas.length) {
      if (/\ball\s+tables\b/i.test(text)) for (const t of this.tables.values()) if (schemas.includes(t.schema)) change(t.access);
    } else if (/\bon\s+schema\b/i.test(text)) {
      for (const n of (/\bon\s+schema\s+([\s\S]*?)\s+(?:to|from)\b/i.exec(text)?.[1] ?? "").split(",").map(plain)) {
        const set = this.usage.get(n) ?? new Set();
        if (/\b(?:usage|all)\b/i.test(verbs)) for (const r of who) grant ? set.add(r) : set.delete(r);
        this.usage.set(n, set);
      }
    } else if (!/\bon\s+(?:function|sequence|all|type|procedure|routine|database|foreign|language)\b/i.test(text)) {
      for (const n of (/\bon\s+(?:table\s+)?([\s\S]*?)\s+(?:to|from)\b/i.exec(text)?.[1] ?? "").split(",")) {
        const t = this.find(n);
        if (t) change(t.access);
      }
    }
  }

  can(table, role, command) { return Boolean(this.usage.get(table.schema)?.has(role) && table.access[role].has(command)); }
}

/** Which roles a policy lets make each kind of change to any row, after restrictive policies. */
export function openWrites(policies, can, opens = letsIn) {
  const covers = (p, role, command) => (p.roles.includes("public") || p.roles.includes(role)) && (p.command === "all" || p.command === command);
  const test = (p, command) => command === "insert" ? p.check ?? p.using : p.using;
  const out = [];
  for (const p of policies) {
    if (p.restrictive) continue;
    for (const role of ROLES) for (const command of ["insert", "update", "delete"]) {
      if (!covers(p, role, command) || !opens(test(p, command), role) || !can(role, command)) continue;
      if (policies.some((r) => r.restrictive && covers(r, role, command) && test(r, command) !== null && !opens(test(r, command), role))) continue;
      out.push({ policy: p, role, command });
    }
  }
  return out;
}

const lineAt = (text, index) => { let n = 1; for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const rootOf = (path) => path.replace(/(?:^|\/)(?:supabase|drizzle|migrations)\/.*$/i, "");

/** Replay the migration files in order, one database per project folder. */
function replay(files) {
  let sql = files.filter((f) => /\.sql$/i.test(f.path) && !NOT_LIVE.test(f.path));
  const migrations = sql.filter((f) => MIGRATION.test(f.path));
  sql = migrations.length ? migrations : sql.filter((f) => !ONE_OFF.test(f.path));
  // Row protection only matters when browsers can reach the database, which is what Supabase's public API does.
  const supabase = sql.some((f) => /(?:^|\/)supabase\//i.test(f.path) || /\bauth\s*\.\s*uid\s*\(|\bservice_role\b|\bto\s+(?:anon|authenticated)\b/i.test(f.content))
    || files.some((f) => /(?:^|\/)package\.json$/.test(f.path) ? f.content.includes("@supabase/") : /\.(?:[cm]?[jt]sx?|py)$/i.test(f.path) && /\.supabase\.co\b|@supabase\//.test(f.content));
  const databases = new Map();
  const isTimestampedMigration = (p) => /(?:^|\/)(?:migrations|drizzle)\//i.test(p);
  const compareSqlOrder = (a, b) => {
    const am = isTimestampedMigration(a.path) ? 1 : 0;
    const bm = isTimestampedMigration(b.path) ? 1 : 0;
    if (am !== bm) return am - bm;
    return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  };
  for (const f of supabase ? [...sql].sort(compareSqlOrder) : []) {
    const root = rootOf(f.path);
    if (!databases.has(root)) databases.set(root, new Database());
    const db = databases.get(root);
    db.path = ["public"];
    db.run(f.content, f);
  }
  const tables = [...databases.values()].flatMap((db) => [...db.tables.values()].filter((t) => !SYSTEM_SCHEMA.test(t.schema)).map((t) => ({ db, t })));
  return { tables, filesRead: supabase ? sql.length : 0 };
}

/** Where each table is made, for pointing at a file and for recognizing the right database. */
export function tablesInFiles(files) {
  return replay(files).tables.map(({ t }) => ({ schema: t.schema, name: t.name, protected: t.rls === "on", project: rootOf(t.at.file.path), path: t.at.file.path, line: lineAt(t.at.file.content, t.at.index) }));
}

/** SQL that turns on row protection. It adds a read rule only when the owner column is known. */
export function protectTableSql({ schema = "public", table, ownerColumn }) {
  const q = (name) => `"${name.replace(/"/g, '""')}"`;
  const full = `${q(schema)}.${q(table)}`, rule = q(`authenticated_owner_read_${table}`);
  return [
    `-- Buildsitter: turn on row protection for ${schema}.${table}`.replace(/[\r\n]/g, " "),
    "BEGIN;",
    `ALTER TABLE ${full} ENABLE ROW LEVEL SECURITY;`,
    ...(ownerColumn ? [
      `DROP POLICY IF EXISTS ${rule} ON ${full};`,
      `CREATE POLICY ${rule} ON ${full}`,
      "  FOR SELECT TO authenticated",
      `  USING (${q(ownerColumn)} = (SELECT auth.uid()));`,
    ] : ["-- No owner column was found, so no rule is added. Only your server can use the table until you add one."]),
    "COMMIT;",
    "",
  ].join("\n");
}

/**
 * @param {Array<{path: string, content: string}>} files
 * @returns {{ findings: Array<{ruleId: string, severity: "high"|"medium"|"low", confirmed: false, path: string, line: number, table: string, tableName: string, schema: string, policyName?: string, ownerColumn?: string, message: string}>, unsure: string[], tablesRead: number, filesRead: number }}
 */
export function checkDatabaseFiles(files) {
  const { tables, filesRead } = replay(files);
  /** @type {ReturnType<typeof checkDatabaseFiles>} */
  const result = { findings: [], unsure: [], tablesRead: tables.length, filesRead };
  for (const { db, t } of tables) {
    const table = `${t.schema}.${t.name}`;
    const reach = ROLES.filter((r) => COMMANDS.some((c) => db.can(t, r, c)));
    if (!reach.length) continue;
    if (t.rls === "unsure") { result.unsure.push(table); continue; }
    const base = { confirmed: false, table, tableName: t.name, schema: t.schema };
    if (t.rls === "off") {
      const owner = /\b(user_id|owner_id|account_id)\s+uuid\b/i.exec(t.columns)?.[1].toLowerCase();
      result.findings.push({
        ...base, ruleId: "SUPA-RLS-0013", severity: reach.includes("anon") ? "high" : "medium", path: t.at.file.path, line: lineAt(t.at.file.content, t.at.index), ownerColumn: owner,
        message: `We found no ENABLE ROW LEVEL SECURITY for table ${table} in the migration files. If the live database matches, ${reach.includes("anon") ? "anyone with your public key" : "any signed-in user"} can use every row. Check the live database to confirm.`,
      });
      continue;
    }
    for (const p of t.policies.values()) {
      if (p.restrictive || !p.roles.some((r) => r === "public" || ROLES.includes(r)) || !/\b(?:raw_)?user_meta_?data\b/.test(`${p.using} ${p.check}`)) continue;
      result.findings.push({
        ...base, ruleId: "SUPA-RLS-0015", severity: "high", policyName: p.name, path: p.at.file.path, line: lineAt(p.at.file.content, p.at.index),
        message: `The rule "${p.name}" on ${table} trusts user_metadata, which users can edit themselves. If this rule is live, someone could give themselves more access. Use app_metadata or a roles table.`,
      });
    }
    if (t.policiesUnsure) { result.unsure.push(table); continue; }
    const byPolicy = new Map();
    for (const w of openWrites([...t.policies.values()], (role, command) => db.can(t, role, command))) {
      const e = byPolicy.get(w.policy) ?? { roles: new Set(), commands: new Set() };
      e.roles.add(w.role); e.commands.add(w.command); byPolicy.set(w.policy, e);
    }
    for (const [p, { roles, commands }] of byPolicy) {
      const changes = commands.has("update") || commands.has("delete");
      const who = roles.has("anon") ? "Anyone with your public key" : "Any signed-in user";
      const missingServiceTo = p.roles.includes("public") && /service[\s_-]?role/i.test(p.name);
      const serviceNote = missingServiceTo
        ? " This policy is named for service_role but omits TO service_role, so Postgres applies it to PUBLIC (anon and authenticated)."
        : "";
      result.findings.push({
        ...base, ruleId: "SUPA-RLS-0024", policyName: p.name, path: p.at.file.path, line: lineAt(p.at.file.content, p.at.index),
        severity: !changes ? "low" : roles.has("anon") ? "high" : "medium",
        message: changes
          ? `${who} can ${[...commands].join(", ")} any row in ${table} under the rule "${p.name}", going by the migration files.${serviceNote} Check the live database to confirm.`
          : `${who} can add rows to ${table} under the rule "${p.name}".${serviceNote} That is normal for a public form. Confirm this table is meant to be one.`,
      });
    }
  }
  result.unsure.sort();
  return result;
}
