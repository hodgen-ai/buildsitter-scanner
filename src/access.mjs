// Which routes and server actions change data without checking who is asking.
// It follows imports and helpers to a real check, and never trusts a helper because of its name.
// Code cannot prove what a live site does, so nothing here is "confirmed".

import { splitSql } from "./database.mjs";

export const NOT_LIVE = /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|mocks?|examples?|e2e|scripts?|_?archived?|docs?|reports?)\/|\.(?:test|spec|stories|d)\.[cm]?[jt]sx?$/i;
const CODE = /\.[cm]?[jt]sx?$/i;
const METHODS = ["POST", "PUT", "PATCH", "DELETE"];
const MAX_HOPS = 6;

// ---------- reading code without a parser ----------

/** Same-length copies of the text: `code` has no comments, `masked` also has no string contents. */
export function strip(text) {
  const code = text.split(""), masked = text.split("");
  const blank = (list, from, to) => { for (let k = from; k < to; k++) if (list[k] !== "\n") list[k] = " "; };
  const scan = (i, untilBrace) => {
    let depth = 0, last = "";
    while (i < text.length) {
      const c = text[i];
      if (c === "/" && text[i + 1] === "/") { let e = text.indexOf("\n", i); if (e < 0) e = text.length; blank(code, i, e); blank(masked, i, e); i = e; continue; }
      if (c === "/" && text[i + 1] === "*") { let e = text.indexOf("*/", i + 2); e = e < 0 ? text.length : e + 2; blank(code, i, e); blank(masked, i, e); i = e; continue; }
      if (c === '"' || c === "'") {
        let e = i + 1;
        while (e < text.length && text[e] !== c && text[e] !== "\n") e += text[e] === "\\" ? 2 : 1;
        blank(masked, i + 1, Math.min(e, text.length)); i = e + 1; last = c; continue;
      }
      if (c === "`") {
        let e = i + 1;
        while (e < text.length && text[e] !== "`") {
          if (text[e] === "\\") { blank(masked, e, e + 2); e += 2; }
          else if (text[e] === "$" && text[e + 1] === "{") e = scan(e + 2, true);
          else { blank(masked, e, e + 1); e++; }
        }
        i = e + 1; last = c; continue;
      }
      if (c === "/" && (last === "" || "(,=:[!&|?{;".includes(last) || /\b(?:return|typeof)\s*$/.test(text.slice(Math.max(0, i - 12), i)))) {
        let e = i + 1, set = false;
        while (e < text.length && text[e] !== "\n" && (set || text[e] !== "/")) { if (text[e] === "\\") e++; else if (text[e] === "[") set = true; else if (text[e] === "]") set = false; e++; }
        if (text[e] === "/") { blank(masked, i + 1, e); i = e + 1; last = "/"; continue; }
      }
      if (untilBrace) { if (c === "{") depth++; else if (c === "}" && depth-- === 0) return i + 1; }
      if (!/\s/.test(c)) last = c;
      i++;
    }
    return i;
  };
  scan(0, false);
  return { code: code.join(""), masked: masked.join("") };
}

const STATEMENT = /^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:async\s+function|function|const|let|var|class|abstract\s+class|import|type|interface|enum)\b|^export\s*[{*]|^export\s+default\b/;

/** Top-level names, what each one's text is, and what the file imports and re-exports. */
function readFile(path, text) {
  const { code, masked } = strip(text);
  const starts = [];
  for (let i = 0, depth = 0, line = true; i < masked.length; i++) {
    const c = masked[i];
    if (depth === 0 && /[a-z]/.test(c) && (line || /[;}]\s*$/.test(masked.slice(Math.max(0, i - 3), i))) && STATEMENT.test(masked.slice(i, i + 80))) starts.push(i);
    if ("([{".includes(c)) depth++; else if (")]}".includes(c)) depth = Math.max(0, depth - 1);
    line = c === "\n" ? true : line && /\s/.test(c);
  }
  const file = { path, text, code, masked, names: new Map(), imports: new Map(), exports: new Map(), stars: [], action: /^\s*["']use server["']/.test(code) };
  const list = (inside) => inside.split(",").map((s) => s.trim().replace(/^type\s+/, "")).filter(Boolean).map((s) => { const [from, to] = s.split(/\s+as\s+|\s*:\s*/); return [from.trim(), (to ?? from).replace(/=.*/s, "").trim()]; });
  const define = (name, start, end) => file.names.set(name, { file, name, start, end, code: code.slice(start, end), masked: masked.slice(start, end) });
  starts.forEach((start, n) => {
    const end = starts[n + 1] ?? code.length, body = code.slice(start, end), shape = masked.slice(start, end);
    let m;
    if ((m = /^import\s+(?!type\b)([\s\S]*?)\s*from\s*["']([^"']+)["']/.exec(body))) {
      const named = /\{([\s\S]*?)\}/.exec(m[1]), rest = m[1].replace(/\{[\s\S]*?\}/, "").split(",").map((s) => s.trim()).filter(Boolean);
      if (named) for (const [from, to] of list(named[1])) file.imports.set(to, { spec: m[2], name: from });
      for (const r of rest) { const all = /^\*\s+as\s+(\w+)/.exec(r); file.imports.set(all ? all[1] : r, { spec: m[2], name: all ? "*" : "default" }); }
    } else if ((m = /^export\s*\{([\s\S]*?)\}(?:\s*from\s*["']([^"']+)["'])?/.exec(body))) {
      for (const [from, to] of list(m[1])) file.exports.set(to, { spec: m[2] ?? null, name: from });
    } else if ((m = /^export\s*\*\s*(?:as\s+(\w+)\s+)?from\s*["']([^"']+)["']/.exec(body))) {
      if (m[1]) file.exports.set(m[1], { spec: m[2], name: "*" }); else file.stars.push(m[2]);
    } else if ((m = /^(export\s+)?(default\s+)?(?:async\s+)?(?:function\s*\*?|(?:abstract\s+)?class)\s*([\w$]*)/.exec(shape))) {
      const name = m[3] || "default"; define(name, start, end);
      if (m[2]) file.exports.set("default", { spec: null, name }); else if (m[1]) file.exports.set(name, { spec: null, name });
    } else if ((m = /^(export\s+)?(?:const|let|var)\s+(\{[\s\S]*?\}|\[[\s\S]*?\]|[\w$]+)/.exec(shape))) {
      const names = /^[\w$]/.test(m[2]) ? [m[2]] : m[2].startsWith("{") ? list(m[2].slice(1, -1)).map((x) => x[1]) : m[2].match(/[\w$]+/g) ?? [];
      for (const name of names) { define(name, start, end); if (m[1]) file.exports.set(name, { spec: null, name }); }
    } else if (/^export\s+default\b/.test(shape)) { define("default", start, end); file.exports.set("default", { spec: null, name: "default" }); }
  });
  for (const m of code.matchAll(/(?:const|let)\s*\{([^}]*)\}\s*=\s*await\s+import\(\s*["']([^"']+)["']\s*\)/g)) for (const [from, to] of list(m[1])) if (!file.imports.has(to)) file.imports.set(to, { spec: m[2], name: from });
  return file;
}

const dirOf = (path) => path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
function join(base, rel) {
  const out = base ? base.split("/") : [];
  for (const p of rel.split("/")) { if (p === "..") out.pop(); else if (p && p !== ".") out.push(p); }
  return out.join("/");
}

class Project {
  constructor(files) {
    this.texts = new Map(files.map((f) => [f.path, f.content]));
    this.read = new Map(); this.guards = new Map(); this.members = new Map(); this.aliases = []; this.packages = new Map();
    for (const { path, content } of files) {
      if (/(?:^|\/)[tj]sconfig(?:\.\w+)?\.json$/.test(path)) {
        const base = join(dirOf(path), /"baseUrl"\s*:\s*"([^"]+)"/.exec(content)?.[1] ?? ".");
        const paths = /"paths"\s*:\s*\{([\s\S]*?)\}/.exec(content)?.[1] ?? "";
        for (const m of paths.matchAll(/"([^"]+)"\s*:\s*\[([^\]]*)\]/g)) this.aliases.push({ root: dirOf(path), base, from: m[1], to: [...m[2].matchAll(/"([^"]+)"/g)].map((x) => x[1]) });
      } else if (/(?:^|\/)package\.json$/.test(path)) {
        try { const p = JSON.parse(content); if (p.name) this.packages.set(p.name, { dir: dirOf(path), json: p }); } catch { /* not readable */ }
      }
    }
    this.aliases.sort((a, b) => b.root.length - a.root.length);
  }
  /** What each database function in the project's SQL files changes. */
  databaseFunctions() {
    if (this.functions) return this.functions;
    this.functions = new Map();
    for (const [path, text] of [...this.texts].sort((a, b) => a[0] < b[0] ? -1 : 1)) if (/\.sql$/i.test(path)) for (const s of splitSql(text)) {
      const name = /^\s*create\s+(?:or\s+replace\s+)?(?:function|procedure)\s+(?:"?\w+"?\s*\.\s*)?"?(\w+)/i.exec(s.code)?.[1];
      if (!name) continue;
      // A function that reads the signed-in user, or tests a token it was given, does its own check.
      const [head, body = ""] = s.code.split(/\bas\s+(?=\$|')/i), credential = /\b(\w*(?:token|secret|proof|password|key|code|hash)\w*)\s+(?:text|varchar|bytea|jsonb?|uuid)\b/i.exec(head)?.[1];
      if (/\bauth\s*\.\s*(?:uid|jwt|role)\s*\(/i.test(body) || (credential && new RegExp(`\\b${credential}\\b`, "i").test(body) && /\braise\b|\breturn\b/i.test(body))) { this.functions.set(name, null); continue; }
      this.functions.set(name, [...s.code.matchAll(/\b(insert\s+into|update|delete\s+from)\s+(?:only\s+)?(?:"?\w+"?\s*\.\s*)?"?(\w+)"?(?=\s+(?:\w+\s+)?(?:set|where|values|select|as|using)\b|\s*[(;])/gi)].filter((m) => !/^(?:set|of|on|skip|nowait)$/i.test(m[2])).map((m) => ({ verb: /^insert/i.test(m[1]) ? "add" : /^delete/i.test(m[1]) ? "delete" : "change", table: m[2] })));
    }
    return this.functions;
  }
  file(path) {
    if (!this.read.has(path)) this.read.set(path, readFile(path, this.texts.get(path)));
    return this.read.get(path);
  }
  onDisk(path) {
    const bare = path.replace(/\.[cm]?jsx?$/, "");
    for (const p of [path, ...[bare, path].flatMap((b) => [".ts", ".tsx", ".mts", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js", "/index.mjs"].map((e) => b + e))]) if (CODE.test(p) && this.texts.has(p)) return p;
    return null;
  }
  /** The file an import means, "outside" for an installed package, or null when it should be here and is not. */
  locate(from, spec) {
    if (spec.startsWith(".")) return this.onDisk(join(dirOf(from), spec));
    for (const a of this.aliases) {
      if (a.root && !from.startsWith(`${a.root}/`)) continue;
      const [head, tail] = a.from.split("*");
      if (tail === undefined ? spec !== a.from : !(spec.startsWith(head) && spec.endsWith(tail))) continue;
      for (const to of a.to) { const found = this.onDisk(join(a.base, to.replace("*", spec.slice(head.length)))); if (found) return found; }
      if (/^[@~#]?\//.test(a.from)) return null;
    }
    if (/^[@~]\//.test(spec)) {
      // No tsconfig says where this points, so look where new projects put it.
      for (let dir = dirOf(from); ; dir = dirOf(dir)) {
        for (const root of [join(dir, "src"), dir]) { const found = this.onDisk(join(root, spec.slice(2))); if (found) return found; }
        if (!dir) return null;
      }
    }
    const name = spec.split("/").slice(0, spec.startsWith("@") ? 2 : 1).join("/"), pkg = this.packages.get(name);
    if (!pkg) return "outside";
    const sub = spec.slice(name.length + 1), entry = pkg.json.exports?.[sub ? `./${sub}` : "."] ?? (sub ? null : pkg.json.exports);
    const target = typeof entry === "string" ? entry : entry && typeof entry === "object" ? Object.values(entry).find((v) => typeof v === "string") : null;
    for (const t of [target, sub, sub && `src/${sub}`, !sub && pkg.json.main, !sub && "src/index", !sub && "index"]) { const found = t && this.onDisk(join(pkg.dir, t)); if (found) return found; }
    return null;
  }
  /** Follow a name to where it is written. */
  find(file, name, hops = 0) {
    if (hops > 8) return null;
    const own = file.names.get(name);
    if (own) return own;
    const from = file.imports.get(name);
    return from ? this.exported(file, from.spec, from.name, hops) : null;
  }
  exported(file, spec, name, hops = 0) {
    const path = this.locate(file.path, spec);
    if (path === "outside" || path === null) return { missing: path === null, spec, name };
    const target = this.file(path);
    if (name === "*") return { all: target };
    const e = target.exports.get(name);
    if (e) return e.spec ? this.exported(target, e.spec, e.name, hops + 1) : this.find(target, e.name, hops + 1);
    for (const star of target.stars) { const found = hops < 8 && this.exported(target, star, name, hops + 1); if (found && !found.spec) return found; }
    return null;
  }
  /** Every name from elsewhere that a piece of code mentions. */
  *mentions(node) {
    const seen = new Set([node.name]);
    for (const m of node.masked.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g)) {
      const key = m[1];
      if (seen.has(key) && !m[2]) continue;
      let target = this.find(node.file, key);
      if (target?.all) { if (!m[2]) continue; target = this.find(target.all, m[2]) ?? this.exported(target.all, `./${target.all.path.split("/").pop()}`, m[2]); }
      seen.add(key);
      if (m[2] && target?.masked) target = this.member(target, m[2]);
      if (target && target !== node) yield { name: key, index: m.index, target };
    }
  }
  /** `store.list` means that one method, not everything else on the object. */
  member(object, name) {
    const from = /^(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*(?::[^={]+)?=\s*(?:Object\s*\.\s*freeze\s*\(\s*)?\{/.exec(object.masked)?.[0].length;
    if (!from) return object;
    const kept = (this.members.get(object) ?? this.members.set(object, new Map()).get(object));
    if (kept.has(name)) return kept.get(name);
    let found = object;
    const text = object.masked, key = new RegExp(`^(?:async\\s+)?${name.replace(/\$/g, "\\$")}\\s*([(:<,}])`), next = /^\s*(?:\.\.\.|(?:async|get|set)\s+[\w$]|[\w$"'[][^\s(:,}<>]*\s*[(:,}<]|\})/;
    for (let i = from, depth = 0, at = from; i < text.length && depth >= 0; i++) {
      if ("([{".includes(text[i])) depth++;
      else if (")]}".includes(text[i])) depth--;
      if (!(depth === 0 && text[i] === "," && next.test(text.slice(i + 1, i + 120))) && depth >= 0) continue;
      const lead = /^\s*/.exec(text.slice(at, i))[0].length, masked = text.slice(at + lead, i), m = key.exec(`${masked},`);
      if (m) {
        // Written `list(id) { ... }`, so give it the word that marks its inputs.
        const method = m[1] === "(" || m[1] === "<", say = (t) => method ? t.replace(/^(async\s+)?/, "$1function ") : t;
        found = m[1] === "," ? this.find(object.file, name) ?? object
          : { file: object.file, name: `${object.name}.${name}`, start: object.start + at + lead, end: object.start + i, code: say(object.code.slice(at + lead, i)), masked: say(masked) };
        break;
      }
      at = i + 1;
    }
    kept.set(name, found);
    return found;
  }
}

// ---------- what counts as a check ----------

const DIRECT = [
  /\.auth\s*(?:\(\s*\))?\s*\.\s*(?:getUser|getClaims|getSession|signInWithPassword|verifyOtp|exchangeCodeForSession)\s*\(/,
  /\b(?:getServerSession|jwtVerify|jwtDecrypt|verifyIdToken|verifySessionCookie|timingSafeEqual|constructEvent(?:Async)?|unsealData)\s*\(/,
  /\bnew\s+Webhook\s*\([\s\S]*?\.\s*verify\s*\(|\bwebhooks\s*\.\s*verify\w*\s*\(/,
  /\bjwt\s*\.\s*verify\s*\(|\bsubtle\s*\.\s*verify\s*\(|\b(?:bcrypt|argon2|bcryptjs)\s*\.\s*(?:compare|compareSync|verify)\s*\(/,
];
/** Checks that need the quoted text, such as a header name or a column name. */
const QUOTED = [
  /\.eq\(\s*["'`](?!claim|lease|lock|page|sync|next|cursor|idempotency)(?:hash|(?:\w+_)?(?:token|secret|api_key)|\w*(?:token|code|secret|key|session)_(?:hash|digest))["'`]/,
  /["'`]rpc\/\w+["'`][\s\S]{0,200}\b(?:p_)?(?:token_)?hash\s*:\s*\w*hash\w*\s*\(/i,
];
const OUTSIDE = /^(?:auth|with\w*auth\w*|get\w*(?:session|user|token|claims)\w*|current\w*user|(?:require|verify|check|ensure|validate|protect)\w*|clerk\w*|authkit\w*|updateSession)$/i;
const REFUSES = /\bthrow\b|\b(?:redirect|permanentRedirect|notFound|unauthorized|forbidden)\s*\(/;
const TESTS = /\bif\s*\(|\bcatch\b|\?\s|&&|\|\|/;

const SECRET = String.raw`(?:process\s*\.\s*env|\benv)\s*(?:\.\s*|\[\s*["'])\w*(?:SECRET|TOKEN|KEY|PASSWORD|PASSCODE|PASS|PIN)\b`;
const word = (name) => String.raw`(?<![\w$.])${name.replace(/\$/g, "\\$")}(?![\w$])`;

/**
 * Is something the visitor sent compared with a secret from the settings, or with a signature made from one?
 * Using a secret to connect, or signing something to send out, does not count.
 */
function comparesSecret(project, node) {
  const source = new RegExp(`${SECRET}|\\bcreateHmac\\s*\\(|\\bsubtle\\s*\\.\\s*sign\\s*\\(\\s*(?:["']HMAC["']|\\{[^}]*name\\s*:\\s*["']HMAC["'])`);
  const secrets = new Set(), sent = new Set();
  if (!/[!=]==?|(?:equal|compare|match|same|verify)\w*\s*\(/i.test(node.masked)) return false;
  for (const { name, target } of project.mentions(node)) {
    if (target.code?.length < 600 && source.test(target.code) && (!/=>|\bfunction\b/.test(target.masked) || /\b(?:createHmac|subtle\s*\.\s*sign)\b/.test(target.masked))) secrets.add(name);
  }
  for (const m of node.masked.matchAll(/\bfunction\s*[\w$]*\s*(?:<[^(]*>)?\(([^()]*(?:\([^()]*\)[^()]*)*)\)|\(([^()]*)\)\s*(?::[^={;]+)?=>|(?<![\w$.])([\w$]+)\s*=>/g)) {
    for (const id of (m[1] ?? m[2] ?? m[3]).replace(/[\w$]+\s*(?::[^,=]+)?=\s*process\s*\.\s*env/g, "").match(/[\w$]+/g) ?? []) sent.add(id);
  }
  const uses = (names, text) => [...names].some((n) => new RegExp(word(n)).test(text));
  const propagate = (lhs, rawRhs, maskedRhs) => {
    const kept = lhs.match(/[\w$]+/g) ?? [];
    if ((source.test(rawRhs) || uses(secrets, maskedRhs)) && !/createClient|\bnew\s+[\w$.]*[A-Z]/.test(maskedRhs)) kept.forEach((n) => secrets.add(n));
    else if (/\b(?:cookies|headers)\s*\(\s*\)/.test(maskedRhs) || uses(sent, maskedRhs)) kept.forEach((n) => sent.add(n));
  };
  for (let pass = 0; pass < 4; pass++) {
    for (const m of node.masked.matchAll(/(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[\w$]+)[^=;]*=\s*([^;\n]+)/g)) {
      const rawDecl = node.code.slice(m.index, m.index + m[0].length);
      const eqAt = rawDecl.indexOf("=");
      propagate(m[1], eqAt >= 0 ? rawDecl.slice(eqAt + 1) : m[2], m[2]);
    }
    for (const m of node.masked.matchAll(/(?:^|[;{}\n])\s*([\w$]+)\s*=(?!=)\s*([^;\n]+)/g)) {
      const rawStmt = node.code.slice(m.index, m.index + m[0].length);
      const eqAt = rawStmt.indexOf("=");
      propagate(m[1], eqAt >= 0 ? rawStmt.slice(eqAt + 1) : m[2], m[2]);
    }
  }
  for (const m of node.code.matchAll(/\[([^\]]*)\]\s*\.\s*(?:some|find)\s*\(\s*\(?\s*([\w$]+)/g)) if (source.test(m[1]) || uses(secrets, m[1])) secrets.add(m[2]);
  const maskedText = (text) => strip(text).masked;
  const secret = (text) => source.test(text) || uses(secrets, maskedText(text)), given = (text) => uses(sent, maskedText(text));
  return comparisons(node).some((sides) => {
    // A sign-in return trip compares the state it was sent with the one in the cookie.
    if (sides.operator && /\bcookie/i.test(node.masked) && sides.some((s) => /\bstate\b/i.test(s))) return true;
    return sides.some((a, i) => secret(a) && sides.some((b, j) => i !== j && given(b)));
  });
}

/**
 * `if (secret && signature) { if (!valid) return 401 }` lets anyone in who leaves the signature out.
 * Returns the handler without such checks, or null when it has none.
 */
function withoutOptionalChecks(node) {
  const { masked } = node, cut = [];
  for (const h of masked.matchAll(/(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*(?:await\s+)?(?:[\w$]+\s*\??\.\s*)*headers\s*(?:\(\s*\)\s*\)?\s*\??\.)?\s*get\s*\(/g)) {
    const w = word(h[1]), refusal = String.raw`[^{;]*\)\s*(?:\{[^}]*?)?\b(?:return|throw)\b`;
    for (const m of masked.matchAll(new RegExp(String.raw`\bif\s*\((?=(?:[^()|]*&&)?\s*(?:!!\s*)?${w}\s*(?:&&|\)))`, "g"))) {
      if (m.index < h.index || new RegExp(String.raw`\bif\s*\([^{;]*!\s*${w}${refusal}`).test(masked.slice(h.index, m.index))) continue;
      const close = (from) => { let depth = 0, i = from; do { if ("([{".includes(masked[i])) depth++; else if (")]}".includes(masked[i])) depth--; i++; } while (depth && i < masked.length); return i; };
      const test = close(m.index + m[0].length - 1), open = test + masked.slice(test).search(/\S/);
      const end = masked[open] === "{" ? close(open) : masked.indexOf(";", open) + 1, body = masked.slice(open, end);
      // Something the block works out, such as who is asking, may be tested further down.
      if (/\|\|/.test(masked.slice(m.index, test)) || !/\b(?:return|throw)\b/.test(body) || /(?:^|[;{}])\s*[\w$]+\s*=(?!=)/.test(body)) continue;
      if (/^\s*else\s*(?:if\s*\([^{;]*\)\s*)?\{?[^}]*\b(?:return|throw)\b/.test(masked.slice(end))) continue;
      cut.push([m.index, end]);
    }
  }
  if (!cut.length) return null;
  const blank = (text) => cut.reduce((t, [a, b]) => t.slice(0, a) + t.slice(a, b).replace(/[^\n]/g, " ") + t.slice(b), text);
  return { ...node, code: blank(node.code), masked: blank(masked) };
}

/** What is held against what: both sides of `a === b`, or the inputs of `safeEqual(a, b)`. */
function comparisons(node) {
  const { masked, code } = node, out = [];
  const side = (from, step, stops = ",;?&|") => {
    let depth = 0, i = from;
    const [opens, closes] = step > 0 ? ["([{", ")]}"] : [")]}", "([{"];
    for (; i >= 0 && i < masked.length && Math.abs(i - from) < 400; i += step) {
      if (opens.includes(masked[i])) depth++;
      else if (closes.includes(masked[i]) && depth-- === 0) break;
      else if (depth === 0 && (stops.includes(masked[i]) || (step < 0 && masked[i] === "=" && !/[!=<>]/.test(masked[i - 1] ?? "")))) break;
    }
    return step > 0 ? code.slice(from, i) : code.slice(i + 1, from + 1).replace(/^[\s\S]*\breturn\b/, "");
  };
  for (const m of masked.matchAll(/(?<![=!<>])[!=]==?(?![=>])/g)) out.push(Object.assign([side(m.index - 1, -1), side(m.index + m[0].length, 1)], { operator: true }));
  for (const m of masked.matchAll(/(?:equal|compare|match|same|verify)\w*\s*\(/gi)) {
    const sides = [];
    for (let i = m.index + m[0].length; i < masked.length && sides.length < 8; i++) { const s = side(i, 1, ","); sides.push(s); i += s.length; if (masked[i] !== ",") break; }
    out.push(Object.assign(sides, { operator: false }));
  }
  return out;
}

function checksDirectly(project, node) {
  return DIRECT.some((rx) => rx.test(node.masked)) || QUOTED.some((rx) => rx.test(node.code)) || comparesSecret(project, node);
}

/** Is the answer from the call at `index` used to turn someone away? */
function actedOn(node, index) {
  const before = node.masked.slice(Math.max(0, index - 200), index), after = node.masked.slice(index);
  if (/\bif\s*\((?:[^;{}()]|\([^;{}()]*\))*$/.test(before) || /\breturn\s+(?:await\s+)?[^;{}\n]*$/.test(before)) return true;
  if (/^[\w$.]+\s*\([^;]*?\)\s*(?:\)\s*)*(?:\.catch\([^;]*?\)\s*)?(?:\?|&&|\|\||\)\s*(?:\{|return|throw))/.test(after)) return true;
  const kept = /(?:const|let|var)\s+(\{(?:[^{};]|\{[^{};]*\})*\}|\[[^;[\]]*\]|[\w$]+)\s*(?::[^=;]+)?=\s*[^;=]*$/.exec(before) ?? /(?:^|[;{}\s])([\w$]+)\s*=\s*[^;=]*$/.exec(before);
  if (!kept) return false;
  const all = kept[1].match(/[\w$]+/g) ?? [], baseNames = all.length > 2 ? all.filter((n) => !/^(?:data|error|await)$/.test(n)) : all;
  const names = new Set(baseNames);
  for (const n of baseNames) {
    const w = word(n);
    // Follow one direct alias such as `const userId = user?.id;` (excludes fallbacks like `?? "guest"`).
    for (const alias of after.slice(0, 600).matchAll(new RegExp(String.raw`\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*${w}(?:\s*\??\.\s*[\w$]+)*\s*(?:;|(?=\r?\n|$))`, "g"))) {
      names.add(alias[1]);
    }
  }
  return [...names].some((n) => {
    const w = word(n);
    // `if (!user) return`, `if (denied) throw`, or `user ? work : refuse`. A fallback such as `user ?? "guest"` turns nobody away.
    return new RegExp(String.raw`\bif\s*\([^{;]*${w}[^{;]*\)\s*\{?[\s\S]{0,400}?\b(?:return|throw|redirect|notFound|continue)\b`).test(after)
      || new RegExp(String.raw`${w}(?:\s*\??\.\s*[\w$]+)*\s*\?\s`).test(after);
  });
}

/**
 * "refuses": strangers cannot get past it. "answers": it knows who is asking, and the caller must act on that.
 * @returns {"refuses"|"answers"|null}
 */
function guard(project, node, hops = 0) {
  if (project.guards.has(node)) return project.guards.get(node);
  if (hops > MAX_HOPS) return null;
  project.guards.set(node, null); // stops loops
  let result = null;
  const refuses = REFUSES.test(node.masked);
  if (checksDirectly(project, node)) result = refuses && TESTS.test(node.masked) || /constructEvent/.test(node.masked) ? "refuses" : "answers";
  // A login check comes first. One buried after other work is there for something else.
  const work = node.masked.search(/\.\s*(?:from|rpc)\s*\(|\bfetch\s*\(/);
  if (result !== "refuses") for (const { name, index, target } of project.mentions(node)) {
    if (work >= 0 && index > work) break;
    const kind = target.spec ? (!target.missing && OUTSIDE.test(target.name === "default" ? name : target.name) ? "answers" : null) : target.masked ? guard(project, target, hops + 1) : null;
    if (kind === "refuses") { result = "refuses"; break; }
    if (kind === "answers") result = refuses && actedOn(node, index) ? "refuses" : "answers";
    if (result === "refuses") break;
  }
  // Only a finished answer is kept, so where the walk started cannot change it.
  if (hops) project.guards.delete(node);
  if (result) project.guards.set(node, result); else if (!hops) project.guards.set(node, null);
  return result;
}

/** Does this handler turn strangers away before it does its work? */
function isChecked(project, node, hops = 0) {
  if (hops > 4) return false;
  const change = Math.min(...changesIn(project, node, new Set()).filter((c) => c.verb !== "add" && c.index !== undefined).map((c) => c.index), Infinity);
  const answersTo = /\bstatus\s*:\s*4\d\d|\b4(?:01|03|04|00)\b|\breturn\b/.test(node.masked);
  if (checksDirectly(project, node) && TESTS.test(node.masked) && (answersTo || REFUSES.test(node.masked)) || /constructEvent(?:Async)?\s*\(/.test(node.masked)) {
    const at = node.masked.search(DIRECT[0]);
    if (at > change) return false;
    if (at < 0 || DIRECT.slice(1).some((rx) => rx.test(node.masked)) || actedOn(node, at)) return true;
  }
  for (const { name, index, target } of project.mentions(node)) {
    if (index > change) break;
    if (target.spec) {
      if (!target.missing && OUTSIDE.test(target.name === "default" ? name : target.name) && (actedOn(node, index) || wraps(node, name) || /\.protect\s*\(/.test(node.masked) || /^(?:require|protect|ensure)/i.test(name))) return true;
      continue;
    }
    if (!target.masked) continue;
    const kind = guard(project, target, 1);
    if (kind === "refuses" || (kind && (actedOn(node, index) || wraps(node, name)))) return true;
    if (sameHandler(node, name) && isChecked(project, target, hops + 1)) return true;
  }
  return false;
}
/** Is a helper called before the change that should be in the project, but is not among the files we have? */
function usesMissing(project, node, hops = 0) {
  const change = hops ? Infinity : Math.min(...changesIn(project, node, new Set()).map((c) => c.index ?? Infinity), Infinity);
  for (const { name, index, target } of project.mentions(node)) {
    if (index >= change) break;
    // A missing database client is not a missing login check, and a type does nothing.
    if (/^(?:db|tx|prisma\w*|database)$/i.test(name) || !new RegExp(`^${name.replace(/\$/g, "\\$")}\\s*(?:<[^(]*>)?[(.]`).test(node.masked.slice(index))) continue;
    if (target.spec ? target.missing : target.masked && hops < 1 && usesMissing(project, target, hops + 1)) return true;
  }
  // Code pasted without its imports calls names that nothing in the file declares.
  if (!hops) for (const m of node.masked.slice(0, change).matchAll(/(?<![\w$.]|\bfunction\s)(?:[a-z][\w$]*)(?=\s*\()/g)) {
    const name = m[0];
    if (KEYWORD.test(name) || name in globalThis || node.file.names.has(name) || node.file.imports.has(name) || /limit|throttle|captcha|turnstile/i.test(name) || !actedOn(node, m.index)) continue;
    if (!new RegExp(`(?<![\\w$.])${name.replace(/\$/g, "\\$")}(?!\\s*\\(|[\\w$])|\\bfunction\\s+${name.replace(/\$/g, "\\$")}\\b`).test(node.file.masked)) return true;
  }
  return false;
}
const KEYWORD = /^(?:if|for|while|switch|catch|return|typeof|await|async|function|super|import|new|void|delete|in|of|do|else|throw|yield|case|with|require|instanceof)$/;
/** Stripe signs the exact text it sent. Parsing the message first and checking that instead always fails. */
function rebuildsMessage(node) {
  const given = /\bconstructEvent(?:Async)?\s*\(\s*(?:(JSON\s*\.\s*stringify\s*\()|([\w$]+)\s*,)/.exec(node.masked);
  return Boolean(given && (given[1] || new RegExp(`\\b(?:const|let|var)\\s+${given[2].replace(/\$/g, "\\$")}\\s*(?::[^=]+)?=\\s*(?:JSON\\s*\\.\\s*stringify\\s*\\(|await\\s+[\\w$]+\\s*\\.\\s*json\\s*\\()`).test(node.masked)));
}
/** `export const POST = withLogin(handler)` */
const wraps = (node, name) => new RegExp(String.raw`^(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*(?::[^=]+)?=\s*(?:await\s+)?${name.replace(/\$/g, "\\$")}\s*(?:<[^(]*>)?\(`).test(node.masked);
/** `export const POST = handler`, or a handler that only passes the request on. */
const sameHandler = (node, name) => new RegExp(String.raw`(?:=>?\s*|\breturn\s+)(?:await\s+)?${name.replace(/\$/g, "\\$")}\s*(?:;|$|\()`).test(node.masked.trim());

// ---------- what counts as changing data ----------

/** Changes a piece of code makes itself, with the table when it is written out. */
function changesIn(project, node, restNames) {
  const out = [], see = (verb, table, index) => out.push({ index, verb: /insert|create|^post$/i.test(verb) ? "add" : /delete/i.test(verb) ? "delete" : "change", table });
  for (const m of node.masked.matchAll(/\.from\s*\([^)]*\)(?:(?!\.from\b)[^;]){0,60}?\.\s*(insert|update|upsert|delete)\s*\(/g)) see(m[1], /\(\s*["'`]([^"'`]+)/.exec(node.code.slice(m.index, m.index + 120))?.[1], m.index);
  for (const m of node.masked.matchAll(/\b(?:prisma|db|tx)\s*\.\s*([\w$]+)\s*\.\s*(create|update|delete|upsert)(?:Many\w*|AndReturn)?\s*\(/g)) see(m[2], m[1], m.index);
  for (const m of node.masked.matchAll(/\b(?:db|tx|trx|database)\s*\.\s*(insert|update|delete)\s*\(\s*([\w$]+)/g)) see(m[1], m[2], m.index);
  for (const m of node.code.matchAll(/(?:\bsql\s*(?:<[^`]*>)?\s*|\.(?:query|execute|unsafe|\$executeRaw\w*)\s*(?:<[^(]*>)?\(\s*(?:sql)?\s*)[`"']\s*(?:with\b[^`]*?)?\b(insert\s+into|update|delete\s+from)\s+["\w.]*?(\w+)"?\s/gi)) see(m[1], m[2], m.index);
  const named = [...node.code.matchAll(/\.rpc\s*\(\s*["'`](\w+)/g)].map((m) => m[1]);
  if (/\/rest\/v1\b/.test(node.code) || [...restNames].some((n) => new RegExp(word(n)).test(node.masked))) {
    for (const m of node.code.matchAll(/\bmethod\s*:\s*["'](POST|PUT|PATCH|DELETE)["']/g)) {
      const near = node.code.slice(Math.max(0, m.index - 200), m.index + 200), rpc = /\brpc\/(\w+)/.exec(near)?.[1];
      if (rpc) named.push(rpc); else see(m[1], /(?:path\s*:\s*|rest\/v1\/)["'`]?(\w+)/.exec(near)?.[1]);
    }
  }
  for (const name of named.filter((n) => !/limit|throttle/i.test(n))) { const kinds = project.databaseFunctions().get(name); if (!kinds) out.push({ verb: "unknown" }); else out.push(...kinds); }
  return out;
}

/** What a request can change, following helpers. Bookkeeping inside login checks and visitor limits is left out. */
function writes(project, node) {
  const changes = [], seen = new Set([node]), queue = [[node, 0]];
  let limited = false;
  while (queue.length && seen.size < 400) {
    const [n, hops] = queue.shift(), next = [...project.mentions(n)].filter((m) => m.target.masked);
    limited ||= /honeypot|turnstile|captcha|rate_?limit|throttle|limit_?hit|\bstatus\s*(?:\(\s*429\s*\)|:\s*429\b)/i.test(n.code);
    changes.push(...changesIn(project, n, new Set(next.filter((m) => /\/rest\/v1\b/.test(m.target.code)).map((m) => m.name))));
    if (hops < 4) for (const { name, target } of next) {
      if (seen.has(target)) continue;
      seen.add(target);
      if (/limit|throttle/i.test(name)) {
        if (/(?:rate|enforce|check|apply|hit|require)\w*(?:limit|throttle)/i.test(name) || /rate[-_]?limit|throttle/i.test(target.file?.path ?? "")) {
          limited = true;
        }
        continue;
      }
      if (TESTS.test(target.masked) && guard(project, target, 1)) continue;
      queue.push([target, hops + 1]);
    }
  }
  // Finishing the record a form just added is still adding.
  const added = new Set(changes.filter((c) => c.verb === "add" && c.table).map((c) => c.table)), has = (verb) => changes.some((c) => c.verb === verb && !(verb === "change" && added.has(c.table)));
  const undoes = limited && changes.every((c) => c.verb !== "delete" || added.has(c.table));
  const kind = has("delete") && !undoes ? "delete" : has("change") ? "change" : changes.some((c) => c.verb === "add" || c.verb === "change") ? "add" : null;
  return { kind, limited, unsure: !kind && has("unknown") };
}

/** `const OFF = true; ... if (OFF) return` as the first thing a handler does. */
function switchedOff(project, node) {
  const name = /\)\s*(?::[^{;]+)?(?:=>\s*)?\{\s*if\s*\(\s*([\w$]+)\s*\)[\s\S]{0,20}/.exec(node.masked)?.[1];
  return Boolean(name && /=\s*true\s*;?\s*$/.test(project.find(node.file, name)?.code?.trim() ?? ""));
}

// ---------- a login check in front of the site ----------

const OPEN_WORDS = /public|exempt|allow|open|skip|bypass|unauth|no_?auth|anon|external|machine|webhook|ignore|passthrough|self_?auth/i;

function matcherTest(source) {
  const rx = source.replace(/\/:(\w+)\*/g, "(?:/.*)?").replace(/\/:(\w+)\+/g, "/.+").replace(/:(\w+)\(/g, "(").replace(/:(\w+)/g, "[^/]+");
  try { return new RegExp(`^${rx}/?$`); } catch { return null; }
}

/** The addresses a gate lets through, read from its own file and the files it uses. */
function openings(project, gate) {
  const files = new Set([gate.file]), queue = [[gate, 0]], seen = new Set([gate]);
  while (queue.length) {
    const [n, hops] = queue.shift();
    if (hops < 4) for (const { target } of project.mentions(n)) if (target.masked && !seen.has(target)) { seen.add(target); files.add(target.file); queue.push([target, hops + 1]); }
  }
  const out = [];
  for (const node of seen) {
    const named = OPEN_WORDS.test(node.name);
    const literals = [...node.code.matchAll(/(["'`])(\/[^"'`\n]*)\1/g)].map((m) => ({ index: m.index, text: m[2] }));
    // Regular expressions were blanked in `masked`, which is how they are told apart from division.
    for (const m of node.code.matchAll(/\/(\^?(?:\\\/|\[[^\]\n]*\]|\\.|[^/\n\\ ])+)\/[a-z]*/g)) if (node.masked[m.index] === "/" && /^\s*$/.test(node.masked.slice(m.index + 1, m.index + 1 + m[1].length)) && m[1].includes("\\/")) { try { out.push({ rx: new RegExp(m[1]), open: named || lets(node, m.index), methods: methodsAt(node, m.index, "") }); } catch { /* not a pattern */ } }
    for (const l of literals) {
      const entry = around(node.code, node.masked, l.index);
      const says = /["']?(?:guard|auth|access|visibility|protection)["']?\s*:\s*["'](\w+)["']/i.exec(entry)?.[1];
      out.push({ path: l.text.replace(/\/\*+$/, ""), open: says ? /public|none|open|anon/i.test(says) : named || lets(node, l.index), exactRoot: l.text === "/", methods: methodsAt(node, l.index + l.text.length + 2, entry) });
    }
  }
  return out;
}
/** The nearest `{ ... }` around a position on one entry of a list. */
function around(code, masked, index) {
  let from = index, to = index;
  for (let depth = 0; from > 0 && index - from < 400; from--) { if (masked[from] === "}") depth++; else if (masked[from] === "{" && depth-- === 0) break; }
  for (let depth = 0; to < masked.length && to - index < 400; to++) { if (masked[to] === "{") depth++; else if (masked[to] === "}" && depth-- === 0) break; }
  return masked[from] === "{" ? code.slice(from, to + 1) : "";
}
/** An exemption can be for some methods only: `"/api/x": ["GET"]`, `methods: ["GET"]` or `path === "/api/x" && method === "GET"`. */
function methodsAt(node, after, entry) {
  const rest = node.code.slice(after, after + 200);
  const list = /^\s*:\s*(?:new\s+Set\(\s*)?\[([^\]]*)\]/.exec(rest)?.[1] ?? /\bmethods?["']?\s*:\s*\[?([^\]}]*)/.exec(entry)?.[1];
  const found = (list ?? (/^[^|{;]*/.exec(rest)?.[0].includes("ethod") ? /^(?:[^|{;]|\|\|(?=[^&|]*ethod\s*===))*/.exec(rest)[0] : "")).match(/\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g);
  return found ? new Set(found) : null;
}
/** Does the condition holding this address let people through? */
function lets(node, index) {
  const after = node.masked.slice(index, index + 260), then = /\)\s*\{?\s*(?:return|response|const|let)?[^;]*/.exec(after)?.[0] ?? "";
  if (/\breturn\s+(?:true\b|;|undefined)|\bNextResponse\s*\.\s*(?:next|rewrite)\s*\(/.test(then) && !/\breturn\s+false/.test(then)) return true;
  const name = /(?:const|let|function)\s+([\w$]+)[^;]*$/.exec(node.masked.slice(Math.max(0, index - 300), index))?.[1];
  return Boolean(name && OPEN_WORDS.test(name));
}

function gateFor(project, root) {
  for (const name of ["proxy", "middleware"]) for (const dir of [`${root}src/`, root]) {
    const path = project.onDisk(`${dir}${name}`);
    if (!path) continue;
    const file = project.file(path);
    const node = project.find(file, file.exports.get(name)?.name ?? name) ?? project.find(file, file.exports.get("default")?.name ?? "default");
    if (!node?.masked) return null;
    const refuses = /\b40[13]\b|redirect\s*\(|\brewrite\s*\(/;
    const reach = [node, ...[...project.mentions(node)].map((m) => m.target).filter((t) => t.masked)];
    if (!guard(project, node) || !reach.some((n) => refuses.test(n.masked) && TESTS.test(n.masked))) return null;
    const config = file.names.get("config")?.code ?? "";
    const list = /matcher\s*:\s*([\s\S]*)/.exec(config)?.[1] ?? "";
    const sources = [...list.matchAll(/(["'`])(\/(?:\\.|(?!\1).)*)\1/g)].map((m) => matcherTest(m[2].replace(/\\\\/g, "\\"))).filter(Boolean);
    return { path, sources, everything: !list, openings: openings(project, node) };
  }
  return null;
}
function gateCovers(gate, url, method) {
  if (!gate) return false;
  if (!gate.everything && !gate.sources.some((rx) => rx.test(url))) return false;
  const hits = gate.openings.filter((o) => o.rx ? o.rx.test(url) : !o.exactRoot && o.path.length > 1 && (url === o.path || url.startsWith(o.path.endsWith("/") ? o.path : `${o.path}/`)));
  return !hits.some((o) => o.open && (!o.methods || o.methods.has(method)));
}

// ---------- the report ----------

const SIGN_IN = /\/(?:auth|log-?in|log-?out|sign-?in|sign-?out|sign-?up|register|forgot-?password|reset-?password|oauth|token|magic-?link|otp|verify-?email)(?:\/|$)/i;
const lineAt = (text, index) => { let n = 1; for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const urlOf = (inApp) => "/" + dirOf(inApp).split("/").filter((p) => p && !/^\(.*\)$|^@/.test(p)).map((p) => p.replace(/^\[+(?:\.\.\.)?(\w+)\]+$/, "1")).join("/");

/**
 * @param {Array<{path: string, content: string}>} files
 * @returns {{ findings: Array<{ruleId: string, severity: "high"|"medium"|"low", confirmed: false, path: string, line: number, name: string, where?: string, message: string}>, entryPoints: number, unsure: Array<{path: string, name: string}>, checkedInCode: number, behindSiteLogin: number, openRoutes: string[] }}
 * openRoutes: route files with a handler that has no login check and no visitor limit, whatever it does.
 */
export function checkAccess(files) {
  const live = files.filter((f) => !NOT_LIVE.test(f.path));
  const project = new Project(live), gates = new Map();
  /** @type {ReturnType<typeof checkAccess>} */
  const result = { findings: [], unsure: [], entryPoints: 0, checkedInCode: 0, behindSiteLogin: 0, openRoutes: [] };
  const gateOf = (root) => { if (!gates.has(root)) gates.set(root, gateFor(project, root)); return gates.get(root); };

  for (const { path, content } of live) {
    if (!CODE.test(path)) continue;
    const at = /^((?:.*\/)?)(?:src\/)?app\/(.+)$/.exec(path), root = at ? at[1].replace(/src\/$/, "") : "";
    const route = at && /(?:^|\/)route\.[cm]?[jt]sx?$/.test(path);
    if (!route && !content.includes("use server")) continue;
    const file = project.file(path);
    const add = (node, name, fields) => result.findings.push({ confirmed: false, path, line: lineAt(content, node.file === file ? node.start : 0), name, ...fields });

    if (route) {
      const url = urlOf(at[2]), stripe = /webhook/i.test(path) && /stripe/i.test(path + content);
      for (const name of ["GET", ...METHODS]) {
        const e = file.exports.get(name);
        if (!e) continue;
        const node = e.spec ? project.exported(file, e.spec, e.name) : project.find(file, e.name);
        if (!node?.masked) continue;
        if (!result.openRoutes.includes(path) && !isChecked(project, node) && !writes(project, node).limited && !usesMissing(project, node) && !gateCovers(gateOf(root), url, name)) result.openRoutes.push(path);
        if (name === "GET") continue;
        result.entryPoints++;
        const where = `${name} ${url.replace(/\/1(?=\/|$)/g, "/[id]")}`;
        if (rebuildsMessage(node)) { add(node, name, { where, ruleId: "STRIPE-RAW-BODY", severity: "high", message: "This route reads the payment message as JSON before checking Stripe's signature. Stripe signs the exact text it sent, so real payment messages will be refused. Check the text from await req.text() instead." }); continue; }
        if (isChecked(project, node)) {
          const rest = withoutOptionalChecks(node);
          if (rest && !isChecked(project, rest) && writes(project, rest).kind && !usesMissing(project, rest) && !gateCovers(gateOf(root), url, name)) {
            add(node, name, { where, ruleId: stripe ? "STRIPE-RAW-BODY" : "NEXT-ROUTE-NO-AUTH", severity: "high", message: `${where} only checks the signature when the sender includes one, so leaving it out may skip the check. Refuse the request when the signature or the secret is missing.` });
          } else result.checkedInCode++;
          continue;
        }
        if (switchedOff(project, node)) continue;
        const { kind, limited, unsure } = writes(project, node);
        if (stripe && kind && !usesMissing(project, node)) { add(node, name, { where, ruleId: "STRIPE-RAW-BODY", severity: "high", message: "We found no Stripe signature check on this payment message route. Without one, anyone can send it a fake payment message." }); continue; }
        if (!kind && !unsure) continue;
        if (gateCovers(gateOf(root), url, name)) { result.behindSiteLogin++; continue; }
        if (unsure || usesMissing(project, node)) { result.unsure.push({ path, name }); continue; }
        const rule = { where, ruleId: "NEXT-ROUTE-NO-AUTH" };
        if (SIGN_IN.test(url)) add(node, name, { ...rule, severity: "low", message: `${where} changes records for people who are not signed in yet, as sign-in pages must. Confirm it checks a password, a code or an emailed link first.` });
        else if (kind === "add" || (kind === "change" && limited)) add(node, name, { ...rule, severity: "low", message: `${where} saves records without a login. That is normal for a public form. Confirm it is meant to be one.` });
        else add(node, name, { ...rule, severity: "high", message: `${where} ${kind === "delete" ? "deletes" : "changes"} saved records and we found no check on who is asking. We followed its helpers and any site-wide login. Try it while signed out to confirm.` });
      }
      continue;
    }

    const actions = [];
    if (file.action) for (const [name, e] of file.exports) { const node = e.spec ? null : file.names.get(e.name); if (node && /\bfunction\b|=>/.test(node.masked)) actions.push(node); }
    else for (const m of file.code.matchAll(/(?:async\s+function\s+([\w$]+)|(?:const|let)\s+([\w$]+)\s*=\s*async)[^{}]*\{\s*["']use server["']/g)) {
      let end = m.index + m[0].lastIndexOf("{"), depth = 0;
      do { if (file.masked[end] === "{") depth++; else if (file.masked[end] === "}") depth--; end++; } while (depth && end < file.masked.length);
      actions.push({ file, name: m[1] ?? m[2], start: m.index, end, code: file.code.slice(m.index, end), masked: file.masked.slice(m.index, end) });
    }
    for (const node of actions) {
      result.entryPoints++;
      if (isChecked(project, node)) { result.checkedInCode++; continue; }
      const { kind, unsure } = writes(project, node);
      if (unsure || (kind && usesMissing(project, node))) { result.unsure.push({ path, name: node.name }); continue; }
      if (!kind) continue;
      const signUpAt = node.masked.search(/\.auth\s*(?:\(\s*\))?\s*\.\s*signUp\s*\(/);
      const signUpFlow = signUpAt >= 0 && actedOn(node, signUpAt);
      const gate = at && gateOf(root), behind = gate && gateCovers(gate, urlOf(at[2]), "POST"), signIn = (at && SIGN_IN.test(urlOf(at[2]))) || signUpFlow;
      add(node, node.name, {
        ruleId: "NEXT-ACTION-NO-AUTH", severity: kind === "add" || signIn ? "low" : behind || (!at && gate) ? "medium" : "high",
        message: signIn ? `The server action ${node.name} changes records for people who are not signed in yet, as sign-in pages must. Confirm it checks a password, a code or an emailed link first.`
          : kind === "add" ? `The server action ${node.name} saves records without a login check. That is normal for a public form. Confirm it is meant to be one.`
          : behind ? `The server action ${node.name} changes saved records and relies only on the site-wide login. Next.js advises checking the user inside each action too.`
          : `The server action ${node.name} changes saved records and we found no check on who is asking. We followed its helpers and any site-wide login.`,
      });
    }
  }
  return result;
}
