// The one place that decides which package versions a set of files installs.
// Read the lockfile when there is one. A version range alone does not say what is installed.
import path from "node:path";

/**
 * @typedef {{path:string, content:string}} RepoFile
 * @typedef {{ecosystem:"npm"|"PyPI"|"Go"|"crates.io", name:string, version:string, scope:"runtime"|"dev"|"unknown", direct:boolean, exact:boolean, file:string, pulledBy?:string[]}} Installed
 * @typedef {{path:string, status:"read"|"unreadable"|"unsupported"|"too_large", packages:number, note?:string}} Source
 * @typedef {{key:string, name:string, version:string, scope:"runtime"|"dev"|"unknown", direct:boolean, exact?:boolean, pulledBy?:string[]}} Entry
 * @typedef {{entries:Entry[], seen:Set<string>, privateCount:number, folders:string[]}} Lock
 */

const NOT_THE_APP = /(^|\/)(node_modules|bower_components|vendor|fixtures?|__fixtures__|testdata|__tests__|tests?|spec|e2e|examples?|templates?)\//i;
const JS_LOCK = /^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|bun\.lockb)$/;
const PLAIN_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PUBLIC_NPM = /^https?:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmjs\.com)\//i;

const base = (p) => p.slice(p.lastIndexOf("/") + 1);
const folder = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
const inside = (dir, name) => path.posix.normalize(dir ? `${dir}/${name}` : name).replace(/^\.$/, "").replace(/\/$/, "");
const rank = { runtime: 2, unknown: 1, dev: 0 };
const wider = (a, b) => (rank[a] >= rank[b] ? a : b);

/** `alias@npm:real@^1.0.0` and `npm:real@^1.0.0` both install `real`. */
function realName(spec) {
  const m = /^npm:(@?[^@]+)(?:@(.*))?$/.exec(spec);
  return m ? { name: m[1], range: m[2] ?? "*" } : null;
}

/** @returns {[string, string] | null} */
function splitAtVersion(text) {
  const at = text.lastIndexOf("@");
  return at > 0 ? [text.slice(0, at), text.slice(at + 1)] : null;
}

/** Bun writes JSON with comments and trailing commas. Remove them only outside strings. */
function parseLooseJson(text) {
  const out = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m) => (m[0] === '"' ? m : ""));
  return JSON.parse(out.replace(/"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])/g, (m) => (m[0] === '"' ? m : "")));
}

const record = (value) => (value && typeof value === "object" && !Array.isArray(value) ? value : {});
const runtimeOf = (pkg) => ({ ...record(pkg.dependencies), ...record(pkg.optionalDependencies) });

/**
 * Follow the packages the app asks for. Anything reached from a runtime dependency ships with the app.
 * @param {{runtime:string[], dev:string[]}} roots
 * @param {(key:string)=>string[]} next
 */
function walkScopes(roots, next) {
  const scopes = new Map();
  for (const scope of /** @type {const} */ (["runtime", "dev"])) {
    const queue = [...roots[scope]];
    while (queue.length) {
      const key = queue.pop();
      if (!key || scopes.has(key)) continue;
      scopes.set(key, scope);
      queue.push(...next(key));
    }
  }
  return scopes;
}

/** @returns {Lock} */
function readNpm(text) {
  const lock = JSON.parse(text);
  const entries = [], seen = new Set(), folders = [];
  let privateCount = 0;
  const add = (alias, meta, dev, direct) => {
    const aliased = realName(String(meta.version ?? ""));
    const name = aliased?.name ?? meta.name ?? alias;
    const version = aliased?.range ?? String(meta.version ?? "");
    seen.add(alias);
    if (!PLAIN_VERSION.test(version) || (meta.resolved && !PUBLIC_NPM.test(meta.resolved))) privateCount++;
    else entries.push({ key: alias, name, version, scope: dev ? "dev" : "runtime", direct });
  };
  if (lock.packages && typeof lock.packages === "object") {
    const wanted = new Set();
    const publicByPath = new Map();
    const parentsByPkg = new Map();
    const noteParent = (childName, parentLabel) => {
      if (!parentLabel || parentLabel.startsWith(`${childName}@`)) return;
      if (!parentsByPkg.has(childName)) parentsByPkg.set(childName, new Set());
      parentsByPkg.get(childName).add(parentLabel);
    };
    for (const [key, meta] of Object.entries(lock.packages)) {
      if (!key.includes("node_modules/")) {
        folders.push(key);
        for (const name of Object.keys({ ...runtimeOf(meta), ...record(meta.devDependencies) })) wanted.add(name);
        continue;
      }
      if (meta.link) continue;
      const at = key.lastIndexOf("node_modules/");
      const alias = key.slice(at + "node_modules/".length);
      const aliased = realName(String(meta.version ?? ""));
      const name = aliased?.name ?? meta.name ?? alias;
      const version = aliased?.range ?? String(meta.version ?? "");
      if (PLAIN_VERSION.test(version) && (!meta.resolved || PUBLIC_NPM.test(meta.resolved))) {
        const label = `${name}@${version}`;
        publicByPath.set(key, label);
        for (const depName of Object.keys(runtimeOf(meta))) noteParent(depName, label);
      }
    }
    for (const [key, meta] of Object.entries(lock.packages)) {
      const at = key.lastIndexOf("node_modules/");
      if (at < 0) continue;
      const name = key.slice(at + "node_modules/".length);
      if (meta.link) { seen.add(name); continue; }
      const isDirect = key.indexOf("node_modules/") === at && wanted.has(name);
      const beforeCount = entries.length;
      add(name, meta, Boolean(meta.dev || meta.devOptional), isDirect);
      if (entries.length > beforeCount && !isDirect) {
        const pulled = new Set();
        const nestedParentKey = at > 0 ? key.slice(0, at - 1) : "";
        if (nestedParentKey && publicByPath.has(nestedParentKey)) pulled.add(publicByPath.get(nestedParentKey));
        for (const p of parentsByPkg.get(name) ?? []) pulled.add(p);
        if (pulled.size) entries[entries.length - 1].pulledBy = [...pulled].sort().slice(0, 5);
      }
    }
  } else if (lock.dependencies && typeof lock.dependencies === "object") {
    const walk = (deps) => {
      for (const [name, meta] of Object.entries(deps)) {
        add(name, meta, Boolean(meta.dev || meta.devOptional), false);
        if (meta.dependencies) walk(meta.dependencies);
      }
    };
    walk(lock.dependencies);
  } else if (!lock.lockfileVersion) throw new Error("Not an npm lockfile");
  return { entries, seen, privateCount, folders };
}

const unquote = (s) => s.trim().replace(/^(['"])(.*)\1$/, "$2");

/** The top-level blocks of a pnpm or yarn lockfile, without a YAML dependency. */
function yamlSection(text, name) {
  const start = new RegExp(`^${name}:[ \\t]*$`, "m").exec(text);
  if (!start) return null;
  const rest = text.slice(start.index + start[0].length + 1);
  const end = /^\S/m.exec(rest);
  return end ? rest.slice(0, end.index) : rest;
}

/** Entries at one indentation, each with its own lines. */
function yamlEntries(section, indent) {
  const out = [];
  const head = new RegExp(`^ {${indent}}(?! )('[^']*'|"[^"]*"|[^'"\\s][^\\n]*?):(?:[ \\t]+(.*))?$`);
  for (const line of section.split(/\r?\n/)) {
    const m = head.exec(line);
    if (m) out.push({ key: unquote(m[1]), value: unquote(m[2] ?? ""), lines: [] });
    else if (out.length && line.trim()) out[out.length - 1].lines.push(line);
  }
  return out;
}

/** @returns {Lock} */
function readPnpm(text) {
  const section = yamlSection(text, "packages");
  if (section === null && !/^lockfileVersion:/m.test(text)) throw new Error("Not a pnpm lockfile");
  const entries = [], seen = new Set();
  let privateCount = 0;
  const packages = new Map();
  for (const item of yamlEntries(section ?? "", 2)) {
    const id = item.key.replace(/^\//, "").replace(/\(.*$/, "");
    // Versions 5 and earlier wrote /name/1.0.0.
    const parts = splitAtVersion(id) ?? (/^(.+)\/(\d[^/]*)$/.exec(id)?.slice(1) ?? null);
    const body = item.lines.join("\n");
    const own = /^\s+name:\s*(\S+)/m.exec(body);
    if (!parts || !PLAIN_VERSION.test(parts[1].replace(/_.*$/, ""))) {
      privateCount++;
      const name = parts ? /^(@?[^@]+)@/.exec(id)?.[1] ?? parts[0] : own?.[1];
      if (name) seen.add(unquote(name));
      continue;
    }
    const tarball = /tarball:\s*['"]?([^\s'",}]+)/.exec(body)?.[1];
    if (tarball && !PUBLIC_NPM.test(tarball)) { privateCount++; seen.add(parts[0]); continue; }
    const dev = /^\s+dev:\s*(true|false)/m.exec(body)?.[1];
    packages.set(`${parts[0]}@${parts[1].replace(/_.*$/, "")}`, dev === "true" ? "dev" : dev === "false" ? "runtime" : null);
  }

  const importers = yamlSection(text, "importers");
  const roots = { runtime: [], dev: [] }, direct = new Set(), folders = [];
  const readRoots = (block, indent) => {
    for (const [name, scope] of /** @type {const} */ ([["dependencies", "runtime"], ["optionalDependencies", "runtime"], ["devDependencies", "dev"]])) {
      const group = yamlEntries(block, indent).find((e) => e.key === name);
      if (!group) continue;
      for (const dep of yamlEntries(group.lines.join("\n"), indent + 2)) {
        const version = dep.value || unquote(/^\s+version:\s*(.+)$/m.exec(dep.lines.join("\n"))?.[1] ?? "");
        seen.add(dep.key);
        if (!version || /^(?:link|file|workspace):/.test(version)) continue;
        const key = snapshotKey(dep.key, version);
        roots[scope].push(key);
        direct.add(key.replace(/\(.*$/, ""));
      }
    }
  };
  if (importers !== null) for (const importer of yamlEntries(importers, 2)) {
    folders.push(importer.key === "." ? "" : importer.key);
    readRoots(importer.lines.join("\n"), 4);
  } else readRoots(text, 0);

  const snapshots = new Map();
  const parents = new Map();
  for (const item of yamlEntries(yamlSection(text, "snapshots") ?? "", 2)) {
    const block = item.lines.join("\n");
    const parentId = item.key.replace(/^\//, "").replace(/\(.*$/, "");
    const children = yamlEntries(block, 4).filter((e) => e.key === "dependencies" || e.key === "optionalDependencies")
      .flatMap((e) => yamlEntries(e.lines.join("\n"), 6)).map((e) => snapshotKey(e.key, e.value));
    snapshots.set(item.key, children);
    if (packages.has(parentId)) {
      for (const childKey of children) {
        const childId = childKey.replace(/^\//, "").replace(/\(.*$/, "");
        if (childId === parentId) continue;
        if (!parents.has(childId)) parents.set(childId, new Set());
        parents.get(childId).add(parentId);
      }
    }
  }
  const walked = new Map();
  if (snapshots.size && roots.runtime.length + roots.dev.length) {
    for (const [key, scope] of walkScopes(roots, (k) => snapshots.get(k) ?? [])) {
      const id = key.replace(/\(.*$/, "");
      walked.set(id, walked.has(id) ? wider(walked.get(id), scope) : scope);
    }
  }
  for (const [id, flag] of packages) {
    const [name, version] = /** @type {[string,string]} */ (splitAtVersion(id));
    seen.add(name);
    const isDirect = direct.has(id);
    const pulledBy = !isDirect && parents.has(id) ? [...parents.get(id)].sort().slice(0, 5) : undefined;
    entries.push({ key: name, name, version, scope: walked.get(id) ?? flag ?? "unknown", direct: isDirect, ...(pulledBy?.length ? { pulledBy } : {}) });
  }
  return { entries, seen, privateCount, folders };
}

/** A pnpm dependency value is a version, or a whole package key when the name is an alias. */
function snapshotKey(name, version) {
  const v = version.replace(/^\//, "");
  return v.replace(/\(.*$/, "").lastIndexOf("@") > 0 ? v : `${name}@${v}`;
}

/** @param {{path:string, pkg:any}[]} manifests @returns {Lock} */
function readYarn(text, manifests) {
  const berry = /^__metadata:/m.test(text);
  if (!berry && !/^# yarn lockfile v1/m.test(text)) throw new Error("Not a yarn lockfile");
  if (/^(?:<<<<<<<|>>>>>>>) /m.test(text)) throw new Error("Unfinished merge");
  const blocks = new Map(), all = [], seen = new Set();
  let privateCount = 0;
  for (const chunk of text.split(/\n(?=\S)/)) {
    const lines = chunk.split(/\r?\n/);
    if (!/^[^#\s].*:$/.test(lines[0]) || lines[0] === "__metadata:") continue;
    const keys = lines[0].slice(0, -1).split(/,\s*/).map((k) => k.replace(/^"|"$/g, ""));
    const field = (name) => new RegExp(`^  ${name}:? "?([^"\\n]+)"?$`, "m").exec(chunk)?.[1];
    const deps = [];
    let on = false;
    for (const line of lines.slice(1)) {
      if (/^ {2}\S/.test(line)) on = /^ {2}(?:optionalD|d)ependencies:$/.test(line);
      else if (on) {
        const m = /^ {4}"?(@?[^\s":]+)"?:? "?([^"]+)"?$/.exec(line);
        if (m) deps.push([m[1], m[2]]);
      }
    }
    const names = keys.map((k) => /^(@?[^@]+)@/.exec(k)?.[1] ?? k);
    for (const n of names) seen.add(n);
    let name = names[0], version = field("version") ?? "", isPrivate = false, skip = false;
    if (berry) {
      const m = /^(@?[^@]+)@npm:([^:]+)$/.exec(field("resolution") ?? "");
      if (m) [, name, version] = m;
      // A patch builds on a public package that has its own entry.
      else if (/@(?:workspace|patch|virtual|link|portal):/.test(field("resolution") ?? "")) skip = true;
      else isPrivate = true;
      if (/::__archiveUrl=/.test(field("resolution") ?? "")) { isPrivate = true; skip = false; }
    } else {
      const alias = /^@?[^@]+@(npm:.*)$/.exec(keys[0]);
      if (alias) name = realName(alias[1])?.name ?? name;
      const from = field("resolved");
      isPrivate = Boolean(from && !PUBLIC_NPM.test(from)) || !PLAIN_VERSION.test(version);
    }
    const block = { name, version, deps, skip: skip || isPrivate };
    if (isPrivate) privateCount++;
    all.push(block);
    for (const k of keys) blocks.set(k, block);
  }
  const find = (name, range) => blocks.get(`${name}@${range}`) ?? blocks.get(`${name}@npm:${range}`);
  const roots = { runtime: [], dev: [] }, direct = new Set();
  for (const { pkg } of manifests) {
    for (const [scope, deps] of /** @type {const} */ ([["runtime", runtimeOf(pkg)], ["dev", record(pkg.devDependencies)]])) {
      for (const [name, range] of Object.entries(deps)) {
        const block = find(name, range);
        if (block) { roots[scope].push(block); direct.add(block); }
      }
    }
  }
  const scopes = walkScopes(/** @type {any} */ (roots), (/** @type {any} */ b) => b.deps.map(([n, r]) => find(n, r)).filter(Boolean));
  const entries = all.filter((b) => !b.skip).map((b) => ({ key: b.name, name: b.name, version: b.version,
    scope: scopes.get(b) ?? "unknown", direct: direct.has(b) }));
  return { entries, seen, privateCount, folders: [] };
}

/** @returns {Lock} */
function readBun(text) {
  const lock = parseLooseJson(text);
  if (!lock.packages || typeof lock.packages !== "object") throw new Error("Not a Bun lockfile");
  const entries = [], seen = new Set();
  let privateCount = 0;
  const roots = { runtime: [], dev: [] };
  const workspaces = record(lock.workspaces);
  for (const ws of Object.values(workspaces)) {
    // A workspace can hold its own copy of a package, listed under the workspace name.
    const own = (name) => (ws.name && lock.packages[`${ws.name}/${name}`] ? `${ws.name}/${name}` : name);
    roots.runtime.push(...Object.keys(runtimeOf(ws)).map(own));
    roots.dev.push(...Object.keys(record(ws.devDependencies)).map(own));
  }
  const direct = new Set([...roots.runtime, ...roots.dev]);
  // Look beside the package first, then in each folder above it, as an install does.
  const resolve = (from, name) => {
    let at = from;
    while (at) {
      if (lock.packages[`${at}/${name}`]) return `${at}/${name}`;
      at = at.includes("/") ? at.slice(0, at.lastIndexOf("/")) : "";
    }
    return lock.packages[name] ? name : "";
  };
  const details = (key) => lock.packages[key]?.find?.((x, i) => i > 0 && x && typeof x === "object") ?? {};
  const scopes = walkScopes(roots, (key) => Object.keys(runtimeOf(details(key))).map((n) => resolve(key, n)));
  const known = Object.keys(workspaces).length > 0;
  for (const [key, value] of Object.entries(lock.packages)) {
    const parts = Array.isArray(value) && typeof value[0] === "string" ? /^(@?[^@]+)@(.+)$/.exec(value[0]) : null;
    if (!parts) throw new Error("Unexpected Bun entry");
    seen.add(parts[1]);
    seen.add(key);
    if (parts[2].startsWith("workspace:")) continue;
    if (!PLAIN_VERSION.test(parts[2]) || (typeof value[1] === "string" && value[1] && !PUBLIC_NPM.test(value[1]))) { privateCount++; continue; }
    entries.push({ key, name: parts[1], version: parts[2], scope: scopes.get(key) ?? (known ? "dev" : "unknown"), direct: direct.has(key) });
  }
  return { entries, seen, privateCount, folders: Object.keys(workspaces) };
}

/** Folders a package.json declares as its own workspaces. */
function workspaceMatcher(patterns) {
  const rules = patterns.filter((p) => typeof p === "string").map((p) => {
    const not = p.startsWith("!");
    const clean = p.replace(/^!/, "").replace(/^\.\//, "").replace(/\/+$/, "");
    const source = clean.split("/").map((part) => (part === "**" ? "(?:.+)" : part.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*"))).join("/");
    return { not, test: new RegExp(`^${source}$`) };
  });
  return (dir) => rules.some((r) => !r.not && r.test.test(dir)) && !rules.some((r) => r.not && r.test.test(dir));
}

const pyName = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");

function readPythonLock(text) {
  const entries = [], seen = new Set();
  let privateCount = 0;
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  if (!blocks.length && !/^(?:version|\[metadata\]|# This file is automatically @generated)/m.test(text)) throw new Error("Not a Python lockfile");
  for (const block of blocks) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1], version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (!name) continue;
    seen.add(pyName(name));
    const source = /^source\s*=\s*\{([^}]*)\}/m.exec(block)?.[1] ?? /^\[package\.source\]\s*\n([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1] ?? "";
    if (/\b(?:virtual|editable|workspace)\b/.test(source)) continue;
    if (!version || (source && !/pypi\.org/.test(source))) { privateCount++; continue; }
    entries.push({ key: name, name: name.toLowerCase(), version, scope: /** @type {const} */ ("runtime"), direct: false });
  }
  return { entries, seen, privateCount, folders: [] };
}

const PY_SPEC = /^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(===?|~=|>=)\s*([0-9][0-9A-Za-z._-]*)/;

function readPythonManifest(name, text) {
  const entries = [];
  const add = (m, scope) => entries.push({ key: m[1], name: m[1].toLowerCase(), version: m[3], scope, direct: true, exact: m[2].startsWith("==") });
  if (/\.txt$/i.test(name)) {
    for (const line of text.split(/\r?\n/)) {
      const m = PY_SPEC.exec(line.trim());
      if (m) add(m, "runtime");
    }
    return entries;
  }
  let section = "";
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const head = /^\[+([^\]]+)\]+$/.exec(trimmed);
    if (head) { section = head[1].trim().toLowerCase(); continue; }
    const scope = section === "build-system" || /dev|test|lint|docs|dependency-groups/.test(section) ? "dev" : "runtime";
    for (const q of trimmed.matchAll(/["']([^"']+)["']/g)) {
      const m = PY_SPEC.exec(q[1]);
      if (m && m[1].toLowerCase() !== "python") add(m, scope);
    }
    const poetry = /^tool\.poetry(?:\.group\.[^.]+)?\.(?:dev-)?dependencies$/.test(section)
      ? /^([A-Za-z0-9_.-]+)\s*=\s*(?:\{.*?version\s*=\s*)?["']([\^~]?)([0-9][0-9A-Za-z._-]*)["']/.exec(trimmed) : null;
    if (poetry && poetry[1].toLowerCase() !== "python") entries.push({ key: poetry[1], name: poetry[1].toLowerCase(), version: poetry[3], scope, direct: true, exact: !poetry[2] });
  }
  return entries;
}

function readGo(text) {
  const entries = [];
  for (const m of text.matchAll(/^\s*(?:require\s+)?([a-zA-Z0-9][a-zA-Z0-9._~/-]*\.[a-zA-Z0-9._~/-]+)\s+v([0-9]+\.[0-9]+\.[0-9A-Za-z.+-]*)([^\n]*)/gm)) {
    entries.push({ key: m[1], name: m[1], version: m[2], scope: /** @type {const} */ ("runtime"), direct: !/\/\/\s*indirect/.test(m[3]) });
  }
  return entries;
}

function readCargo(text) {
  const entries = [];
  let privateCount = 0;
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const field = (n) => new RegExp(`^${n}\\s*=\\s*"([^"]+)"`, "m").exec(block)?.[1];
    const name = field("name"), version = field("version"), source = field("source");
    if (!name || !version || !source) continue;
    if (!/crates\.io/.test(source)) { privateCount++; continue; }
    entries.push({ key: name, name, version, scope: /** @type {const} */ ("runtime"), direct: false });
  }
  return { entries, privateCount };
}

/**
 * @param {RepoFile[]} files
 * @param {Iterable<string>} [allPaths] every path in the project, including the ones that were not loaded
 * @returns {{packages:Installed[], sources:Source[], unresolved:string[], privateCount:number}}
 */
export function readDependencies(files, allPaths) {
  /** @type {Map<string, Installed>} */
  const packages = new Map();
  /** @type {Source[]} */
  const sources = [];
  const unresolved = new Set();
  let privateCount = 0;
  const app = files.filter((f) => !NOT_THE_APP.test(f.path));
  const loaded = new Map(app.map((f) => [f.path, f.content]));
  const paths = [...new Set([...app.map((f) => f.path), ...(allPaths ?? [])])].filter((p) => !NOT_THE_APP.test(p));

  const add = (ecosystem, e, file) => {
    const key = [ecosystem, e.name.toLowerCase(), e.version, folder(file)].join("|");
    const known = packages.get(key);
    if (known) {
      known.scope = wider(known.scope, e.scope);
      known.direct ||= e.direct;
      known.exact ||= e.exact ?? true;
      if (e.pulledBy?.length) {
        known.pulledBy = [...new Set([...(known.pulledBy ?? []), ...e.pulledBy])].sort().slice(0, 5);
      }
      if (known.direct) delete known.pulledBy;
    } else packages.set(key, { ecosystem, name: e.name, version: e.version, scope: e.scope, direct: e.direct, exact: e.exact ?? true, file, ...(!e.direct && e.pulledBy?.length ? { pulledBy: e.pulledBy } : {}) });
  };
  const source = (file, status, count = 0, note) => sources.push({ path: file, status, packages: count, ...(note ? { note } : {}) });

  // package.json files, and the folders each one declares as its own.
  const manifests = [];
  for (const [file, content] of loaded) {
    if (base(file) !== "package.json") continue;
    try {
      const pkg = JSON.parse(content);
      if (!pkg || typeof pkg !== "object") throw new Error("Not a package file");
      manifests.push({ path: file, dir: folder(file), pkg });
    } catch { source(file, "unreadable"); }
  }
  const ownNames = new Set(manifests.map((m) => m.pkg.name).filter(Boolean));
  const declared = (dir) => {
    const pkg = manifests.find((m) => m.dir === dir)?.pkg;
    const list = Array.isArray(pkg?.workspaces) ? pkg.workspaces : pkg?.workspaces?.packages ?? [];
    const yaml = yamlSection(loaded.get(inside(dir, "pnpm-workspace.yaml")) ?? "", "packages") ?? "";
    return workspaceMatcher([...(Array.isArray(list) ? list : []), ...[...yaml.matchAll(/^\s*-\s*(.+?)\s*$/gm)].map((m) => unquote(m[1]))]);
  };

  /** @type {Map<string, Lock[]>} */
  const covering = new Map();
  const lockPaths = paths.filter((p) => JS_LOCK.test(base(p)));
  for (const file of lockPaths) {
    const dir = folder(file), name = base(file);
    if (name === "bun.lockb") {
      if (!paths.includes(inside(dir, "bun.lock"))) source(file, "unsupported");
      continue;
    }
    const text = loaded.get(file);
    if (text === undefined) { source(file, "unreadable"); continue; }
    const matches = declared(dir);
    const relative = (m) => (dir ? (m.dir === dir ? "" : m.dir.startsWith(`${dir}/`) ? m.dir.slice(dir.length + 1) : null) : m.dir);
    const mine = manifests.filter((m) => { const r = relative(m); return r === "" || (r !== null && matches(r)); });
    try {
      const lock = name === "pnpm-lock.yaml" ? readPnpm(text) : name === "yarn.lock" ? readYarn(text, mine) : name === "bun.lock" ? readBun(text) : readNpm(text);
      const listed = new Set(lock.folders);
      const covered = new Set([...mine, ...manifests.filter((m) => { const r = relative(m); return r !== null && listed.has(r); })]);
      for (const m of covered) covering.set(m.path, [...(covering.get(m.path) ?? []), lock]);
      // Version 1 npm lockfiles and Berry do not say which packages the app asked for itself.
      const wanted = new Set([...covered].flatMap((m) => Object.keys({ ...runtimeOf(m.pkg), ...record(m.pkg.devDependencies) })));
      const topLevel = lock.entries.some((e) => e.direct) || name !== "package-lock.json" ? null : wanted;
      for (const e of lock.entries) add("npm", topLevel?.has(e.key) && lock.folders.length === 0 ? { ...e, direct: true } : e, file);
      privateCount += lock.privateCount;
      const others = lockPaths.filter((p) => p !== file && folder(p) === dir && base(p) !== "bun.lockb").map(base);
      const first = others.length && name < others.sort()[0];
      source(file, "read", lock.entries.length, others.length
        ? `This folder has ${(first ? [name, others[0]] : [others[0], name]).join(" and ")}. They can install different versions. Keep the one you deploy with.` : undefined);
    } catch { source(file, "unreadable"); }
  }

  // Whatever no lockfile lists: an exact version is an answer, a range is not.
  for (const m of manifests) {
    const locks = covering.get(m.path) ?? [];
    let count = 0;
    for (const [scope, deps] of /** @type {const} */ ([["runtime", runtimeOf(m.pkg)], ["dev", record(m.pkg.devDependencies)]])) {
      for (const [alias, raw] of Object.entries(deps)) {
        if (typeof raw !== "string" || ownNames.has(alias) || locks.some((l) => l.seen.has(alias))) continue;
        const spec = raw.trim(), aliased = realName(spec);
        const name = aliased?.name ?? alias, range = (aliased?.range ?? spec).replace(/^[=v]+\s*/, "");
        if (/^(?:workspace|link|file|portal):/.test(spec)) continue;
        if (/^(?:git|github|gitlab|bitbucket|https?|ssh)\b.*[:/]|^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)) { privateCount++; continue; }
        if (PLAIN_VERSION.test(range)) { add("npm", { name, version: range, scope, direct: true }, m.path); count++; }
        else unresolved.add(name);
      }
    }
    if (count && !locks.length) source(m.path, "read", count);
  }

  for (const file of paths) {
    const name = base(file), dir = folder(file);
    const python = /^(?:uv|poetry)\.lock$/i.test(name) ? "lock" : /^requirements[^/]*\.txt$/i.test(name) || name === "pyproject.toml" ? "manifest" : null;
    const ecosystem = python ? "PyPI" : name === "go.mod" ? "Go" : /^cargo\.lock$/i.test(name) ? "crates.io" : null;
    if (!ecosystem) continue;
    const text = loaded.get(file);
    if (text === undefined) { source(file, "unreadable"); continue; }
    try {
      if (python === "manifest") {
        const lock = ["uv.lock", "poetry.lock"].map((l) => loaded.get(inside(dir, l))).find((t) => t !== undefined);
        const locked = lock ? readPythonLock(lock).seen : new Set();
        const found = readPythonManifest(name, text).filter((e) => !locked.has(pyName(e.name)));
        for (const e of found) add("PyPI", e, file);
        if (found.length) source(file, "read", found.length);
      } else {
        const lock = python ? readPythonLock(text) : ecosystem === "Go" ? { entries: readGo(text), privateCount: 0 } : readCargo(text);
        for (const e of lock.entries) add(ecosystem, e, file);
        privateCount += lock.privateCount;
        source(file, "read", lock.entries.length);
      }
    } catch { source(file, "unreadable"); }
  }

  return { packages: [...packages.values()], sources, unresolved: [...unresolved].sort(), privateCount };
}
