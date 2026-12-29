// The one rule for which version to move to. A suggestion is only "verified" when a fresh
// lookup of that exact version came back clean.

/**
 * @typedef {{ecosystem:string, name:string, version:string}} Package
 * @typedef {{version:string|null, kind:"same_major"|"major"|"none", verified:boolean}} Upgrade
 */

function parts(version) {
  const m = /^[v=\s]*(\d+(?:\.\d+)*)(.*)$/.exec(String(version).trim());
  if (!m) return { release: [0], tail: "", post: 0 };
  const rest = m[2].replace(/\+.*$/, "").replace(/^[-._]/, "");
  const post = /^post\.?(\d*)$/i.exec(rest);
  return { release: m[1].split(".").map(Number), tail: post ? "" : rest, post: post ? Number(post[1] || 0) + 1 : 0 };
}

/** Works for npm and Cargo versions and for the common Python forms. */
export function compareVersions(a, b) {
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.release.length, y.release.length); i++) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d) return d;
  }
  if (x.post !== y.post) return x.post - y.post;
  if (!x.tail || !y.tail) return x.tail ? -1 : y.tail ? 1 : 0;
  // "dev" comes before "a", "b" and "rc".
  const split = (t) => t.replace(/^dev/i, "0dev").match(/\d+|[a-z-]+/gi) ?? [];
  const p = split(x.tail), q = split(y.tail);
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined) return -1;
    if (q[i] === undefined) return 1;
    const both = /^\d/.test(p[i]) && /^\d/.test(q[i]);
    const d = both ? Number(p[i]) - Number(q[i]) : /^\d/.test(p[i]) ? -1 : /^\d/.test(q[i]) ? 1 : p[i] < q[i] ? -1 : p[i] > q[i] ? 1 : 0;
    if (d) return d;
  }
  return 0;
}

const sameName = (a, b) => a.toLowerCase().replace(/[-_.]+/g, "-") === b.toLowerCase().replace(/[-_.]+/g, "-");

/**
 * Find the range that holds the installed version. The version that ends that range is the fix.
 * @param {any} record an OSV record
 * @param {Package} pkg
 * @returns {{affected:boolean, fixed:string|null}}
 */
export function fixedVersionFor(record, pkg) {
  let affected = false;
  for (const entry of record?.affected ?? []) {
    if (!entry?.package?.name || !sameName(entry.package.name, pkg.name)) continue;
    if (entry.package.ecosystem && entry.package.ecosystem !== pkg.ecosystem) continue;
    for (const range of entry.ranges ?? []) {
      if (range.type === "GIT") continue;
      let from = null;
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined) from = event.introduced;
        const end = event.fixed ?? event.last_affected;
        if (end === undefined || from === null) continue;
        const started = from === "0" || compareVersions(pkg.version, from) >= 0;
        const d = compareVersions(pkg.version, end);
        if (started && (event.fixed !== undefined ? d < 0 : d <= 0)) return { affected: true, fixed: event.fixed ?? null };
        from = null;
      }
      if (from !== null && (from === "0" || compareVersions(pkg.version, from) >= 0)) affected = true;
    }
    if (entry.versions?.includes(pkg.version)) affected = true;
  }
  return { affected, fixed: null };
}

/** Below 1.0 a new minor version may break an app, so it counts as a major change. */
function sameMajor(a, b) {
  const x = parts(a).release, y = parts(b).release;
  return x[0] === y[0] && (x[0] !== 0 || (x[1] ?? 0) === (y[1] ?? 0));
}

const NONE = /** @type {Upgrade} */ ({ version: null, kind: "none", verified: false });
const MAX_ROUNDS = 3;

/**
 * @param {Array<Package & {advisories:any[]}>} items `advisories` holds each full record, or null when it could not be read
 * @param {(items:Package[])=>Promise<Array<{complete:boolean, records:any[]}>>} lookup
 * @returns {Promise<Upgrade[]>}
 */
export async function planUpgrades(items, lookup) {
  const plans = items.map((item) => ({ item, at: item.version, records: item.advisories, result: /** @type {Upgrade|null} */ (null) }));
  for (let round = 0; round <= MAX_ROUNDS; round++) {
    const open = plans.filter((p) => !p.result);
    for (const p of open) {
      const fixes = p.records.map((r) => (r ? fixedVersionFor(r, { ...p.item, version: p.at }).fixed : null));
      if (!fixes.length || fixes.some((f) => !f)) { p.result = { ...NONE }; continue; }
      if (round === MAX_ROUNDS) { p.result = { version: p.at, kind: sameMajor(p.item.version, p.at) ? "same_major" : "major", verified: false }; continue; }
      p.at = fixes.reduce((best, f) => (compareVersions(f, best) > 0 ? f : best));
    }
    const asking = open.filter((p) => !p.result);
    if (!asking.length) break;
    const answers = await lookup(asking.map((p) => ({ ecosystem: p.item.ecosystem, name: p.item.name, version: p.at })));
    asking.forEach((p, i) => {
      const { complete, records } = answers[i];
      if (complete && records.length) { p.records = records; return; }
      p.result = { version: p.at, kind: sameMajor(p.item.version, p.at) ? "same_major" : "major", verified: complete };
    });
  }
  return plans.map((p) => p.result ?? { ...NONE });
}
