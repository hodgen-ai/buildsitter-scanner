// The whole package check, shared by the website and the local engine: read what is installed,
// ask the public sources, group by package, and work out what to do.
import { queryAdvisories } from "./advisory-pages.mjs";
import { describePackage, orderAdvisories, rateMatch } from "./attention.mjs";
import { BUILT_IN_RECORDS, fetchExploited, fetchRecords, readAdvisory } from "./enrich.mjs";
import { matchSimpleGlob } from "./ignore.mjs";
import { readDependencies } from "./lockfiles.mjs";
import { compareVersions, fixedVersionFor, planUpgrades } from "./upgrade.mjs";

/** Change this whenever the same files can give a different result. Scans with different rules are not compared. */
export const PACKAGE_RULES_VERSION = "advisories-2";

/**
 * @typedef {import("./attention.mjs").Advisory} Advisory
 * @typedef {import("./lockfiles.mjs").Installed} Installed
 * @typedef {Installed & {severity:import("./attention.mjs").Severity, level:import("./attention.mjs").Level, confirmed:boolean,
 *   isMalware:boolean, isExploited:boolean, advisories:Advisory[], upgrade:import("./upgrade.mjs").Upgrade,
 *   title:string, effect:string, action:string}} PackageResult
 * @typedef {{kind:string, ruleId:string, target:string, reason:string}} IgnoreEntry
 */

/** @param {IgnoreEntry[]} entries @param {Advisory} advisory @param {Installed} pkg */
function ignoredReason(entries, advisory, pkg) {
  const ids = new Set(advisory.ids.map((x) => x.toUpperCase()));
  for (const entry of entries) {
    // Malware can only be dismissed one id at a time.
    const applies = ids.has(entry.ruleId) || (entry.ruleId === "*" && !advisory.malware);
    if (!applies) continue;
    if (entry.kind === "osv" && entry.target === pkg.name.toLowerCase()) return entry.reason;
    if (entry.kind === "file" && matchSimpleGlob(entry.target, pkg.file)) return entry.reason;
  }
  return null;
}

/** Two databases often describe one flaw. Keep the entry that says the most and remember both ids. */
function mergeTwins(/** @type {Advisory[]} */ list) {
  const out = /** @type {Advisory[]} */ ([]);
  const best = [...list].sort((a, b) => Number(b.malware) - Number(a.malware) || Number(b.severityPublished) - Number(a.severityPublished) || (a.id < b.id ? -1 : 1));
  for (const a of best) {
    const twin = out.find((o) => o.ids.includes(a.id) || a.ids.includes(o.id));
    if (!twin) { out.push({ ...a }); continue; }
    twin.ids = [...new Set([...twin.ids, ...a.ids])];
    twin.cveIds = [...new Set([...twin.cveIds, ...a.cveIds])];
    twin.exploited ||= a.exploited;
    twin.needsCheck &&= a.needsCheck;
    twin.detailsRead &&= a.detailsRead;
    if (a.fixedVersion && (!twin.fixedVersion || compareVersions(a.fixedVersion, twin.fixedVersion) > 0)) twin.fixedVersion = a.fixedVersion;
  }
  return out;
}

/**
 * @param {{files:{path:string, content:string}[], allPaths?:Iterable<string>, ignoreEntries?:IgnoreEntry[], liveNetwork?:boolean, fetchImpl?:typeof fetch}} options
 */
export async function checkPackages({ files, allPaths, ignoreEntries = [], liveNetwork = true, fetchImpl = fetch }) {
  const { packages, sources, unresolved, privateCount } = readDependencies(files, allPaths);
  const paths = [...files.map((f) => f.path), ...(allPaths ?? [])];
  const hasMiddleware = paths.some((p) => /(^|\/)middleware\.(?:ts|js|mjs|tsx|jsx)$/.test(p));

  // Ask about each version once, however many folders install it.
  const versionKey = (p) => `${p.ecosystem}|${p.name.toLowerCase()}|${p.version}`;
  const versions = [...new Map(packages.map((p) => [versionKey(p), { ecosystem: p.ecosystem, name: p.name, version: p.version }])).values()];
  const rows = liveNetwork ? await queryAdvisories(versions, fetchImpl) : [];
  const complete = new Set(rows.filter((r) => r.complete).map((r) => versionKey(r.dep)));
  const matches = new Map(rows.map((r) => [versionKey(r.dep), new Set(r.ids)]));

  /** @type {Map<string, any>} */
  const records = new Map();
  for (const v of versions) {
    if (complete.has(versionKey(v))) continue;
    for (const record of BUILT_IN_RECORDS) {
      if (!fixedVersionFor(record, v).affected) continue;
      records.set(record.id, record);
      matches.set(versionKey(v), new Set([...(matches.get(versionKey(v)) ?? []), record.id]));
    }
  }

  const wanted = [...matches.values()].flatMap((s) => [...s]);
  const nothingToExplain = !liveNetwork || !wanted.length;
  const [kev] = await Promise.all([
    nothingToExplain ? { ids: new Set(["CVE-2025-29927", "CVE-2025-55182"]), status: /** @type {const} */ ("not_run"), catalogDate: undefined } : fetchExploited(fetchImpl),
    nothingToExplain ? null : fetchRecords(wanted, fetchImpl, records),
  ]);

  const ignored = /** @type {{id:string, name:string, version:string, reason:string}[]} */ ([]);
  const found = [];
  for (const pkg of packages) {
    const ids = [...(matches.get(versionKey(pkg)) ?? [])].filter((id) => !records.get(id)?.withdrawn);
    const all = mergeTwins(ids.map((id) => {
      const record = records.get(id) ?? null;
      const fixed = record ? fixedVersionFor(record, pkg).fixed : null;
      return { ...readAdvisory(id, record, { exploited: kev.ids, hasMiddleware }), ...(fixed ? { fixedVersion: fixed } : {}) };
    }));
    const kept = all.filter((a) => {
      const reason = ignoredReason(ignoreEntries, a, pkg);
      if (reason !== null) ignored.push({ id: a.id, name: pkg.name, version: pkg.version, reason });
      return reason === null;
    });
    if (!kept.length) continue;
    const advisories = orderAdvisories(kept);
    found.push({ pkg, advisories, ...rateMatch(advisories, pkg), isMalware: advisories.some((a) => a.malware), isExploited: advisories.some((a) => a.exploited) });
  }

  // A flaw in a tool that never ships is worth listing, not worth stopping for.
  const quiet = (f) => f.pkg.scope === "dev" && !f.isMalware && !f.isExploited;
  const planned = found.filter((f) => !quiet(f) && !f.isMalware && liveNetwork);
  const upgrades = await planUpgrades(
    planned.map((f) => ({ ecosystem: f.pkg.ecosystem, name: f.pkg.name, version: f.pkg.version,
      advisories: f.advisories.map((a) => records.get(a.id) ?? null) })),
    async (items) => {
      const answers = await queryAdvisories(items, fetchImpl, { timeoutMs: 6000 });
      await fetchRecords(answers.flatMap((a) => [...a.ids]), fetchImpl, records, 6000);
      return answers.map((a) => ({ complete: a.complete, records: [...a.ids].map((id) => records.get(id) ?? null).filter((r) => !r?.withdrawn) }));
    },
  );
  const upgradeFor = new Map(planned.map((f, i) => [f, upgrades[i]]));

  /** @returns {PackageResult} */
  const finish = (f) => {
    const upgrade = upgradeFor.get(f) ?? { version: null, kind: /** @type {const} */ ("none"), verified: false };
    const { pkg, ...rest } = f;
    return { ...pkg, ...rest, confirmed: pkg.exact && !f.advisories[0].needsCheck, upgrade,
      ...describePackage({ ...pkg, advisories: f.advisories, upgrade, online: liveNetwork }) };
  };
  return {
    results: found.filter((f) => !quiet(f)).map(finish),
    developmentOnly: found.filter(quiet).map(finish),
    ignored, sources, unresolved, privateCount,
    kev: { status: kev.status, ...(kev.catalogDate ? { catalogDate: kev.catalogDate } : {}) },
    checkedCount: complete.size,
    listedCount: versions.length,
  };
}

/** What the check could not cover, in plain words. Empty means every version was read and compared. */
export function packageGaps({ sources, unresolved, checkedCount, listedCount }) {
  const gaps = [];
  for (const s of sources) {
    if (s.status === "unsupported") gaps.push(`We can't read ${s.path}. Run \`bun install --save-text-lockfile --frozen-lockfile --lockfile-only\`, commit bun.lock and scan again.`);
    else if (s.status !== "read") gaps.push(`We couldn't read ${s.path}, so its packages weren't checked.`);
  }
  if (unresolved.length) {
    const some = unresolved.slice(0, 3).join(", ") + (unresolved.length > 3 ? ` and ${unresolved.length - 3} more` : "");
    gaps.push(sources.some((s) => s.status === "read" && /lock|shrinkwrap/.test(s.path))
      ? `The lockfile doesn't list ${some}. Update it, commit it and scan again.`
      : `No lockfile found, so we can't tell which versions you install. Commit your lockfile and scan again.`);
  }
  if (checkedCount < listedCount) gaps.push(`We compared ${checkedCount} of ${listedCount} package versions with public advisories. Run the check online again.`);
  return gaps;
}
