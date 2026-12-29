// What an advisory says, and whether attackers are known to use it.

const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const KEV_TTL_MS = 30 * 60 * 1000;

// Used only when CISA's list cannot be reached. Both are on that list.
const KNOWN_EXPLOITED = ["CVE-2025-29927", "CVE-2025-55182"];

// This record names its CVE only in the description, which also mentions unrelated flaws.
// Source: https://github.com/advisories/GHSA-9qr9-h5gf-34mp
const EXTRA_CVES = { "GHSA-9qr9-h5gf-34mp": ["CVE-2025-55182"] };

/** Known without a network. Source: https://github.com/advisories/GHSA-f82v-jwr5-mffw */
export const BUILT_IN_RECORDS = [{
  id: "GHSA-f82v-jwr5-mffw", summary: "Authorization Bypass in Next.js Middleware", aliases: ["CVE-2025-29927"],
  database_specific: { severity: "CRITICAL" },
  affected: [["12.0.0", "12.3.5"], ["13.0.0", "13.5.9"], ["14.0.0", "14.2.25"], ["15.0.0", "15.2.3"]].map(([introduced, fixed]) => ({
    package: { ecosystem: "npm", name: "next" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }],
  })),
}];

/** @type {WeakMap<Function, {at:number, ids:Set<string>, catalogDate?:string}>} */
const cache = new WeakMap();

/** @returns {Promise<{ids:Set<string>, status:"live"|"cached"|"unavailable", catalogDate?:string}>} */
export async function fetchExploited(/** @type {typeof fetch} */ fetchImpl) {
  const known = cache.get(fetchImpl);
  if (known && Date.now() - known.at < KEV_TTL_MS) return { ids: known.ids, status: "cached", catalogDate: known.catalogDate };
  try {
    const res = await fetchImpl(KEV_URL, { signal: AbortSignal.timeout(5000), headers: { "User-Agent": "buildsitter/5" } });
    const data = res.ok ? await res.json() : null;
    if (!Array.isArray(data?.vulnerabilities)) throw new Error("Unexpected response");
    const ids = new Set([...KNOWN_EXPLOITED, ...data.vulnerabilities.map((v) => String(v.cveID ?? "").toUpperCase()).filter(Boolean)]);
    const catalogDate = typeof data.dateReleased === "string" ? data.dateReleased.slice(0, 10) : undefined;
    cache.set(fetchImpl, { at: Date.now(), ids, catalogDate });
    return { ids, status: "live", catalogDate };
  } catch {
    if (known) return { ids: known.ids, status: "cached", catalogDate: known.catalogDate };
    return { ids: new Set(KNOWN_EXPLOITED), status: "unavailable" };
  }
}

/**
 * Read each advisory once. A missing record stays null, so the match is kept and marked.
 * @param {Iterable<string>} ids
 * @param {typeof fetch} fetchImpl
 * @param {Map<string, any>} records filled in place, so later rounds reuse what was read
 */
export async function fetchRecords(ids, fetchImpl, records, timeoutMs = 10_000) {
  const waiting = [...new Set(ids)].filter((id) => !records.get(id));
  const signal = AbortSignal.timeout(timeoutMs);
  async function worker() {
    for (let id = waiting.shift(); id !== undefined; id = waiting.shift()) {
      records.set(id, null);
      if (signal.aborted) continue;
      try {
        const res = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal, headers: { "User-Agent": "buildsitter/5" } });
        const data = res.ok ? await res.json() : null;
        if (data?.id === id || Array.isArray(data?.affected)) records.set(id, data);
      } catch { /* The match stays, with its details marked unavailable. */ }
    }
  }
  await Promise.all(Array.from({ length: Math.min(8, waiting.length) }, worker));
  return records;
}

const PUBLISHED = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };
const strings = (list) => (Array.isArray(list) ? list.filter((x) => typeof x === "string") : []);

/**
 * @param {string} id
 * @param {any} record the OSV record, or null when it could not be read
 * @param {{exploited:Set<string>, hasMiddleware:boolean}} context
 * @returns {import("./attention.mjs").Advisory}
 */
export function readAdvisory(id, record, { exploited, hasMiddleware }) {
  const aliases = strings(record?.aliases);
  const cveIds = [...new Set([id, ...aliases, ...strings(record?.related), ...strings(record?.upstream), ...(EXTRA_CVES[id] ?? [])]
    .filter((x) => /^CVE-\d{4}-\d+$/i.test(x)).map((x) => x.toUpperCase()))];
  const malware = [id, ...aliases].some((x) => /^MAL-/i.test(x));
  const published = PUBLISHED[String(record?.database_specific?.severity ?? "").toUpperCase()];
  return {
    id, ids: [...new Set([id, ...aliases, ...cveIds])], cveIds,
    title: record ? String(record.summary || record.id || id).replace(/\s+/g, " ").trim().slice(0, 200) : "Details unavailable",
    severity: malware ? "critical" : published ?? "high",
    severityPublished: Boolean(published),
    exploited: cveIds.some((c) => exploited.has(c)),
    malware,
    needsCheck: cveIds.includes("CVE-2025-29927") && !hasMiddleware,
    // Only when the advisory's own title says so.
    windowsOnly: /\bon Windows\b(?!\s*(?:,|and|or|&|\/))/i.test(String(record?.summary ?? "")),
    detailsRead: Boolean(record),
  };
}
