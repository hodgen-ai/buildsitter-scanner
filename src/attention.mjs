// How urgent a package match is, and the words for it. Both engines use this file.

/**
 * @typedef {"critical"|"high"|"medium"|"low"} Severity
 * @typedef {"act_now"|"fix_soon"|"plan"|"info"} Level
 * @typedef {{id:string, ids:string[], cveIds:string[], title:string, severity:Severity, severityPublished:boolean,
 *   exploited:boolean, malware:boolean, needsCheck:boolean, detailsRead:boolean, windowsOnly?:boolean, fixedVersion?:string}} Advisory
 */

export const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
export const LEVEL_LABEL = { act_now: "Act now", fix_soon: "Fix soon", plan: "Plan", info: "For reference" };

/** @param {{malware:boolean, exploited:boolean, severity:Severity, scope:"runtime"|"dev"|"unknown", needsCheck:boolean}} item @returns {Level} */
export function attentionLevel({ malware, exploited, severity, scope, needsCheck }) {
  const ships = scope !== "dev";
  if (malware) return "act_now";
  if (exploited) return ships && !needsCheck ? "act_now" : "fix_soon";
  if (severity === "critical" || severity === "high") return ships ? "fix_soon" : "plan";
  return severity === "medium" && ships ? "plan" : "info";
}

/** Malware, then exploited, then severity. Anything that needs a check follows what is confirmed. */
export function orderAdvisories(/** @type {Advisory[]} */ list) {
  const flags = (a) => [!a.malware, a.needsCheck, !a.exploited, SEVERITY_RANK[a.severity]].map(Number);
  return [...list].sort((a, b) => {
    const x = flags(a), y = flags(b);
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] - y[i];
    return a.id < b.id ? -1 : 1;
  });
}

const LEVELS = ["act_now", "fix_soon", "plan", "info"];

/**
 * @param {Advisory[]} advisories
 * @param {{scope:"runtime"|"dev"|"unknown", exact:boolean}} pkg
 * @returns {{severity:Severity, level:Level}}
 */
export function rateMatch(advisories, { scope, exact }) {
  let severity = /** @type {Severity} */ ("low"), level = /** @type {Level} */ ("info");
  for (const a of advisories) {
    // Most sites run on Linux. A flaw that only exists on Windows is worth planning, not an alarm.
    const elsewhere = a.windowsOnly && !a.exploited && !a.malware && SEVERITY_RANK[a.severity] < SEVERITY_RANK.medium;
    const own = attentionLevel({ ...a, ...(elsewhere ? { severity: /** @type {const} */ ("medium") } : {}), scope });
    // Critical is for something confirmed. A flaw that depends on more than the version stays below it.
    let s = own === "act_now" ? "critical" : a.exploited ? "high" : elsewhere ? "medium" : a.severity;
    if (a.needsCheck && s === "critical") s = "high";
    if (SEVERITY_RANK[s] < SEVERITY_RANK[severity]) severity = s;
    if (LEVELS.indexOf(own) < LEVELS.indexOf(level)) level = own;
  }
  // The lowest version a project allows is not the version it installs.
  if (!exact) return { severity: SEVERITY_RANK[severity] < 2 ? "medium" : severity, level: LEVELS.indexOf(level) < 2 ? "plan" : level };
  return { severity, level };
}

const plural = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;

/**
 * Plain words for one package. `online` is false when no live lookup ran.
 * @param {{name:string, version:string, scope:"runtime"|"dev"|"unknown", direct?:boolean, pulledBy?:string[], exact:boolean, advisories:Advisory[], upgrade:{kind:string, version?:string, verified?:boolean}, online:boolean}} item
 * @param {Date} [today]
 */
export function describePackage({ name, version, scope, direct = false, pulledBy = undefined, exact, advisories, upgrade, online }, today = new Date()) {
  const malware = advisories.some((a) => a.malware);
  const flaws = plural(advisories.length, "known flaw");
  const title = malware ? `${name} ${version} contains known malware`
    : exact ? `${name} ${version} has ${flaws}` : `${name} ${version} is still allowed and has ${flaws}`;
  const effect = [];
  if (advisories.some((a) => a.exploited && !a.malware)) effect.push("Attackers are already using one of these flaws, according to CISA.");
  if (exact) effect.push("We matched the version you install. We didn't check whether your app uses the affected feature.");
  else effect.push("We only know the lowest version you allow. You may already install a newer one.");
  if (!direct && Array.isArray(pulledBy) && pulledBy.length > 0) {
    effect.push(`Pulled in by ${pulledBy.slice(0, 3).join(", ")}${pulledBy.length > 3 ? " and more" : ""}.`);
  }
  if (advisories.some((a) => a.needsCheck)) effect.push("The Next.js middleware flaw only matters if your app uses middleware. We found no middleware file.");
  const windows = advisories.filter((a) => a.windowsOnly).length;
  if (windows) effect.push(`${windows === advisories.length ? windows === 1 ? "This only matters" : "These only matter" : `${windows} of these only matter${windows === 1 ? "s" : ""}`} if the code runs on Windows.`);
  if (scope === "unknown") effect.push("We couldn't tell if this package ships with your app.");

  let action;
  if (malware) action = "Remove this version now. Until you know what it did, treat the computer and any build service that installed it as exposed. From a different device, replace the keys and passwords they could reach.";
  else if (!online) action = "Run the check online to find a safe version.";
  else if (upgrade.kind === "none") {
    action = advisories.every((a) => a.detailsRead) ? "No fixed version covers all of these yet. Read the details to see if a workaround applies."
      : "We couldn't read the details of every flaw, so we can't suggest a version. Run the check again.";
  } else if (upgrade.kind === "major") action = `The fix is in version ${upgrade.version}. That is a major upgrade, so plan it and test your app.`;
  else if (upgrade.verified) action = `Upgrade to ${upgrade.version}. It stays on version ${upgrade.version.split(".")[0]} and has no known advisories as of ${today.toISOString().slice(0, 10)}.`;
  else action = `Version ${upgrade.version} fixes these, but we couldn't confirm that it has no flaws of its own. Run the check again before you upgrade.`;
  if (!malware && upgrade.version) action += " Update the lockfile, run your tests, then rescan. After you deploy, check the live site.";
  return { title, effect: effect.join(" "), action };
}
