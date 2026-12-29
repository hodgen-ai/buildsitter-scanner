// One list across projects: what to fix, what to confirm, and only a count of the rest.
import { SEVERITY_RANK } from "./attention.mjs";
import { getRuleGuide } from "./rules.mjs";

const SEVERAL = {
  "SUPA-RLS-0013": "database tables have no row protection",
  "SUPA-RLS-0024": "database rules let people change any row",
  "SUPA-RLS-0015": "database rules trust details that users can edit themselves",
  "NEXT-ROUTE-NO-AUTH": "server routes change records and we found no login check",
  "NEXT-ACTION-NO-AUTH": "server actions change records and we found no login check",
  "STRIPE-RAW-BODY": "payment message routes have no signature check we could find",
};

const urgent = (f) => f.severity === "critical" || f.severity === "high";
const underAttack = (f) => f.package.isMalware || f.package.isExploited;
const distinct = (list) => [...new Set(list)];

/** The same problem several times in one project is one line. So is one attacked package, wherever it is used. */
function group(items) {
  const groups = new Map();
  for (const { project, f } of items) {
    const key = f.package ? `package|${underAttack(f) ? f.package.name : f.package.title}` : `${project}|${f.ruleId}`;
    const g = groups.get(key) ?? groups.set(key, { list: [], projects: new Map() }).get(key);
    const to = f.package?.upgrade?.version;
    g.list.push(f);
    g.projects.set(project, [...(g.projects.get(project) ?? []), f.package ? `${f.package.version}${to ? `, upgrade to ${to}` : ""} (${f.path})` : `${f.path}${f.line ? `:${f.line}` : ""}`]);
  }
  return [...groups.values()].map(({ list, projects }) => {
    const [f] = list, packages = list.map((x) => x.package).filter(Boolean), titles = distinct(packages.map((p) => p.title));
    return {
      ruleId: f.ruleId,
      severity: list.reduce((worst, x) => SEVERITY_RANK[x.severity] < SEVERITY_RANK[worst] ? x.severity : worst, f.severity),
      title: titles.length === 1 ? titles[0] : titles.length ? `${f.package.name} ${f.package.isMalware ? "contains known malware" : "has known flaws"}`
        : list.length === 1 ? f.message : `${list.length} ${SEVERAL[f.ruleId] ?? `places: ${getRuleGuide(f.ruleId)?.title ?? f.ruleId}`}`,
      ...(packages.length ? { note: attackNote(packages) } : {}),
      ...(f.package?.isMalware ? { action: f.package.action } : {}),
      projects: [...projects].map(([name, where]) => ({ name, where })),
    };
  }).sort(bySeverity((g) => g.projects.length));
}
const bySeverity = (size) => (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || size(b) - size(a);

function attackNote(packages) {
  const used = distinct(packages.flatMap((p) => p.advisories ?? []).filter((a) => a.exploited).map((a) => a.title));
  return [
    packages.some((p) => p.isExploited) ? `Attackers are already using one of these flaws, according to CISA${used.length ? ` (${used.join("; ")})` : ""}.` : "",
    packages.every((p) => p.scope === "dev") ? "It is only used for development here." : "",
  ].filter(Boolean).join(" ");
}

/** People update packages one project at a time, so each project gets one entry. */
function updatesByProject(items) {
  return distinct(items.map((i) => i.project)).map((name) => {
    const mine = items.filter((i) => i.project === name).map((i) => i.f), packages = new Map();
    for (const { package: p, severity } of mine) {
      const how = !p.upgrade?.version ? "none" : p.upgrade.kind === "major" ? "major" : p.upgrade.verified ? "update" : "unsure";
      const key = `${p.name}|${p.upgrade?.version}|${how}`, row = packages.get(key) ?? packages.set(key, { name: p.name, versions: [], to: p.upgrade?.version, how, severity }).get(key);
      if (!row.versions.includes(p.version)) row.versions.push(p.version);
      if (SEVERITY_RANK[severity] < SEVERITY_RANK[row.severity]) row.severity = severity;
    }
    const rows = [...packages.values()].sort(bySeverity(() => 0));
    return { name, severity: rows[0].severity, files: distinct(mine.map((f) => f.path)), packages: rows };
  }).sort(bySeverity((u) => u.packages.length));
}
const HOW = { update: "Update", major: "Major upgrade, plan it", unsure: "Not verified, run the check again first", none: "No safe version found yet" };

/** Several projects can share one database. List each of its problems once, for the project whose files create the table. */
function withoutSharedRepeats(checks) {
  const owner = new Map(), key = (c, f) => c.database.fingerprint && f.confirmed && f.ruleId.startsWith("SUPA-") ? `${c.database.fingerprint}|${f.message}` : null;
  for (const mine of [true, false]) for (const c of checks) for (const f of c.findings) {
    const k = key(c, f);
    if (k && !owner.has(k) && (f.path !== "live database") === mine) owner.set(k, c);
  }
  return checks.map((c) => ({ ...c, findings: c.findings.filter((f) => { const k = key(c, f); return !k || owner.get(k) === c; }) }));
}

/** @param {any[]} results results of checkLocalRepo, one per project */
export function listProjects(results) {
  const checks = withoutSharedRepeats(results);
  const all = checks.flatMap((c) => c.findings.map((f) => ({ project: c.repoName, f })));
  const needsLive = (c) => c.database.status !== "ok" && c.database.status !== "none";
  const confirmed = all.filter(({ f }) => urgent(f) && f.confirmed);
  const unfinished = checks.filter((c) => c.coverageStatus === "incomplete");
  return {
    projects: checks.length,
    fix: group(confirmed.filter(({ f }) => !f.package || underAttack(f))),
    confirm: group(all.filter(({ f }) => urgent(f) && !f.confirmed)),
    updates: updatesByProject(confirmed.filter(({ f }) => f.package && !underAttack(f))),
    liveDatabaseNeeded: checks.filter(needsLive).map((c) => c.repoName),
    smaller: checks.map((c) => ({ name: c.repoName, count: c.findings.filter((f) => !urgent(f)).length + c.access.unsure.length })).filter((c) => c.count),
    developmentOnly: checks.reduce((n, c) => n + c.developmentOnly.length, 0),
    unfinished: unfinished.map((c) => ({ name: c.repoName, reasons: c.notes })),
    behind: checks.filter((c) => c.git?.behindBy > 0).map((c) => ({ name: c.repoName, by: c.git.behindBy })),
    clear: checks.filter((c) => !c.findings.length && !c.access.unsure.length && !needsLive(c) && !unfinished.includes(c)).map((c) => c.repoName),
  };
}

export function listExitCode(list) {
  return list.fix.length || list.updates.length ? 1 : list.unfinished.length || !list.projects ? 3 : list.confirm.length || list.smaller.length || list.liveDatabaseNeeded.length ? 2 : 0;
}

export function formatList(list) {
  const out = [`Buildsitter | ${list.projects} project${list.projects === 1 ? "" : "s"} checked`];
  let n = 0;
  const section = (title, items) => {
    if (!items.length) return;
    out.push("", title);
    for (const item of items) {
      out.push(`  ${++n}. ${item.title}`);
      if (item.note) out.push(`     ${item.note}`);
      for (const p of item.projects) out.push(`     ${p.name}: ${p.where.slice(0, 3).join(", ")}${p.where.length > 3 ? ` and ${p.where.length - 3} more` : ""}`);
      if (item.action) out.push(`     ${item.action}`);
    }
  };
  section("Fix first", list.fix);
  section("Not confirmed. Check these", list.confirm);
  if (list.updates.length) out.push("", "Package updates");
  for (const u of list.updates) {
    const count = distinct(u.packages.map((p) => p.name)).length;
    out.push(`  ${++n}. ${u.name}: ${count} package${count === 1 ? " has" : "s have"} known flaws`);
    for (const [how, label] of Object.entries(HOW)) {
      const rows = u.packages.filter((p) => p.how === how).map((p) => `${p.name} ${p.versions.join(" and ")}${p.to ? ` to ${p.to}` : ""}`);
      if (rows.length) out.push(`     ${label}: ${rows.slice(0, 6).join(", ")}${rows.length > 6 ? ` and ${rows.length - 6} more` : ""}`);
    }
    out.push(`     In ${u.files.join(", ")}`);
  }
  if (!list.projects) return `${out[0]}\n\nNo projects found here. Name the project folders, or give the folder that holds them with --dir.`;
  if (!n) out.push("", list.unfinished.length ? "Nothing urgent found in what was checked." : "Nothing urgent found.");
  out.push("");
  if (list.behind.length) out.push(`Older than GitHub: ${list.behind.map((b) => `${b.name} (${b.by} change${b.by === 1 ? "" : "s"} behind)`).join(", ")}. Update them first, or these results may be out of date.`);
  if (list.liveDatabaseNeeded.length) out.push(`Live database not checked: ${list.liveDatabaseNeeded.join(", ")}. Run \`buildsitter database <project>\` for the read-only query.`);
  if (list.smaller.length) out.push(`Smaller questions: ${list.smaller.map((s) => `${s.name} ${s.count}`).join(", ")}. Run \`buildsitter check <project>\` to read them.`);
  if (list.developmentOnly) out.push(`Packages with known flaws used only for development: ${list.developmentOnly}.`);
  for (const u of list.unfinished) out.push(`Not finished: ${u.name}. ${u.reasons.join(" ")}`);
  if (list.clear.length) out.push(`Nothing found: ${list.clear.join(", ")}.`);
  return out.join("\n");
}
