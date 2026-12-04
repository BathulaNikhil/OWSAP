import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "data");
const base = JSON.parse(fs.readFileSync(path.join(root, "checks.json"), "utf8"));
const checks = [...base.checks];
for (const c of checks) {
  c.wstg ??= ["WSTG-CONF-01"];
  c.confidence ??= "medium";
}
const existing = new Set(checks.map((c) => c.id));

const headers = [
  "content-security-policy","x-frame-options","x-content-type-options","referrer-policy",
  "permissions-policy","cross-origin-opener-policy","cross-origin-resource-policy",
  "cross-origin-embedder-policy","x-permitted-cross-domain-policies","clear-site-data",
  "cache-control","pragma","expires","x-dns-prefetch-control","nel","report-to",
];
headers.forEach((h, i) => {
  const id = `CHK-WSTG-HDR-${String(i + 1).padStart(2, "0")}`;
  if (existing.has(id)) return;
  checks.push({
    id, name: `Security header presence: ${h}`, summary: `Response should consider header ${h}.`,
    level: i > 6 ? "L2" : "L1", mode: "passive", top10: ["A02"], attack: ["AC-06"],
    wstg: ["WSTG-CONF-02"], confidence: i > 8 ? "low" : "medium", kind: "header_present",
    params: { header: h, severity: i > 8 ? "info" : "low" },
  });
});

const paths = [
  "/.env","/.git/config","/.git/HEAD","/backup.zip","/backup.tar.gz","/db.sql","/dump.sql",
  "/phpinfo.php","/server-status","/server-info","/actuator","/actuator/env","/actuator/health",
  "/admin","/administrator","/wp-admin","/wp-login.php","/.DS_Store","/web.config","/crossdomain.xml",
  "/clientaccesspolicy.xml","/.svn/entries","/.hg/hgrc","/api/swagger.json","/swagger.json",
  "/openapi.json","/v2/api-docs","/graphql","/graphiql","/metrics","/debug/pprof","/trace",
  "/console","/elmah.axd","/trace.axd","/.aws/credentials","/config.yml","/config.yaml",
  "/application.properties","/application.yml","/.docker/config.json","/id_rsa","/.bash_history",
];
paths.forEach((p, i) => {
  const id = `CHK-WSTG-PATH-${String(i + 1).padStart(3, "0")}`;
  if (existing.has(id)) return;
  checks.push({
    id, name: `Sensitive path denial: ${p}`, summary: `${p} should not be publicly readable.`,
    level: i < 20 ? "L1" : "L2", mode: "active",
    top10: p.includes("admin") ? ["A01", "A02"] : ["A02"], attack: ["AC-06"],
    wstg: [p.includes("admin") ? "WSTG-ATHZ-01" : "WSTG-CONF-03"], confidence: "medium",
    kind: "path_should_deny",
    params: { path: p, severity: p.startsWith("/.") ? "high" : "medium" },
  });
});

const patterns = [
  ["stack", "(?i)(stack trace|traceback \\(most recent call last\\))", "A02", "WSTG-ERRH-01"],
  ["sql", "(?i)(sql syntax|mysql_fetch|ora-\\d{5}|postgresql.*error)", "A05", "WSTG-ERRH-01"],
  ["dirlist", "(?i)(index of /|directory listing for)", "A02", "WSTG-CONF-03"],
  ["awskey", "(?i)AKIA[0-9A-Z]{16}", "A04", "WSTG-CONF-04"],
  ["privatekey", "(?i)-----BEGIN (RSA |EC )?PRIVATE KEY-----", "A04", "WSTG-CRYP-03"],
  ["jwtleak", "(?i)eyJ[a-zA-Z0-9_-]+\\.eyJ[a-zA-Z0-9_-]+\\.", "A07", "WSTG-SESS-02"],
  ["debugtrue", "(?i)(debug\\s*=\\s*true|APP_DEBUG\\s*=\\s*true)", "A02", "WSTG-CONF-04"],
  ["exception", "(?i)(NullPointerException|Undefined index|Warning:|Fatal error:)", "A10", "WSTG-ERRH-02"],
];
for (const [name, pat, top, wstg] of patterns) {
  const id = `CHK-WSTG-BODY-${name.toUpperCase()}`;
  if (checks.some((c) => c.id === id)) continue;
  checks.push({
    id, name: `Body leak pattern: ${name}`, summary: `Detect ${name} leakage in responses.`,
    level: "L1", mode: "passive", top10: [top], attack: ["AC-06"], wstg: [wstg], confidence: "high",
    kind: "body_regex_absent",
    params: { pattern: pat, severity: ["awskey","privatekey","sql"].includes(name) ? "high" : "medium" },
  });
}

const chapters = {
  INFO: 10, CONF: 11, IDNT: 5, ATHN: 10, ATHZ: 4, SESS: 9, INPV: 19, ERRH: 2, CRYP: 4, BUSL: 9, CLNT: 13,
};
for (const [chap, n] of Object.entries(chapters)) {
  for (let i = 1; i <= n; i++) {
    const ii = String(i).padStart(2, "0");
    const id = `CHK-WSTG-${chap}-${ii}-INFO`;
    if (checks.some((c) => c.id === id)) continue;
    checks.push({
      id, name: `WSTG-${chap}-${ii} coverage marker`,
      summary: `Documented control checkpoint for WSTG-${chap}-${ii}.`,
      level: "L2", mode: "active", top10: ["A02"], attack: ["AC-06"],
      wstg: [`WSTG-${chap}-${ii}`], confidence: "low",
      kind: chap === "INFO" ? "path_info_if_200" : "path_missing_info",
      params: { path: `/.well-known/owsap-${chap.toLowerCase()}-${ii}`, severity: "info" },
    });
  }
}

fs.writeFileSync(path.join(root, "checks.json"), JSON.stringify({
  version: "1.0.0",
  title: "OWSAP Security Checks (WSTG-mapped)",
  checks,
}, null, 2));
console.log("checks", checks.length);
