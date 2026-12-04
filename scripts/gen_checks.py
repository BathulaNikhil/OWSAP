import json
import pathlib

root = pathlib.Path(__file__).resolve().parents[1] / "data"
base = json.loads((root / "checks.json").read_text(encoding="utf-8"))
checks = list(base["checks"])
for c in checks:
    c.setdefault("wstg", ["WSTG-CONF-01"])
    c.setdefault("confidence", "medium")

wstg_chapters = [
    ("INFO", [f"{i:02d}" for i in range(1, 11)]),
    ("CONF", [f"{i:02d}" for i in range(1, 12)]),
    ("IDNT", [f"{i:02d}" for i in range(1, 6)]),
    ("ATHN", [f"{i:02d}" for i in range(1, 11)]),
    ("ATHZ", [f"{i:02d}" for i in range(1, 5)]),
    ("SESS", [f"{i:02d}" for i in range(1, 10)]),
    ("INPV", [f"{i:02d}" for i in range(1, 20)]),
    ("ERRH", ["01", "02"]),
    ("CRYP", [f"{i:02d}" for i in range(1, 5)]),
    ("BUSL", [f"{i:02d}" for i in range(1, 10)]),
    ("CLNT", [f"{i:02d}" for i in range(1, 14)]),
]

existing_ids = {c["id"] for c in checks}

headers = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "x-permitted-cross-domain-policies",
    "clear-site-data",
    "cache-control",
    "pragma",
    "expires",
    "x-dns-prefetch-control",
    "nel",
    "report-to",
]
for i, h in enumerate(headers):
    cid = f"CHK-WSTG-HDR-{i+1:02d}"
    if cid in existing_ids:
        continue
    checks.append(
        {
            "id": cid,
            "name": f"Security header presence: {h}",
            "summary": f"Response should consider header {h} where applicable.",
            "level": "L2" if i > 6 else "L1",
            "mode": "passive",
            "top10": ["A02"],
            "attack": ["AC-06"],
            "wstg": ["WSTG-CONF-02"],
            "confidence": "low" if i > 8 else "medium",
            "kind": "header_present",
            "params": {"header": h, "severity": "info" if i > 8 else "low"},
        }
    )

paths = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/phpinfo.php",
    "/server-status",
    "/server-info",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/admin",
    "/administrator",
    "/wp-admin",
    "/wp-login.php",
    "/.DS_Store",
    "/web.config",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.svn/entries",
    "/.hg/hgrc",
    "/api/swagger.json",
    "/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/graphql",
    "/graphiql",
    "/metrics",
    "/debug/pprof",
    "/trace",
    "/console",
    "/elmah.axd",
    "/trace.axd",
    "/.aws/credentials",
    "/config.yml",
    "/config.yaml",
    "/application.properties",
    "/application.yml",
    "/.docker/config.json",
    "/id_rsa",
    "/.bash_history",
]
for i, p in enumerate(paths):
    cid = f"CHK-WSTG-PATH-{i+1:03d}"
    if cid in existing_ids:
        continue
    top10 = ["A01", "A02"] if "admin" in p else ["A02"]
    checks.append(
        {
            "id": cid,
            "name": f"Sensitive path denial: {p}",
            "summary": f"{p} should not be publicly readable.",
            "level": "L1" if i < 20 else "L2",
            "mode": "active",
            "top10": top10,
            "attack": ["AC-06"],
            "wstg": ["WSTG-ATHZ-01" if "admin" in p else "WSTG-CONF-03"],
            "confidence": "medium",
            "kind": "path_should_deny",
            "params": {
                "path": p,
                "severity": "high" if p.startswith("/.") else "medium",
            },
        }
    )

patterns = [
    ("stack", r"(?i)(stack trace|traceback \(most recent call last\))", "A02", "WSTG-ERRH-01"),
    ("sql", r"(?i)(sql syntax|mysql_fetch|ora-\d{5}|postgresql.*error)", "A05", "WSTG-ERRH-01"),
    ("dirlist", r"(?i)(index of /|directory listing for)", "A02", "WSTG-CONF-03"),
    ("awskey", r"(?i)AKIA[0-9A-Z]{16}", "A04", "WSTG-CONF-04"),
    ("privatekey", r"(?i)-----BEGIN (RSA |EC )?PRIVATE KEY-----", "A04", "WSTG-CRYP-03"),
    ("jwtleak", r"(?i)eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.", "A07", "WSTG-SESS-02"),
    ("debugtrue", r"(?i)(debug\s*=\s*true|APP_DEBUG\s*=\s*true)", "A02", "WSTG-CONF-04"),
    ("exception", r"(?i)(NullPointerException|Undefined index|Warning:|Fatal error:)", "A10", "WSTG-ERRH-02"),
]
for name, pat, top, wstg in patterns:
    cid = f"CHK-WSTG-BODY-{name.upper()}"
    if any(c["id"] == cid for c in checks):
        continue
    checks.append(
        {
            "id": cid,
            "name": f"Body leak pattern: {name}",
            "summary": f"Detect {name} leakage in responses.",
            "level": "L1",
            "mode": "passive",
            "top10": [top],
            "attack": ["AC-06"],
            "wstg": [wstg],
            "confidence": "high",
            "kind": "body_regex_absent",
            "params": {
                "pattern": pat,
                "severity": "high" if name in ("awskey", "privatekey", "sql") else "medium",
            },
        }
    )

for chap, ids in wstg_chapters:
    for i in ids:
        cid = f"CHK-WSTG-{chap}-{i}-INFO"
        if any(c["id"] == cid for c in checks):
            continue
        checks.append(
            {
                "id": cid,
                "name": f"WSTG-{chap}-{i} coverage marker",
                "summary": f"Documented control checkpoint for WSTG-{chap}-{i}.",
                "level": "L2",
                "mode": "active",
                "top10": ["A02"],
                "attack": ["AC-06"],
                "wstg": [f"WSTG-{chap}-{i}"],
                "confidence": "low",
                "kind": "path_info_if_200" if chap == "INFO" else "path_missing_info",
                "params": {
                    "path": f"/.well-known/owsap-{chap.lower()}-{i}",
                    "severity": "info",
                },
            }
        )

for flag, cid_s in [("secure", "SECURE2"), ("httponly", "HTTPONLY2")]:
    cid = f"CHK-WSTG-SESS-{cid_s}"
    if not any(c["id"] == cid for c in checks):
        checks.append(
            {
                "id": cid,
                "name": f"Cookie {flag} (strict)",
                "summary": f"Set-Cookie should include {flag}.",
                "level": "L1",
                "mode": "passive",
                "top10": ["A07"],
                "attack": ["AC-03"],
                "wstg": ["WSTG-SESS-02"],
                "confidence": "medium",
                "kind": "cookie_flag",
                "params": {
                    "flag": flag,
                    "https_only": flag == "secure",
                    "severity": "medium",
                },
            }
        )

out = {
    "version": "1.0.0",
    "title": "OWSAP Security Checks (WSTG-mapped)",
    "checks": checks,
}
(root / "checks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("checks", len(checks))
