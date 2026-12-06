"""Condense raw security-tool reports in reports/ into reports/summary.json for the Pipeline page.

Every stage keeps its original fields (key, status, findings, detail) and also carries a
structured `counts` object (e.g. trivy: critical/high/medium/low) that the release-gate
engine (app/gates.py) reads; older summaries without `counts` are still understood.
"""
import json
import os
import xml.etree.ElementTree as ET  # nosec B405 - parsing our own pytest junit output, not untrusted XML
from collections import Counter
from datetime import datetime

REPORTS = os.path.join(os.path.dirname(__file__), "..", "reports")


def _load(name):
    path = os.path.join(REPORTS, name)
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def gitleaks():
    data = _load("gitleaks.json")
    if data is None:
        return None
    n = len(data)
    return {"key": "gitleaks", "status": "failed" if n else "passed", "findings": n,
            "detail": f"{n} hard-coded secrets" if n else "No secrets in source",
            "counts": {"secrets": n}}


def bandit():
    data = _load("bandit.json")
    if data is None:
        return None
    sev = Counter(r["issue_severity"] for r in data.get("results", []))
    status = "failed" if sev["HIGH"] else "warning" if sev["MEDIUM"] else "passed"
    return {"key": "bandit", "status": status, "findings": sum(sev.values()),
            "detail": f"High {sev['HIGH']} · Medium {sev['MEDIUM']} · Low {sev['LOW']}",
            "counts": {"high": sev["HIGH"], "medium": sev["MEDIUM"], "low": sev["LOW"]}}


def pip_audit():
    data = _load("pip-audit.json")
    if data is None:
        return None
    vulns = [(d["name"], v["id"]) for d in data.get("dependencies", []) for v in d.get("vulns", [])]
    pkgs = sorted({name for name, _ in vulns})
    return {"key": "pip_audit", "status": "warning" if vulns else "passed", "findings": len(vulns),
            "detail": (f"{len(vulns)} CVEs in " + ", ".join(pkgs[:3])) if vulns else f"{len(data.get('dependencies', []))} packages clean",
            "counts": {"vulns": len(vulns), "packages": len(pkgs)}}


def tests():
    path = os.path.join(REPORTS, "junit.xml")
    if not os.path.exists(path):
        return None
    root = ET.parse(path).getroot()  # nosec B314
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    total, failed = int(suite.get("tests", 0)), int(suite.get("failures", 0)) + int(suite.get("errors", 0))
    return {"key": "tests", "status": "failed" if failed else "passed", "findings": failed,
            "detail": f"{total - failed}/{total} tests passed",
            "counts": {"total": total, "failed": failed}}


def docker():
    data = _load("docker.json")
    if data is None:
        return None
    return {"key": "docker", "status": data["status"], "findings": 0, "detail": "Multi-stage, non-root image"}


def trivy():
    data = _load("trivy.json")
    if data is None:
        return None
    sev = Counter(v["Severity"] for r in data.get("Results", []) for v in r.get("Vulnerabilities") or [])
    status = "failed" if sev["CRITICAL"] else "warning" if sev["HIGH"] else "passed"
    return {"key": "trivy", "status": status, "findings": sum(sev.values()),
            "detail": f"Crit {sev['CRITICAL']} · High {sev['HIGH']} · Med {sev['MEDIUM']} · Low {sev['LOW']}",
            "counts": {"critical": sev["CRITICAL"], "high": sev["HIGH"], "medium": sev["MEDIUM"], "low": sev["LOW"]}}


def sbom():
    data = _load("sbom.cdx.json")
    if data is None:
        return None
    n = len(data.get("components", []))
    return {"key": "sbom", "status": "passed" if n else "failed", "findings": n, "detail": f"{n} components (CycloneDX)",
            "counts": {"components": n}}


def zap():
    data = _load("zap.json")
    if data is None:
        return None
    risk = Counter(int(a["riskcode"]) for site in data.get("site", []) for a in site.get("alerts", []))
    status = "failed" if risk[3] else "warning" if risk[2] else "passed"
    return {"key": "zap", "status": status, "findings": risk[3] + risk[2] + risk[1],
            "detail": f"High {risk[3]} · Medium {risk[2]} · Low {risk[1]} · Info {risk[0]}",
            "counts": {"high": risk[3], "medium": risk[2], "low": risk[1], "info": risk[0]}}


def sqlmap():
    path = os.path.join(REPORTS, "sqlmap.log")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        log = fh.read()
    if "is vulnerable" in log or "sqlmap identified the following injection point" in log:
        return {"key": "sqlmap", "status": "failed", "findings": 1, "detail": "Injection point found",
                "counts": {"injectable": 1}}
    blocked = log.count("403")
    detail = "No injectable parameters"
    if "WAF/IPS" in log or blocked:
        detail += " · WAF blocked payloads (HTTP 403)"
    return {"key": "sqlmap", "status": "passed", "findings": 0, "detail": detail, "counts": {"injectable": 0}}


def main():
    stages = [s for s in (gitleaks(), bandit(), pip_audit(), tests(), docker(), trivy(), sbom(), zap(), sqlmap()) if s]
    totals = Counter(s["status"] for s in stages)
    summary = {"generated_at": datetime.now().strftime("%d %b %Y, %H:%M"), "totals": dict(totals), "stages": stages}
    with open(os.path.join(REPORTS, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    for s in stages:
        print(f"  {s['key']:<10} {s['status']:<8} {s.get('detail', '')}")


if __name__ == "__main__":
    main()
