#!/usr/bin/env python3
"""
NVD CVE Risk Score Lookup

Queries the NVD API v2.0 for a CVE ID and prints a structured summary
including CVSS scores, severity, CWE, and description.

Usage:
    python3 tools/nvd-lookup.py CVE-2024-12345 [CVE-2023-99999 ...]
    python3 tools/nvd-lookup.py --cache-dir <dir> CVE-2024-12345

No API key required (rate-limited to ~5 req/30s without key).
Set NVD_API_KEY env var for higher rate limits.

With --cache-dir, lookups are frozen deterministically: a cache HIT re-renders
<dir>/<CVE>.json with ZERO network (byte-identical stdout); a MISS fetches live
and persists the fetched dict only on a successful lookup. CVE ids are validated
against ^CVE-\\d{4}-\\d{4,}$ and the cache path is basename'd + realpath-contained
inside <dir> before any filesystem use; on mismatch the id is never cached.
"""

import argparse
import html as html_module
import json
import os
import re
import sys
import time
import urllib.request
import urllib.error
import urllib.parse

# Canonical CVSS selection lives in the sibling module (v4.0-primary ladder).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss_calc  # noqa: E402

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_WEB_URL = "https://nvd.nist.gov/vuln/detail"

# Strict CVE id shape used to gate any filesystem path (F-3, HIGH).
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def cache_path_for(cache_dir, cve_id):
    """Return the realpath-contained <cache_dir>/<CVE>.json path for a well-formed
    CVE id, or None if the id fails the strict regex / basename / containment check.
    None means "skip caching for this id" — never read/write outside cache_dir."""
    if not CVE_ID_RE.match(cve_id):
        return None
    name = os.path.basename(cve_id)
    if name != cve_id:
        return None
    root = os.path.realpath(cache_dir)
    path = os.path.realpath(os.path.join(root, name + ".json"))
    if path != root and path.startswith(root + os.sep):
        return path
    return None


def _is_success(data):
    """A cacheable NVD lookup: no error and at least one vulnerability record."""
    return isinstance(data, dict) and "error" not in data and bool(data.get("vulnerabilities"))


def fetch_cve_api(cve_id: str, api_key: str | None = None) -> dict:
    """Fetch CVE data from NVD API v2.0."""
    url = f"{NVD_API_URL}?cveId={urllib.parse.quote(cve_id)}"
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "communitytools-nvd-lookup/1.0")
    if api_key:
        req.add_header("apiKey", api_key)

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": f"API HTTP {e.code}: {e.reason}"}
    except urllib.error.URLError as e:
        return {"error": f"API connection failed: {e.reason}"}
    except Exception as e:
        return {"error": f"API error: {e}"}


def _parse_nvd_html(html: str) -> dict:
    """Extract CVE data from NVD website HTML using regex patterns."""
    result = {
        "description": "",
        "cvss3_score": None,
        "cvss3_severity": None,
        "cvss3_vector": None,
        "cvss2_score": None,
        "cwes": [],
        "published": "",
        "modified": "",
    }

    # Description
    m = re.search(r'data-testid="vuln-description"[^>]*>([^<]+)', html)
    if m:
        result["description"] = html_module.unescape(m.group(1).strip())

    # CVSS v3 score — matches both nist and cna panel-score elements
    m = re.search(r'data-testid="vuln-cvss3-\w+-panel-score"[^>]*>([^<]+)', html)
    if m:
        text = m.group(1).strip()
        score_match = re.search(r"(\d+\.?\d*)", text)
        if score_match:
            result["cvss3_score"] = float(score_match.group(1))
            upper = text.upper()
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                if sev in upper:
                    result["cvss3_severity"] = sev
                    break

    # CVSS v3 vector from calculator link
    m = re.search(r'v3-calculator\?[^"]*vector=([^&"]+)', html)
    if m:
        vector = urllib.parse.unquote(m.group(1))
        result["cvss3_vector"] = f"CVSS:3.1/{vector}" if not vector.startswith("CVSS:") else vector

    # CVSS v4 score
    m = re.search(r'data-testid="vuln-cvss4-\w+-panel-score"[^>]*>([^<]+)', html)
    if m:
        score_match = re.search(r"(\d+\.?\d*)", m.group(1).strip())
        if score_match:
            result["cvss4_score"] = float(score_match.group(1))

    # CVSS v2 score
    m = re.search(r'data-testid="vuln-cvss2-\w+-panel-score"[^>]*>([^<]+)', html)
    if m:
        score_match = re.search(r"(\d+\.?\d*)", m.group(1).strip())
        if score_match:
            result["cvss2_score"] = float(score_match.group(1))

    # CWEs
    for m in re.finditer(r'data-testid="vuln-CWEs-link-\d+"[^>]*>([^<]+)', html):
        val = m.group(1).strip()
        if val.startswith("CWE-"):
            result["cwes"].append(val)

    # Published / Modified dates
    m = re.search(r'data-testid="vuln-published-on"[^>]*>([^<]+)', html)
    if m:
        result["published"] = m.group(1).strip()
    m = re.search(r'data-testid="vuln-last-modified-on"[^>]*>([^<]+)', html)
    if m:
        result["modified"] = m.group(1).strip()

    return result


def fetch_cve_web(cve_id: str) -> dict:
    """Fallback: scrape the NVD website for CVE data."""
    url = f"{NVD_WEB_URL}/{urllib.parse.quote(cve_id)}"
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "Mozilla/5.0 (compatible; communitytools-nvd-lookup/1.0)")

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return {"error": f"Website HTTP {e.code}: {e.reason}"}
    except urllib.error.URLError as e:
        return {"error": f"Website connection failed: {e.reason}"}
    except Exception as e:
        return {"error": f"Website error: {e}"}

    parsed = _parse_nvd_html(html)

    severity = parsed["cvss3_severity"]
    if severity is None and parsed["cvss3_score"] is not None:
        severity = severity_label(parsed["cvss3_score"])

    metrics = {}
    if parsed["cvss3_score"] is not None:
        metrics["cvssMetricV31"] = [{
            "type": "Primary",
            "cvssData": {
                "baseScore": parsed["cvss3_score"],
                "baseSeverity": severity or "UNKNOWN",
                "vectorString": parsed["cvss3_vector"] or "N/A",
            },
            "exploitabilityScore": None,
            "impactScore": None,
        }]
    if parsed.get("cvss4_score") is not None:
        metrics["cvssMetricV40"] = [{
            "cvssData": {
                "baseScore": parsed["cvss4_score"],
                "baseSeverity": severity_label(parsed["cvss4_score"]),
                "vectorString": "N/A",
            },
        }]
    if parsed["cvss2_score"] is not None:
        metrics["cvssMetricV2"] = [{
            "type": "Primary",
            "cvssData": {
                "baseScore": parsed["cvss2_score"],
                "baseSeverity": severity_label_v2(parsed["cvss2_score"]),
                "vectorString": "N/A",
            },
            "exploitabilityScore": None,
            "impactScore": None,
        }]

    weaknesses = []
    if parsed["cwes"]:
        weaknesses = [{"descriptions": [{"lang": "en", "value": c} for c in parsed["cwes"]]}]

    return {
        "_source": "website",
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "vulnStatus": "N/A (scraped from website)",
                "published": parsed["published"] or "N/A",
                "lastModified": parsed["modified"] or "N/A",
                "descriptions": [{"lang": "en", "value": parsed["description"] or "No description available."}],
                "metrics": metrics,
                "weaknesses": weaknesses,
            }
        }]
    }


def fetch_cve(cve_id: str, api_key: str | None = None) -> dict:
    """Fetch CVE data from NVD API, falling back to website scraping."""
    data = fetch_cve_api(cve_id, api_key)

    if "error" not in data and data.get("vulnerabilities"):
        return data

    api_error = data.get("error", "unknown API error")
    print(f"NOTE: API failed ({api_error}), falling back to NVD website...", file=sys.stderr)

    web_data = fetch_cve_web(cve_id)
    if "error" in web_data:
        return {"error": f"{api_error}; website fallback also failed: {web_data['error']}"}

    return web_data


def extract_cvss(metrics: dict) -> dict:
    """Extract every CVSS score present in NVD metrics.

    CVSS v4.0 is the primary/canonical version, so it is emitted FIRST; v3.1,
    v3.0 and v2.0 follow as the fallback ladder. `select_primary_cvss` picks the
    authoritative one per that ladder (v4.0 -> v3.1 -> v3.0 -> v2.0)."""
    result = {}

    # v4.0 first (primary), then the fallback ladder v3.1 -> v3.0 -> v2.0.
    for version_key, label in [
        ("cvssMetricV40", "CVSS v4.0"),
        ("cvssMetricV31", "CVSS v3.1"),
        ("cvssMetricV30", "CVSS v3.0"),
        ("cvssMetricV2", "CVSS v2.0"),
    ]:
        entries = metrics.get(version_key, [])
        if not entries:
            continue
        # Prefer primary (NVD) source
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss = entry.get("cvssData", {})
        result[label] = {
            "score": cvss.get("baseScore"),
            "severity": cvss.get("baseSeverity", entry.get("baseSeverity", "UNKNOWN")),
            "vector": cvss.get("vectorString"),
            "exploitability_score": entry.get("exploitabilityScore"),
            "impact_score": entry.get("impactScore"),
        }

    return result


def select_primary_cvss(cvss_data: dict) -> dict | None:
    """Pick the authoritative CVSS score using the v4.0-first fallback ladder
    (see tools/cvss_calc.py). Returns {version_label, score, severity, vector}
    or None when nothing is scored."""
    primary = cvss_calc.select_primary(cvss_data)
    if not primary:
        return None
    label = {"4.0": "CVSS v4.0", "3.1": "CVSS v3.1",
             "3.0": "CVSS v3.0", "2.0": "CVSS v2.0"}[primary["version"]]
    return {
        "version_label": label,
        "version": primary["version"],
        "score": primary["base_score"],
        "severity": primary["severity"],
        "vector": primary["vector"],
    }


def extract_cwes(weaknesses: list) -> list[str]:
    """Extract CWE IDs from weakness data."""
    cwes = []
    for w in weaknesses:
        for desc in w.get("descriptions", []):
            val = desc.get("value", "")
            if val.startswith("CWE-") or val == "NVD-CWE-noinfo":
                cwes.append(val)
    return list(dict.fromkeys(cwes))  # dedupe, preserve order


def severity_label(score: float | None) -> str:
    """Map a CVSS v3.x / v4.0 base score to its qualitative severity label.
    (v3.1 and v4.0 share the same bands.) For CVSS v2 use severity_label_v2."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def severity_label_v2(score: float | None) -> str:
    """Map a CVSS v2 base score to its severity label. v2's qualitative scale
    differs from v3/v4: there is NO 'Critical', and HIGH spans 7.0-10.0
    (NVD CVSS v2 severity ratings: Low 0.0-3.9, Medium 4.0-6.9, High 7.0-10.0)."""
    if score is None:
        return "UNKNOWN"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def format_cve(data: dict) -> str:
    """Format NVD response into readable output."""
    if "error" in data:
        return f"ERROR: {data['error']}"

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return "CVE not found in NVD."

    cve = vulns[0].get("cve", {})
    cve_id = cve.get("id", "UNKNOWN")
    published = cve.get("published", "N/A")
    modified = cve.get("lastModified", "N/A")
    status = cve.get("vulnStatus", "N/A")

    # Description (English preferred)
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description available.")

    # CVSS scores
    metrics = cve.get("metrics", {})
    cvss_data = extract_cvss(metrics)

    # CWEs
    cwes = extract_cwes(cve.get("weaknesses", []))

    source = "NVD Website" if data.get("_source") == "website" else "NVD API"

    # Build output
    lines = [
        f"{'=' * 70}",
        f"CVE ID:      {cve_id}",
        f"Source:      {source}",
        f"Status:      {status}",
        f"Published:   {published[:10]}",
        f"Modified:    {modified[:10]}",
        f"{'=' * 70}",
    ]

    if cvss_data:
        primary_label = (select_primary_cvss(cvss_data) or {}).get("version_label")
        lines.append("")
        lines.append("RISK SCORES (primary = v4.0-first ladder):")
        for label, info in cvss_data.items():
            score = info.get("score")
            sev = info.get("severity", severity_label(score))
            vector = info.get("vector", "N/A")
            tag = "  <- PRIMARY" if label == primary_label else ""
            lines.append(f"  {label}: {score} ({sev}){tag}")
            lines.append(f"    Vector: {vector}")
            if info.get("exploitability_score") is not None:
                lines.append(f"    Exploitability: {info['exploitability_score']}")
            if info.get("impact_score") is not None:
                lines.append(f"    Impact: {info['impact_score']}")
    else:
        lines.append("")
        lines.append("RISK SCORES: Not yet scored by NVD")

    if cwes:
        lines.append("")
        lines.append(f"CWE(s):      {', '.join(cwes)}")

    lines.append("")
    lines.append(f"DESCRIPTION: {desc}")
    lines.append(f"{'=' * 70}")

    # JSON summary for programmatic use. The headline score is the PRIMARY per
    # the v4.0-first ladder (v4.0 -> v3.1 -> v3.0 -> v2.0) — NOT the max across
    # versions — so downstream consumers report CVSS v4.0 whenever NVD provides it.
    primary = select_primary_cvss(cvss_data)
    summary = {
        "cve_id": cve_id,
        "score": primary["score"] if primary else None,
        "severity": primary["severity"] if primary else "UNKNOWN",
        "cvss_version": primary["version"] if primary else None,
        "cvss_vector": primary["vector"] if primary else None,
        "cwes": cwes,
        "status": status,
    }
    lines.append("")
    lines.append(f"JSON_SUMMARY: {json.dumps(summary)}")

    return "\n".join(lines)


def _brain_db_path(flag=None):
    """Resolve the local HexBrain corpus DB: --brain flag > TI_BRAIN_DB env > conventional local path. Optional."""
    import pathlib
    for cand in (flag, os.environ.get("TI_BRAIN_DB"),
                 str(pathlib.Path(__file__).resolve().parent.parent / "target-intelligence" / "refs" / "hexbrain" / "hexbrain.db")):
        if cand and os.path.isfile(cand):
            return cand
    return None


def brain_kev_epss(cve_id, db_path):
    """Read-only CISA-KEV + FIRST-EPSS enrichment from the local corpus. Returns a text block or ''. Never raises."""
    if not db_path:
        return ""
    try:
        import sqlite3
        c = sqlite3.connect("file:" + db_path.replace("\\", "/") + "?mode=ro", uri=True)
        try:
            r = c.execute("SELECT cvss,kev,epss,likelihood FROM cves WHERE UPPER(id)=UPPER(?)", (cve_id,)).fetchone()
        finally:
            c.close()
        if not r:
            return "  Exploitation intel: not in local KEV/EPSS corpus\n"
        cvss, kev, epss, likelihood = r
        kev_s = "YES — CISA KEV (actively exploited in the wild)" if kev else "no"
        pct = ""
        try:
            pct = f" ({float(likelihood) * 100:.0f}% in 30d)" if likelihood else ""
        except Exception:
            pass
        return (f"  CISA KEV:   {kev_s}\n"
                f"  EPSS:       {epss}{pct}\n")
    except Exception:
        return ""


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=True)
    ap.add_argument("cve_ids", nargs="*", metavar="CVE-ID")
    ap.add_argument("--cache-dir", help="Freeze lookups: read/write <dir>/<CVE>.json (zero network on hit)")
    ap.add_argument("--brain", nargs="?", const="", metavar="DB",
                    help="Enrich with CISA-KEV + FIRST-EPSS from a local HexBrain corpus (path, or auto-detect TI_BRAIN_DB / target-intelligence/refs/hexbrain/hexbrain.db)")
    args = ap.parse_args(argv)
    brain_db = _brain_db_path(args.brain if args.brain else None) if args.brain is not None else None

    if not args.cve_ids:
        print("Usage: python3 tools/nvd-lookup.py CVE-XXXX-XXXXX [...]")
        sys.exit(1)

    # Check for API key
    api_key = None
    try:
        from pathlib import Path
        env_file = Path(__file__).resolve().parent.parent / ".env"
        if env_file.exists():
            for line in env_file.read_text().splitlines():
                line = line.strip()
                if line.startswith("NVD_API_KEY=") and not line.startswith("#"):
                    api_key = line.split("=", 1)[1].strip()
                    break
    except Exception:
        pass

    if args.cache_dir:
        os.makedirs(args.cache_dir, exist_ok=True)

    cve_ids = args.cve_ids
    for i, cve_id in enumerate(cve_ids):
        cve_id = cve_id.strip().upper()
        if not cve_id.startswith("CVE-"):
            print(f"WARNING: '{cve_id}' doesn't look like a CVE ID, skipping.")
            continue

        cache_path = cache_path_for(args.cache_dir, cve_id) if args.cache_dir else None

        # Cache HIT: re-render the frozen dict, zero network.
        hit = False
        data = None
        if cache_path and os.path.isfile(cache_path):
            try:
                with open(cache_path) as f:
                    data = json.load(f)
                hit = True
            except (OSError, json.JSONDecodeError):
                hit = False

        if not hit:
            data = fetch_cve(cve_id, api_key)
            # Persist only on a successful lookup — never cache errors/empties.
            if cache_path and _is_success(data):
                try:
                    with open(cache_path, "w") as f:
                        json.dump(data, f)
                except OSError:
                    pass

        print(format_cve(data))
        if brain_db:
            block = brain_kev_epss(cve_id, brain_db)
            if block:
                sys.stdout.write(block)

        # Rate limiting only when we actually hit the network (cache hits are free).
        if not hit and i < len(cve_ids) - 1:
            time.sleep(6 if not api_key else 0.6)


if __name__ == "__main__":
    main()
