#!/usr/bin/env python3
"""Detection-only triage for the GeoServer November 2026 security batch.

On 23 November 2026 the GeoServer project published nineteen security
advisories for flaws fixed in the October releases 3.0.2, 2.28.6 and
2.27.7. Five of them chain into unauthenticated remote code execution
on a default install, reported 2 August 2026 by Rapid7 researcher
Jonah Burgess (CryptoCat) and published with a proof of concept on
23 November:

1. CVE-2026-129244 (Medium, CVSS 6.9) — a WFS stored query with an
   overlong ID makes the error message print the absolute data
   directory path.
2. CVE-2026-129243 (High, CVSS 8.8) — sending `service=x/WFS`
   reaches the WFS service while the security check compares rules
   against the string `x/WFS`, finds none, and lets anonymous users
   create and delete stored queries, an action normally reserved
   for administrators.
3. CVE-2026-120705 (High, CVSS 8.6) — stored query text is parsed
   back into XML with XInclude enabled, so a saved query can pull
   in `security/config.xml` and `users.xml`; the built-in
   GetFeatureById query has the same injection in a single request.
4. CVE-2026-129245 (Critical, reported CVSS 9.2) — GeoServer signs
   remember-me cookies with the stored password digest and a key
   that ships with the default value `geoserver`. With the digest
   and the key from step 3, an attacker forges an administrator
   cookie without cracking anything.
5. CVE-2026-129242 (High, reported CVSS 8.6) — as administrator,
   upload an HSQLDB database and register it as a JDBC user service;
   the driver deserializes a stored Java object when GeoServer
   reads user properties.

Eye Security independently found a shorter chain through the same
file-read step that reaches code execution via SQLite JDBC
extension loading (CVE-2026-120704). The same releases fix twelve
more advisories: stored XSS in the style editor, SSRF and file read
through WPS, a GeoWebCache file write, X-Forwarded-For bypasses in
GeoFence and the ACL plugin, unauthenticated style management in
the OGC API Styles community module, a JWT Headers module that
trusts the roles header, and three Mediums (CSW, printing, local
file probing). Two further issues fixed in earlier releases were
published the same day: CVE-2025-53607 (XXE file read and SSRF,
fixed 3.0.0 / 2.28.4 / 2.27.6) and CVE-2024-35233 (ImageMosaic
RCE via REST coverage store upload, fixed 3.0.0 / 2.28.5 / 2.27.6).

On 25 November 2026 watchTowr reported in-the-wild exploitation
against its honeypot network: attackers from several IP addresses
created stored queries, checked whether they were created, and
deleted them right away. CISA added CVE-2026-120705 and
CVE-2026-129243 to its Known Exploited Vulnerabilities catalog on
27 November 2026, due 30 November 2026. Eye Security counted more
than 3,000 GeoServer instances reachable from the internet.

Detection only. This scanner never sends a payload, never submits
a form, and never POSTs anything. It grades a version string
against the vendor's fixed releases, reads the version from a
local install (the `gs-main-*.jar` in `WEB-INF/lib`), checks
whether a live server answers WFS at all with two plain GETs,
and hunts a data directory and access logs for the footprints
watchTowr and the researchers published: prefixed service names,
stored-query create/describe/drop calls, the public proof of
concept's stored-query naming pattern and User-Agent, planted
stored queries, and unexpected JDBC security services. A public
nuclei template exists for one step of the chain only
(CVE-2026-129243, the `x/WFS` bypass probe) and it creates a
stored query on the target to test it — state-changing probe
traffic this tool deliberately never sends. No template was
indexed for any of the other chain CVEs, and no public tool
grades the whole nineteen-advisory batch or hunts the local
footprints. That is the gap this scanner fills.
"""

import argparse
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory tables
# ---------------------------------------------------------------------------

# The seventeen CVEs fixed in 3.0.2 / 2.28.6 / 2.27.7. `gate` names the
# component that must be installed for the CVE to apply; None means core,
# which applies to a plain installation with no extensions added.
OCTOBER_BATCH = [
    {"cve": "CVE-2026-129245", "severity": "Critical", "score": "9.2",
     "title": "Predictable remember-me key allows administrator session forgery",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-129242", "severity": "High", "score": "8.6",
     "title": "Deserialization in JDBC user and role services allows administrator code execution",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-129243", "severity": "High", "score": "8.8",
     "title": "Service security rules bypassed with a prefixed service name such as x/WFS",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-120705", "severity": "High", "score": "8.6",
     "title": "Unauthenticated WFS GetFeatureById XML injection",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-129293", "severity": "High", "score": None,
     "title": "Stored XSS via style name in the style editor Layer Preview",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-120704", "severity": "High", "score": None,
     "title": "Remote code execution via SQLite JDBC extension loading in JDBC security services",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-120701", "severity": "High", "score": None,
     "title": "Unauthenticated SSRF via WPS gs:DownloadMap",
     "component": "WPS Download extension", "gate": "wps-download"},
    {"cve": "CVE-2026-120706", "severity": "High", "score": "8.2",
     "title": "Unauthenticated SSRF and file read via WPS inline VRT to native GDAL",
     "component": "WPS extension", "gate": "wps"},
    {"cve": "CVE-2026-120710", "severity": "High", "score": None,
     "title": "Arbitrary file write via GeoWebCache FileRasterFilter ZIP update",
     "component": "GeoWebCache", "gate": "geowebcache"},
    {"cve": "CVE-2026-120707", "severity": "High", "score": None,
     "title": "GeoFence source IP rules bypass via X-Forwarded-For",
     "component": "GeoFence extension", "gate": "geofence"},
    {"cve": "CVE-2026-120708", "severity": "High", "score": None,
     "title": "ACL source IP rules bypass via X-Forwarded-For",
     "component": "ACL plugin", "gate": "acl"},
    {"cve": "CVE-2026-129294", "severity": "High", "score": None,
     "title": "Unauthenticated style management in OGC API Styles",
     "component": "Community module", "gate": "ogcapi-styles"},
    {"cve": "CVE-2026-120703", "severity": "High", "score": None,
     "title": "JWT Headers roles header trusted without validation",
     "component": "Community module", "gate": "jwt-headers"},
    {"cve": "CVE-2026-129244", "severity": "Medium", "score": "6.9",
     "title": "WFS stored query exception discloses the data directory path",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-129240", "severity": "Medium", "score": None,
     "title": "Local file probing via file:// schemaLocation during strict schema validation",
     "component": "Core", "gate": None},
    {"cve": "CVE-2026-120702", "severity": "Medium", "score": None,
     "title": "CSW DirectDownload served for layers where it is disabled",
     "component": "CSW extension", "gate": "csw"},
    {"cve": "CVE-2026-120709", "severity": "Medium", "score": None,
     "title": "Unauthenticated SSRF and file read via the printing legend icon URL",
     "component": "Printing extension", "gate": "printing"},
]

# The two issues fixed in earlier releases, published the same day.
# Each carries its own fix table, so they are graded separately.
EARLIER_FIXED = [
    {"cve": "CVE-2025-53607", "severity": "High", "score": None,
     "title": "Unauthenticated XXE file read and SSRF via xsi:schemaLocation in OWS requests",
     "fixed": {"3": (3, 0, 0), "2.28": (2, 28, 4), "2.27": (2, 27, 6)}},
    {"cve": "CVE-2024-35233", "severity": "High", "score": None,
     "title": "ImageMosaic remote code execution via REST coverage store file upload",
     "fixed": {"3": (3, 0, 0), "2.28": (2, 28, 5), "2.27": (2, 27, 6)}},
]

# Extension flags and the jar-name prefixes that prove the component is
# installed in a local WEB-INF/lib.
EXTENSION_JARS = {
    "wps": ["gs-wps-"],
    "wps-download": ["gs-wps-download-"],
    "geowebcache": ["gs-gwc-", "gwc-"],
    "geofence": ["gs-geofence-"],
    "acl": ["gs-acl-"],
    "ogcapi-styles": ["gs-ogcapi-styles-"],
    "jwt-headers": ["gs-jwt-headers-", "gs-jwt-"],
    "csw": ["gs-csw-"],
    "printing": ["gs-printing-"],
}

OCTOBER_FIXED = {"3": (3, 0, 2), "2.28": (2, 28, 6), "2.27": (2, 27, 7)}
DEFAULT_REMEMBERME_KEY = "geoserver"
POC_QUERY_NAME = re.compile(r"gssec[0-9a-f]{24}", re.IGNORECASE)
POC_USER_AGENT = "GeoServer-RCE-PoC"
DISCLOSURE_CUTOFF = "2026-11-23"

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def parse_library_version(raw):
    """Parse a two- or three-component library version (GeoTools style).

    GeoTools ships versions like 34.5, with no patch number, so a
    missing third component is complete here, not bare. Returns a
    (major, minor, patch) tuple with patch defaulting to 0, or None.
    """
    if raw is None:
        return None
    match = VERSION_RE.search(str(raw).strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)),
            int(match.group(3) or 0))


def parse_version(raw):
    """Parse a GeoServer version string.

    Returns (tuple, bare) where tuple is (major, minor, patch) or None
    and bare is True when the string carried no patch number at all
    ("2.28" with no third component). A bare version cannot be graded:
    2.28.5 is vulnerable and 2.28.6 is fixed, and the string does not
    say which it is.
    """
    if raw is None:
        return None, False
    text = str(raw).strip()
    match = VERSION_RE.search(text)
    if not match:
        return None, False
    major, minor = int(match.group(1)), int(match.group(2))
    if match.group(3) is None:
        return None, True
    return (major, minor, int(match.group(3))), False


def fmt_version(version):
    if version is None:
        return "unknown"
    return "%d.%d.%d" % version


def _line_key(version):
    """Which release line a version sits on: '3', '2.28', '2.27', or older."""
    major, minor, _patch = version
    if major >= 3:
        return "3"
    if major == 2 and minor >= 28:
        return "2.28"
    if major == 2 and minor == 27:
        return "2.27"
    return "older"


def grade_october(version):
    """Grade one version against the October batch fix table.

    Returns (verdict, detail). Verdicts: PATCHED, VULNERABLE,
    VULNERABLE_NO_FIX (a line with no fix at all), UNKNOWN.
    """
    if version is None:
        return "UNKNOWN", "no version to grade"
    line = _line_key(version)
    if line == "older":
        return ("VULNERABLE_NO_FIX",
                "GeoServer %s is below 2.27 and has no fix on its line; "
                "move to a supported release (3.0.2, 2.28.6 or 2.27.7 as a bridge)"
                % fmt_version(version))
    fixed = OCTOBER_FIXED[line]
    if version >= fixed:
        extra = ""
        if line == "2.27":
            extra = " — 2.27 is end of life, treat 2.27.7 as a temporary bridge only"
        return "PATCHED", "GeoServer %s is at or past the fixed release %s%s" % (
            fmt_version(version), fmt_version(fixed), extra)
    return ("VULNERABLE",
            "GeoServer %s is below the fixed release %s on its line"
            % (fmt_version(version), fmt_version(fixed)))


def grade_earlier(entry, version):
    """Grade one version against an earlier-fixed CVE's own fix table."""
    if version is None:
        return "UNKNOWN", "no version to grade"
    line = _line_key(version)
    if line == "older":
        return ("VULNERABLE_NO_FIX",
                "GeoServer %s is below 2.27 and has no fix on its line for %s"
                % (fmt_version(version), entry["cve"]))
    fixed = entry["fixed"][line]
    if version >= fixed:
        return ("PATCHED",
                "GeoServer %s is at or past the fixed release %s for %s"
                % (fmt_version(version), fmt_version(fixed), entry["cve"]))
    return ("VULNERABLE",
            "GeoServer %s is below the fixed release %s for %s"
            % (fmt_version(version), fmt_version(fixed), entry["cve"]))


def grade_geotools(version):
    """Grade an embedded GeoTools gt-metadata version (CVE-2026-120705).

    The advisory lists gt-metadata 33.6 and earlier, 34.0-34.5 and
    35.0-35.1 as affected, fixed in 33.7, 34.6 and 35.2.
    """
    if version is None:
        return "UNKNOWN", "no GeoTools version to grade"
    major, minor, _patch = version
    if major < 33:
        return ("VULNERABLE_NO_FIX",
                "GeoTools %s is below 33 and has no fix on its line"
                % fmt_version(version))
    fixed = {33: (33, 7, 0), 34: (34, 6, 0), 35: (35, 2, 0)}.get(major)
    if fixed is None:
        return "PATCHED", "GeoTools %s is past the fixed lines" % fmt_version(version)
    if version >= fixed:
        return "PATCHED", "GeoTools %s is at or past the fixed release %s" % (
            fmt_version(version), fmt_version(fixed))
    return ("VULNERABLE",
            "GeoTools %s is below the fixed release %s"
            % (fmt_version(version), fmt_version(fixed)))


def grade_all(version, extensions=None, geotools_version=None):
    """Grade every CVE in the batch for one version.

    Returns (overall_verdict, rows) where rows is a list of dicts with
    cve, severity, score, title, component, verdict and detail.
    Extension-gated CVEs grade NOT-EXPOSED unless the component is
    in `extensions`.
    """
    extensions = set(extensions or [])
    rows = []
    worst = "PATCHED"
    for entry in OCTOBER_BATCH:
        if entry["gate"] is not None and entry["gate"] not in extensions:
            rows.append(dict(entry, verdict="NOT-EXPOSED",
                             detail="%s not installed, so %s does not apply"
                             % (entry["component"], entry["cve"])))
            continue
        verdict, detail = grade_october(version)
        rows.append(dict(entry, verdict=verdict, detail=detail))
        if verdict in ("VULNERABLE", "VULNERABLE_NO_FIX"):
            worst = "VULNERABLE"
        elif verdict == "UNKNOWN" and worst == "PATCHED":
            worst = "UNKNOWN"
    for entry in EARLIER_FIXED:
        verdict, detail = grade_earlier(entry, version)
        rows.append({"cve": entry["cve"], "severity": entry["severity"],
                     "score": entry["score"], "title": entry["title"],
                     "component": "Core", "gate": None,
                     "verdict": verdict, "detail": detail})
        if verdict in ("VULNERABLE", "VULNERABLE_NO_FIX"):
            worst = "VULNERABLE"
        elif verdict == "UNKNOWN" and worst == "PATCHED":
            worst = "UNKNOWN"
    if geotools_version is not None:
        verdict, detail = grade_geotools(geotools_version)
        rows.append({"cve": "CVE-2026-120705", "severity": "High",
                     "score": "8.6",
                     "title": "GeoTools gt-metadata component of the WFS GetFeatureById XML injection",
                     "component": "GeoTools gt-metadata", "gate": None,
                     "verdict": verdict, "detail": detail})
        if verdict in ("VULNERABLE", "VULNERABLE_NO_FIX"):
            worst = "VULNERABLE"
        elif verdict == "UNKNOWN" and worst == "PATCHED":
            worst = "UNKNOWN"
    if version is None:
        worst = "UNKNOWN"
    return worst, rows


# ---------------------------------------------------------------------------
# Live probing: two plain GETs, no stored queries, no POSTs
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET with a short timeout. Returns (status, headers, body)."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "geoserver-scanner/1.0 (detection-only)")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(65536)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        return exc.code, exc.headers, body
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode()


def probe_url(base):
    """Probe a live GeoServer root with read-only GETs.

    GeoServer does not disclose its version without authentication
    (About GeoServer and /rest/about/version.json both need admin
    credentials), so a URL probe can only confirm presence and
    exposure, never a clean verdict. Returns (verdict, detail, notes).
    """
    base = base.rstrip("/")
    notes = []
    ows_url = base + "/ows?service=WFS&request=GetCapabilities"
    status, _headers, body = _http_get(ows_url)
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    wfs_answers = False
    if status == 200 and ("WFS_Capabilities" in text or "Web Feature Service" in text
                          or "GeoServer" in text):
        wfs_answers = True
        notes.append("WFS GetCapabilities answers at %s (GeoServer present, WFS exposed)"
                     % ows_url)
    elif status is not None:
        notes.append("WFS GetCapabilities at %s answered HTTP %s without a GeoServer marker"
                     % (ows_url, status))
    else:
        notes.append("WFS GetCapabilities at %s did not answer (%s)"
                     % (ows_url, text.strip()[:120]))
    web_url = base + "/web/"
    status, _headers, body = _http_get(web_url)
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    web_found = False
    if status == 200 and "geoserver" in text.lower():
        web_found = True
        notes.append("Admin web UI answers at %s (HTTP %s); keep it off the public internet"
                     % (web_url, status))
    elif status is not None:
        notes.append("Admin web UI at %s answered HTTP %s" % (web_url, status))
    else:
        notes.append("Admin web UI at %s did not answer (%s)"
                     % (web_url, text.strip()[:120]))
    if not wfs_answers and not web_found:
        return ("NOT-EXPOSED",
                "no GeoServer found at %s" % base, notes)
    return ("UNKNOWN",
            "GeoServer found, but the version is not disclosed without "
            "authentication — grade it locally with --version or --local-dir",
            notes)


# ---------------------------------------------------------------------------
# Local inspection: install dir and data dir
# ---------------------------------------------------------------------------

def _iter_files(root, max_files=20000):
    """Walk a tree, skipping VCS and package-manager bulk. Yields Paths."""
    root = Path(root)
    if not root.exists():
        return
    count = 0
    skip = {".git", ".svn", "node_modules", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            count += 1
            if count > max_files:
                return
            yield Path(dirpath) / name


def find_install_version(root):
    """Find gs-main-*.jar under a GeoServer install and read the version.

    Returns (version_tuple_or_None, notes). Also returns the jar path
    found, for the notes.
    """
    found = []
    for path in _iter_files(root):
        name = path.name
        if name.startswith("gs-main-") and name.endswith(".jar"):
            found.append(path)
    if not found:
        return None, ["no gs-main-*.jar found under %s" % root]
    found.sort(key=lambda p: str(p))
    match = re.search(r"gs-main-(\d+\.\d+\.\d+)", found[0].name)
    if not match:
        return None, ["gs-main jar %s carries no parseable version" % found[0].name]
    version, _bare = parse_version(match.group(1))
    return version, ["version %s read from %s" % (match.group(1), found[0])]


def detect_extensions(root):
    """Detect installed extensions from WEB-INF/lib jar names."""
    installed = set()
    for path in _iter_files(root):
        if path.suffix != ".jar":
            continue
        name = path.name.lower()
        if "web-inf" not in [p.lower() for p in path.parts]:
            continue
        for gate, prefixes in EXTENSION_JARS.items():
            if any(name.startswith(prefix) for prefix in prefixes):
                installed.add(gate)
    return installed


def check_rememberme_key(data_dir):
    """Check the remember-me key stored in security/config.xml.

    Pre-fix GeoServer reads the key from the `rememberMeService`
    section of this file and the release data directory ships it as
    `geoserver`. Post-fix the key lives outside the data directory.
    The value itself is never printed: a custom key is a secret, and
    only the fact that it is or is not the default is reported.
    Returns (finding_or_None, notes).
    """
    config = Path(data_dir) / "security" / "config.xml"
    if not config.is_file():
        return None, ["no security/config.xml under %s" % data_dir]
    try:
        tree = ET.parse(config)
    except ET.ParseError as exc:
        return None, ["security/config.xml does not parse as XML (%s)" % exc]
    keys = []
    for elem in tree.getroot().iter():
        tag = elem.tag.split("}")[-1].lower()
        if "rememberme" in tag or "remember-me" in tag:
            for child in elem.iter():
                if child is not elem and child.text and child.text.strip():
                    keys.append(child.text.strip())
            if elem.text and elem.text.strip():
                keys.append(elem.text.strip())
    if not keys:
        return (None,
                ["security/config.xml has no remember-me key stored in it "
                 "(post-fix layout, or a custom configuration)"])
    if any(key == DEFAULT_REMEMBERME_KEY for key in keys):
        return ("DEFAULT-REMEMBERME-KEY",
                ["security/config.xml still stores the default remember-me "
                 "key — any file disclosure of the data directory hands an "
                 "attacker the key for CVE-2026-129245; rotate admin "
                 "passwords and upgrade so the key leaves the data directory"])
    return (None,
            ["security/config.xml stores a custom remember-me key (value not "
             "shown) — rotate admin passwords if the data directory was ever "
             "exposed, since the file read reveals whatever key is stored"])


def hunt_stored_queries(data_dir):
    """Hunt a data dir for planted or suspicious WFS stored queries.

    Returns (hits, notes). A hit is a dict with file, reason and
    detail. Legitimate stored queries exist on real deployments, so
    only content and naming footprints are flagged, never mere
    existence.
    """
    data_dir = Path(data_dir)
    hits = []
    checked = 0
    query_dirs = [data_dir / "wfs" / "query"]
    workspaces = data_dir / "workspaces"
    if workspaces.is_dir():
        for workspace in workspaces.iterdir():
            if workspace.is_dir():
                query_dirs.append(workspace / "wfs" / "query")
    for query_dir in query_dirs:
        if not query_dir.is_dir():
            continue
        for path in sorted(query_dir.rglob("*.xml")):
            if not path.is_file():
                continue
            checked += 1
            reasons = []
            try:
                content = path.read_text(errors="replace")
            except OSError:
                continue
            lowered = content.lower()
            if "xi:include" in lowered:
                reasons.append("contains xi:include")
            if "file:///" in lowered:
                reasons.append("contains file:/// reference")
            if "users.xml" in lowered or "config.xml" in lowered:
                reasons.append("references users.xml or config.xml")
            if POC_QUERY_NAME.search(path.stem):
                reasons.append("name matches the public PoC naming pattern gssec + 24 hex chars")
            if reasons:
                hits.append({"file": str(path), "reason": "; ".join(reasons)})
    notes = ["checked %d stored quer%s under %s"
             % (checked, "y" if checked == 1 else "ies", data_dir)]
    return hits, notes


def hunt_jdbc_services(data_dir):
    """Hunt a data dir for unexpected JDBC user/role services.

    The chain's last step registers a JDBC user service pointing at
    an HSQLDB file (or, in the Eye Security variant, a SQLite URL
    with extension loading). Returns (hits, notes).
    """
    data_dir = Path(data_dir)
    hits = []
    checked = 0
    for sub in ("security/usergroup", "security/role"):
        base = data_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.xml")):
            if not path.is_file():
                continue
            checked += 1
            try:
                content = path.read_text(errors="replace")
            except OSError:
                continue
            lowered = content.lower()
            reasons = []
            if "hsqldb" in lowered:
                reasons.append("references HSQLDB")
            if "sqlite" in lowered:
                reasons.append("references SQLite")
            if "enable_load_extension" in lowered:
                reasons.append("enables SQLite extension loading")
            if "jdbc:" in lowered:
                reasons.append("configures a JDBC URL")
            if reasons:
                hits.append({"file": str(path), "reason": "; ".join(reasons)})
    notes = ["checked %d JDBC user/role service config%s under %s"
             % (checked, "s" if checked != 1 else "", data_dir)]
    return hits, notes


def hunt_data_dir(data_dir):
    """Run every data-dir hunt. Returns (findings, notes)."""
    findings = []
    notes = []
    key_finding, key_notes = check_rememberme_key(data_dir)
    notes.extend(key_notes)
    if key_finding:
        findings.append({"kind": key_finding,
                         "file": str(Path(data_dir) / "security" / "config.xml"),
                         "reason": "default remember-me key still stored"})
    query_hits, query_notes = hunt_stored_queries(data_dir)
    notes.extend(query_notes)
    for hit in query_hits:
        findings.append({"kind": "SUSPICIOUS-STORED-QUERY", **hit})
    jdbc_hits, jdbc_notes = hunt_jdbc_services(data_dir)
    notes.extend(jdbc_notes)
    for hit in jdbc_hits:
        findings.append({"kind": "SUSPICIOUS-JDBC-SERVICE", **hit})
    return findings, notes


def find_data_dir(root):
    """Locate a GeoServer data directory under root.

    A data directory holds security/config.xml. The path given to
    --local-dir may be the install root, the data dir itself, or a
    parent holding either, so search for it instead of assuming.
    Returns a Path or None.
    """
    root = Path(root)
    if (root / "security" / "config.xml").is_file():
        return root
    for path in _iter_files(root):
        if path.name == "config.xml" and path.parent.name == "security":
            return path.parent.parent
    return None


def read_local_dir(path):
    """Inspect a local GeoServer install and/or data dir.

    Returns (version, extensions, findings, notes). The path may be
    an install root (WEB-INF/lib), a data directory (security/, wfs/)
    or a parent holding either.
    """
    root = Path(path)
    notes = []
    if not root.exists():
        return None, set(), [], ["local path %s does not exist" % path]
    version, version_notes = find_install_version(root)
    notes.extend(version_notes)
    extensions = detect_extensions(root)
    if extensions:
        notes.append("extensions detected from WEB-INF/lib: %s"
                     % ", ".join(sorted(extensions)))
    else:
        notes.append("no extension jars detected in WEB-INF/lib "
                     "(extension CVEs grade NOT-EXPOSED unless flagged)")
    data_dir = find_data_dir(root)
    if data_dir is None:
        notes.append("no GeoServer data directory found under %s" % path)
        return version, extensions, [], notes
    if data_dir != root:
        notes.append("data directory found at %s" % data_dir)
    findings, hunt_notes = hunt_data_dir(data_dir)
    notes.extend(hunt_notes)
    return version, extensions, findings, notes


# ---------------------------------------------------------------------------
# Access-log hunting
# ---------------------------------------------------------------------------

LOG_PATTERNS = [
    (re.compile(r"service=[^&\s]*(/|%2f)[^&\s]*wfs", re.IGNORECASE),
     "prefixed service name (x/WFS bypass probe, CVE-2026-129243)"),
    (re.compile(r"request=(CreateStoredQuery|DescribeStoredQueries|DropStoredQuery)",
                re.IGNORECASE),
     "stored-query create/describe/drop call"),
    (re.compile(r"GetFeatureById[^\"\s]*(%27|%3C|xi:include|['<])", re.IGNORECASE),
     "GetFeatureById request carrying quote, angle bracket or xi:include (CVE-2026-120705)"),
    (re.compile(re.escape(POC_USER_AGENT)),
     "public PoC User-Agent GeoServer-RCE-PoC"),
    (re.compile(r"gssec[0-9a-f]{24}", re.IGNORECASE),
     "stored query named gssec + 24 hex chars (public PoC naming)"),
    (re.compile(r"File name too long", re.IGNORECASE),
     "overlong stored-query error response (CVE-2026-129244)"),
    (re.compile(r'"(PUT|POST)\s+[^"\s]*/geoserver/rest/(resource|security)', re.IGNORECASE),
     "REST resource/security write after a forged admin session (CVE-2026-129242)"),
]


def _open_log(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def scan_access_log(path):
    """Grep an access log for the chain's footprints.

    Returns (hits, notes). A hit is the matching line, trimmed, with
    the pattern that matched. Long lines are truncated so a single
    overlong stored-query ID does not flood the output.
    """
    target = Path(path)
    if not target.exists():
        return [], ["access log %s does not exist" % path]
    hits = []
    lines = 0
    try:
        handle = _open_log(target)
    except OSError as exc:
        return [], ["cannot open access log %s (%s)" % (path, exc)]
    with handle:
        for line in handle:
            lines += 1
            stripped = line.strip()
            if not stripped:
                continue
            for pattern, label in LOG_PATTERNS:
                if pattern.search(stripped):
                    hits.append({"line": stripped[:500], "pattern": label})
                    break
            if len(hits) >= 100:
                break
            # An overlong WFS request line is itself a footprint of the
            # path-disclosure step, even without a keyword match.
            if len(stripped) > 4000 and ("/ows" in stripped or "/wfs" in stripped):
                hits.append({"line": stripped[:500],
                             "pattern": "overlong OWS/WFS request line (>4000 chars, CVE-2026-129244)"})
                if len(hits) >= 100:
                    break
    notes = ["scanned %d lines of %s, %d matching line%s"
             % (lines, path, len(hits), "s" if len(hits) != 1 else "")]
    if len(hits) >= 100:
        notes.append("hit cap reached (100), refine the search")
    return hits, notes


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def grade_one(entry, extensions=None):
    """Grade one inventory entry.

    Entry keys: "version" (string), "url" (GeoServer root URL),
    "local_dir" (install or data dir path). Optional: "access_log"
    path, "ioc_dir" path, "extensions" list, "geotools_version".
    Returns a result dict.
    """
    result = {"host": entry.get("host") or entry.get("url") or
              entry.get("local_dir") or entry.get("version") or "?"}
    version = None
    notes = []
    findings = []
    entry_extensions = set(entry.get("extensions") or [])
    if extensions:
        entry_extensions |= set(extensions)
    geotools_version = None
    if entry.get("geotools_version"):
        geotools_version = parse_library_version(entry["geotools_version"])
        if geotools_version is None:
            notes.append("geotools_version %r is not parseable"
                         % entry["geotools_version"])
    if "version" in entry:
        version, bare = parse_version(entry["version"])
        if version is None:
            notes.append("version %r is not parseable%s"
                         % (entry["version"],
                            " (bare version, patch level unknown)" if bare else ""))
        verdict, rows = grade_all(version, entry_extensions, geotools_version)
        result["verdict"] = verdict
        result["rows"] = rows
    elif "url" in entry:
        verdict, detail, url_notes = probe_url(entry["url"])
        result["verdict"] = verdict
        result["detail"] = detail
        notes.extend(url_notes)
    elif "local_dir" in entry:
        version, detected, local_findings, local_notes = read_local_dir(entry["local_dir"])
        entry_extensions |= detected
        findings.extend(local_findings)
        notes.extend(local_notes)
        verdict, rows = grade_all(version, entry_extensions, geotools_version)
        result["verdict"] = verdict
        result["rows"] = rows
    else:
        return dict(result, verdict="UNKNOWN",
                    detail="entry has no version, url or local_dir",
                    notes=notes)
    if version is not None:
        result["version"] = fmt_version(version)
    result["notes"] = notes
    log_path = entry.get("access_log")
    if log_path:
        hits, log_notes = scan_access_log(log_path)
        notes.extend(log_notes)
        if hits:
            findings.extend({"kind": "ACCESS-LOG-HIT", **hit} for hit in hits)
            if result.get("verdict") == "PATCHED":
                result["verdict"] = "VULNERABLE"
                notes.append("access log shows exploitation footprints even "
                             "though the version is patched — patching does "
                             "not undo a break-in")
    ioc_dir = entry.get("ioc_dir")
    if ioc_dir:
        ioc_findings, ioc_notes = hunt_data_dir(ioc_dir)
        findings.extend(ioc_findings)
        notes.extend(ioc_notes)
    if findings:
        result["findings"] = findings
        if result.get("verdict") == "PATCHED":
            result["verdict"] = "VULNERABLE"
            notes.append("local footprints found even though the version is "
                         "patched — hunt, because the actor was in before "
                         "the patch existed")
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Detection-only triage for the GeoServer November 2026 "
                    "security batch (CVE-2026-129245 and eighteen more). "
                    "Never sends payloads or POSTs.")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--version", metavar="VERSION",
                       help="grade a version string, e.g. 2.28.5")
    group.add_argument("--version-file", metavar="FILE",
                       help="read the version from a file (a version string, "
                            "or a gs-main-*.jar filename)")
    group.add_argument("--url", metavar="URL",
                       help="GeoServer root URL, e.g. https://host/geoserver "
                            "(two plain GETs only; the version is not "
                            "disclosed without authentication)")
    group.add_argument("--local-dir", metavar="DIR",
                       help="local GeoServer install and/or data directory")
    group.add_argument("--inventory-json", metavar="FILE",
                       help="grade a fleet from a JSON list of entries")
    group.add_argument("--list", action="store_true",
                       help="print the CVE table and exit")
    parser.add_argument("--geotools-version", metavar="VERSION",
                        help="also grade an embedded GeoTools gt-metadata version")
    parser.add_argument("--access-log", metavar="PATH",
                        help="hunt an access log for the chain's footprints")
    parser.add_argument("--ioc-dir", metavar="PATH",
                        help="hunt a GeoServer data directory for planted "
                             "stored queries, the default remember-me key "
                             "and unexpected JDBC services")
    parser.add_argument("--wps", action="store_true",
                        help="the WPS extension is installed")
    parser.add_argument("--wps-download", action="store_true",
                        help="the WPS Download extension is installed")
    parser.add_argument("--geowebcache", action="store_true",
                        help="GeoWebCache is installed")
    parser.add_argument("--geofence", action="store_true",
                        help="the GeoFence extension is installed")
    parser.add_argument("--acl", action="store_true",
                        help="the ACL plugin is installed")
    parser.add_argument("--ogcapi-styles", action="store_true",
                        help="the OGC API Styles community module is installed")
    parser.add_argument("--jwt-headers", action="store_true",
                        help="the JWT Headers community module is installed")
    parser.add_argument("--csw", action="store_true",
                        help="the CSW extension is installed")
    parser.add_argument("--printing", action="store_true",
                        help="the printing extension is installed")
    parser.add_argument("--all-extensions", action="store_true",
                        help="grade every extension CVE as applicable")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    return parser


def _extensions_from_args(args):
    extensions = set()
    for gate in ("wps", "wps-download", "geowebcache", "geofence", "acl",
                 "ogcapi-styles", "jwt-headers", "csw", "printing"):
        if getattr(args, gate.replace("-", "_")):
            extensions.add(gate)
    if args.all_extensions:
        extensions |= set(EXTENSION_JARS)
    return extensions


def _print_human(result):
    print("host: %s" % result.get("host", "?"))
    if "version" in result:
        print("version: %s" % result["version"])
    print("verdict: %s" % result["verdict"])
    if "detail" in result:
        print("detail: %s" % result["detail"])
    for row in result.get("rows", []):
        score = " (CVSS %s)" % row["score"] if row.get("score") else ""
        print("  %s [%s%s] %s — %s"
              % (row["cve"], row["severity"], score, row["verdict"], row["title"]))
        print("      %s" % row["detail"])
    for note in result.get("notes", []):
        print("note: %s" % note)
    for finding in result.get("findings", []):
        print("finding [%s]: %s — %s"
              % (finding.get("kind", "?"), finding.get("file", finding.get("line", "?")),
                 finding.get("reason", finding.get("pattern", ""))))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    extensions = _extensions_from_args(args)
    geotools_version = None
    if args.geotools_version:
        geotools_version = parse_library_version(args.geotools_version)
        if geotools_version is None:
            print("geotools_version %r is not parseable" % args.geotools_version,
                  file=sys.stderr)
            return 3

    if args.list:
        print("GeoServer November 2026 batch — fixed in 3.0.2 / 2.28.6 / 2.27.7 unless noted")
        for entry in OCTOBER_BATCH:
            score = " (CVSS %s)" % entry["score"] if entry.get("score") else ""
            print("  %s [%s%s] %s — %s"
                  % (entry["cve"], entry["severity"], score,
                     entry["component"], entry["title"]))
        print("Fixed in earlier releases:")
        for entry in EARLIER_FIXED:
            fixed = ", ".join("%s %s" % (line, fmt_version(ver))
                              for line, ver in entry["fixed"].items())
            print("  %s [%s] %s — fixed in %s"
                  % (entry["cve"], entry["severity"], entry["title"], fixed))
        print("GeoTools gt-metadata (CVE-2026-120705): fixed in 33.7 / 34.6 / 35.2")
        return 0

    results = []
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print("cannot read inventory %s (%s)" % (args.inventory_json, exc),
                  file=sys.stderr)
            return 3
        if not isinstance(entries, list):
            print("inventory %s is not a JSON list" % args.inventory_json,
                  file=sys.stderr)
            return 3
        for entry in entries:
            results.append(grade_one(entry, extensions))
    else:
        entry = {}
        if args.version:
            entry["version"] = args.version
        elif args.version_file:
            try:
                entry["version"] = Path(args.version_file).read_text().strip()
            except OSError as exc:
                print("cannot read version file %s (%s)" % (args.version_file, exc),
                      file=sys.stderr)
                return 3
        elif args.url:
            entry["url"] = args.url
        elif args.local_dir:
            entry["local_dir"] = args.local_dir
        else:
            parser.print_usage(sys.stderr)
            print("give one of --version, --version-file, --url, --local-dir, "
                  "--inventory-json or --list", file=sys.stderr)
            return 3
        if args.geotools_version:
            entry["geotools_version"] = args.geotools_version
        if args.access_log:
            entry["access_log"] = args.access_log
        if args.ioc_dir:
            entry["ioc_dir"] = args.ioc_dir
        results.append(grade_one(entry, extensions))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            _print_human(result)
            print()

    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
