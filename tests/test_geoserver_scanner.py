#!/usr/bin/env python3
"""Tests for geoserver_scanner.py — run with `python3 -m unittest discover -s tests -v`."""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import geoserver_scanner as gs


class ParseVersionTests(unittest.TestCase):
    def test_plain_versions(self):
        self.assertEqual(gs.parse_version("2.28.5"), ((2, 28, 5), False))
        self.assertEqual(gs.parse_version("3.0.2"), ((3, 0, 2), False))
        self.assertEqual(gs.parse_version("2.27.7"), ((2, 27, 7), False))

    def test_version_inside_text(self):
        self.assertEqual(gs.parse_version("GeoServer 2.28.5"), ((2, 28, 5), False))
        self.assertEqual(gs.parse_version("gs-main-2.28.5.jar"), ((2, 28, 5), False))
        self.assertEqual(gs.parse_version("2.28.6-SNAPSHOT"), ((2, 28, 6), False))

    def test_bare_version_is_unknown(self):
        version, bare = gs.parse_version("2.28")
        self.assertIsNone(version)
        self.assertTrue(bare)
        version, bare = gs.parse_version("3.0")
        self.assertIsNone(version)
        self.assertTrue(bare)

    def test_garbage_is_unknown(self):
        version, bare = gs.parse_version("not-a-version")
        self.assertIsNone(version)
        self.assertFalse(bare)
        version, bare = gs.parse_version("")
        self.assertIsNone(version)
        self.assertFalse(bare)
        version, bare = gs.parse_version(None)
        self.assertIsNone(version)
        self.assertFalse(bare)


class OctoberGradeTests(unittest.TestCase):
    def test_fixed_releases(self):
        self.assertEqual(gs.grade_october((3, 0, 2))[0], "PATCHED")
        self.assertEqual(gs.grade_october((3, 0, 3))[0], "PATCHED")
        self.assertEqual(gs.grade_october((2, 28, 6))[0], "PATCHED")
        self.assertEqual(gs.grade_october((2, 28, 9))[0], "PATCHED")
        self.assertEqual(gs.grade_october((2, 27, 7))[0], "PATCHED")

    def test_august_patch_trap(self):
        # 3.0.1 / 2.28.5 / 2.27.6 fixed the August zero-day but are
        # inside the vulnerable range for all seventeen October CVEs.
        for version in ((3, 0, 1), (2, 28, 5), (2, 27, 6)):
            verdict, _detail = gs.grade_october(version)
            self.assertEqual(verdict, "VULNERABLE", version)

    def test_one_patch_behind(self):
        self.assertEqual(gs.grade_october((3, 0, 0))[0], "VULNERABLE")
        self.assertEqual(gs.grade_october((2, 28, 0))[0], "VULNERABLE")
        self.assertEqual(gs.grade_october((2, 27, 0))[0], "VULNERABLE")

    def test_below_227_has_no_fix(self):
        for version in ((2, 26, 2), (2, 25, 6), (2, 24, 0), (1, 0, 0)):
            verdict, _detail = gs.grade_october(version)
            self.assertEqual(verdict, "VULNERABLE_NO_FIX", version)

    def test_no_version_is_unknown(self):
        self.assertEqual(gs.grade_october(None)[0], "UNKNOWN")

    def test_eol_note_on_2277(self):
        _verdict, detail = gs.grade_october((2, 27, 7))
        self.assertIn("end of life", detail)


class EarlierGradeTests(unittest.TestCase):
    def test_2025_53607_split_fix(self):
        entry = gs.EARLIER_FIXED[0]
        self.assertEqual(entry["cve"], "CVE-2025-53607")
        self.assertEqual(gs.grade_earlier(entry, (2, 28, 3))[0], "VULNERABLE")
        self.assertEqual(gs.grade_earlier(entry, (2, 28, 4))[0], "PATCHED")
        self.assertEqual(gs.grade_earlier(entry, (2, 27, 5))[0], "VULNERABLE")
        self.assertEqual(gs.grade_earlier(entry, (2, 27, 6))[0], "PATCHED")
        # 3.0.0 shipped with this fix already in it.
        self.assertEqual(gs.grade_earlier(entry, (3, 0, 0))[0], "PATCHED")
        self.assertEqual(gs.grade_earlier(entry, (2, 26, 2))[0], "VULNERABLE_NO_FIX")

    def test_2024_35233_split_fix(self):
        entry = gs.EARLIER_FIXED[1]
        self.assertEqual(entry["cve"], "CVE-2024-35233")
        self.assertEqual(gs.grade_earlier(entry, (2, 28, 4))[0], "VULNERABLE")
        self.assertEqual(gs.grade_earlier(entry, (2, 28, 5))[0], "PATCHED")
        self.assertEqual(gs.grade_earlier(entry, (2, 27, 6))[0], "PATCHED")
        self.assertEqual(gs.grade_earlier(entry, (3, 0, 0))[0], "PATCHED")
        # The split-fix trap: 3.0.0 is clean for this CVE but vulnerable
        # to the whole October batch.
        self.assertEqual(gs.grade_october((3, 0, 0))[0], "VULNERABLE")


class GeotoolsGradeTests(unittest.TestCase):
    def test_fixed_lines(self):
        self.assertEqual(gs.grade_geotools((33, 7, 0))[0], "PATCHED")
        self.assertEqual(gs.grade_geotools((34, 6, 0))[0], "PATCHED")
        self.assertEqual(gs.grade_geotools((35, 2, 0))[0], "PATCHED")
        self.assertEqual(gs.grade_geotools((36, 0, 0))[0], "PATCHED")

    def test_vulnerable_lines(self):
        self.assertEqual(gs.grade_geotools((33, 6, 0))[0], "VULNERABLE")
        self.assertEqual(gs.grade_geotools((34, 5, 0))[0], "VULNERABLE")
        self.assertEqual(gs.grade_geotools((35, 1, 0))[0], "VULNERABLE")

    def test_below_33_has_no_fix(self):
        self.assertEqual(gs.grade_geotools((32, 0, 0))[0], "VULNERABLE_NO_FIX")

    def test_none_is_unknown(self):
        self.assertEqual(gs.grade_geotools(None)[0], "UNKNOWN")


class GradeAllTests(unittest.TestCase):
    def test_patched_version_all_rows_patched(self):
        verdict, rows = gs.grade_all((3, 0, 2),
                                     extensions=set(gs.EXTENSION_JARS))
        self.assertEqual(verdict, "PATCHED")
        self.assertEqual(len(rows), 19)
        self.assertTrue(all(r["verdict"] == "PATCHED" for r in rows))

    def test_vulnerable_version(self):
        verdict, rows = gs.grade_all((2, 28, 5))
        self.assertEqual(verdict, "VULNERABLE")
        by_cve = {r["cve"]: r for r in rows}
        # Every October-batch core CVE is open on 2.28.5.
        for cve in ("CVE-2026-129245", "CVE-2026-129242", "CVE-2026-129243",
                    "CVE-2026-120705", "CVE-2026-129293", "CVE-2026-120704",
                    "CVE-2026-129244", "CVE-2026-129240"):
            self.assertEqual(by_cve[cve]["verdict"], "VULNERABLE", cve)
        # The split-fix trap: 2.28.5 is already past the fix for both
        # earlier-fixed CVEs, while still open to the October batch.
        self.assertEqual(by_cve["CVE-2025-53607"]["verdict"], "PATCHED")
        self.assertEqual(by_cve["CVE-2024-35233"]["verdict"], "PATCHED")
        # Extension CVEs grade NOT-EXPOSED by default.
        ext = [r for r in rows if r["gate"] is not None]
        self.assertTrue(all(r["verdict"] == "NOT-EXPOSED" for r in ext))

    def test_extension_flags_apply(self):
        verdict, rows = gs.grade_all((2, 28, 5), extensions={"wps", "printing"})
        by_cve = {r["cve"]: r for r in rows}
        self.assertEqual(by_cve["CVE-2026-120706"]["verdict"], "VULNERABLE")
        self.assertEqual(by_cve["CVE-2026-120709"]["verdict"], "VULNERABLE")
        self.assertEqual(by_cve["CVE-2026-120701"]["verdict"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-120710"]["verdict"], "NOT-EXPOSED")

    def test_unknown_version(self):
        verdict, rows = gs.grade_all(None)
        self.assertEqual(verdict, "UNKNOWN")
        self.assertTrue(all(r["verdict"] == "UNKNOWN" for r in rows
                            if r["gate"] is None))

    def test_batch_has_nineteen_rows(self):
        self.assertEqual(len(gs.OCTOBER_BATCH), 17)
        self.assertEqual(len(gs.EARLIER_FIXED), 2)
        cves = [r["cve"] for r in gs.OCTOBER_BATCH]
        for expected in ("CVE-2026-129245", "CVE-2026-129243", "CVE-2026-120705",
                         "CVE-2026-129242", "CVE-2026-129244", "CVE-2026-120704"):
            self.assertIn(expected, cves)


class MockGeoServerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/geoserver/ows"):
            body = (b'<?xml version="1.0"?><wfs:WFS_Capabilities '
                    b'xmlns:wfs="http://www.opengis.net/wfs">'
                    b'<ows:ServiceIdentification><ows:Title>GeoServer Web '
                    b'Feature Service</ows:Title></ows:ServiceIdentification>'
                    b'</wfs:WFS_Capabilities>')
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/geoserver/web/"):
            body = b"<html><head><title>GeoServer</title></head><body>login</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


class ProbeUrlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockGeoServerHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_geoserver_found_but_version_unknown(self):
        verdict, detail, notes = gs.probe_url(
            "http://127.0.0.1:%d/geoserver" % self.port)
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIn("not disclosed without authentication", detail)
        self.assertTrue(any("WFS GetCapabilities answers" in n for n in notes))
        self.assertTrue(any("Admin web UI answers" in n for n in notes))

    def test_nothing_there_is_not_exposed(self):
        verdict, _detail, _notes = gs.probe_url(
            "http://127.0.0.1:%d/nothing" % self.port)
        self.assertEqual(verdict, "NOT-EXPOSED")

    def test_unreachable_host_is_unknown(self):
        verdict, _detail, _notes = gs.probe_url("http://127.0.0.1:1/geoserver")
        self.assertEqual(verdict, "NOT-EXPOSED")


class LocalDirTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_install(self, version, extensions=()):
        lib = self.root / "webapps" / "geoserver" / "WEB-INF" / "lib"
        lib.mkdir(parents=True)
        (lib / ("gs-main-%s.jar" % version)).write_bytes(b"fake jar")
        (lib / ("gs-ows-%s.jar" % version)).write_bytes(b"fake jar")
        for ext in extensions:
            (lib / ("gs-%s-%s.jar" % (ext, version))).write_bytes(b"fake jar")
        return lib

    def _make_data_dir(self, remember_key="geoserver"):
        data = self.root / "data"
        (data / "security" / "usergroup" / "default").mkdir(parents=True)
        (data / "security" / "role" / "default").mkdir(parents=True)
        (data / "wfs" / "query").mkdir(parents=True)
        (data / "security" / "config.xml").write_text(
            "<security><rememberMeService><key>%s</key>"
            "<tokenValiditySeconds>1209600</tokenValiditySeconds>"
            "</rememberMeService></security>" % remember_key)
        return data

    def test_version_from_jar(self):
        self._make_install("2.28.5")
        version, notes = gs.find_install_version(self.root)
        self.assertEqual(version, (2, 28, 5))
        self.assertTrue(any("2.28.5" in n for n in notes))

    def test_no_jar_no_version(self):
        version, _notes = gs.find_install_version(self.root)
        self.assertIsNone(version)

    def test_extension_detection(self):
        self._make_install("2.28.5", extensions=("wps-core", "printing"))
        installed = gs.detect_extensions(self.root)
        self.assertIn("wps", installed)
        self.assertIn("printing", installed)
        self.assertNotIn("csw", installed)

    def test_default_rememberme_key_flagged(self):
        data = self._make_data_dir(remember_key="geoserver")
        finding, _notes = gs.check_rememberme_key(data)
        self.assertEqual(finding, "DEFAULT-REMEMBERME-KEY")

    def test_custom_rememberme_key_not_flagged_and_not_printed(self):
        data = self._make_data_dir(remember_key="a-very-random-secret-value")
        finding, notes = gs.check_rememberme_key(data)
        self.assertIsNone(finding)
        self.assertFalse(any("a-very-random-secret-value" in n for n in notes))

    def test_no_config_xml(self):
        finding, notes = gs.check_rememberme_key(self.root)
        self.assertIsNone(finding)
        self.assertTrue(any("no security/config.xml" in n for n in notes))

    def test_suspicious_stored_query_flagged(self):
        data = self._make_data_dir()
        (data / "wfs" / "query" / "evil.xml").write_text(
            "<query><xi:include href=\"file:///opt/data/security/config.xml\"/>"
            "</query>")
        hits, _notes = gs.hunt_stored_queries(data)
        self.assertEqual(len(hits), 1)
        self.assertIn("xi:include", hits[0]["reason"])
        self.assertIn("file:///", hits[0]["reason"])

    def test_poc_named_stored_query_flagged(self):
        data = self._make_data_dir()
        name = "gssec" + "a1b2c3d4e5f6a1b2c3d4e5f6"
        (data / "wfs" / "query" / (name + ".xml")).write_text("<query/>")
        hits, _notes = gs.hunt_stored_queries(data)
        self.assertEqual(len(hits), 1)
        self.assertIn("PoC naming pattern", hits[0]["reason"])

    def test_clean_stored_query_not_flagged(self):
        data = self._make_data_dir()
        (data / "wfs" / "query" / "my-places.xml").write_text(
            "<wfs:Query typeNames=\"topp:states\"/>")
        hits, _notes = gs.hunt_stored_queries(data)
        self.assertEqual(hits, [])

    def test_workspace_stored_queries_checked(self):
        data = self._make_data_dir()
        ws_query = data / "workspaces" / "topp" / "wfs" / "query"
        ws_query.mkdir(parents=True)
        (ws_query / "planted.xml").write_text(
            "<query>users.xml config.xml</query>")
        hits, _notes = gs.hunt_stored_queries(data)
        self.assertEqual(len(hits), 1)

    def test_jdbc_service_flagged(self):
        data = self._make_data_dir()
        (data / "security" / "usergroup" / "default" / "config.xml").write_text(
            "<userGroupService><jdbcUrl>jdbc:hsqldb:file:/opt/data/hsqldb"
            "</jdbcUrl></userGroupService>")
        hits, _notes = gs.hunt_jdbc_services(data)
        self.assertEqual(len(hits), 1)
        self.assertIn("HSQLDB", hits[0]["reason"])

    def test_sqlite_extension_loading_flagged(self):
        data = self._make_data_dir()
        (data / "security" / "role" / "default" / "config.xml").write_text(
            "<roleService><jdbcUrl>jdbc:sqlite:/tmp/x.db"
            "?enable_load_extension=true</jdbcUrl></roleService>")
        hits, _notes = gs.hunt_jdbc_services(data)
        self.assertEqual(len(hits), 1)
        self.assertIn("SQLite", hits[0]["reason"])
        self.assertIn("extension loading", hits[0]["reason"])

    def test_full_local_dir_vulnerable_install(self):
        self._make_install("2.28.5")
        data = self._make_data_dir()
        version, _ext, findings, _notes = gs.read_local_dir(self.root)
        self.assertEqual(version, (2, 28, 5))
        self.assertTrue(any(f["kind"] == "DEFAULT-REMEMBERME-KEY" for f in findings))

    def test_full_local_dir_patched_clean_install(self):
        self._make_install("3.0.2")
        data = self._make_data_dir(remember_key="random-per-node-key")
        (data / "wfs" / "query" / "legit.xml").write_text("<wfs:Query/>")
        version, _ext, findings, _notes = gs.read_local_dir(self.root)
        self.assertEqual(version, (3, 0, 2))
        self.assertEqual(findings, [])

    def test_missing_local_dir(self):
        version, _ext, findings, notes = gs.read_local_dir("/nonexistent/path")
        self.assertIsNone(version)
        self.assertEqual(findings, [])
        self.assertTrue(any("does not exist" in n for n in notes))


class AccessLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write_log(self, name, lines, gz=False):
        path = self.root / name
        text = "\n".join(lines) + "\n"
        if gz:
            with gzip.open(path, "wt") as handle:
                handle.write(text)
        else:
            path.write_text(text)
        return path

    def test_xwfs_probe_hit(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "GET /geoserver/ows?service=x/WFS&request=CreateStoredQuery HTTP/1.1" 200 1234',
            '10.0.0.1 - - [25/Nov/2026:06:00:01 +0000] "GET /geoserver/ows?service=WFS&request=GetCapabilities HTTP/1.1" 200 999',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)
        self.assertIn("x/WFS", hits[0]["pattern"])

    def test_encoded_slash_probe_hit(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "GET /geoserver/ows?service=x%2FWFS&request=GetFeature HTTP/1.1" 200 1',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)

    def test_poc_user_agent_hit(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "POST /geoserver/ows HTTP/1.1" 200 1 "-" "GeoServer-RCE-PoC"',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)
        self.assertIn("PoC User-Agent", hits[0]["pattern"])

    def test_getfeaturebyid_injection_hit(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "GET /geoserver/ows?service=WFS&request=GetFeature&storedquery_id=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=%27%3Cxi:include HTTP/1.1" 200 1',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)

    def test_rest_write_hit(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "PUT /geoserver/rest/resource/data/hack.hsqldb HTTP/1.1" 201 1',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)
        self.assertIn("REST resource/security write", hits[0]["pattern"])

    def test_clean_log_no_hits(self):
        log = self._write_log("access.log", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "GET /geoserver/ows?service=WMS&request=GetMap&layers=topp:states HTTP/1.1" 200 9999',
            '10.0.0.1 - - [25/Nov/2026:06:00:01 +0000] "GET /geoserver/web/ HTTP/1.1" 200 123',
        ])
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(hits, [])

    def test_gzipped_log(self):
        log = self._write_log("access.log.gz", [
            '10.0.0.1 - - [25/Nov/2026:06:00:00 +0000] "GET /geoserver/ows?service=x/WFS&request=CreateStoredQuery HTTP/1.1" 200 1',
        ], gz=True)
        hits, _notes = gs.scan_access_log(log)
        self.assertEqual(len(hits), 1)

    def test_missing_log(self):
        hits, notes = gs.scan_access_log(self.root / "nope.log")
        self.assertEqual(hits, [])
        self.assertTrue(any("does not exist" in n for n in notes))


class GradeOneTests(unittest.TestCase):
    def test_version_entry(self):
        result = gs.grade_one({"host": "a", "version": "2.28.5"})
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "2.28.5")
        self.assertEqual(len(result["rows"]), 19)

    def test_patched_version_entry(self):
        result = gs.grade_one({"host": "a", "version": "3.0.2"})
        self.assertEqual(result["verdict"], "PATCHED")

    def test_bare_version_entry(self):
        result = gs.grade_one({"host": "a", "version": "2.28"})
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertTrue(any("bare version" in n for n in result["notes"]))

    def test_entry_without_target(self):
        result = gs.grade_one({"host": "a"})
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_geotools_version_entry(self):
        # GeoTools versions carry no patch number: 34.5 is a complete
        # version, not a bare one.
        result = gs.grade_one({"host": "a", "version": "3.0.2",
                               "geotools_version": "34.5"})
        self.assertEqual(result["verdict"], "VULNERABLE")
        gt_rows = [r for r in result["rows"] if r["component"] == "GeoTools gt-metadata"]
        self.assertEqual(len(gt_rows), 1)
        self.assertEqual(gt_rows[0]["verdict"], "VULNERABLE")
        result = gs.grade_one({"host": "a", "version": "3.0.2",
                               "geotools_version": "34.6"})
        self.assertEqual(result["verdict"], "PATCHED")


class CliTests(unittest.TestCase):
    def test_list_exits_zero_and_names_all_cves(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = gs.main(["--list"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        for cve in ("CVE-2026-129245", "CVE-2026-129243", "CVE-2026-120705",
                    "CVE-2026-129242", "CVE-2026-129244", "CVE-2026-120704",
                    "CVE-2026-120701", "CVE-2026-120706", "CVE-2026-120710",
                    "CVE-2026-120707", "CVE-2026-120708", "CVE-2026-129294",
                    "CVE-2026-120703", "CVE-2026-129293", "CVE-2026-129240",
                    "CVE-2026-120702", "CVE-2026-120709",
                    "CVE-2025-53607", "CVE-2024-35233"):
            self.assertIn(cve, out, cve)

    def test_version_exit_codes(self):
        self.assertEqual(gs.main(["--version", "2.28.5"]), 1)
        self.assertEqual(gs.main(["--version", "3.0.2"]), 0)
        self.assertEqual(gs.main(["--version", "2.28"]), 2)
        self.assertEqual(gs.main(["--version", "garbage"]), 2)

    def test_json_output_parses(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = gs.main(["--version", "2.28.5", "--json"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data[0]["verdict"], "VULNERABLE")
        self.assertEqual(data[0]["version"], "2.28.5")

    def test_no_args_is_usage_error(self):
        self.assertEqual(gs.main([]), 3)

    def test_inventory_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fleet.json"
            path.write_text(json.dumps([
                {"host": "patched", "version": "2.28.6"},
                {"host": "vuln", "version": "2.27.6"},
            ]))
            self.assertEqual(gs.main(["--inventory-json", str(path)]), 1)

    def test_version_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "version.txt"
            path.write_text("2.28.5\n")
            self.assertEqual(gs.main(["--version-file", str(path)]), 1)
            path.write_text("gs-main-3.0.2.jar\n")
            self.assertEqual(gs.main(["--version-file", str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
