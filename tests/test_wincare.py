import json
import os
import sys
import tempfile
import time
import unittest
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class DataDirTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(Path(self._tmp.name) / "data")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()


class CleanerTests(DataDirTestCase):
    def test_quarantine_and_restore(self):
        from pccleaner.cleaner import (
            CleanItem, collect_items, quarantine_entries, quarantine_items,
            restore_entry,
        )
        from pccleaner.core import ScanTarget

        junk = Path(self._tmp.name) / "Temp"
        junk.mkdir()
        (junk / "a.tmp").write_bytes(b"x" * 100)
        (junk / "b.tmp").write_bytes(b"y" * 50)
        target = ScanTarget("user_temp", "User temporary files", str(junk), "safe")
        items = collect_items(target)
        self.assertEqual(len(items), 2)
        result = quarantine_items(items, allowed_roots=[junk])
        self.assertEqual(result["moved"], 2)
        self.assertEqual(result["freed_bytes"], 150)
        self.assertFalse((junk / "a.tmp").exists())
        entries = quarantine_entries()
        self.assertEqual(len(entries), 2)
        self.assertTrue(restore_entry(entries[0]["id"]))
        self.assertTrue(Path(entries[0]["original"]).exists())
        self.assertEqual(len(quarantine_entries()), 1)

    def test_blocked_and_outside_root_refused(self):
        from pccleaner.cleaner import CleanItem, quarantine_items

        junk = Path(self._tmp.name) / "Temp"
        junk.mkdir()
        outside = Path(self._tmp.name) / "Documents"
        outside.mkdir()
        doc = outside / "important.docx"
        doc.write_bytes(b"data")
        result = quarantine_items(
            [CleanItem(str(doc), 4, "x", "X")], allowed_roots=[junk])
        self.assertEqual(result["moved"], 0)
        self.assertTrue(doc.exists())
        # System path refused even for explicit duplicate copies.
        result = quarantine_items(
            [CleanItem(r"C:\Windows\System32\evil.dll", 1, "duplicates", "D")],
            allowed_roots=None)
        self.assertEqual(result["moved"], 0)

    def test_purge_expired_only(self):
        from pccleaner.cleaner import (
            CleanItem, purge_expired, quarantine_entries, quarantine_items,
        )

        junk = Path(self._tmp.name) / "Temp"
        junk.mkdir()
        f = junk / "old.tmp"
        f.write_bytes(b"z" * 10)
        quarantine_items([CleanItem(str(f), 10, "user_temp", "Temp")],
                         allowed_roots=[junk])
        self.assertEqual(purge_expired(30)["purged"], 0)  # fresh entry kept
        # Age the entry artificially.
        from pccleaner import cleaner

        entries = cleaner._read_manifest()
        entries[0]["at"] = int(time.time()) - 40 * 86400
        cleaner._write_manifest(entries)
        self.assertEqual(purge_expired(30)["purged"], 1)
        self.assertEqual(quarantine_entries(), [])


class PairingTests(DataDirTestCase):
    def test_pair_validate_revoke(self):
        from pccleaner.pairing import PairingManager

        pm = PairingManager()
        code = pm.new_code()
        self.assertEqual(len(code), 6)
        self.assertIsNone(pm.pair("000000" if code != "000000" else "111111", "Phone"))
        result = pm.pair(code, "Galaxy S24")
        self.assertIsNotNone(result)
        token = result["token"]
        self.assertIsNotNone(pm.validate(token))
        self.assertIsNone(pm.validate("wrong-token"))
        # Code is one-time.
        self.assertIsNone(pm.pair(code, "Other"))
        # Stored file never contains the raw token.
        from pccleaner.storage import data_dir

        stored = (data_dir() / "devices.json").read_text()
        self.assertNotIn(token, stored)
        self.assertTrue(pm.revoke(result["device_id"]))
        self.assertIsNone(pm.validate(token))

    def test_attempt_limit_and_expiry(self):
        from pccleaner.pairing import PairingManager

        pm = PairingManager()
        code = pm.new_code()
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.assertIsNone(pm.pair(wrong, "Phone"))
        self.assertIsNone(pm.pair(code, "Phone"))  # locked after 5 attempts
        pm2 = PairingManager()
        code2 = pm2.new_code()
        pm2._code_expires = time.time() - 1
        self.assertIsNone(pm2.pair(code2, "Phone"))


class PairingPersistenceTests(DataDirTestCase):
    """0.1.5: pairing is permanent until revoked; transient store
    problems must never look like a revoke (the dropped-connection bug)."""

    def _paired(self):
        from pccleaner.pairing import PairingManager
        pm = PairingManager()
        result = pm.pair(pm.new_code(), "Test Phone")
        self.assertIsNotNone(result)
        return pm, result

    def test_survives_restart_and_never_expires(self):
        from pccleaner.pairing import PairingManager
        from pccleaner.storage import data_dir
        _pm, result = self._paired()
        # Simulate PC app restart/update: brand-new manager, same data dir.
        pm2 = PairingManager()
        status, device = pm2.validate_status(result["token"])
        self.assertEqual(status, "ok")
        self.assertEqual(device["device_id"], result["device_id"])
        # Even an old record whose 90-day expires_at has passed stays valid.
        path = data_dir() / "devices.json"
        rows = json.loads(path.read_text())
        rows[0]["expires_at"] = int(time.time()) - 86400
        path.write_text(json.dumps(rows))
        self.assertEqual(PairingManager().validate_status(result["token"])[0], "ok")

    def test_revoked_is_definitive_and_distinct(self):
        from pccleaner.pairing import PairingManager
        pm, result = self._paired()
        self.assertEqual(pm.validate_status("")[0], "no_token")
        self.assertEqual(pm.validate_status("never-paired")[0], "revoked")
        self.assertTrue(pm.revoke(result["device_id"]))
        self.assertEqual(PairingManager().validate_status(result["token"])[0],
                         "revoked")

    def test_corrupt_store_is_transient_not_revoked(self):
        from pccleaner.pairing import PairingManager
        from pccleaner.storage import data_dir, ensure_data_dir
        _pm, result = self._paired()
        (data_dir() / "devices.json").write_text("{torn write")
        status, device = PairingManager().validate_status(result["token"])
        self.assertEqual(status, "store_error")  # phone reconnects, keeps token
        self.assertIsNone(device)
        # Pairing again preserves the corrupt file aside instead of wiping it.
        pm = PairingManager()
        self.assertIsNotNone(pm.pair(pm.new_code(), "Phone 2"))
        backups = list(data_dir().glob("devices.corrupt-*.json"))
        self.assertEqual(len(backups), 1)
        self.assertIn("torn write", backups[0].read_text())

    def test_concurrent_validate_never_fails(self):
        # Regression: screen/status/file polls validate concurrently;
        # the old shared-tmp rewrite raced and produced false 401s.
        import threading
        from pccleaner.pairing import PairingManager
        from pccleaner.storage import data_dir
        _pm, result = self._paired()
        failures = []

        def hammer():
            pm = PairingManager()
            for _ in range(60):
                if pm.validate_status(result["token"])[0] != "ok":
                    failures.append(1)

        threads = [threading.Thread(target=hammer) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(failures, [])
        rows = json.loads((data_dir() / "devices.json").read_text())
        self.assertEqual(len(rows), 1)

    def test_rapid_validate_does_not_rewrite_store(self):
        from pccleaner.storage import data_dir
        pm, result = self._paired()
        path = data_dir() / "devices.json"
        before = path.read_text()
        for _ in range(20):
            self.assertIsNotNone(pm.validate(result["token"]))
        self.assertEqual(path.read_text(), before)  # last_seen throttled

    def test_server_revoked_vs_required_bodies(self):
        from pccleaner.remote_server import RemoteServer
        server = RemoteServer(port=18776)
        server.start()
        try:
            result = server.pairing.pair(server.pairing.new_code(), "Phone")
            self.assertIsNotNone(result)

            def status_code(headers):
                req = urllib.request.Request(
                    "http://127.0.0.1:18776/api/status", headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, resp.read().decode()
                except urllib.error.HTTPError as e:
                    return e.code, e.read().decode()

            code, _ = status_code({"Authorization": f"Bearer {result['token']}"})
            self.assertEqual(code, 200)
            code, body = status_code({})
            self.assertEqual((code, json.loads(body)["error"]),
                             (401, "pairing_required"))
            server.pairing.revoke(result["device_id"])
            code, body = status_code({"Authorization": f"Bearer {result['token']}"})
            self.assertEqual((code, json.loads(body)["error"]),
                             (401, "pairing_revoked"))
        finally:
            server.stop()


class HealthTests(unittest.TestCase):
    def test_formula(self):
        from pccleaner.health import health_score

        perfect = health_score(0, 80, 40, 3, 0)
        self.assertEqual(perfect["score"], 100)
        bad = health_score(5 * 1024**3, 3, 95, 30, 20)
        self.assertEqual(bad["score"], 100 - 10 - 25 - 15 - 15 - 10)  # 5 GB junk = -10
        self.assertEqual(bad["label"], "Needs attention")
        mid = health_score(600 * 1024**2, 20, 75, 10, 2)
        self.assertEqual(mid["score"], 100 - 1 - 6 - 5 - 2 - 2)


class StorageUpgradeTests(DataDirTestCase):
    def test_upgrade_preserves_everything(self):
        """Seed v1 settings + pairing + quarantine, run migration (upgrade
        path), assert settings/pairing/quarantine/log all intact."""
        from pccleaner.cleaner import CleanItem, quarantine_entries, quarantine_items
        from pccleaner.pairing import PairingManager
        from pccleaner.storage import data_dir, ensure_data_dir, load_settings

        ensure_data_dir()
        # v1 settings file (old schema, custom values).
        (data_dir() / "settings.json").write_text(json.dumps({
            "schema_version": 1,
            "retention_days": 45,
            "temp_min_age_days": 3,
            "total_freed_bytes": 123456,
        }))
        pm = PairingManager()
        paired = pm.pair(pm.new_code(), "My Phone")
        junk = Path(self._tmp.name) / "Temp"
        junk.mkdir()
        f = junk / "keep.tmp"
        f.write_bytes(b"q" * 10)
        quarantine_items([CleanItem(str(f), 10, "user_temp", "Temp")],
                         allowed_roots=[junk])

        settings = load_settings()  # triggers migration
        self.assertEqual(settings["schema_version"], 2)
        self.assertEqual(settings["quarantine_retention_days"], 45)
        self.assertEqual(settings["temp_min_age_days"], 3)
        self.assertEqual(settings["total_freed_bytes"], 123456)
        self.assertEqual(settings["remote_port"], 8765)
        # Backup of the old schema exists.
        self.assertTrue(list((data_dir() / "backups").glob("settings-v1-*.json")))
        # Pairing + quarantine survived the upgrade.
        self.assertIsNotNone(PairingManager().validate(paired["token"]))
        self.assertEqual(len(quarantine_entries()), 1)

    def test_free_no_license_state_needed(self):
        from pccleaner.storage import DEFAULT_SETTINGS, load_settings

        settings = load_settings()
        self.assertNotIn("license", settings)
        self.assertNotIn("license", DEFAULT_SETTINGS)
        # Core features work with no license/activation state present.
        from pccleaner.health import health_score
        from pccleaner.pairing import PairingManager

        self.assertEqual(health_score()["score"], 100)
        self.assertIsNotNone(PairingManager().new_code())


class RemoteServerTests(DataDirTestCase):
    def test_pair_and_authenticated_endpoints(self):
        from pccleaner.remote_server import RemoteServer

        server = RemoteServer(port=0)
        # Bind an ephemeral port for the test.
        import pccleaner.remote_server as rs

        original = rs.ThreadingHTTPServer
        server.port = 18765
        server.start()
        try:
            base = "http://127.0.0.1:18765"
            # Unauthenticated is refused.
            try:
                urllib.request.urlopen(base + "/api/status", timeout=5)
                self.fail("expected 401")
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 401)
            code = server.pairing.new_code()
            req = urllib.request.Request(
                base + "/api/pair",
                data=json.dumps({"code": code, "device_name": "Test Phone"}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                paired = json.loads(resp.read())
            token = paired["token"]
            req = urllib.request.Request(
                base + "/api/status",
                headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                status = json.loads(resp.read())
            self.assertIn("host", status)
            req = urllib.request.Request(
                base + "/api/launchers",
                headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertIsInstance(json.loads(resp.read()), list)
        finally:
            server.stop()


class FileTransferTests(DataDirTestCase):
    def setUp(self):
        super().setUp()
        self._old_recv = os.environ.get("WINCARE_RECEIVED_DIR")
        self.recv = Path(self._tmp.name) / "received"
        os.environ["WINCARE_RECEIVED_DIR"] = str(self.recv)

    def tearDown(self):
        if self._old_recv is None:
            os.environ.pop("WINCARE_RECEIVED_DIR", None)
        else:
            os.environ["WINCARE_RECEIVED_DIR"] = self._old_recv
        super().tearDown()

    def _server_with_phone(self, port):
        from pccleaner.remote_server import RemoteServer

        server = RemoteServer(port=port)
        server.start()
        paired = server.pairing.pair(server.pairing.new_code(), "Test Phone")
        return server, paired

    def _upload(self, port, token, name, data):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/files/upload?name="
            + urllib.parse.quote(name),
            data=data, method="POST",
            headers={"Content-Type": "application/octet-stream",
                     **({"Authorization": f"Bearer {token}"} if token else {})})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())

    def test_sanitize_and_unique(self):
        from pccleaner.file_transfer import sanitize_filename, unique_path

        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename(r"..\..\evil.exe"), "evil.exe")
        self.assertEqual(sanitize_filename("CON.txt"), "CON_.txt")
        self.assertEqual(sanitize_filename(""), "file")
        self.assertNotIn("/", sanitize_filename("a/b/c.txt"))
        folder = Path(self._tmp.name) / "u"; folder.mkdir()
        (folder / "a.txt").write_text("x")
        (folder / "a (1).txt").write_text("x")
        self.assertEqual(unique_path(folder, "a.txt").name, "a (2).txt")

    def test_upload_auth_traversal_no_overwrite(self):
        server, paired = self._server_with_phone(18771)
        try:
            # Unauthenticated upload refused, nothing written.
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._upload(18771, None, "x.txt", b"nope")
            self.assertEqual(ctx.exception.code, 401)
            self.assertFalse(self.recv.exists() and list(self.recv.iterdir()))
            # Traversal name is sanitized into the received folder only.
            r1 = self._upload(18771, paired["token"], "../../photo.jpg", b"12345")
            self.assertEqual(r1["name"], "photo.jpg")
            self.assertEqual((self.recv / "photo.jpg").read_bytes(), b"12345")
            self.assertFalse((Path(self._tmp.name) / "photo.jpg").exists())
            # Same name again: auto-rename, never overwrite.
            r2 = self._upload(18771, paired["token"], "photo.jpg", b"678")
            self.assertEqual(r2["name"], "photo (1).jpg")
            self.assertEqual((self.recv / "photo.jpg").read_bytes(), b"12345")
            self.assertEqual((self.recv / "photo (1).jpg").read_bytes(), b"678")
            # No partial files left behind.
            self.assertEqual([p.name for p in self.recv.iterdir()
                              if p.name.endswith(".wincare-part")], [])
        finally:
            server.stop()

    def test_upload_oversize_rejected(self):
        from pccleaner import file_transfer as ft

        server, paired = self._server_with_phone(18772)
        old = ft.MAX_FILE_BYTES
        ft.MAX_FILE_BYTES = 1024
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._upload(18772, paired["token"], "big.bin", b"x" * 2048)
            self.assertEqual(ctx.exception.code, 413)
        finally:
            ft.MAX_FILE_BYTES = old
            server.stop()

    def test_partial_upload_cleaned_up(self):
        server, paired = self._server_with_phone(18773)
        try:
            # Raw socket: promise 100000 bytes, send 100, hang up (cancel).
            sock = socket.create_connection(("127.0.0.1", 18773), timeout=5)
            sock.sendall((
                "POST /api/files/upload?name=half.bin HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                f"Authorization: Bearer {paired['token']}\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: 100000\r\n\r\n").encode() + b"x" * 100)
            sock.close()
            deadline = time.time() + 5
            while time.time() < deadline:
                leftovers = list(self.recv.iterdir()) if self.recv.exists() else []
                if not leftovers:
                    break
                time.sleep(0.1)
            self.assertEqual(list(self.recv.iterdir()) if self.recv.exists() else [], [])
        finally:
            server.stop()

    def test_pc_to_phone_queue_download_and_expiry(self):
        server, paired = self._server_with_phone(18774)
        other = server.pairing.pair(server.pairing.new_code(), "Other Phone")
        try:
            src = Path(self._tmp.name) / "report.pdf"
            src.write_bytes(b"%PDF-fake" * 1000)
            row = server.outgoing.queue(str(src), paired["device_id"], "Test Phone")
            auth = {"Authorization": f"Bearer {paired['token']}"}
            # Pending list visible to the target phone only.
            req = urllib.request.Request(
                "http://127.0.0.1:18774/api/files/pending", headers=auth)
            pending = json.loads(urllib.request.urlopen(req, timeout=5).read())
            self.assertEqual([p["name"] for p in pending], ["report.pdf"])
            req = urllib.request.Request(
                "http://127.0.0.1:18774/api/files/pending",
                headers={"Authorization": f"Bearer {other['token']}"})
            self.assertEqual(json.loads(urllib.request.urlopen(req, timeout=5).read()), [])
            # Other phone cannot download it even with the ID.
            req = urllib.request.Request(
                f"http://127.0.0.1:18774/api/files/download/{row['id']}",
                headers={"Authorization": f"Bearer {other['token']}"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 404)
            # Unauthenticated download refused.
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(
                    f"http://127.0.0.1:18774/api/files/download/{row['id']}", timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            # Target phone downloads exact bytes; queue entry removed after.
            req = urllib.request.Request(
                f"http://127.0.0.1:18774/api/files/download/{row['id']}", headers=auth)
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.read(), src.read_bytes())
            # Server dequeues after streaming; on Windows the client can
            # finish reading before the handler thread removes the row.
            deadline = time.time() + 5
            while (time.time() < deadline
                   and server.outgoing.pending_for(paired["device_id"])):
                time.sleep(0.1)
            self.assertEqual(server.outgoing.pending_for(paired["device_id"]), [])
            # Expiry: aged queue entry disappears and cannot be downloaded.
            row2 = server.outgoing.queue(str(src), paired["device_id"], "Test Phone")
            rows = server.outgoing._load()
            rows[0]["expires_at"] = int(time.time()) - 1
            server.outgoing._save(rows)
            self.assertEqual(server.outgoing.pending_for(paired["device_id"]), [])
            self.assertIsNone(server.outgoing.get_for(row2["id"], paired["device_id"]))
            # Original file untouched by queue expiry/removal.
            self.assertTrue(src.exists())
        finally:
            server.stop()

    def test_loopback_throughput_64mb(self):
        """Speed sanity: 64 MiB raw upload over loopback, report MB/s."""
        server, paired = self._server_with_phone(18775)
        try:
            data = os.urandom(64 * 1024 * 1024)
            started = time.time()
            result = self._upload(18775, paired["token"], "speed.bin", data)
            elapsed = time.time() - started
            mbps = len(data) / elapsed / (1024 * 1024)
            print(f"\n[throughput] 64 MiB loopback upload: {mbps:.1f} MB/s "
                  f"in {elapsed:.2f}s (real speed is Wi-Fi bound)")
            self.assertEqual(result["size"], len(data))
            self.assertEqual((self.recv / "speed.bin").stat().st_size, len(data))
            self.assertGreater(mbps, 20)  # sanity floor, loopback is far faster
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()


class AboutPhotoTests(unittest.TestCase):
    def test_photo_bytes_is_jpeg(self):
        from pccleaner.about import photo_bytes

        raw = photo_bytes()
        self.assertGreater(len(raw), 1000)
        self.assertEqual(raw[:2], b"\xff\xd8")  # JPEG magic

    def test_photo_b64_matches_jpg(self):
        import base64

        root = Path(__file__).resolve().parents[1]
        b64 = root / "assets" / "forkan.jpg.b64"
        self.assertTrue(b64.is_file())
        raw = base64.b64decode("".join(b64.read_text().split()))
        self.assertEqual(raw[:2], b"\xff\xd8")
        jpg = root / "assets" / "forkan.jpg"
        if jpg.is_file():
            self.assertEqual(raw, jpg.read_bytes())
