import base64
import hashlib
import os
import re
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

import app as shop_app


class RedPlanetSecurityTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_data_dir = shop_app.DATA_DIR
        self.orig_db_path = shop_app.DB_PATH
        self.orig_invoice_dir = shop_app.INVOICE_DIR
        self.orig_backup_dir = shop_app.BACKUP_DIR

        shop_app.DATA_DIR = os.path.join(self.tmpdir.name, "data")
        shop_app.DB_PATH = os.path.join(shop_app.DATA_DIR, "shop.db")
        shop_app.INVOICE_DIR = os.path.join(self.tmpdir.name, "invoices")
        shop_app.BACKUP_DIR = os.path.join(self.tmpdir.name, "backup")
        shop_app.init_db()

        shop_app.app.config["TESTING"] = True
        self.client = shop_app.app.test_client()

    def tearDown(self):
        shop_app.DATA_DIR = self.orig_data_dir
        shop_app.DB_PATH = self.orig_db_path
        shop_app.INVOICE_DIR = self.orig_invoice_dir
        shop_app.BACKUP_DIR = self.orig_backup_dir
        self.tmpdir.cleanup()

    def login(self, username, password, query=""):
        return self.client.post(
            f"/login{query}",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    # ---- RPS-01: Path Traversal & Missing Ownership Check ----
    def test_rps01_invoice_traversal_and_ownership(self):
        self.login("alice", "alice-pass-1")

        # Own invoice succeeds
        resp = self.client.get("/invoice?file=INV-1001.txt")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Alice Chen", resp.data)
        resp.close()

        # Other users' invoices are forbidden
        self.assertEqual(self.client.get("/invoice?file=INV-1002.txt").status_code, 403)
        self.assertEqual(self.client.get("/invoice?file=INV-1003.txt").status_code, 403)

        # Path traversal & invalid filenames rejected
        for bad_name in (
            "../app.py",
            "../../etc/passwd",
            "/INV-1001.txt",
            "INV-1001.txt%00.pdf",
            "INV-1001.txt\x00",
            "badname.txt",
        ):
            r = self.client.get(f"/invoice?file={bad_name}")
            self.assertEqual(r.status_code, 404, msg=f"Failed for {bad_name!r}")

        # Admin can access invoices
        self.login("admin", "admin123")
        admin_resp = self.client.get("/invoice?file=INV-1001.txt")
        self.assertEqual(admin_resp.status_code, 200)
        admin_resp.close()

    # ---- RPS-02: Negative Quantity / Store-Credit Minting ----
    def test_rps02_negative_quantity_and_checkout_validation(self):
        self.login("alice", "alice-pass-1")

        for bad_qty in ("-5", "0", "101"):
            r = self.client.post("/cart/add", data={"product_id": "1", "qty": bad_qty})
            self.assertEqual(r.status_code, 400)

        # Simulate tampered negative quantity in cart table directly
        with shop_app.app.app_context():
            db = shop_app.get_db()
            db.execute("INSERT INTO cart (user_id, product_id, qty) VALUES (2, 1, -10)")
            db.commit()

        r_checkout = self.client.post("/checkout")
        self.assertEqual(r_checkout.status_code, 400)

        with shop_app.app.app_context():
            credit = shop_app.get_db().execute(
                "SELECT store_credit FROM users WHERE id=2"
            ).fetchone()[0]
            self.assertEqual(credit, 0.0)

    def test_rps02_legitimate_cart_and_checkout(self):
        self.login("alice", "alice-pass-1")
        r = self.client.post("/cart/add", data={"product_id": "1", "qty": "2"})
        self.assertEqual(r.status_code, 302)
        c = self.client.post("/checkout", follow_redirects=False)
        self.assertEqual(c.status_code, 302)
        self.assertTrue(c.headers["Location"].startswith("/orders/"))

    # ---- RPS-03: Repeatable Refund / Double-Credit ----
    def test_rps03_repeatable_refund_blocked(self):
        self.login("alice", "alice-pass-1")

        r1 = self.client.post("/orders/1001/refund")
        self.assertEqual(r1.status_code, 302)

        r2 = self.client.post("/orders/1001/refund")
        self.assertEqual(r2.status_code, 409)

        with shop_app.app.app_context():
            db = shop_app.get_db()
            credit = db.execute("SELECT store_credit FROM users WHERE id=2").fetchone()[0]
            status = db.execute("SELECT status FROM orders WHERE id=1001").fetchone()[0]
            self.assertAlmostEqual(credit, 43.90, places=2)
            self.assertEqual(status, "refunded")

        # Cannot refund another user's order
        self.assertEqual(self.client.post("/orders/1002/refund").status_code, 403)

    # ---- RPS-04: IDOR on Orders ----
    def test_rps04_order_idor(self):
        self.login("alice", "alice-pass-1")
        self.assertEqual(self.client.get("/orders/1001").status_code, 200)
        self.assertEqual(self.client.get("/orders/1002").status_code, 403)
        self.assertEqual(self.client.get("/orders/9999").status_code, 404)

        self.login("admin", "admin123")
        self.assertEqual(self.client.get("/orders/1002").status_code, 200)

    # ---- RPS-05: Missing Input Validation & Product Check ----
    def test_rps05_cart_input_validation_and_product_check(self):
        self.login("alice", "alice-pass-1")
        self.assertEqual(
            self.client.post("/cart/add", data={"product_id": "1", "qty": "abc"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/cart/add", data={"product_id": "xyz", "qty": "1"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/cart/add", data={"qty": "1"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/cart/add", data={"product_id": "9999", "qty": "1"}).status_code,
            404,
        )

    # ---- RPS-06: Mass Assignment & Privilege Escalation ----
    def test_rps06_mass_assignment_register(self):
        resp = self.client.post(
            "/api/register",
            json={
                "username": "eve",
                "email": "eve@example.com",
                "password": "eve-password-1",
                "role": "admin",
            },
        )
        self.assertEqual(resp.status_code, 201)

        with shop_app.app.app_context():
            role = shop_app.get_db().execute(
                "SELECT role FROM users WHERE username='eve'"
            ).fetchone()[0]
            self.assertEqual(role, "customer")

        self.login("eve", "eve-password-1")
        self.assertEqual(self.client.get("/admin").status_code, 403)

    # ---- RPS-07: Missing Admin Auth & Password Hash Leak ----
    def test_rps07_admin_export_auth_and_no_password_leak(self):
        # Unauthenticated redirects to login
        r_anon = self.client.get("/admin/export")
        self.assertEqual(r_anon.status_code, 302)

        # Customer blocked
        self.login("alice", "alice-pass-1")
        self.assertEqual(self.client.get("/admin/export").status_code, 403)

        # Admin allowed, no password column/hashes
        self.login("admin", "admin123")
        r_admin = self.client.get("/admin/export")
        self.assertEqual(r_admin.status_code, 200)
        csv_text = r_admin.data.decode("utf-8")
        first_line = csv_text.splitlines()[0]
        self.assertEqual(first_line, "id,username,email,name,role")
        self.assertNotIn("password", first_line)
        self.assertNotIn("pbkdf2:", csv_text)
        self.assertNotIn("scrypt:", csv_text)

    # ---- RPS-08: SSRF & Internal Metadata ----
    def test_rps08_ssrf_blocked_and_metadata_removed(self):
        self.assertEqual(self.client.get("/internal/metadata").status_code, 404)

        self.login("admin", "admin123")
        for target in (
            "http://127.0.0.1:5000/internal/metadata",
            "http://localhost:5000/internal/metadata",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/secret",
            "file:///etc/passwd",
            "http://user:pass@example.com/img.png",
        ):
            r = self.client.post("/admin/import-image", data={"url": target})
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"Could not fetch that address", r.data)
            self.assertNotIn(b"RP-INT-7c1f9e24b0", r.data)

        # Public URL resolved to safe public IP works via opener
        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n):
                return b"PNG-MOCK-DATA"

        class _FakeOpener:
            def open(self, req, timeout=5):
                return _FakeResp()

        with patch("socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]), patch("urllib.request.build_opener", return_value=_FakeOpener()):
            ok = self.client.post(
                "/admin/import-image",
                data={"url": "https://example.com/poster.png"},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertIn(b"PNG-MOCK-DATA", ok.data)

    # ---- RPS-09: User Profile IDOR & Hash Exposure ----
    def test_rps09_api_user_idor_and_no_password(self):
        self.login("alice", "alice-pass-1")
        self.assertEqual(self.client.get("/api/users/1").status_code, 403)
        self.assertEqual(self.client.get("/api/users/3").status_code, 403)

        own = self.client.get("/api/users/2")
        self.assertEqual(own.status_code, 200)
        data = own.get_json()
        self.assertEqual(data["username"], "alice")
        self.assertNotIn("password", data)

        self.login("admin", "admin123")
        adm_view = self.client.get("/api/users/2")
        self.assertEqual(adm_view.status_code, 200)
        self.assertNotIn("password", adm_view.get_json())

    # ---- RPS-10: SQL Injection & Error Leakage ----
    def test_rps10_search_sqli_wildcard_and_sort(self):
        r_sqli = self.client.get("/search?q=' OR '1'='1")
        self.assertEqual(r_sqli.status_code, 200)
        self.assertIn(b"No products found.", r_sqli.data)
        self.assertNotIn(b"sqlite3", r_sqli.data.lower())

        # Escaped % should not return every product
        r_wild = self.client.get("/search?q=%")
        self.assertEqual(r_wild.status_code, 200)
        self.assertIn(b"No products found.", r_wild.data)

        # Invalid sort falls back safely
        r_sort = self.client.get("/?sort=id;DROP TABLE users")
        self.assertEqual(r_sort.status_code, 200)

    # ---- RPS-11: Predictable Password Reset Token ----
    def test_rps11_random_reset_token_single_use_and_session_invalidation(self):
        # Forged base64 email token is rejected
        forged = base64.urlsafe_b64encode(b"alice@example.com").decode()
        self.assertEqual(self.client.get(f"/reset/confirm?token={forged}").status_code, 400)

        # Non-enumerating response for unknown vs known email
        r_unknown = self.client.post("/reset", data={"email": "nobody@example.com"})
        r_known = self.client.post("/reset", data={"email": "alice@example.com"})
        self.assertEqual(r_unknown.status_code, 200)
        self.assertEqual(r_known.status_code, 200)
        self.assertEqual(r_unknown.data, r_known.data)

        # Log in as alice in separate client to verify session invalidation on reset
        alice_session_client = shop_app.app.test_client()
        alice_session_client.post(
            "/login",
            data={"username": "alice", "password": "alice-pass-1"},
        )
        self.assertEqual(alice_session_client.get("/account").status_code, 200)

        mailbox_html = alice_session_client.get("/mailbox").data.decode("utf-8")
        m = re.search(r"/reset/confirm\?token=([A-Za-z0-9_-]+)", mailbox_html)
        self.assertIsNotNone(m)
        token = m.group(1)

        # Reset password with real token
        r_confirm = self.client.post(
            "/reset/confirm",
            data={"token": token, "password": "new-alice-pass-2"},
        )
        self.assertEqual(r_confirm.status_code, 302)

        # Token cannot be reused
        self.assertEqual(
            self.client.post(
                "/reset/confirm",
                data={"token": token, "password": "another-pass"},
            ).status_code,
            400,
        )

        # Prior active session was invalidated
        self.assertEqual(alice_session_client.get("/account").status_code, 302)

        # Old password fails, new password works
        self.assertIn(
            b"Wrong username or password",
            self.client.post("/login", data={"username": "alice", "password": "alice-pass-1"}).data,
        )
        ok_login = self.client.post(
            "/login",
            data={"username": "alice", "password": "new-alice-pass-2"},
        )
        self.assertEqual(ok_login.status_code, 302)

        # Expired token is rejected
        self.client.post("/reset", data={"email": "bob@example.com"})
        with shop_app.app.app_context():
            db = shop_app.get_db()
            db.execute("UPDATE password_resets SET expires_at=?", (int(time.time()) - 10,))
            db.commit()
            token_row = db.execute("SELECT body FROM emails WHERE user_id=3 ORDER BY id DESC").fetchone()
        m2 = re.search(r"/reset/confirm\?token=([A-Za-z0-9_-]+)", token_row[0])
        self.assertEqual(
            self.client.get(f"/reset/confirm?token={m2.group(1)}").status_code,
            400,
        )

    # ---- RPS-12: Open Redirect on Login ----
    def test_rps12_open_redirect_blocked(self):
        for evil in (
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "http://localhost:5000@evil.example",
        ):
            r = self.login("alice", "alice-pass-1", query=f"?next={evil}")
            self.assertEqual(r.status_code, 302)
            self.assertEqual(r.headers["Location"], "/")

        ok = self.login("alice", "alice-pass-1", query="?next=/orders")
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/orders")

    # ---- RPS-13: Strong Password Hashing & Secret Key Config ----
    def test_rps13_password_hashing_and_secret_key(self):
        self.assertNotEqual(shop_app.app.secret_key, "redplanet")
        self.assertGreaterEqual(len(shop_app.app.secret_key), 32)

        with shop_app.app.app_context():
            db = shop_app.get_db()
            pw_hash = db.execute(
                "SELECT password FROM users WHERE username='alice'"
            ).fetchone()[0]
            self.assertTrue(pw_hash.startswith(("pbkdf2:", "scrypt:")))

            # Verify legacy MD5 hash transparently upgrades on login
            legacy_md5 = hashlib.md5(b"legacy-pass", usedforsecurity=False).hexdigest()
            db.execute(
                "INSERT INTO users (username, email, name, password, role)"
                " VALUES ('legacy', 'legacy@example.com', 'Legacy', ?, 'customer')",
                (legacy_md5,),
            )
            db.commit()

        r = self.login("legacy", "legacy-pass")
        self.assertEqual(r.status_code, 302)
        with shop_app.app.app_context():
            upgraded = shop_app.get_db().execute(
                "SELECT password FROM users WHERE username='legacy'"
            ).fetchone()[0]
            self.assertTrue(upgraded.startswith(("pbkdf2:", "scrypt:")))

        with patch.dict(os.environ, {"APP_ENV": "production", "SECRET_KEY": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                shop_app._load_secret_key()


if __name__ == "__main__":
    unittest.main(verbosity=2)
