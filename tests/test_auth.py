import unittest
from importlib.util import find_spec

from auth import MAX_FAILED_ATTEMPTS, LoginLimiter, is_safe_next_path, password_matches
from config import NetWatchConfig

FLASK_AVAILABLE = all(
    find_spec(package) is not None for package in ("flask", "flask_socketio")
)

LOCAL_ORIGIN = "http://127.0.0.1:5000"


class PasswordHelperTests(unittest.TestCase):
    def test_password_comparison(self):
        self.assertTrue(password_matches("correct horse", "correct horse"))
        self.assertFalse(password_matches("correct horse", "correct"))
        self.assertFalse(password_matches("correct horse", ""))

    def test_only_local_paths_are_followed_after_sign_in(self):
        self.assertTrue(is_safe_next_path("/alerts?minutes=60"))

        for path in (None, "", "https://evil.example", "//evil.example", "/\\evil"):
            with self.subTest(path=path):
                self.assertFalse(is_safe_next_path(path))

    def test_failed_attempts_are_limited_for_a_minute(self):
        limiter = LoginLimiter()

        for _ in range(MAX_FAILED_ATTEMPTS):
            self.assertFalse(limiter.is_blocked(now=100))
            limiter.record_failure(now=100)

        self.assertTrue(limiter.is_blocked(now=100))
        self.assertFalse(limiter.is_blocked(now=161))

    def test_password_comes_from_the_environment_and_is_hidden(self):
        config = NetWatchConfig.from_environment(
            {"NETWATCH_DATA_DIR": "x", "NETWATCH_PASSWORD": "s3cret"}
        )

        self.assertEqual(config.password, "s3cret")
        self.assertNotIn("s3cret", repr(config))

        without = NetWatchConfig.from_environment({"NETWATCH_PASSWORD": ""})

        self.assertIsNone(without.password)


@unittest.skipUnless(FLASK_AVAILABLE, "Flask is not installed")
class SignInTests(unittest.TestCase):
    def setUp(self):
        from tests.support import create_test_app

        self.app = create_test_app(self, password="s3cret")
        self.client = self.app.test_client()

    def sign_in(self, password="s3cret", **headers):
        return self.client.post(
            "/login?next=/devices", data={"password": password}, headers=headers
        )

    def test_pages_and_api_need_sign_in(self):
        page = self.client.get("/alerts")

        self.assertEqual(page.status_code, 302)
        self.assertIn("/login?next=/alerts", page.headers["Location"])

        api = self.client.get("/api/devices")

        self.assertEqual(api.status_code, 401)
        self.assertEqual(api.get_json(), {"error": "Sign in required."})

    def test_health_check_and_static_files_stay_open(self):
        # Testte yakalama çalışmadığı için 503 döner; önemli olan
        # giriş istenmemesi (302 / 401 değil).
        self.assertIn(self.client.get("/api/health").status_code, (200, 503))
        self.assertEqual(self.client.get("/static/style.css").status_code, 200)
        self.assertEqual(self.client.get("/login").status_code, 200)

    def test_sign_in_and_sign_out(self):
        response = self.sign_in()

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/devices"))
        self.assertEqual(self.client.get("/api/devices").status_code, 200)
        self.assertIn(b"Sign Out", self.client.get("/").data)

        self.client.post("/logout")

        self.assertEqual(self.client.get("/api/devices").status_code, 401)

    def test_wrong_password_and_lockout(self):
        for _ in range(MAX_FAILED_ATTEMPTS):
            self.assertEqual(self.sign_in("wrong").status_code, 401)

        # Doğru parola da bir dakika boyunca kabul edilmez.
        self.assertEqual(self.sign_in().status_code, 429)
        self.assertEqual(self.client.get("/api/devices").status_code, 401)

    def test_sign_in_from_another_site_is_rejected(self):
        response = self.sign_in(Origin="https://evil.example")

        self.assertEqual(response.status_code, 403)

        self.assertEqual(self.sign_in(Origin=LOCAL_ORIGIN).status_code, 302)

    def test_pages_keep_the_origin_for_their_own_forms(self):
        # "no-referrer" ile tarayıcılar form gönderirken Origin: null yazar.
        page = self.client.get("/login")

        self.assertEqual(page.headers["Referrer-Policy"], "same-origin")
        self.assertEqual(self.sign_in(Origin="null").status_code, 403)

    def test_cookie_is_not_sent_by_other_sites(self):
        cookie = self.sign_in().headers["Set-Cookie"]

        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_live_updates_need_sign_in(self):
        socketio = self.app.extensions["netwatch"].socketio

        anonymous = socketio.test_client(self.app, flask_test_client=self.client)

        self.assertFalse(anonymous.is_connected())

        self.sign_in()

        signed_in = socketio.test_client(self.app, flask_test_client=self.client)

        self.assertTrue(signed_in.is_connected())
        signed_in.disconnect()


@unittest.skipUnless(FLASK_AVAILABLE, "Flask is not installed")
class NoPasswordTests(unittest.TestCase):
    def test_everything_is_open_without_a_password(self):
        from tests.support import create_test_app

        app = create_test_app(self)
        client = app.test_client()

        self.assertEqual(client.get("/api/devices").status_code, 200)
        self.assertNotIn(b"Sign Out", client.get("/").data)

        # Giriş sayfası parola yoksa ana sayfaya yönlendirir.
        self.assertEqual(client.get("/login").status_code, 302)

        socketio = app.extensions["netwatch"].socketio
        socket_client = socketio.test_client(app)

        self.assertTrue(socket_client.is_connected())
        socket_client.disconnect()


if __name__ == "__main__":
    unittest.main()
