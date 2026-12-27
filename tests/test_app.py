import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.support import create_test_app

DEPENDENCIES_AVAILABLE = all(
    importlib.util.find_spec(package) is not None
    for package in ("flask", "flask_socketio")
)


@unittest.skipUnless(DEPENDENCIES_AVAILABLE, "Flask dependencies are not installed.")
class AppRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_test_app(cls)
        cls.client = cls.app.test_client()

    def test_pages_are_available(self):
        paths = (
            "/",
            "/history",
            "/search",
            "/devices",
            "/domains",
            "/alerts",
            "/exports",
            "/settings",
        )

        for path in paths:
            with self.subTest(path=path):
                response = self.client.get(path)

                self.assertEqual(response.status_code, 200)

                self.assertEqual(response.headers["X-Frame-Options"], "DENY")

    def test_json_endpoints_are_available(self):
        paths = (
            "/api/history?minutes=60",
            "/api/packets/search?limit=10",
            "/api/devices",
            "/api/domains?minutes=60&search=example",
            "/api/alerts?minutes=60&severity=HIGH&status=new",
            "/api/exports/info",
            "/api/settings",
        )

        for path in paths:
            with self.subTest(path=path):
                response = self.client.get(path)

                self.assertEqual(response.status_code, 200)

                self.assertTrue(response.is_json)

    def test_csv_downloads_are_available(self):
        for path in (
            "/export/packets.csv?limit=10",
            "/export/alerts.csv?limit=10",
            "/export/domains.csv?minutes=10080",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)

                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.mimetype == "text/csv")
                self.assertIn("attachment", response.headers["Content-Disposition"])
                response.close()

    def test_security_headers_are_set(self):
        response = self.client.get("/")

        policy = response.headers["Content-Security-Policy"]

        self.assertIn("default-src 'self'", policy)

        self.assertIn("frame-ancestors 'none'", policy)

    def test_unknown_host_is_rejected(self):
        # DNS rebinding saldırısında tarayıcı,
        # saldırganın alan adını Host olarak gönderir.
        response = self.client.get("/api/devices", headers={"Host": "evil.example"})

        self.assertEqual(response.status_code, 400)

        local_response = self.client.get(
            "/api/devices", headers={"Host": "127.0.0.1:5000"}
        )

        self.assertEqual(local_response.status_code, 200)

    def test_cleanup_endpoint_uses_requested_retention(self):
        cleanup_result = {
            "retention_days": 30,
            "deleted_packets": 5,
            "deleted_alerts": 1,
            "deleted_devices": 0,
        }

        with patch(
            "routes.data.cleanup_old_records", return_value=cleanup_result
        ) as cleanup:
            response = self.client.post(
                "/api/data/cleanup", json={"retention_days": 30}
            )

        self.assertEqual(response.status_code, 200)

        cleanup.assert_called_once_with(days=30)

        self.assertEqual(response.get_json()["deleted_packets"], 5)

    def test_cleanup_rejects_cross_site_requests(self):
        with patch("routes.data.cleanup_old_records") as cleanup:
            # Başka bir sitenin gönderebileceği
            # sıradan HTML form isteği.
            form_response = self.client.post(
                "/api/data/cleanup", data="retention_days=1", content_type="text/plain"
            )

            foreign_origin_response = self.client.post(
                "/api/data/cleanup",
                json={"retention_days": 1},
                headers={"Origin": "http://evil.example"},
            )

        self.assertEqual(form_response.status_code, 415)

        self.assertEqual(foreign_origin_response.status_code, 403)

        cleanup.assert_not_called()

    def test_pages_do_not_need_inline_scripts(self):
        response = self.client.get("/")

        policy = response.headers["Content-Security-Policy"]

        self.assertNotIn("unsafe-inline", policy)
        self.assertIn("script-src 'self'", policy)

        templates = Path(__file__).resolve().parent.parent / "templates"

        for template in templates.glob("*.html"):
            with self.subTest(template=template.name):
                text = template.read_text(encoding="utf-8")

                self.assertNotIn("<script>", text)
                self.assertNotIn("<style", text)
                self.assertNotRegex(text, r"\son[a-z]+=")
                self.assertNotIn("style=", text)


if __name__ == "__main__":
    unittest.main()
