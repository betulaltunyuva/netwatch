import contextlib
import io
import unittest

import database
from evaluation import benchmark


class BenchmarkTests(unittest.TestCase):
    def test_small_benchmark_prints_every_measurement(self):
        previous_path = database.DATABASE_PATH
        output = io.StringIO()

        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(benchmark.main(["--rows", "300", "--rounds", "1"]), 0)

        report = output.getvalue()

        self.assertIn("Packet processing", report)
        self.assertIn("Database writes in batches of 1,000", report)
        self.assertIn("Traffic History (last 30 days)", report)
        self.assertIn("Network Devices", report)

        # Geçici veritabanı kapatıldı; gerçek veritabanına geçilmedi.
        self.assertEqual(database.DATABASE_PATH, None)
        database.configure_database(previous_path)

    def test_fake_packets_are_in_capture_order(self):
        import random

        rows = benchmark.fake_packets(500, random.Random(1))
        times = [row["captured_at"] for row in rows]

        self.assertEqual(times, sorted(times))
        self.assertEqual(len(rows), 500)


if __name__ == "__main__":
    unittest.main()
