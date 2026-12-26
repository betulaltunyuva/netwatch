import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from config import BASE_DIR

START_SCRIPT = BASE_DIR / "start.ps1"
START_COMMAND = BASE_DIR / "start.cmd"
START_SHELL = BASE_DIR / "start.sh"


class StartScriptTests(unittest.TestCase):
    def test_script_is_readable_by_windows_powershell(self):
        # Windows PowerShell 5.1, BOM olmayan dosyayı ANSI olarak
        # okur ve Türkçe karakterleri bozar.
        content = START_SCRIPT.read_bytes()

        self.assertTrue(content.startswith(b"\xef\xbb\xbf"))
        content.decode("utf-8-sig")

    def test_command_file_is_plain_ascii(self):
        # cmd.exe dosyayı konsol kod sayfasıyla okur.
        content = START_COMMAND.read_bytes()

        content.decode("ascii")
        self.assertIn(b"-ExecutionPolicy Bypass", content)
        self.assertIn(b"start.ps1", content)

    def test_script_has_no_syntax_errors(self):
        powershell = shutil.which("powershell") or shutil.which("pwsh")

        if powershell is None:
            self.skipTest("PowerShell is not installed")

        command = (
            "$errors = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            f"'{START_SCRIPT}', [ref]$null, [ref]$errors); "
            "$errors | ForEach-Object { $_.Message }; "
            "exit $errors.Count"
        )
        result = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_shell_script_has_unix_line_endings(self):
        content = START_SHELL.read_bytes()

        self.assertTrue(content.startswith(b"#!/usr/bin/env bash\n"))
        self.assertNotIn(b"\r\n", content)

    def test_shell_script_has_no_syntax_errors(self):
        bash = shutil.which("bash")

        if bash is None:
            self.skipTest("bash is not installed")

        result = subprocess.run(
            [bash, "-n", START_SHELL.name],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_shell_script_rejects_unknown_options(self):
        bash = shutil.which("bash")

        if bash is None:
            self.skipTest("bash is not installed")

        for arguments in (["--port", "70000"], ["--unknown"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [bash, START_SHELL.name, *arguments],
                    cwd=BASE_DIR,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )

                self.assertEqual(result.returncode, 1)
                self.assertIn("NetWatch could not start", result.stderr)


class AutostartTests(unittest.TestCase):
    """start.ps1 -Install ve -Uninstall; kısayol geçici klasöre yazılır."""

    def setUp(self):
        self.powershell = shutil.which("powershell") or shutil.which("pwsh")

        if self.powershell is None:
            self.skipTest("PowerShell is not installed")

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.startup = Path(directory.name) / "Startup"
        self.shortcut = self.startup / "NetWatch.lnk"

    def run_script(self, *arguments):
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("NETWATCH_")
        }
        environment["NETWATCH_STARTUP_DIR"] = str(self.startup)

        return subprocess.run(
            [
                self.powershell,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(START_SCRIPT),
                *arguments,
            ],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            env=environment,
        )

    def test_conflicting_options_are_refused(self):
        for arguments in (["-Install", "-Uninstall"], ["-Install", "-Elevate"]):
            with self.subTest(arguments=arguments):
                result = self.run_script(*arguments)

                self.assertEqual(result.returncode, 1)
                self.assertIn("NetWatch could not start", result.stdout)

        self.assertFalse(self.startup.exists())

    def test_uninstall_without_shortcut(self):
        result = self.run_script("-Uninstall")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("was not set to start automatically", result.stdout)

    @unittest.skipUnless(
        sys.platform == "win32"
        and (BASE_DIR / "venv" / "Scripts" / "python.exe").exists(),
        "needs Windows and the virtual environment",
    )
    def test_shortcut_is_added_and_removed(self):
        result = self.run_script("-Install", "-Port", "5090")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.shortcut.exists())

        # Proje yolu Türkçe karakter içerebilir (ör. Masaüstü).
        command = (
            "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
            "$s = (New-Object -ComObject WScript.Shell).CreateShortcut("
            f"'{self.shortcut}'); $s.Arguments; $s.WorkingDirectory; $s.WindowStyle"
        )
        details = subprocess.run(
            [self.powershell, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        ).stdout.splitlines()

        self.assertIn("-NoBrowser -Port 5090", details[0])
        self.assertIn("start.ps1", details[0])
        self.assertEqual(Path(details[1]), BASE_DIR)
        # Küçültülmüş pencere.
        self.assertEqual(details[2], "7")

        result = self.run_script("-Uninstall")

        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.shortcut.exists())


if __name__ == "__main__":
    unittest.main()
