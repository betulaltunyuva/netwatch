import shutil
import subprocess
import unittest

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


if __name__ == "__main__":
    unittest.main()
