import shutil
import subprocess
import unittest

from config import BASE_DIR

START_SCRIPT = BASE_DIR / "start.ps1"
START_COMMAND = BASE_DIR / "start.cmd"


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


if __name__ == "__main__":
    unittest.main()
