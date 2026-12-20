import re
import unittest
from pathlib import Path

from config import __version__

ROOT = Path(__file__).resolve().parent.parent


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def pyproject_list(text, key):
    """pyproject.toml içindeki basit bir dizeler listesini döndürür."""

    match = re.search(rf"^{key} = \[(.*?)^\]", text, re.MULTILINE | re.DOTALL)

    return re.findall(r'"([^"]+)"', match.group(1)) if match else []


def requirement_name(requirement):
    return re.split(r"[<>=!~ ]", requirement, maxsplit=1)[0].lower()


def pinned_requirements(name):
    """requirements dosyasındaki {paket: sürüm} sabitlerini döndürür."""

    pins = {}

    for line in read(name).splitlines():
        line = line.strip()

        if line and not line.startswith(("#", "-")):
            package, version = line.split("==")
            pins[package.lower()] = version

    return pins


class ReleaseConsistencyTests(unittest.TestCase):
    """Sürüm ve bağımlılık bilgilerinin dosyalar arasında aynı kalmasını sağlar."""

    def test_version_matches_pyproject_and_changelog(self):
        pyproject_version = re.search(
            r'^version = "([^"]+)"', read("pyproject.toml"), re.MULTILINE
        ).group(1)

        changelog_version = re.search(
            r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}$",
            read("CHANGELOG.md"),
            re.MULTILINE,
        ).group(1)

        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")
        self.assertEqual(pyproject_version, __version__)
        self.assertEqual(changelog_version, __version__)

    def test_pinned_requirements_match_pyproject(self):
        runtime = {
            requirement_name(item)
            for item in pyproject_list(read("pyproject.toml"), "dependencies")
        }

        self.assertEqual(set(pinned_requirements("requirements.txt")), runtime)

    def test_ci_installs_tools_from_requirements_files(self):
        # Sürümler yalnızca requirements dosyalarında yazılır; böylece
        # Dependabot bir aracı güncellediğinde CI de aynı sürümü kullanır.
        for name in ("tests.yml", "security.yml"):
            with self.subTest(workflow=name):
                workflow = read(f".github/workflows/{name}")

                self.assertIsNone(re.search(r"pip install [\w-]+==", workflow))
                self.assertIn("pip install -r requirements", workflow)

        for tool in ("ruff", "pip-audit", "mypy", "coverage"):
            with self.subTest(tool=tool):
                self.assertIn(tool, pinned_requirements("requirements-dev.txt"))


if __name__ == "__main__":
    unittest.main()
