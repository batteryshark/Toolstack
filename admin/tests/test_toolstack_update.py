import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from admin import toolstack_update

PYPROJECT = '[tool.setuptools]\npackages = ["admin", "admin.views"]\n'


@unittest.skipUnless(shutil.which("git"), "needs git")
class Install(unittest.TestCase):
    """Real git against a local origin: the checkout moves only to the exact commit main is at."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ts-update-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.work, self.repo = self.tmp / "work", self.tmp / "checkout"
        self.git(self.tmp, "init", "-q", "--bare", "-b", "main", "origin.git")
        self.git(self.tmp, "clone", "-q", "origin.git", "work")
        self.push("first", "pyproject.toml", PYPROJECT)
        self.git(self.tmp, "clone", "-q", "origin.git", "checkout")
        for name, value in (("REPO", self.repo), ("RUNNING", None)):
            patch = mock.patch.object(toolstack_update, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(toolstack_update, "_refresh_venv", return_value="refreshed")
        self.refresh = patch.start()
        self.addCleanup(patch.stop)

    def git(self, where, *args):
        return subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def push(self, message, path, text):
        (self.work / path).parent.mkdir(parents=True, exist_ok=True)
        (self.work / path).write_text(text)
        self.git(self.work, "add", "-A")
        self.git(self.work, "commit", "-qm", message)
        self.git(self.work, "push", "-q", "origin", "HEAD:main")
        return self.git(self.work, "rev-parse", "HEAD")

    def head(self):
        return self.git(self.repo, "rev-parse", "HEAD")

    def test_installs_exactly_the_commit_main_is_at(self):
        start = self.head()
        shown = self.push("docs", "README.md", "x\n")
        self.assertEqual(toolstack_update.check() | {"commit_date": ""},
                         {"commit": shown, "commit_date": "", "subject": "docs", "ahead": 1, "local": 0})
        result = toolstack_update.install(shown)
        self.assertEqual((result["was"]["commit"], result["now"]["commit"], self.head()), (start, shown, shown))
        self.assertEqual(self.git(self.repo, "branch", "--show-current"), "")    # detached
        self.assertEqual((result["venv"], result["units"]), ("unchanged", []))
        self.refresh.assert_not_called()                                         # README is not installed by pip
        self.assertEqual([command for _, command in result["steps"]], [toolstack_update.RESTART])

    def test_packaged_code_refreshes_the_venv_and_a_unit_change_needs_install_sh(self):
        self.push("code", "admin/x.py", "x = 1\n")
        result = toolstack_update.install(self.push("unit", "deploy/toolstack-admin.service", "[Unit]\n"))
        self.refresh.assert_called_once()
        self.assertEqual(result["units"], ["deploy/toolstack-admin.service"])
        self.assertTrue(result["steps"][0][1].endswith("deploy/install.sh"))
        self.assertEqual(result["steps"][-1][1], toolstack_update.RESTART)

    def test_refuses_and_changes_nothing(self):
        start = self.head()
        shown = self.push("second", "README.md", "x\n")
        moved = self.push("third", "README.md", "y\n")
        with self.assertRaisesRegex(ValueError, "origin/main moved"):
            toolstack_update.install(shown)
        with self.assertRaisesRegex(ValueError, "full commit hash"):
            toolstack_update.install("origin/main")
        (self.repo / "pyproject.toml").write_text(PYPROJECT + "# local\n")
        with self.assertRaisesRegex(ValueError, "local changes.*pyproject.toml"):
            toolstack_update.install(moved)
        self.assertEqual(self.head(), start)


if __name__ == "__main__":
    unittest.main()
