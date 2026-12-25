import os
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
        patch = mock.patch.object(toolstack_update, "REPO", self.repo)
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
        self.assertNotEqual(start, shown)
        self.assertEqual(toolstack_update.install(shown), {"venv": "unchanged"})
        self.assertEqual(self.head(), shown)
        self.assertEqual(self.git(self.repo, "branch", "--show-current"), "")    # detached
        self.refresh.assert_not_called()                                         # README is not installed by pip

    def test_packaged_code_refreshes_the_venv(self):
        self.assertEqual(toolstack_update.install(self.push("code", "admin/x.py", "x = 1\n")), {"venv": "refreshed"})
        self.refresh.assert_called_once()

    def test_the_command_for_the_host_does_what_it_says(self):
        """Run as shown, with stand-ins for sudo, the service restart and pip."""
        new = self.push("code", "admin/x.py", "x = 1\n")
        self.git(self.repo, "checkout", "-q", "--detach")          # as an earlier update leaves it
        bin, log = self.tmp / "bin", self.tmp / "log"
        bin.mkdir()
        for name, script in (("sudo", 'if [ "$1" = -u ]; then shift 2; fi; exec "$@"'),
                             ("systemctl", f'echo "systemctl $*" >> {log}'),
                             ("python", f'echo "$PWD $*" >> {log}')):
            (bin / name).write_text(f"#!/bin/sh\n{script}\n")
            (bin / name).chmod(0o755)
        with mock.patch.object(toolstack_update.sys, "executable", str(bin / "python")):
            command = toolstack_update.host_command()
        subprocess.run(["sh", "-c", command], check=True, capture_output=True, cwd=self.tmp,
                       env={**os.environ, "PATH": f"{bin}:{os.environ['PATH']}"})
        self.assertEqual(self.head(), new)
        self.assertEqual(log.read_text().splitlines(), [
            f"{self.repo} -m pip install --no-cache-dir --quiet .[admin,vault] -r admin/requirements.txt "
            "-c admin/requirements-lock.txt", "systemctl restart toolstack-sps toolstack-admin"])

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
