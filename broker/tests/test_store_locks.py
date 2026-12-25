"""Opening the database must not drop a lock this process already holds on it."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from broker.store import Store

WRITE = """import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=0, isolation_level=None)
try: db.execute("BEGIN IMMEDIATE"); print("got it")
except sqlite3.OperationalError as error: print(error)"""


class StoreLocks(unittest.TestCase):
    def test_a_second_opening_keeps_the_write_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "broker.db")
            store = Store(path)
            self.addCleanup(store._conn.close)
            store._conn.execute("BEGIN IMMEDIATE")
            with mock.patch("broker.store.sqlite3.connect", side_effect=RuntimeError), self.assertRaises(RuntimeError):
                Store(path)  # Only the checks on the files run.
            other = subprocess.run([sys.executable, "-c", WRITE, path], capture_output=True, text=True, check=True)
            self.assertEqual(other.stdout.strip(), "database is locked")

    def test_files_stay_private_and_links_are_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "broker.db"
            store = Store(str(path))
            self.assertEqual({p.stat().st_mode & 0o777 for p in Path(temp).glob("broker.db*")}, {0o600})
            store._conn.close()
            (Path(temp) / "link.db").symlink_to(path)
            with self.assertRaises((ValueError, OSError)):
                Store(str(Path(temp) / "link.db"))
