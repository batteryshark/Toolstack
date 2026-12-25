"""Opening the database must not drop a lock this process already holds on it, and waits for one somebody else holds."""
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from broker.store import SCHEMA, Store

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


class TwoProgramsUpgrade(unittest.TestCase):
    """An old database, and a second program that starts its upgrade just as the first one switches to WAL."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = str(Path(temp.name) / "broker.db")
        with closing(sqlite3.connect(self.path)) as old:
            old.executescript(SCHEMA)
            old.execute("INSERT INTO callers VALUES (1,'legacy',0,NULL)")
            old.commit()

    def opening_when_it_switches(self, act):
        """Open the store, calling ``act`` right before each attempt to switch to WAL."""
        class Connection(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql.startswith("PRAGMA journal_mode"):
                    act()
                return super().execute(sql, *args)
        connect = sqlite3.connect
        with mock.patch("broker.store.sqlite3.connect", lambda *a, **k: connect(*a, factory=Connection, **k)):
            return Store(self.path)

    def test_the_first_waits_for_the_second(self):
        second = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self.addCleanup(second.close)
        attempts = []

        def act():
            attempts.append(1)
            if len(attempts) == 1:
                second.execute("BEGIN IMMEDIATE")   # the second program is upgrading now
                threading.Timer(0.2, second.execute, ["COMMIT"]).start()
        with closing(self.opening_when_it_switches(act)) as store:
            self.assertEqual(store.caller_name(1), "legacy")
            self.assertEqual([store._conn.execute(f"PRAGMA {name}").fetchone()[0] for name in ("user_version", "journal_mode")],
                             [3, "wal"])

    def test_a_file_the_other_deletes_during_the_check_is_no_reason_to_refuse(self):
        lstat = os.lstat
        with tempfile.TemporaryFile() as deleted:   # no name left, so no links: how lstat sees a file on its way out
            gone = os.fstat(deleted.fileno())
            self.assertEqual(gone.st_nlink, 0)
            Path(self.path + "-journal").touch()
            with mock.patch("broker.store.os.lstat", lambda f: gone if str(f).endswith("-journal") else lstat(f)):
                Store(self.path).close()

    def test_it_does_not_wait_forever(self):
        second = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(second.close)
        with mock.patch("broker.store.LOCK_SECONDS", 0.2), self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            self.opening_when_it_switches(lambda: second.in_transaction or second.execute("BEGIN IMMEDIATE"))
