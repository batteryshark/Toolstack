"""Fake-only manual acceptance backend. Default/prepare never create a listener."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import importlib.metadata
import json
import os
import signal
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]
TEMP = Path(tempfile.gettempdir()).resolve()
PASSWORD = 'FAKE-live-ui-only-password'


def environment(root: Path) -> dict[str, str]:
    return {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(root / 'home'),
            'XDG_CONFIG_HOME': str(root / 'config'),
            'XDG_STATE_HOME': str(root / 'state'), 'TMPDIR': str(root / 'tmp'),
            'PYTHONPATH': str(SOURCE), 'PYTHONDONTWRITEBYTECODE': '1',
            'TOOLSTACK_SPS_SKIP': '1', 'TOOLSTACK_SPS_ENV': str(root / 'absent.env')}


def validate_root(value: str) -> Path:
    root = Path(value)
    if not root.is_absolute() or root.parent != TEMP or not root.name.startswith('toolstack-live-ui-'):
        raise ValueError(f'root must be a new toolstack-live-ui-* direct child of {TEMP}')
    if root.exists() or root.is_symlink():
        raise ValueError('root must be absent; refusing adoption')
    for parent in (TEMP, *TEMP.parents):
        if parent.is_symlink():
            raise ValueError('symlink ancestor refused')
    return root


def runtime_report() -> dict:
    found = {}
    for name in ('fastapi', 'uvicorn'):
        try:
            found[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            found[name] = 'MISSING'
    return found


def bootstrap(root: Path):
    from admin import auth, settings, broker_config
    from broker import operations
    from broker.store import Store
    for name in ('home', 'config', 'state', 'tmp', 'tools', 'external'):
        (root / name).mkdir(mode=0o700)
    # Declarations only: nothing executable and no broker or tool is started.
    for name, folder in [('fake-zero', root / 'tools' / 'fake-zero'),
                         ('fake-read', root / 'tools' / 'fake-read'),
                         ('fake-external', root / 'external')]:
        folder.mkdir(mode=0o700, exist_ok=True)
        text = f'id="{name}"\ntype="api"\n[entrypoint]\nport=1\n'
        if name == 'fake-read':
            text += '\n[[operations]]\nname="read"\nrisk="read"\ndescription="FAKE declaration only"\n'
        (folder / 'toolyard.toml').write_text(text)
    broker_config.save(broker_config.BrokerRunConfig(
        port=0, db_path=str(root / 'fake.sqlite'), tools_root=str(root / 'tools'),
        tool_dirs=[str(root / 'external')]))
    settings.write_password_hash(auth.hash_password(PASSWORD))
    store = Store(str(root / 'fake.sqlite'))
    try:
        for name in ('FAKE-policy', 'FAKE-rotate', 'FAKE-revoke'):
            operations.create_caller(store, name, ['fake-read.read'], [], 'FAKE-bootstrap')
        store.set_catalog_receipt(None)
    finally:
        store.close()


def check_stop(stop):
    if stop is not None and stop.is_set():
        raise InterruptedError('fixture stop requested; admission closed')


@contextmanager
def stop_handlers():
    stop = threading.Event()
    previous = {}
    def handler(signum, frame):
        stop.set()
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            previous[sig] = signal.signal(sig, handler)
        yield stop
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)


def wait_ready(server, thread, errors, seconds=10, stop=None):
    check_stop(stop)
    deadline = time.monotonic() + seconds
    while not server.started:
        check_stop(stop)
        if errors or not thread.is_alive() or time.monotonic() >= deadline:
            raise RuntimeError('backend readiness failed')
        time.sleep(.02)
    if errors or not thread.is_alive():
        raise RuntimeError('backend exited during readiness')


def serve(root: Path):
    with stop_handlers() as stop:
        try:
            _serve(root, stop)
        except InterruptedError:
            pass  # controlled stop; owned cleanup already ran


def _serve(root, stop):
    check_stop(stop)
    os.umask(0o077)
    # Exclusive mkdir; never follow/adopt a pre-existing root.
    root.mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(environment(root))
    sys.path.insert(0, str(SOURCE))
    bootstrap(root)
    from admin.server import create_app
    from toolyard.runner import _process_identity
    import uvicorn
    # Suppress only automatic reconciliation, not routes/auth/product responses.
    with patch('admin.server.start_reconciler_thread', return_value=None):
        app = create_app()
    with socket.socket() as sock:
        check_stop(stop)
        sock.bind(('127.0.0.1', 0))
        url = f'http://127.0.0.1:{sock.getsockname()[1]}'
        record = {'url': url, 'pid': os.getpid(), 'identity': _process_identity(os.getpid()),
                  'budget_seconds': 1200, 'fake_password': PASSWORD, 'runtime': runtime_report()}
        errors = []
        def save():
            (root / 'fixture.json').write_text(json.dumps(record, indent=2))
        save()
        server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', log_level='warning',
                                              timeout_graceful_shutdown=5))
        def run():
            try:
                server.run(sockets=[sock])
            except BaseException as exc:
                errors.append(repr(exc))
        thread = threading.Thread(target=run, daemon=True)
        try:
            check_stop(stop)
            thread.start()
            deadline = time.monotonic() + 1200
            print(json.dumps(record), flush=True)
            wait_ready(server, thread, errors, stop=stop)
            while thread.is_alive() and time.monotonic() < deadline and not stop.is_set():
                stop.wait(.1)
            if errors or not thread.is_alive():
                raise RuntimeError(f'backend exited unexpectedly: {errors}')
        finally:
            server.should_exit = True
            if thread.ident is not None:
                thread.join(7)
            record.update(backend_stopped=not thread.is_alive(), backend_errors=errors,
                          cleanup_uncertain=thread.is_alive() or bool(errors))
            save()
            (root / 'stopped.json').write_text(json.dumps(record, indent=2))
            if record['cleanup_uncertain']:
                raise RuntimeError('fixture cleanup uncertain; see private fixture/stopped records')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--prepare', action='store_true', help='report only; creates nothing')
    mode.add_argument('--serve', action='store_true', help='start the backend for a supervised manual UI check')
    parser.add_argument('--root', help='absent approved-temp child; required for serve')
    args = parser.parse_args(argv)
    if not args.serve:
        print(json.dumps({'status': 'OFF', 'runtime': runtime_report(), 'listener': False}, indent=2))
        return
    if not args.root:
        parser.error('--serve requires --root')
    serve(validate_root(args.root))


if __name__ == '__main__':
    main()
