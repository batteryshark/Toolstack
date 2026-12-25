"""Pure fakes: no sockets or processes."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, MagicMock, patch

spec = importlib.util.spec_from_file_location('fixture', Path(__file__).with_name('live_ui_fixture.py'))
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)


class FixtureTests(unittest.TestCase):
    def test_off_and_flags(self):
        with patch.object(f, 'serve') as serve, patch('builtins.print'):
            f.main([])
            f.main(['--prepare'])
            for args in (['--serve'], ['--prepare', '--serve']):
                with self.assertRaises(SystemExit):
                    f.main(args)
            serve.assert_not_called()

    def test_environment_inherits_nothing(self):
        with patch.dict(f.os.environ, {'REAL_TOKEN': 'never'}, clear=True):
            self.assertNotIn('REAL_TOKEN', f.environment(Path('/fake')))

    def test_failed_readiness(self):
        with self.assertRaises(RuntimeError):
            f.wait_ready(Mock(started=False), Mock(is_alive=lambda: False), ['failed'])
        with self.assertRaises(RuntimeError):
            f.wait_ready(Mock(started=True), Mock(is_alive=lambda: True), ['failed'])

    def test_signal_stop_closes_admission_and_cleans_thread(self):
        for sig in (f.signal.SIGTERM, f.signal.SIGHUP):
            handlers = {}
            def install(number, handler):
                handlers[number] = handler
                return 'previous'
            server = Mock(started=True)
            thread = Mock(ident=42)
            thread.is_alive.side_effect = lambda: not thread.join.called
            root = MagicMock()
            modules = {'admin': MagicMock(), 'admin.server': MagicMock(),
                       'toolyard.runner': MagicMock(), 'uvicorn': MagicMock()}
            modules['uvicorn'].Server.return_value = server
            modules['toolyard.runner']._process_identity.return_value = 'start'
            def ready(*args, **kwargs):
                handlers[sig](sig, None)  # fake invocation, never an actual OS signal
            with patch.dict(f.sys.modules, modules), patch.dict(f.os.environ), \
                 patch.object(f.sys, 'path', list(f.sys.path)), \
                 patch.object(f.os, 'umask'), patch.object(f, 'bootstrap'), \
                 patch.object(f, 'environment', return_value={}), \
                 patch.object(f, 'runtime_report', return_value={}), \
                 patch.object(f.socket, 'socket', return_value=MagicMock()), \
                 patch.object(f.threading, 'Thread', return_value=thread), \
                 patch.object(f.signal, 'signal', side_effect=install), \
                 patch.object(f, 'wait_ready', side_effect=ready), patch('builtins.print'):
                f.serve(root)
            self.assertTrue(server.should_exit)
            thread.join.assert_called_once_with(7)
            self.assertTrue(all(value == 'previous' for value in handlers.values()))

    def test_a_backend_that_does_not_stop_is_reported(self):
        root = MagicMock()
        server = Mock(started=True)
        thread = Mock(ident=42)
        thread.is_alive.return_value = True
        modules = {'admin': MagicMock(), 'admin.server': MagicMock(),
                   'toolyard.runner': MagicMock(), 'uvicorn': MagicMock()}
        modules['uvicorn'].Server.return_value = server
        modules['toolyard.runner']._process_identity.return_value = 'start'
        with patch.dict(f.sys.modules, modules), patch.dict(f.os.environ), \
             patch.object(f.sys, 'path', list(f.sys.path)), \
             patch.object(f.os, 'umask'), patch.object(f, 'bootstrap'), \
             patch.object(f, 'environment', return_value={}), \
             patch.object(f, 'runtime_report', return_value={}), \
             patch.object(f.socket, 'socket', return_value=MagicMock()), \
             patch.object(f.threading, 'Thread', return_value=thread), \
             patch.object(f.signal, 'signal'), \
             patch.object(f, 'wait_ready', side_effect=InterruptedError('controlled stop')), \
             patch('builtins.print'):
            with self.assertRaisesRegex(RuntimeError, 'cleanup uncertain'):
                f.serve(root)
        thread.join.assert_called_once_with(7)
        self.assertTrue(server.should_exit)
        records = root.__truediv__.return_value.write_text.call_args_list
        self.assertTrue(f.json.loads(records[-1].args[0])['cleanup_uncertain'])
        self.assertIn(unittest.mock.call('stopped.json'), root.__truediv__.call_args_list)


if __name__ == '__main__':
    unittest.main()
