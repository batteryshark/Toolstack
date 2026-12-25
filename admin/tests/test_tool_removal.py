import tempfile
import unittest
from pathlib import Path
from unittest import mock

from admin.broker_config import BrokerRunConfig
from admin.tool_removal import remove_tool
from broker.store import Store
from broker.tests.support import seed_caller


class ToolRemoval(unittest.TestCase):
    def test_external_unregister_retains_files_and_other_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            external = root/'external'
            external.mkdir()
            manifest = external/'toolyard.toml'
            content = 'id="external"\ntype="api"\n[entrypoint]\nport=43211\n'
            manifest.write_text(content)
            config = BrokerRunConfig(db_path=str(root/'fake.db'), tools_root=str(root/'managed'),
                                      tool_dirs=[str(external), str(root/'other')])
            with mock.patch('admin.tool_removal.toolyard_ops.stop') as stop, \
                 mock.patch('admin.tool_removal.operator_audit.save_config') as save:
                result = remove_tool(config, 'external', 'fake-admin')
            self.assertEqual(result, {'removed': 'external', 'deleted': False})
            self.assertEqual(manifest.read_text(), content)
            self.assertEqual(save.call_args.args[1].tool_dirs, [str(root/'other')])
            self.assertEqual(config.tool_dirs, [str(external), str(root/'other')])
            stop.assert_called_once_with('external')

    def test_unknown_ownership_refuses_before_effect(self):
        config = BrokerRunConfig(tools_root='/fake/managed', tool_dirs=[])
        with mock.patch('admin.tool_removal.toolyard_ops.list_tools', return_value=[
            {'id': 'unknown', 'path': '/fake/elsewhere'}]), \
             mock.patch('admin.tool_removal.toolyard_ops.remove') as remove:
            with self.assertRaisesRegex(ValueError, 'Ownership unknown for unknown'):
                remove_tool(config, 'unknown', 'fake-admin')
            remove.assert_not_called()

    def test_removal_clears_every_callers_permissions_for_it_and_nothing_else(self):
        for managed in (True, False):
            with self.subTest(managed=managed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                folder = root/'managed'/'notes' if managed else root/'notes'
                folder.mkdir(parents=True)
                (folder/'toolyard.toml').write_text('id="notes"\ntype="api"\n[entrypoint]\nport=43211\n')
                config = BrokerRunConfig(db_path=str(root/'fake.db'), tools_root=str(root/'managed'),
                                         tool_dirs=[] if managed else [str(folder)])
                store = Store(config.db_path)
                self.addCleanup(store._conn.close)
                seed_caller(store, 'writer')
                seed_caller(store, 'other')
                writer, other = (c['id'] for c in store.list_callers())
                kept = {'tools': {'mail': {'read': 'review'}}}
                store.set_policy(writer, {'tools': {'notes': {'read': 'allow'}, 'mail': {'read': 'allow'}},
                                          'enabled': ['notes', 'mail'], 'disabled_functions': {'notes': ['write']}})
                store.set_policy(other, kept)
                with mock.patch('admin.tool_removal.toolyard_ops.stop'), mock.patch('admin.tool_removal.toolyard_ops.remove'), \
                     mock.patch('admin.tool_removal.operator_audit.save_config'):
                    remove_tool(config, 'notes', 'fake-admin')
                self.assertEqual(store.policy_for(writer), {'tools': {'mail': {'read': 'allow'}}, 'enabled': ['mail'],
                                                            'disabled_functions': {}})
                self.assertEqual(store.policy_for(other), kept)
