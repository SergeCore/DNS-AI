import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from apply_service_scope import extend


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root/'domains.txt').write_text('existing.example\ngithubcopilot.com\ncopilot.microsoft.com\n')
        (self.root/'services.json').write_text(json.dumps({
            'schema_version': 1,
            'services': [{'name': 'Microsoft', 'roots': ['microsoft.com']},
                         {'name': 'Existing', 'roots': ['existing.example']}]}))
        (self.root/'required-domains.txt').write_text('existing.example\n')
        (self.root/'personal.hosts').write_text('192.0.2.1 existing.example\n')

    def test_additive_idempotent(self):
        self.assertEqual(extend(self.root), 2)
        content = (self.root/'domains.txt').read_text()
        self.assertIn('existing.example\n', content)
        self.assertIn('meta.ai\n', content)
        self.assertIn('copilot.cloud.microsoft\n', content)
        groups = json.loads((self.root/'services.json').read_text())
        self.assertIn({'name':'Existing','roots':['existing.example']}, groups['services'])
        self.assertIn('copilot.cloud.microsoft', groups['services'][0]['roots'])
        snapshot = [(self.root/n).read_bytes() for n in ('domains.txt','services.json','required-domains.txt','personal.hosts')]
        self.assertEqual(extend(self.root), 0)
        self.assertEqual(snapshot, [(self.root/n).read_bytes() for n in ('domains.txt','services.json','required-domains.txt','personal.hosts')])
        self.assertEqual(snapshot[2], b'existing.example\n')
        self.assertEqual(snapshot[3], b'192.0.2.1 existing.example\n')

    def test_malformed_group_does_not_change_domains(self):
        before=(self.root/'domains.txt').read_bytes()
        (self.root/'services.json').write_text('{"schema_version":1,"services":[{"name":"bad","roots":null}]}')
        with self.assertRaises(ValueError):
            extend(self.root)
        self.assertEqual(before,(self.root/'domains.txt').read_bytes())


if __name__ == '__main__':
    unittest.main()
