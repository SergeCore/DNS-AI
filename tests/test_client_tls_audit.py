import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from ssl import CERT_REQUIRED
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from client_tls_audit import audit, MAX_PUBLISHED, MAX_EXCLUDED

class ClientTLSAuditTests(unittest.TestCase):
    @patch('client_tls_audit.time.sleep',lambda _:None)
    def test_priority_caps_and_aggregate_only(self):
        working={('1.1.1.1',f'active{i}.example') for i in range(405)}
        reserve={('8.8.8.8',f'candidate{i}.example') for i in range(40)};seen=[]
        def fake(pair,context):
            self.assertTrue(context.check_hostname);self.assertEqual(context.verify_mode,CERT_REQUIRED)
            seen.append(pair);return 'ok' if pair in working else 'timeout'
        result,successes=audit(working,working|reserve,checker=fake,return_successes=True)
        self.assertEqual(len(seen),MAX_PUBLISHED+MAX_EXCLUDED)
        self.assertTrue(all(pair in working for pair in seen[:MAX_PUBLISHED]))
        self.assertEqual(result['published_ok'],MAX_PUBLISHED);self.assertEqual(result['excluded_failed'],MAX_EXCLUDED)
        self.assertEqual(result['excluded_timeout'],MAX_EXCLUDED);self.assertEqual(len(successes),MAX_PUBLISHED)
        self.assertNotIn('example',str(result));self.assertNotIn('1.1.1.1',str(result))
        self.assertEqual(result['published_cursor'],MAX_PUBLISHED)

    def test_rejects_nonpublic_mapping_before_any_probe(self):
        with self.assertRaises(ValueError):
            audit({('127.0.0.1','a.example')},{('127.0.0.1','a.example')},checker=lambda *_:self.fail('unsafe request'))

    @patch('client_tls_audit.time.sleep',lambda _:None)
    def test_rotation_and_failed_outcomes(self):
        working={('1.1.1.1','a.example')};excluded={('8.8.8.8',f'c{i:02}.example') for i in range(50)};seen=[]
        def fake(pair,ctx):seen.append(pair);return 'certificate'
        result=audit(working,working|excluded,prior={'excluded_cursor':24},checker=fake)
        self.assertEqual(seen[1][1],'c24.example');self.assertEqual(result['excluded_cursor'],48)
        self.assertEqual(result['published_certificate'],1);self.assertEqual(result['published_ok'],0)

if __name__=='__main__':unittest.main()
