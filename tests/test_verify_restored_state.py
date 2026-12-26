"""Public-release continuity tests. All records and ciphertext are synthetic."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
S = importlib.util.spec_from_file_location('restore', Path(__file__).resolve().parents[1]
                                          / 'scripts/verify_restored_state.py')
V = importlib.util.module_from_spec(S)
S.loader.exec_module(V)


class RestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/'runtime'
        self.pub = Path(tmp.name)/'generated'
        self.prev = self.root/'previous'
        self.prev.mkdir(parents=True)
        for directory in ('lists', 'monitoring'):
            (self.pub/directory).mkdir(parents=True)
        # A Git checkout is accepted, but never inspected or matched against the manifest.
        (self.pub/'.git').mkdir()
        (self.pub/'README.md').write_text('Synthetic public snapshot.\n')
        host = b'192.0.2.1 example.test\n'
        for name, payload in [('hosts', host), ('adguard.txt', b'||example.test^$dnsrewrite=NOERROR;A;192.0.2.1\n')]:
            (self.prev/name).write_bytes(payload)
            (self.pub/'lists'/name).write_bytes(payload)
        for f in ('hero.svg', 'status.svg', 'coverage.svg', 'history.svg', 'reputation.svg', 'registry.svg'):
            (self.pub/'monitoring'/f).write_text('<svg/>')
        for f in ('history.json', 'candidate-rotation.json'):
            (self.pub/'monitoring'/f).write_text('[]')
        self.decision = {'status':'hold', 'run_id':'9-1', 'published_domains':1, 'published_pairs':1}
        self.aggregate = {'publication':'hold', 'counts':{'published_domains':1, 'published_pairs':1}}
        self.dump(self.prev/'last-decision.json', self.decision)
        self.dump(self.pub/'monitoring/latest.json', self.aggregate)
        enc = b'DNSAI1:state:' + bytes(32)
        (self.pub/'state.tar.gz.enc').write_bytes(enc)
        (self.pub/'state.tar.gz.enc.sha256').write_text(hashlib.sha256(enc).hexdigest()+'  state.tar.gz.enc\n')
        self.manifest = {'run_id':'9-1', 'status':'hold', 'pairs':1, 'domains':1,
                         'revision':hashlib.sha256(host).hexdigest()[:16]}
        self.seal()

    @staticmethod
    def dump(path, obj):
        path.write_text(json.dumps(obj))

    def seal(self):
        self.manifest['files'] = {p.relative_to(self.pub).as_posix():V.digest(p)
                                  for p in self.pub.rglob('*') if p.is_file() and p.name != 'publication.json'}
        self.dump(self.pub/'publication.json', self.manifest)

    def verify(self):
        V.verify(self.root, self.pub)

    def test_missing_ledger_after_migration_fails_closed(self):
        self.aggregate['security_audit']={'total':1}
        self.dump(self.pub/'monitoring/latest.json',self.aggregate)
        self.seal()
        with self.assertRaises(V.ContinuityError): self.verify()

    def test_exact_snapshot(self):
        self.verify()

    def test_transitional_service_images_must_be_complete(self):
        for name in V.DETAIL_FILES:
            (self.pub/name).write_text('<svg/>')
        self.seal()
        self.verify()
        (self.pub/next(iter(V.DETAIL_FILES))).unlink()
        self.seal()
        with self.assertRaises(V.ContinuityError):
            self.verify()

    def test_round_trip_from_publication_adapter_through_archive(self):
        # Exercise the actual stage_public writer and the workflow's restore
        # format. Only its DNS-engine dependency is a synthetic fixture.
        import io
        import os
        import tarfile
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        spec = importlib.util.spec_from_file_location('stage_fixture',
                    Path(__file__).with_name('test_stage_public.py'))
        fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixtures)
        base = self.root.parent/'round-trip'
        base.mkdir()
        helper = fixtures.StageTests()
        runtime, engine = helper.stage_fixture(base, changed=True, status='publish')
        key = os.urandom(32)
        result = helper.execute(base, runtime, engine, key)
        self.assertEqual(result.returncode, 0, 'synthetic publication failed')
        release = base/'release'
        enc = (release/'state.tar.gz.enc').read_bytes()
        aad = b'DNSAI1:state:'
        self.assertTrue(enc.startswith(aad))
        raw = AESGCM(key).decrypt(enc[len(aad):len(aad)+12], enc[len(aad)+12:], aad)
        restored = base/'fresh-runtime'
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
            archive.extractall(restored, filter='data')
        V.verify(restored, release)

    def test_either_restored_payload_must_match_byte_for_byte(self):
        for f in ('hosts', 'adguard.txt'):
            with self.subTest(f=f):
                p = self.prev/f
                old = p.read_bytes()
                p.write_bytes(old+b'\n')
                with self.assertRaises(V.ContinuityError):
                    self.verify()
                p.write_bytes(old)

    def test_run_id_and_status(self):
        for field, value in [('run_id','8-2'), ('status','publish')]:
            with self.subTest(field=field):
                self.dump(self.prev/'last-decision.json', {**self.decision, field:value})
                with self.assertRaises(V.ContinuityError):
                    self.verify()

    def test_manifest_digest_change(self):
        (self.pub/'monitoring/status.svg').write_text('<svg>changed</svg>')
        with self.assertRaises(V.ContinuityError):
            self.verify()

    def test_omitted_file_or_path_outside_inventory(self):
        for field in ('README.md','../secret'):
            with self.subTest(field=field):
                m = deepcopy(self.manifest)
                if field in m['files']:
                    del m['files'][field]
                else:
                    m['files'][field] = 'a'*64
                self.dump(self.pub/'publication.json', m)
                with self.assertRaises(V.ContinuityError):
                    self.verify()

    def test_inconsistent_ciphertext_checksum_after_manifest_refresh(self):
        (self.pub/'state.tar.gz.enc').write_bytes(b'DNSAI1:state:changed')
        self.seal()
        with self.assertRaises(V.ContinuityError):
            self.verify()

    def test_stale_aggregate_wrong_types_or_rows(self):
        for count in (True, 2):
            with self.subTest(count=count):
                self.aggregate['counts']['published_pairs'] = count
                self.dump(self.pub/'monitoring/latest.json', self.aggregate)
                self.seal()
                with self.assertRaises(V.ContinuityError):
                    self.verify()

    def test_symlink_to_even_an_identical_file_rejected(self):
        (self.prev/'hosts').unlink()
        (self.prev/'hosts').symlink_to(self.pub/'lists/hosts')
        with self.assertRaises(V.ContinuityError):
            self.verify()

    def test_revision_mismatch(self):
        self.manifest['revision'] = '0'*16
        self.dump(self.pub/'publication.json', self.manifest)
        with self.assertRaises(V.ContinuityError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
