import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pipeline as p


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.host = {'release': 'v1.0.0', 'commit': 'a' * 40, 'sha256': 'b' * 64, 'url': 'https://github.com/linkzenic/Unbound-Ports/releases/download/v1.0.0/SDK.zip'}
        self.entry = {'repository': 'author/mods', 'commit': 'c' * 40, 'issue': 1,
                      'listed': True, 'dependencies': [], 'build': {'source_hash': 'd' * 128}}
        self.upstream = {'format': 1, 'sequence': 10, 'mods': {'demo': self.entry},
                         'sources': {'1': {'repository': 'author/mods', 'directory': 'mods'}}, 'packs': []}
        self.current = {'format': 1, 'sequence': 4, 'mods': {}, 'packs': []}
        self.tools = patch.object(p, 'tooling_hash', return_value='trusted-tools')
        self.tools.start()
        self.addCleanup(self.tools.stop)

    def plan(self):
        return p.make_plan(self.upstream, self.current, self.host)

    def test_new_changed_and_unchanged_detection(self):
        plan = self.plan()
        self.assertEqual([j['id'] for j in plan['jobs']], ['demo'])
        self.current['mods']['demo'] = {'android_build': {'fingerprint': plan['jobs'][0]['fingerprint']}}
        self.assertEqual(self.plan()['jobs'], [])
        self.entry['build']['source_hash'] = 'e' * 128
        self.assertEqual(len(self.plan()['jobs']), 1)

    def test_host_and_tool_changes_rebuild_mods(self):
        old = self.plan()['jobs'][0]['fingerprint']
        self.host['sha256'] = 'f' * 64
        self.assertNotEqual(old, self.plan()['jobs'][0]['fingerprint'])
        with patch.object(p, 'tooling_hash', return_value='new-tools'):
            self.assertNotEqual(old, self.plan()['jobs'][0]['fingerprint'])

    def test_catalog_rollback_rejected(self):
        self.current['upstream_sequence'] = 11
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.plan()

    def test_unsafe_source_paths_and_refs_rejected(self):
        for directory in ('../evil', '/tmp/evil', 'mods;echo hi', 'mods/../../etc'):
            with self.subTest(directory=directory):
                self.upstream['sources']['1']['directory'] = directory
                with self.assertRaises(ValueError):
                    self.plan()
        self.upstream['sources']['1']['directory'] = 'mods'
        self.entry['commit'] = 'main'
        with self.assertRaises(ValueError):
            self.plan()

    def test_account_resource_name_policy(self):
        original = self.upstream['mods']
        for name in ('codex_mod', 'chatgpt_skin', 'openai_demo'):
            self.upstream['mods'] = {name: self.entry}
            with self.assertRaisesRegex(ValueError, 'resource name'):
                self.plan()
        self.upstream['mods'] = original

    def test_declared_vendor_analyzer_exclusions_stay_inside_mod(self):
        with tempfile.TemporaryDirectory() as directory:
            staging = Path(directory) / 'demo'
            (staging / 'third_party').mkdir(parents=True)
            manifest = staging / 'manifest.json'
            manifest.write_text('{"vendored":["third_party"]}')
            cppcheck, semgrep = p.analyzer_exclusions(staging)
            self.assertIn(str(staging / 'third_party'), cppcheck)
            self.assertIn('**/third_party/**', semgrep)
            for unsafe in ('.', '..', '../outside', '/tmp/outside', 'third_party/../../outside'):
                manifest.write_text(json.dumps({'vendored': [unsafe]}))
                with self.assertRaises(ValueError):
                    p.analyzer_exclusions(staging)

    def test_unlisted_mods_not_built(self):
        self.entry['listed'] = False
        self.assertEqual(self.plan()['jobs'], [])

    def test_failed_update_preserves_previous_package(self):
        self.current['mods']['demo'] = {'build': {'url': 'old-working-package'}, 'listed': True, 'dependencies': []}
        updated = p.reconcile(self.upstream, self.current, {})
        self.assertEqual(updated['mods']['demo']['build']['url'], 'old-working-package')
        self.assertTrue(updated['mods']['demo']['listed'])
        self.assertNotIn('upstream_sequence', self.current)

    def test_missing_dependencies_hidden_transitively(self):
        self.entry['dependencies'] = ['missing']
        self.upstream['mods']['dependent'] = {**self.entry, 'dependencies': ['demo']}
        self.current['mods'] = copy.deepcopy(self.upstream['mods'])
        updated = p.reconcile(self.upstream, self.current, {})
        self.assertFalse(updated['mods']['demo']['listed'])
        self.assertFalse(updated['mods']['dependent']['listed'])

    def test_delisted_and_removed_entries_and_packs(self):
        self.current['mods'] = {'demo': copy.deepcopy(self.entry), 'removed': copy.deepcopy(self.entry)}
        self.entry['listed'] = False
        self.upstream['packs'] = [{'id': 'collection', 'mods': ['demo', 'removed']}]
        updated = p.reconcile(self.upstream, self.current, {})
        self.assertFalse(any(e['listed'] for e in updated['mods'].values()))
        self.assertEqual(updated['packs'], [])

    def test_signed_catalog_tamper_rejected(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        envelope = p.mod_signature.sign_document(json.dumps(self.upstream), 'catalog', key)
        with patch.object(p, 'public_key', return_value=public):
            self.assertEqual(p.catalog(envelope), self.upstream)
            value = json.loads(envelope)
            value['payload'] = value['payload'].replace('author/mods', 'attacker/mods')
            with self.assertRaises(ValueError):
                p.catalog(json.dumps(value))

    def sdk(self, extra=False):
        library = bytearray(64)
        library[:6] = b'\x7fELF\x02\x01'
        library[16:20] = b'\x03\x00\xb7\x00'
        manifest = {'source_commit': 'a' * 40, 'abi': 'arm64-v8a', 'min_api': 24, 'sha256': p.digest(library)}
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            z.writestr('libsoh.so', library)
            z.writestr('android-host.json', json.dumps(manifest))
            if extra:
                z.writestr('../unwanted', 'no')
        return out.getvalue()

    def test_exact_host_commit_hash_and_archive_members(self):
        data = self.sdk()
        self.host['sha256'] = p.digest(data)
        self.assertEqual(p.verify_sdk(data, self.host), 'a' * 40)
        with self.assertRaises(ValueError):
            p.verify_sdk(data + b'changed', self.host)
        self.host['commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'source changed'):
            p.verify_sdk(data, self.host)
        extra = self.sdk(extra=True)
        self.host['sha256'] = p.digest(extra)
        with self.assertRaisesRegex(ValueError, 'members'):
            p.verify_sdk(extra, self.host)

    def test_developer_sdk_without_app_release_attachment(self):
        data = self.sdk()
        name = 'Unbound-v1.0.0-Android-ModSdk.zip'
        asset = {'name': name, 'digest': 'sha256:' + p.digest(data),
                 'browser_download_url': p.STORE + name}
        release = {'tag_name': 'v1.0.0', 'draft': False, 'assets': []}
        def api(path):
            return [release] if path.startswith('repos/' + p.PORT + '/') else {'assets': [asset]}
        responses = {asset['browser_download_url']: data,
                     asset['browser_download_url'] + '.sha256': (p.digest(data) + '  ' + name + '\n').encode()}
        with patch.object(p, 'api', side_effect=api), patch.object(p, 'download', side_effect=responses.__getitem__):
            host = p.resolve_host()
        self.assertEqual(host['commit'], 'a' * 40)
        self.assertEqual(host['url'], p.STORE + name)

    def test_developer_sdk_bad_origin_or_checksum_stops_selection(self):
        data = self.sdk()
        name = 'Unbound-v1.0.0-Android-ModSdk.zip'
        release = {'tag_name': 'v1.0.0', 'draft': False, 'assets': []}
        asset = {'name': name, 'digest': 'sha256:' + p.digest(data),
                 'browser_download_url': 'https://example.invalid/' + name}
        def api(path):
            return [release] if path.startswith('repos/' + p.PORT + '/') else {'assets': [asset]}
        with patch.object(p, 'api', side_effect=api), patch.object(p, 'download', return_value=b'wrong checksum'):
            with self.assertRaisesRegex(ValueError, 'origin'):
                p.resolve_host()
            asset['browser_download_url'] = p.STORE + name
            with self.assertRaisesRegex(ValueError, 'checksum'):
                p.resolve_host()

    def test_legacy_app_sdk_still_resolves(self):
        data = self.sdk()
        name = 'Unbound-Android-ModSdk.zip'
        asset = {'name': name, 'digest': 'sha256:' + p.digest(data),
                 'browser_download_url': 'https://github.com/' + p.PORT + '/releases/download/v1.0.0/' + name}
        release = {'tag_name': 'v1.0.0', 'draft': False, 'assets': [asset]}
        def api(path):
            return [release] if path.startswith('repos/' + p.PORT + '/') else {'assets': []}
        responses = {asset['browser_download_url']: data,
                     'https://github.com/' + p.PORT + '/releases/download/v1.0.0/SHA256SUMS.txt':
                     (p.digest(data) + '  ' + name + '\n').encode()}
        with patch.object(p, 'api', side_effect=api), patch.object(p, 'download', side_effect=responses.__getitem__):
            self.assertEqual(p.resolve_host()['commit'], 'a' * 40)

    def test_candidate_manifest_asset_and_platform_validation(self):
        original = {'manifest.json': json.dumps({'name': 'Demo', 'binaries': {'linux_x64': 'bin/linux_x64/mod.so'}}).encode(), 'asset': b'data'}
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / 'demo.o2r'
            def write(manifest, assets=None):
                with zipfile.ZipFile(package, 'w') as z:
                    z.writestr('manifest.json', json.dumps(manifest))
                    z.writestr('asset', b'data' if assets is None else assets)
                    z.writestr('bin/android_arm64/mod.so', b'fake')
            manifest = {'name': 'Demo', 'binaries': {'android_arm64': 'bin/android_arm64/mod.so'}}
            with patch.object(p.check_mod_binary, 'check_package', return_value=[]):
                write(manifest)
                p.validate_candidate(package, original)
                write({**manifest, 'name': 'Changed'})
                with self.assertRaisesRegex(ValueError, 'manifest'):
                    p.validate_candidate(package, original)
                write(manifest, b'changed')
                with self.assertRaisesRegex(ValueError, 'assets'):
                    p.validate_candidate(package, original)
                write(manifest)
            with patch.object(p.check_mod_binary, 'check_package', return_value=['forbidden import']):
                with self.assertRaisesRegex(ValueError, 'validation'):
                    p.validate_candidate(package, original)

    def test_asset_only_mod_cannot_hide_executable(self):
        original = {'manifest.json': b'{"name":"Assets"}', 'asset': b'\x7fELFbad'}
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / 'assets.o2r'
            with zipfile.ZipFile(package, 'w') as z:
                for name, data in original.items():
                    z.writestr(name, data)
            with self.assertRaisesRegex(ValueError, 'Executable asset'):
                p.validate_candidate(package, original)

    def test_wrong_publishing_identity_or_ref_rejected(self):
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': 'other/repo', 'GITHUB_REF': 'refs/heads/main'}):
            with self.assertRaises(ValueError):
                p.assert_publisher()
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': p.REPO, 'GITHUB_REF': 'refs/heads/main', 'GITHUB_ACTOR': 'other'}):
            with self.assertRaises(ValueError):
                p.assert_publisher()

    def test_publisher_checks_canonical_destination_before_each_write(self):
        environment = {'GITHUB_REPOSITORY': p.REPO, 'GITHUB_REF': 'refs/heads/main',
                       'GITHUB_ACTOR': 'linkzenic', 'GH_TOKEN': 'test-credential'}
        release = {'tag_name': 'mods', 'draft': False,
                   'url': 'https://api.github.com/repos/' + p.REPO + '/releases/123',
                   'html_url': 'https://github.com/' + p.REPO + '/releases/tag/mods'}
        with patch.dict(os.environ, environment), patch.object(p, 'api', return_value=release) as request:
            self.assertEqual(p.assert_publisher(), release)
            self.assertEqual(request.call_count, 1)
            with patch.object(p, 'api', return_value={**release, 'url': 'https://api.github.com/repos/other/repo/releases/123'}):
                with self.assertRaisesRegex(ValueError, 'destination'):
                    p.assert_publisher()

    def test_publisher_rejects_forged_plan_before_loading_key(self):
        plan = self.plan()
        plan['jobs'][0]['entry']['commit'] = 'f' * 40
        with tempfile.TemporaryDirectory() as folder, patch.object(p, 'assert_publisher', return_value={'assets': []}), \
                patch.object(p, 'catalog', return_value=self.upstream), patch.object(p, 'current_catalog', return_value=self.current), \
                patch.object(p, 'verify_sdk'), patch.object(p, 'download', return_value=b''), \
                patch.object(p.mod_signature, 'load_private_key') as load:
            # Make a distinct canonical upstream input so modifying the forged
            # plan cannot also modify the test's expected signed entry.
            canonical = copy.deepcopy(self.upstream)
            canonical['mods']['demo']['commit'] = 'c' * 40
            with patch.object(p, 'catalog', return_value=canonical):
                with self.assertRaisesRegex(ValueError, 'plan differs'):
                    p.publish(plan, b'', Path(folder), Path(folder))
            load.assert_not_called()


    def test_source_hash_covers_exact_published_files(self):
        job = self.plan()['jobs'][0]
        with tempfile.TemporaryDirectory() as folder:
            workspace = Path(folder)
            checkout = workspace / 'sources' / ('author_mods-' + 'c' * 40)
            (checkout / '.git').mkdir(parents=True)
            source = checkout / 'mods/demo'
            source.mkdir(parents=True)
            (source / 'manifest.json').write_text('{"name":"Demo"}')
            expected = p.mod_signature.content_hash({'manifest.json': b'{"name":"Demo"}'})
            job['entry']['build']['source_hash'] = expected
            with patch.object(p, 'run'):
                self.assertEqual(p.fetch_sources(job, workspace, workspace / 'log'), source)
                (source / 'extra.c').write_text('changed')
                with self.assertRaisesRegex(ValueError, 'Sources differ'):
                    p.fetch_sources(job, workspace, workspace / 'log')

    def test_publication_uploads_packages_before_catalog_and_retains_old_files(self):
        self.exercise_publication(False)

    def test_interrupted_package_upload_never_replaces_catalog(self):
        self.exercise_publication(True)

    def exercise_publication(self, fail):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        plan = self.plan()
        original = {'manifest.json': b'{"name":"Demo"}'}
        environment = {'GITHUB_SHA': 'e' * 40, 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1'}
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'out'
            candidates = Path(folder) / 'candidates'
            candidates.mkdir()
            with zipfile.ZipFile(candidates / 'demo.o2r', 'w') as z:
                z.writestr('manifest.json', original['manifest.json'])
            calls = []
            def upload(args, **kwargs):
                calls.append(args)
                if fail:
                    raise OSError('network interruption')
            def downloaded(url):
                return (output / url.rsplit('/', 1)[-1]).read_bytes() if url.endswith('.o2r') else b'host'
            def current():
                if (output / 'catalog.json').exists() and calls:
                    return json.loads(p.mod_signature.open_document((output / 'catalog.json').read_text(), 'catalog', public))
                return self.current
            with patch.dict(os.environ, environment), patch.object(p, 'assert_publisher', return_value={'assets': [{'name': 'old-working.o2r'}]}), \
                    patch.object(p, 'catalog', return_value=self.upstream), patch.object(p, 'current_catalog', side_effect=current), \
                    patch.object(p, 'verify_sdk'), patch.object(p, 'download', side_effect=downloaded), \
                    patch.object(p, 'original_package', return_value=original), patch.object(p, 'public_key', return_value=public), \
                    patch.object(p.mod_signature, 'load_private_key', return_value=key), patch.object(p.subprocess, 'run', side_effect=upload):
                if fail:
                    with self.assertRaisesRegex(OSError, 'interruption'):
                        p.publish(plan, b'', candidates, output)
                    self.assertEqual(len(calls), 1)
                    self.assertTrue(calls[0][4].endswith('.o2r'))
                else:
                    p.publish(plan, b'', candidates, output)
                    self.assertEqual(len(calls), 2)
                    self.assertTrue(calls[0][4].endswith('.o2r'))
                    self.assertTrue(calls[1][4].endswith('catalog.json'))
                    self.assertNotIn('--clobber', calls[0])
                    self.assertIn('--clobber', calls[1])
                    self.assertEqual(current()['mods']['demo']['commit'], 'c' * 40)
                    self.assertTrue(current()['mods']['demo']['listed'])
                    self.assertEqual(current()['mods']['demo']['build']['file'], 'demo.o2r')
                    self.assertNotEqual(current()['mods']['demo']['build']['url'].rsplit('/', 1)[-1], 'demo.o2r')
                    self.assertEqual(p.read_json(output / 'report.json')['mods'][0]['status'], 'published')


if __name__ == '__main__':
    unittest.main()
