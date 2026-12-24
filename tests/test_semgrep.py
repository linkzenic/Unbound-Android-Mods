"""Exercise the actual analyzer on sources in the same ignored staging area."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pipeline as p


@unittest.skipUnless(shutil.which('semgrep'), 'Semgrep integration runs in Android build jobs')
class SemgrepStagingTest(unittest.TestCase):
    def test_ignored_staging_source_is_analyzed(self):
        work = p.ROOT / 'work'
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            directory = Path(temporary)
            source = directory / 'source'
            source.mkdir()
            (source / 'probe.c').write_text('void probe(void) { forbidden_probe(); }\n')
            rule = directory / 'rule.json'
            rule.write_text(json.dumps({'rules': [{'id': 'staging-coverage', 'message': 'Probe detected',
                                                   'severity': 'ERROR', 'languages': ['c'],
                                                   'pattern': 'forbidden_probe(...)'}]}))
            result = subprocess.run(p.semgrep_command(source, config=rule) + ['--json'],
                                    capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 1, result.stderr[-2000:])
            value = json.loads(result.stdout)
            self.assertEqual(len(value['results']), 1)
            self.assertTrue(value['results'][0]['path'].endswith('probe.c'))
