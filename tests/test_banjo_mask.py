import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pipeline as p


class BanjoMaskTests(unittest.TestCase):
    def test_review_required_on_source_change(self):
        entry = {'repository': p.UPSTREAM, 'commit': p.BANJO_COMMIT,
                 'build': {'source_hash': p.BANJO_SOURCE_HASH}}
        job = {'id': 'banjo_mask', 'directory': 'mod-sdk/mods', 'entry': entry}
        p.check_banjo_revision(job)
        for obj, field, value in [(entry, 'repository', 'another/project'),
                                  (job, 'directory', 'other/mods'),
                                  (entry, 'commit', '0' * 40),
                                  (entry['build'], 'source_hash', '0' * 128)]:
            with self.subTest(field=field), patch.dict(obj, {field: value}):
                with self.assertRaisesRegex(ValueError, 'review the partial-load patch'):
                    p.check_banjo_revision(job)

    def test_retry_without_downloading_the_mod(self):
        # The single diff hunk includes the complete original function. Recreate
        # just that region so discovery can test the patch offline on every run.
        lines = (p.BANJO_FIX / 'partial-load.patch').read_bytes().splitlines(keepends=True)
        self.assertEqual(sum(line.startswith(b'@@') for line in lines), 1)
        before = b''.join(line[1:] for line in lines[3:] if not line.startswith(b'+'))
        first_line = int(lines[2].split()[1].split(b',')[0][1:])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            body = root / 'banjo_body.c'
            log = root / 'check.log'
            body.write_bytes(b'\n' * (first_line - 1) + before)
            # A truncated source must fail the production hash gate before any C runs.
            with patch.object(p, 'run_banjo_regression') as run:
                with self.assertRaisesRegex(ValueError, 'Unexpected patched'):
                    p.prepare_banjo(root, log)
            run.assert_not_called()
            patched = body.read_bytes()
            self.assertEqual(p.digest(patched), '76c09be2b1850659690f6c55ea4c9d959f58a4c209f64f49b18bfdc740336c0e')
            p.run_banjo_regression(patched, log)
