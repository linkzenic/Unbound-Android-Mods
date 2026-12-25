import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pipeline as p


class WolfLinkTests(unittest.TestCase):
    def test_revision_requires_review(self):
        entry = {'repository': p.UPSTREAM, 'commit': p.WOLF_COMMIT,
                 'build': {'source_hash': p.WOLF_SOURCE_HASH}}
        job = {'id': 'wolf_link', 'directory': 'mod-sdk/mods', 'entry': entry}
        p.check_wolf_revision(job)
        for obj, field, value in [(entry, 'repository', 'different/project'),
                                  (job, 'directory', 'other/mods'),
                                  (entry, 'commit', 'a' * 40),
                                  (entry['build'], 'source_hash', 'b' * 128)]:
            with self.subTest(field=field), patch.dict(obj, {field: value}):
                with self.assertRaisesRegex(ValueError, 'review the audio patch'):
                    p.check_wolf_revision(job)

    def test_never_compile_an_unreviewed_bank(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(p, 'run') as run, patch.object(p, 'run_wolf_regression') as regression:
                with self.assertRaisesRegex(ValueError, 'Unexpected patched Wolf Link'):
                    p.prepare_wolf(root, root / 'audio.log')
                run.assert_called_once()
                regression.assert_not_called()
