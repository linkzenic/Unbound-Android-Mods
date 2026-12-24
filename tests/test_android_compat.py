import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import pipeline as p

class AndroidCompatibility(unittest.TestCase):
    def setUp(self):
        (p.ROOT / "work").mkdir(exist_ok=True)

    def test_legacy_field_preserved_but_permissions_and_versions_cannot_change(self):
        with tempfile.TemporaryDirectory(dir=p.ROOT/'work') as folder:
            package=Path(folder)/'mod.o2r'
            source={'name':'test','version':'1','permissions':[]}
            approved={**source,'modapi':2}
            original={'manifest.json':json.dumps(approved).encode(),'asset':b'asset'}
            def write(value):
                with zipfile.ZipFile(package,'w') as z:
                    z.writestr('manifest.json',json.dumps(value));z.writestr('asset',b'asset')
            write(source);p.preserve_legacy_metadata(package,original)
            p.validate_candidate(package,original)
            with zipfile.ZipFile(package) as z:self.assertEqual(json.loads(z.read('manifest.json')),approved)
            for changed in ({**source,'permissions':['files']},{**source,'version':'2'},{**source,'modapi':1}):
                write(changed)
                with self.assertRaises(ValueError):p.preserve_legacy_metadata(package,original)

    def test_candidate_sdk_cannot_reach_publishing_credentials(self):
        with patch.object(p,'assert_publisher') as account,patch.object(p.mod_signature,'load_private_key') as key:
            with self.assertRaisesRegex(ValueError,'Unreleased candidate'):
                p.publish({'host':{'candidate_run':'123'}},b'',Path('missing'),Path('missing'))
            account.assert_not_called();key.assert_not_called()

    def test_candidate_origin_and_failed_runs_rejected(self):
        for run in ({'name':'Other workflow'}, {'name':'Mobile builds','path':'.github/workflows/mobile-builds.yml',
                     'head_repository':{'full_name':'other/repo'},'status':'completed','conclusion':'success','head_sha':'a'*40}):
            with patch.object(p,'api',return_value=run):
                with self.assertRaises((ValueError,KeyError)):p.resolve_candidate('123',p.ROOT/'work')

    def test_api24_clock_semantics_and_real_android_link(self):
        header=p.ROOT/'sdk/include/compat/android_time.h'
        with tempfile.TemporaryDirectory(dir=p.ROOT/'work') as folder:
            d=Path(folder)
            source=d/'time.c';source.write_text('#include <assert.h>\n#include "'+str(header)+'"\nint main(void){struct timespec t={123,456};assert(timespec_get(&t,99)==0);assert(t.tv_sec==123&&t.tv_nsec==456);assert(timespec_get(0,TIME_UTC)==0);assert(timespec_get(&t,TIME_UTC)==TIME_UTC);assert(t.tv_sec>1600000000&&t.tv_nsec>=0&&t.tv_nsec<1000000000);return 0;}\n')
            subprocess.run(['cc','-std=c11','-D_POSIX_C_SOURCE=200809L','-D__ANDROID__','-D__ANDROID_API__=24',str(source),'-o',str(d/'clock')],check=True,capture_output=True)
            subprocess.run([str(d/'clock')],check=True)
            ndk=Path(os.environ.get('ANDROID_NDK_HOME',Path.home()/'Library/Android/sdk/ndk/26.0.10792818'))
            prebuilt=ndk/'toolchains/llvm/prebuilt'
            platform=next((x for x in ('darwin-x86_64','linux-x86_64') if (prebuilt/x).is_dir()),None)
            if platform:
                probe=d/'probe.c';probe.write_text('#include "'+str(header)+'"\nint Probe(void){struct timespec t;return timespec_get(&t,TIME_UTC);}\n')
                out=d/'probe.so'
                subprocess.run([str(prebuilt/platform/'bin/aarch64-linux-android24-clang'),'-std=c11','-shared','-fPIC','-Werror=implicit-function-declaration','-Wl,-z,max-page-size=16384',str(probe),'-o',str(out)],check=True,capture_output=True)
                self.assertEqual(p.check_mod_binary.check_binary('android_arm64',out.read_bytes()),[])

if __name__=='__main__':unittest.main()
