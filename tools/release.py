"""Validate a reviewed Android build, then sign a package and catalog in CI."""
import argparse,hashlib,json,os,re,sys,zipfile
from pathlib import Path
import mod_signature,check_mod_binary
ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='linkzenic/Unbound-Android-Mods'
p=argparse.ArgumentParser();p.add_argument('--verify-only',action='store_true');a=p.parse_args()
record=json.loads((ROOT/'turbo-source.json').read_text());candidate=ROOT/'candidates/turbo.o2r'
files={str(f.relative_to(ROOT/'mods/turbo')):f.read_bytes() for f in (ROOT/'mods/turbo').rglob('*') if f.is_file()}
assert mod_signature.content_hash(files)==record['build']['source_hash'],'Source differs from the verified upstream catalog'
assert hashlib.sha256(candidate.read_bytes()).hexdigest()==record['build']['sha256'],'Unreviewed candidate'
with zipfile.ZipFile(candidate) as z:
 manifest=json.loads(z.read('manifest.json'));source=json.loads(files['manifest.json']);binaries=manifest.pop('binaries');assert manifest==source
 assert set(binaries)=={'android_arm64'} and z.read(binaries['android_arm64'])[:6]==b'\x7fELF\x02\x01'
assert not check_mod_binary.check_package(candidate),'Binary import/ABI check failed'
if a.verify_only:print('Verified pinned upstream source, reviewed package hash, Android ABI and native imports');sys.exit(0)
assert os.environ.get('GITHUB_REPOSITORY')==REPOSITORY and os.environ.get('GITHUB_REF')=='refs/heads/main'
assert os.environ.get('GITHUB_ACTOR')=='linkzenic','Only linkzenic may sign releases'
commit=os.environ['GITHUB_SHA'];run=os.environ['GITHUB_RUN_ID'];attempt=int(os.environ['GITHUB_RUN_ATTEMPT']);assert re.fullmatch('[0-9a-f]{40}',commit) and run.isdigit()
key=mod_signature.load_private_key('ANDROID_MOD_SIGNING_KEY');public=bytes.fromhex((ROOT/'public/android-mod-key.hex').read_text().strip())
from cryptography.hazmat.primitives import serialization
assert key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)==public,'Unexpected signing key'
out=ROOT/'dist';out.mkdir(exist_ok=True)
fields={'repository':REPOSITORY,'commit':commit,'author':'linkzenic','workflow_run':f'https://github.com/{REPOSITORY}/actions/runs/{run}'}
mod_signature.sign_package(candidate,out/'turbo.o2r',fields,key);mod_signature.verify_package(out/'turbo.o2r',public)
entry={k:v for k,v in record.items() if k!='build'}
entry['build']={'file':'turbo.o2r','url':f'https://github.com/{REPOSITORY}/releases/download/mods/turbo.o2r','size':(out/'turbo.o2r').stat().st_size,'hash':hashlib.blake2b((out/'turbo.o2r').read_bytes()).hexdigest(),'source_hash':record['build']['source_hash']}
entry['android_build']={'publisher':'linkzenic','platform':'android_arm64','source_repository':record['repository'],'source_commit':record['commit'],'engine':'Unbound Android APK31/32','workflow_run':fields['workflow_run']}
catalog={'format':1,'sequence':int(run)*100+attempt,'mods':{'turbo':entry},'packs':[{'id':'linkzenic-android','name':'Android Builds','author':'Linkzenic','mods':['turbo'],'description':'Verified Android builds. Each mod retains its original author and source attribution.','icon':'ITEM_SWORD_KOKIRI'}],'links':[{'name':'Linkzenic Android Mods','url':f'https://github.com/{REPOSITORY}','description':'Android builds, source attribution and release information.'}]}
payload=json.dumps(catalog,separators=(',',':'));envelope=mod_signature.sign_document(payload,'catalog',key);assert mod_signature.open_document(envelope,'catalog',public)==payload
(out/'catalog.json').write_text(envelope+'\n')
(out/'release.json').write_text(json.dumps({'repository':REPOSITORY,'commit':commit,'workflow_run':fields['workflow_run'],'sequence':catalog['sequence'],'files':{n:hashlib.sha256((out/n).read_bytes()).hexdigest() for n in ('turbo.o2r','catalog.json')}},indent=2)+'\n')
print('Signed Turbo and Android catalog; original author and pinned upstream source retained')
