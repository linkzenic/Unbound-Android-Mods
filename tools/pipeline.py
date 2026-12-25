"""Scheduled Android rebuilds of the authenticated NEI-Store catalog.

Only this repository's tools execute. Submitted sources are data for the trusted
compiler project. This module is also used afresh in the key-holding publisher.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

import check_mod_binary
import mod_signature

ROOT = Path(__file__).resolve().parents[1]
REPO = 'linkzenic/Unbound-Android-Mods'
PORT = 'linkzenic/Unbound-Ports'
UPSTREAM = 'skijer/Shipwright'
STORE = f'https://github.com/{REPO}/releases/download/mods/'
UPSTREAM_STORE = f'https://github.com/{UPSTREAM}/releases/download/mods/'
HEX40 = re.compile(r'[0-9a-f]{40}')
MOD_ID = re.compile(r'[a-z0-9_-]{1,64}')
SDK_FILES = {'libsoh.so', 'android-host.json'}
FORBIDDEN_RESOURCE_NAMES = ('codex', 'chatgpt', 'openai')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def read_json(path):
    return json.loads(Path(path).read_text())


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')


def public_key(upstream=False):
    name = 'upstream-mod-key.hex' if upstream else 'android-mod-key.hex'
    return bytes.fromhex((ROOT / 'public' / name).read_text().strip())


def download(url, limit=256 * 1024 * 1024):
    require(url.startswith(('https://github.com/', 'https://api.github.com/')), 'Unexpected download origin')
    headers = {'User-Agent': 'Unbound-Android-Mods', 'Accept': 'application/vnd.github+json'}
    # Never forward an account credential to an asset redirect or submitted URL.
    if url.startswith('https://api.github.com/') and os.environ.get('GH_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=90) as response:
                data = response.read(limit + 1)
                require(len(data) <= limit, 'Download exceeds size limit')
                return data
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            time.sleep(2 ** attempt)


def api(path):
    return json.loads(download('https://api.github.com/' + path))


def catalog(envelope, upstream=False):
    value = json.loads(mod_signature.open_document(envelope, 'catalog', public_key(upstream)))
    require(value.get('format') == 1 and isinstance(value.get('mods'), dict), 'Unsupported signed catalog')
    return value


def current_catalog():
    # A missing/invalid catalog is an error, never an excuse to erase the store.
    return catalog(download(STORE + 'catalog.json?check=' + str(time.time_ns())))


def verify_sdk(data, host, output=None):
    import io
    require(digest(data) == host['sha256'], 'SDK archive digest mismatch')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(len(archive.namelist()) == 2 and set(archive.namelist()) == SDK_FILES, 'Unexpected SDK members')
        require(all(i.file_size <= 128 * 1024 * 1024 for i in archive.infolist()), 'Oversized SDK member')
        manifest = json.loads(archive.read('android-host.json'))
        library = archive.read('libsoh.so')
    require(manifest.get('abi') == 'arm64-v8a' and manifest.get('min_api') == 24, 'Unsupported SDK ABI/API')
    require(HEX40.fullmatch(manifest.get('source_commit', '')), 'SDK must identify exact host source')
    require(manifest['sha256'] == digest(library), 'Host digest mismatch')
    require(library[:6] == b'\x7fELF\x02\x01' and library[16:20] == b'\x03\x00\xb7\x00', 'Invalid ARM64 host')
    if host.get('commit'):
        require(manifest['source_commit'] == host['commit'], 'Host source changed')
    if output:
        Path(output).mkdir(parents=True, exist_ok=True)
        (Path(output) / 'libsoh.so').write_bytes(library)
    return manifest['source_commit']


def resolve_host():
    releases = api(f'repos/{PORT}/releases?per_page=30')
    developer_assets = api(f'repos/{REPO}/releases/tags/mods')['assets']
    for release in releases:
        if release['draft'] or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z]+\.[0-9]+)?', release['tag_name']):
            continue
        developer_name = f'Unbound-{release["tag_name"]}-Android-ModSdk.zip'
        assets = [a for a in developer_assets if a['name'] == developer_name]
        developer_host = bool(assets)
        if not assets:
            # Older app releases attached their SDK alongside the installers.
            assets = [a for a in release['assets'] if a['name'].endswith('-Android-ModSdk.zip')]
        if not assets:
            continue
        require(len(assets) == 1, 'Ambiguous Android SDK assets')
        asset = assets[0]
        require(str(asset.get('digest', '')).startswith('sha256:'), 'SDK asset has no GitHub digest')
        host = {'release': release['tag_name'], 'url': asset['browser_download_url'], 'sha256': asset['digest'][7:]}
        if developer_host:
            require(host['url'] == STORE + developer_name, 'Unexpected developer SDK origin')
            checks = download(host['url'] + '.sha256').decode().split()
            require(checks == [host['sha256'], developer_name], 'Developer SDK checksum mismatch')
        else:
            checks = download(f'https://github.com/{PORT}/releases/download/{release["tag_name"]}/SHA256SUMS.txt').decode()
            require(f'{host["sha256"]}  {asset["name"]}' in checks.splitlines(), 'SDK missing from release checksums')
        host['commit'] = verify_sdk(download(host['url']), host)
        return host
    raise ValueError('No versioned Android SDK available from Unbound-Ports')


def resolve_candidate(run_id, output):
    require(re.fullmatch(r'[1-9][0-9]*', run_id), 'Candidate run must be a numeric ID')
    run = api(f'repos/{PORT}/actions/runs/{run_id}')
    require(run['name'] == 'Mobile builds' and run['path'] == '.github/workflows/mobile-builds.yml'
            and run['head_repository']['full_name'] == PORT and run['status'] == 'completed'
            and run['conclusion'] == 'success' and HEX40.fullmatch(run['head_sha']),
            'Candidate must be a successful matching port build')
    with tempfile.TemporaryDirectory(dir=output) as directory:
        folder = Path(directory)
        subprocess.run(['gh', 'run', 'download', run_id, '--repo', PORT, '--name', 'Unbound-Android',
                        '--dir', str(folder)], check=True)
        sdk = folder / 'Unbound-Android-ModSdk.zip'
        apk = folder / 'Unbound-Android.apk'
        for path in (sdk, apk):
            require(path.with_name(path.name + '.sha256').read_text().split() == [digest(path.read_bytes()), path.name],
                    'Candidate checksum mismatch')
        for name in ('privacy-android.json', 'privacy-android-sdk.json'):
            require(read_json(folder / name)['passed'] is True, 'Candidate privacy check failed')
        host = {'candidate_run': run_id, 'commit': run['head_sha'], 'sha256': digest(sdk.read_bytes())}
        verify_sdk(sdk.read_bytes(), host)
        with zipfile.ZipFile(sdk) as sdk_zip, zipfile.ZipFile(apk) as apk_zip:
            require(sdk_zip.read('libsoh.so') == apk_zip.read('lib/arm64-v8a/libsoh.so'),
                    'Candidate SDK does not match its APK')
        (output / 'candidate-sdk.zip').write_bytes(sdk.read_bytes())
    return host


def fingerprint(entry, host):
    return digest(canonical({'repository': entry['repository'], 'commit': entry['commit'],
                             'source_hash': entry['build']['source_hash'], 'host': host['sha256'],
                             'tools': tooling_hash()}).encode())


def tooling_hash():
    files = [p for directory in ('sdk', 'tools', 'public') for p in (ROOT / directory).rglob('*')
             if p.is_file() and '__pycache__' not in p.parts]
    return mod_signature.content_hash({p.relative_to(ROOT).as_posix(): p.read_bytes() for p in files})


def make_plan(upstream, current, host, force=False):
    require(upstream['sequence'] >= current.get('upstream_sequence', 0), 'Upstream catalog rollback')
    jobs = []
    for name, entry in sorted(upstream['mods'].items()):
        require(MOD_ID.fullmatch(name), 'Invalid mod ID')
        require(not any(word in name.lower() for word in FORBIDDEN_RESOURCE_NAMES), 'Mod ID cannot be used as an account-visible resource name')
        if not entry.get('listed', True):
            continue
        require(re.fullmatch(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}', entry['repository']), 'Invalid source repository')
        require(HEX40.fullmatch(entry['commit']), 'Source must be pinned to a full commit')
        require(re.fullmatch(r'[0-9a-f]{128}', entry['build']['source_hash']), 'Source hash missing')
        source = upstream['sources'][str(entry['issue'])]
        require(source['repository'] == entry['repository'], 'Source repository mismatch')
        directory = source['directory']
        require(isinstance(directory, str) and re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*', directory), 'Invalid source directory')
        expected = fingerprint(entry, host)
        previous = current['mods'].get(name, {}).get('android_build', {})
        if force or previous.get('fingerprint') != expected:
            jobs.append({'id': name, 'directory': directory, 'entry': entry, 'fingerprint': expected})
    return {'format': 1, 'host': host, 'upstream_sequence': upstream['sequence'], 'jobs': jobs,
            'tooling_hash': tooling_hash()}


def discover(output, force=False, candidate_run=None):
    output.mkdir(parents=True, exist_ok=True)
    envelope = download(UPSTREAM_STORE + 'catalog.json?check=' + str(time.time_ns()))
    upstream = catalog(envelope, True)
    current = current_catalog()
    host = resolve_candidate(candidate_run, output) if candidate_run else resolve_host()
    plan = make_plan(upstream, current, host, force)
    (output / 'upstream.json').write_bytes(envelope)
    write_json(output / 'plan.json', plan)
    count = min(6, len(plan['jobs']))
    matrix = {'batch': list(range(count))}
    # A real empty matrix is supported by the explicit job-level has_work guard.
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
            stream.write(f'matrix={canonical(matrix)}\ncount={count}\nhas_work={str(bool(count)).lower()}\nhost_commit={plan["host"]["commit"]}\n')
    print(f"{len(plan['jobs'])} mod(s) need an Android build; {count} parallel batches")
    return plan


def run(args, log, timeout=900, cwd=None):
    with open(log, 'ab') as stream:
        subprocess.run([str(a) for a in args], check=True, stdout=stream, stderr=subprocess.STDOUT,
                       timeout=timeout, cwd=cwd)


def fetch_sources(job, workspace, log):
    entry = job['entry']
    folder = workspace / 'sources' / (entry['repository'].replace('/', '_') + '-' + entry['commit'])
    if not (folder / '.git').exists():
        folder.mkdir(parents=True, exist_ok=True)
        run(['git', 'init', folder], log)
        run(['git', '-C', folder, 'remote', 'add', 'origin', 'https://github.com/' + entry['repository'] + '.git'], log)
        run(['git', '-C', folder, '-c', 'protocol.version=2', 'fetch', '--depth=1', '--filter=blob:none', 'origin', entry['commit']], log)
    run(['git', '-C', folder, 'sparse-checkout', 'set', '--no-cone', '/' + job['directory'] + '/' + job['id'] + '/'], log)
    run(['git', '-C', folder, '-c', 'core.hooksPath=/dev/null', 'checkout', '--detach', entry['commit']], log)
    source = folder / job['directory'] / job['id']
    require(source.is_dir() and not source.is_symlink(), 'Published mod source is missing')
    # No escape through a parent symlink, symlink file, submodule, or special file.
    require(source.resolve().is_relative_to(folder.resolve()), 'Source escapes checkout')
    files = {}
    for path in source.rglob('*'):
        require(not path.is_symlink(), 'Symlinks are not allowed in submitted mods')
        if path.is_file():
            files[path.relative_to(source).as_posix()] = path.read_bytes()
        else:
            require(path.is_dir(), 'Special source files are not allowed')
    require(mod_signature.content_hash(files) == entry['build']['source_hash'], 'Sources differ from signed upstream release')
    return source


def original_package(entry, output):
    url = entry['build']['url']
    require(url.startswith(UPSTREAM_STORE) and re.fullmatch(r'[A-Za-z0-9_.-]+\.o2r', url[len(UPSTREAM_STORE):]), 'Unexpected upstream package URL')
    data = download(url)
    require(len(data) == entry['build']['size'] and hashlib.blake2b(data).hexdigest() == entry['build']['hash'], 'Upstream package hash mismatch')
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    statement = mod_signature.verify_package(output, public_key(True))
    require(statement['repository'] == entry['repository'] and statement['commit'] == entry['commit'], 'Upstream package provenance mismatch')
    return mod_signature.read_package_files(output)


def preserve_legacy_metadata(package, original):
    files = mod_signature.read_package_files(package)
    actual = json.loads(files['manifest.json'])
    expected = json.loads(original['manifest.json'])
    candidate_base = {k: v for k, v in actual.items() if k != 'binaries'}
    approved_base = {k: v for k, v in expected.items() if k != 'binaries'}
    if candidate_base == approved_base:
        return
    require('modapi' not in candidate_base and approved_base.get('modapi') == 2
            and {**candidate_base, 'modapi': 2} == approved_base,
            'Manifest differences are not the approved legacy modapi metadata')
    actual['modapi'] = 2
    files['manifest.json'] = json.dumps(actual, indent=2).encode()
    temporary = package.with_suffix('.partial')
    with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    temporary.replace(package)


def validate_candidate(package, original):
    files = mod_signature.read_package_files(package)
    require('manifest.json' in files, 'Package has no manifest')
    manifest = json.loads(files['manifest.json'])
    previous = json.loads(original['manifest.json'])
    binaries = manifest.pop('binaries', {})
    previous.pop('binaries', None)
    require(manifest == previous, 'Android package changed published manifest')
    original_assets = {k: v for k, v in original.items() if k != 'manifest.json' and not k.startswith('bin/')}
    assets = {k: v for k, v in files.items() if k != 'manifest.json' and not k.startswith('bin/')}
    require(assets == original_assets, 'Android package changed published assets')
    require(set(binaries) <= {'android_arm64'}, 'Package includes unexpected platforms')
    require(set(k for k in files if k.startswith('bin/')) == set(binaries.values()), 'Undeclared executable payload')
    for name, data in assets.items():
        require(not data[:4].startswith(check_mod_binary.EXECUTABLE_MAGIC), f'Executable asset: {name}')
    if binaries:
        require(not check_mod_binary.check_package(package), 'Android ABI/alignment/import validation failed')
    else:
        require(not json.loads(original['manifest.json']).get('binaries'), 'Native mod lost its binary')
    return files




def semgrep_command(staging, exclusions=(), config='p/c'):
    # Source staging is deliberately Git-ignored; it must still be analyzed.
    return ['semgrep', 'scan', '--config', str(config), '--severity', 'ERROR', '--error',
            '--metrics', 'off', '--no-git-ignore', *exclusions, str(staging)]


def analyzer_exclusions(staging):
    """Apply upstream's declared third-party-library policy to extra analyzers.

    The source-policy scanner and compiler/binary checks still cover all files.
    """
    declared = read_json(staging / 'manifest.json').get('vendored', [])
    require(isinstance(declared, list), 'Vendored paths must be a list')
    cppcheck, semgrep = [], []
    for name in declared:
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', name)
                and not any(part in ('.', '..') for part in PurePosixPath(name).parts)
                and name not in ('.', '..'), 'Vendored path must stay inside the mod')
        folder = staging / name
        require(folder.is_dir() and not folder.is_symlink() and folder.resolve().is_relative_to(staging.resolve()),
                'Vendored directory is missing or escapes the mod')
        cppcheck += ['-i', str(folder), '--suppress=*:' + str(folder) + '/*']
        semgrep += ['--exclude', '**/' + name + '/**']
    return cppcheck, semgrep


BANJO_FIX = ROOT / 'tools/banjo_mask'
BANJO_PATCHED_SHA256 = '5918132ea7700c19844c382760c4e4d6ec6b70ea29d8d16ecf0680eb953d5759'
BANJO_COMMIT = 'e3f99344f04d303d9fca0421070fe96ab9d5b3c0'
BANJO_SOURCE_HASH = (
    '5c4bc9652a5f5d39a0d3f3c53f3da1d7ed8e7aefdeb6592ccf995c1e726d632a'
    '15ea409d1781d603df14f468e2ee6c142d679f2008f2d5ad685a40fc9acfad8a'
)


WOLF_FIX = ROOT / 'tools/wolf_link'
WOLF_COMMIT = '279f6a83b813d64d4fb97e984fe0d6e26fad8612'
WOLF_SOURCE_HASH = (
    'eff23a32461490729c526dea37dfac94c4becccc450b6934cb30b0c9ebc1febe'
    '7f9539f202d5b2ee99a5bcb99d056ab346f9e7be1aecb3d711341593ca964f87'
)
WOLF_PATCHED_HASH = (
    'a71c46a5cd2ac1199cc02aab740b076532661f2e085d3635ebac1e62eac55bc7'
    'bf0597c97ca7115f6ee157ef6ac5fcf773b140f0574c9a0f152500a1d9589aec'
)


def check_banjo_revision(job):
    entry = job['entry']
    require(entry['repository'] == UPSTREAM and job['directory'] == 'mod-sdk/mods'
            and entry['commit'] == BANJO_COMMIT and entry['build']['source_hash'] == BANJO_SOURCE_HASH,
            'Banjo Mask source changed: review the partial-load patch before rebuilding')


def prepare_banjo(staging, log):
    run(['patch', '-s', '-f', '-F', '0', '-i', BANJO_FIX / 'partial-load.patch', 'banjo_body.c'],
        log, cwd=staging)
    body = (staging / 'banjo_body.c').read_bytes()
    # Only a byte-for-byte reviewed loader may enter the native regression harness.
    require(digest(body) == BANJO_PATCHED_SHA256,
            'Unexpected patched Banjo Mask loader')
    run_banjo_regression(body, log)


def run_banjo_regression(body, log):
    start = body.index(b'bool BanjoBody_Load(void)')
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / 'loader.inc').write_bytes(body[start:body.index(b'\n}', start) + 2] + b'\n')
        exe = root / 'retry'
        run(['cc', '-std=c11', '-I', root, BANJO_FIX / 'retry.c', '-o', exe], log)
        for failure in ('1', '2', '-1'):
            run([exe, failure], log, timeout=10)


def check_wolf_revision(job):
    entry = job['entry']
    require(entry['repository'] == UPSTREAM and job['directory'] == 'mod-sdk/mods'
            and entry['commit'] == WOLF_COMMIT and entry['build']['source_hash'] == WOLF_SOURCE_HASH,
            'Wolf Link source changed: review the audio patch before rebuilding')


def prepare_wolf(staging, log):
    run(['patch', '-s', '-f', '-F', '0', '-p4', '-i', WOLF_FIX / 'audio-load.patch'], log, cwd=staging)
    # The test compiles the actual bank parser. Verify its entire include tree first.
    files = {p.relative_to(staging).as_posix(): p.read_bytes() for p in staging.rglob('*') if p.is_file()}
    require(mod_signature.content_hash(files) == WOLF_PATCHED_HASH, 'Unexpected patched Wolf Link sources')
    run_wolf_regression(staging, log)


def run_wolf_regression(staging, log):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        mix = (staging / 'wolf_audio.c').read_text()
        start = mix.index('void MixWolfVoice(')
        (root / 'mixer.inc').write_text(mix[start:mix.index('\n}', start) + 2] + '\n')
        exe = root / 'audio'
        run(['cc', '-std=c11', '-I', root, '-I', staging, WOLF_FIX / 'audio.c', '-o', exe], log)
        run([exe], log, timeout=10)


def build(plan, batch, count, workspace, headers, ndk, candidate_sdk=None):
    require(plan['tooling_hash'] == tooling_hash(), 'Build tools differ from discovery')
    workspace.mkdir(parents=True, exist_ok=True)
    out = workspace / 'out'
    out.mkdir(exist_ok=True)
    host = workspace / 'host'
    sdk_data = Path(candidate_sdk).read_bytes() if plan['host'].get('candidate_run') else download(plan['host']['url'])
    verify_sdk(sdk_data, plan['host'], host)
    require(subprocess.check_output(['git', '-C', headers, 'rev-parse', 'HEAD'], text=True).strip() == plan['host']['commit'], 'Headers do not match host')
    results = []
    unwind = workspace / 'unwind'
    run(['bash', ROOT / 'sdk/ci/android/prepare_unwind.sh', ndk, unwind, ROOT / 'sdk/ci/android/read_sigreturn.c'], workspace / 'runtime.log')
    for index, job in enumerate(plan['jobs']):
        if index % count != batch:
            continue
        name = job['id']
        log = out / (name + '.log')
        result = {'id': name, 'fingerprint': job['fingerprint'], 'success': False}
        staging = workspace / 'submitted' / name
        build_dir = workspace / 'build' / name
        try:
            if name == 'banjo_mask':
                check_banjo_revision(job)
            elif name == 'wolf_link':
                check_wolf_revision(job)
            source = fetch_sources(job, workspace, log)
            # Only this mod is visible to the trusted declarative CMake project.
            staging.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, staging)
            if name == 'banjo_mask':
                prepare_banjo(staging, log)
            elif name == 'wolf_link':
                prepare_wolf(staging, log)
            run([sys.executable, ROOT / 'sdk/tools/scan_mod_sources.py', '--mods-directory', staging.parent,
                 '--submitted-root', staging.parent], log)
            original = original_package(job['entry'], workspace / 'original' / (name + '.o2r'))
            if not json.loads(original['manifest.json']).get('binaries'):
                with zipfile.ZipFile(out / (name + '.o2r'), 'w', compression=zipfile.ZIP_DEFLATED) as z:
                    for path, data in original.items():
                        z.writestr(path, data)
            else:
                args = ['cmake', '-S', ROOT / 'sdk/ci/signing', '-B', build_dir, '-G', 'Ninja',
                        '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
                        f'-DCMAKE_TOOLCHAIN_FILE={ndk}/build/cmake/android.toolchain.cmake',
                        '-DANDROID_ABI=arm64-v8a', '-DANDROID_PLATFORM=android-24', '-DANDROID_STL=c++_shared',
                        f'-DUNBOUND_ROOT={headers}', f'-DUNBOUND_SIGNED_MODS_DIR={staging.parent}',
                        f'-DUNBOUND_ANDROID_HOST_LIBRARY={host}/libsoh.so',
                        f'-DCMAKE_MODULE_LINKER_FLAGS=-L{unwind} -Wl,--no-undefined']
                run(args, log)
                run([sys.executable, ROOT / 'sdk/tools/scan_mod_sources.py', '--mods-directory', staging.parent,
                     '--submitted-root', staging.parent, '--compile-commands', build_dir / 'compile_commands.json'], log)
                # Match the original signing policy for declared third-party libraries.
                cppcheck_excludes, semgrep_excludes = analyzer_exclusions(staging)
                run(['cppcheck', '--error-exitcode=1', '--quiet', *cppcheck_excludes, staging], log)
                run(semgrep_command(staging, semgrep_excludes), log)
                run(['cmake', '--build', build_dir, '--parallel', '2'], log)
                shutil.copy2(build_dir / 'packages/Release' / (name + '.o2r'), out / (name + '.o2r'))
            preserve_legacy_metadata(out / (name + '.o2r'), original)
            validate_candidate(out / (name + '.o2r'), original)
            result['success'] = True
            print(f'{name}: Android checks passed', flush=True)
        except Exception as error:
            # Treat incompatible mods individually; never publish their candidates.
            result['error'] = type(error).__name__ + ': ' + str(error)[:500]
            (out / (name + '.o2r')).unlink(missing_ok=True)
            print(f'{name}: needs attention (see build report)', flush=True)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            shutil.rmtree(build_dir, ignore_errors=True)
        results.append(result)
    write_json(out / f'results-{batch}.json', results)


def reconcile(upstream, current, successful):
    value = copy.deepcopy(current)
    value['mods'].update(successful)
    for name, entry in value['mods'].items():
        original = upstream['mods'].get(name)
        entry['listed'] = bool(original and original.get('listed', True))
    # Preserve the upstream collections and dependency-only entries. Never offer
    # an Android mod whose required companion failed/missing in this catalog.
    changed = True
    while changed:
        changed = False
        for name, entry in value['mods'].items():
            dependencies = upstream['mods'].get(name, entry).get('dependencies', [])
            require(isinstance(dependencies, list) and all(isinstance(d, str) and MOD_ID.fullmatch(d) for d in dependencies), 'Unsupported dependency declaration')
            if entry.get('listed') and any(not value['mods'].get(d, {}).get('listed', False) for d in dependencies):
                entry['listed'] = False
                changed = True
    value['packs'] = [{**pack, 'mods': [n for n in pack['mods'] if value['mods'].get(n, {}).get('listed')]}
                      for pack in upstream.get('packs', [])]
    value['packs'] = [p for p in value['packs'] if p['mods']]
    value['upstream_sequence'] = upstream['sequence']
    return value


def assert_publisher():
    require(os.environ.get('GITHUB_REPOSITORY') == REPO and os.environ.get('GITHUB_REF') == 'refs/heads/main', 'Unexpected publishing repository/ref')
    require(os.environ.get('GITHUB_ACTOR') in ('linkzenic', 'github-actions[bot]'), 'Unexpected publishing actor')
    # The workflow supplies its repository-scoped installation credential.
    require(os.environ.get('GH_TOKEN'), 'Missing repository-scoped publishing token')
    release = api(f'repos/{REPO}/releases/tags/mods')
    # The canonical URLs also catch repository transfers/redirects. One request
    # verifies owner, repository and release before each write without doubling
    # API usage for a large catalog update.
    require(release.get('url', '').startswith(f'https://api.github.com/repos/{REPO}/releases/')
            and release.get('html_url') == f'https://github.com/{REPO}/releases/tag/mods', 'Wrong publishing destination')
    require(release['tag_name'] == 'mods' and not release['draft'], 'Unexpected catalog release')
    return release


def publish(plan, upstream_envelope, candidates, output):
    require(not plan['host'].get('candidate_run'), 'Unreleased candidate SDKs cannot publish catalog packages')
    release = assert_publisher()
    upstream = catalog(upstream_envelope, True)
    current = current_catalog()
    require(plan['tooling_hash'] == tooling_hash(), 'Publisher tools differ from discovery')
    # Reconstruct expectations from the authenticated upstream input, never from
    # a build job's reported success, manifest or list of files.
    expected = make_plan(upstream, current, plan['host'], force=True)
    expected_jobs = {j['id']: j for j in expected['jobs']}
    require(plan['upstream_sequence'] == upstream['sequence'], 'Plan catalog mismatch')
    verify_sdk(download(plan['host']['url']), plan['host'])
    planned = {}
    for job in plan['jobs']:
        require(job == expected_jobs.get(job['id']), 'Build plan differs from signed upstream input')
        planned[job['id']] = job
    require(len(planned) == len(plan['jobs']), 'Duplicate planned mod')
    output.mkdir(parents=True, exist_ok=True)
    key = mod_signature.load_private_key('ANDROID_MOD_SIGNING_KEY')
    from cryptography.hazmat.primitives import serialization
    require(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == public_key(), 'Unexpected signing key')
    fields = {'repository': REPO, 'commit': os.environ['GITHUB_SHA'], 'author': 'linkzenic',
              'workflow_run': f'https://github.com/{REPO}/actions/runs/{os.environ["GITHUB_RUN_ID"]}'}
    successful, report = {}, []
    assets = {a['name']: a for a in release['assets']}
    uploads = []
    for name, job in planned.items():
        package = candidates / (name + '.o2r')
        if not package.is_file():
            report.append({'id': name, 'status': 'needs-attention', 'source_commit': job['entry']['commit']})
            continue
        require(not package.is_symlink(), 'Symlink candidate')
        if name == 'banjo_mask':
            check_banjo_revision(job)
        elif name == 'wolf_link':
            check_wolf_revision(job)
        original = original_package(job['entry'], output / 'original' / (name + '.o2r'))
        validate_candidate(package, original)
        # Per-build immutable filenames make interrupted uploads harmless; the
        # catalog is the final commit point and old package URLs keep working.
        filename = f'{name}-{job["fingerprint"][:16]}-{os.environ["GITHUB_RUN_ID"]}-{os.environ["GITHUB_RUN_ATTEMPT"]}.o2r'
        signed = output / filename
        mod_signature.sign_package(package, signed, fields, key)
        mod_signature.verify_package(signed, public_key())
        data = signed.read_bytes()
        entry = copy.deepcopy(job['entry'])
        entry['build'] = {'file': name + '.o2r', 'url': STORE + filename, 'size': len(data),
                          'hash': hashlib.blake2b(data).hexdigest(), 'source_hash': job['entry']['build']['source_hash']}
        entry['android_build'] = {'publisher': 'linkzenic', 'platform': 'android_arm64',
                                  'fingerprint': job['fingerprint'], 'source_repository': entry['repository'],
                                  'source_commit': entry['commit'], 'host_commit': plan['host']['commit'],
                                  'sdk_release': plan['host']['release'], 'workflow_run': fields['workflow_run']}
        require(not any(word in filename.lower() for word in FORBIDDEN_RESOURCE_NAMES), 'Disallowed package resource name')
        require(filename not in assets, 'Refusing to replace immutable package')
        uploads.append(signed)
        successful[name] = entry
        report.append({'id': name, 'status': 'published', 'source_commit': entry['commit']})
    updated = reconcile(upstream, current, successful)
    # Only authenticate a new catalog when something changed; no empty resets.
    if updated != current:
        updated['sequence'] = max(current['sequence'] + 1, int(os.environ['GITHUB_RUN_ID']) * 100 + int(os.environ['GITHUB_RUN_ATTEMPT']))
        payload = canonical(updated)
        envelope = mod_signature.sign_document(payload, 'catalog', key)
        require(mod_signature.open_document(envelope, 'catalog', public_key()) == payload, 'Catalog roundtrip failed')
        (output / 'catalog.json').write_text(envelope + '\n')
        for package in uploads:
            assert_publisher()
            subprocess.run(['gh', 'release', 'upload', 'mods', str(package), '--repo', REPO], check=True)
            require(digest(download(STORE + package.name)) == digest(package.read_bytes()), 'Uploaded package differs')
        assert_publisher()
        subprocess.run(['gh', 'release', 'upload', 'mods', str(output / 'catalog.json'), '--repo', REPO, '--clobber'], check=True)
        require(current_catalog() == updated, 'Catalog readback differs')
    write_json(output / 'report.json', {'upstream_sequence': upstream['sequence'], 'host': plan['host'], 'mods': report})
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        passed = len(successful)
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
            stream.write(f'## Android mod updates\n\n{passed} built and published; {len(planned)-passed} need attention.\n\n')
            stream.write('Build/ABI checks do not constitute gameplay testing.\n\n')
            for row in report:
                stream.write(f'- `{row["id"]}`: {row["status"]}\n')
    print(f'{len(successful)} Android build(s) published; {len(planned)-len(successful)} need attention')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    discovery = commands.add_parser('discover')
    discovery.add_argument('--output', type=Path, default=ROOT / 'work/discovery')
    discovery.add_argument('--force', action='store_true')
    discovery.add_argument('--candidate-run')
    builder = commands.add_parser('build')
    builder.add_argument('--plan', type=Path, required=True)
    builder.add_argument('--batch', type=int, required=True)
    builder.add_argument('--count', type=int, required=True)
    builder.add_argument('--workspace', type=Path, required=True)
    builder.add_argument('--headers', type=Path, required=True)
    builder.add_argument('--ndk', type=Path, required=True)
    publisher = commands.add_parser('publish')
    publisher.add_argument('--plan', type=Path, required=True)
    publisher.add_argument('--upstream', type=Path, required=True)
    publisher.add_argument('--candidates', type=Path, required=True)
    publisher.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'discover':
        discover(args.output, args.force, args.candidate_run)
    elif args.command == 'build':
        require(0 <= args.batch < args.count <= 6, 'Invalid batch')
        build(read_json(args.plan), args.batch, args.count, args.workspace.resolve(), args.headers.resolve(), args.ndk.resolve(), args.plan.parent / 'candidate-sdk.zip')
    else:
        publish(read_json(args.plan), args.upstream.read_bytes(), args.candidates, args.output)


if __name__ == '__main__':
    main()
