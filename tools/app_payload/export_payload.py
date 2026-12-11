import argparse
import hashlib
import json
import re
import subprocess
import zipfile
from pathlib import Path, PurePosixPath


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(name):
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ('', '.', '..') for part in name.split('/')) or not re.fullmatch(r'[A-Za-z0-9_./-]+', name):
        raise ValueError('Invalid component path')
    return name


def source_revision(source):
    revision = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    result = subprocess.run(['git', '-C', str(source), 'diff', '--no-ext-diff', '--no-textconv',
                             '--ignore-cr-at-eol', '--exit-code', 'HEAD', '--'], capture_output=True, text=True)
    if result.returncode:
        raise ValueError('Payload source changed during the build:\n' + result.stdout + result.stderr)
    return revision


def export(args):
    source = args.source.resolve()
    revision = source_revision(source)
    entries = {}
    with zipfile.ZipFile(args.module) as archive:
        if archive.testzip() is not None:
            raise ValueError('Module archive is corrupt')
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError('Module archive has duplicate paths')
        checks = {}
        for line in archive.read('SHA256SUMS').decode().splitlines():
            checksum, name = line.split(None, 1)
            checks[name.removeprefix('*').removeprefix('./')] = checksum
        for name in names:
            if name.endswith('/'):
                continue
            safe_name(name)
            data = archive.read(name)
            if name in checks and digest(data) != checks[name]:
                raise ValueError('Module checksum mismatch: ' + name)
            if name.startswith(('bin/', 'efisp/', 'ablrepo/')) or name in ('module.prop', 'BDS.efi', 'bds.efi'):
                if name not in checks:
                    raise ValueError('Missing module checksum: ' + name)
                entries['BDS.efi' if name == 'bds.efi' else name] = data
    required = {'BDS.efi', 'module.prop', 'bin/bl_flasher.sh', 'bin/first_stage.sh',
                'bin/patch_tools', 'bin/patch_abl', 'bin/extractfv', 'efisp/BOOTENTRIES',
                'efisp/tools/ENTRIES', 'efisp/tools/RebootTools.efi',
                'efisp/tools/BLTools.efi', 'efisp/tools/ArbTools.efi'}
    if not required.issubset(entries):
        raise ValueError('Module components are incomplete')
    if args.platform == 'canoe':
        if 'bin/abl_repo.sh' not in entries:
            raise ValueError('Missing ABL repository helper')
        products = sorted(path.name for path in (source / 'ablrepo').iterdir() if (path / 'abl.img').is_file())
        if not products:
            raise ValueError('Missing bundled ABL images')
        for product in products:
            image = 'ablrepo/' + product + '/abl.img'
            checksum = 'ablrepo/' + product + '/abl.sha256'
            if image not in entries or checksum not in entries:
                raise ValueError('Missing bundled ABL: ' + product)
            expected = entries[checksum].decode().split()[0].lower()
            if not re.fullmatch(r'[0-9a-f]{64}', expected) or digest(entries[image]) != expected:
                raise ValueError('Bundled ABL checksum mismatch: ' + product)
    helper = source / 'submodules/hawi_image/build/hawi_image_android'
    if args.platform == 'canoe':
        entries['bin/hawi_image'] = helper.read_bytes()
    elif not {'bin/hawi_image', 'bin/hawi_ta'}.issubset(entries):
        raise ValueError('Hawi components are incomplete')
    entries['secure_fastboot.efi'] = args.wrapper.read_bytes()
    entries['PLATFORM'] = (args.platform + '\n').encode()
    metadata = {'schema': 1, 'platform': args.platform, 'revision': revision,
                'module_sha256': digest(args.module.read_bytes()),
                'files': [{'path': name, 'sha256': digest(data)} for name, data in sorted(entries.items())]}
    entries['manifest.json'] = (json.dumps(metadata, sort_keys=True, indent=2) + '\n').encode()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--platform', choices=('canoe', 'hawi'), required=True)
    for key in ('source', 'module', 'wrapper', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    export(parser.parse_args())
