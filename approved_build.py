"""Release a pinned device build. Source and signing identities stay in separate jobs."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import zipfile

FILE = 'Tongiva-device-build.zip'
APP = 'Payload/LiaoqiaoWeb.app/'
APPROVAL = Path(__file__).with_name('approved-ios.json')


def approval():
    requested = os.environ.get('IOS_APPROVED_RUN', '').strip()
    if not requested:
        if os.environ.get('IOS_ACTIVATE_APPROVED') == 'true':
            raise ValueError('Select an approved build before activation')
        return None
    if (os.environ.get('GITHUB_REF') != 'refs/heads/main'
            or os.environ.get('GITHUB_EVENT_NAME') != 'workflow_dispatch'
            or os.environ.get('GITHUB_REPOSITORY') != 'wgp899-eng/tongiva-releases'):
        raise ValueError('A manual main-branch release is required')
    if any(os.environ.get(k) for k in ('IOS_SOURCE_IPA', 'IOS_SOURCE_SHA256', 'IOS_RELEASE_NOTES')) or os.environ.get('IOS_USE_CONFIGURED_SOURCE') == 'true':
        raise ValueError('Do not mix an approved build with other sources')
    data = json.loads(APPROVAL.read_text())
    if (not all(type(data.get(k)) is int and data[k] > 0 for k in ('run', 'attempt', 'draft', 'size', 'build', 'base'))
            or requested != str(data['run']) or data['size'] > 512*1024**2
            or not re.fullmatch('[a-f0-9]{40}', data.get('commit', ''))
            or not all(re.fullmatch('[a-f0-9]{64}', data.get(k, '')) for k in ('artifactSHA256', 'sha256', 'baseSHA256'))
            or not 0 < len(data.get('notes', '').strip()) <= 12000):
        raise ValueError('Missing or invalid reviewed build record')
    return data


def check_base(data, base):
    if base['build'] != data['base'] or base['sha256'] != data['baseSHA256']:
        raise ValueError('The live release changed. Review the new base before signing.')


def fetch_candidate(root, data, repo, api):
    tag = f"ios-candidate-{data['run']}-{data['attempt']}"
    draft = api('GET', f"/repos/{repo}/releases/{data['draft']}")
    assets = draft.get('assets', [])
    if (draft.get('draft') is not True or draft.get('tag_name') != tag or len(assets) != 1
            or assets[0].get('name') != FILE or assets[0].get('state') != 'uploaded'
            or assets[0].get('size') != data['size'] or assets[0].get('digest') != 'sha256:' + data['sha256']):
        raise ValueError('Draft does not match the approved build')
    subprocess.run(['gh', 'release', 'download', tag, '-R', repo, '-p', FILE, '-D', str(root)],
                   check=True, timeout=240, capture_output=True)
    package = root / FILE
    validate_package(package, data)
    return package


def validate_package(package, data):
    if package.stat().st_size != data['size'] or hashlib.sha256(package.read_bytes()).hexdigest() != data['sha256']:
        raise ValueError('Approved build digest mismatch')
    with zipfile.ZipFile(package) as archive:
        names = set()
        for entry in archive.infolist():
            name = entry.filename
            if (not name.startswith(APP) or name in names or '..' in name.split('/')
                    or '\\' in name or not stat.S_ISREG(entry.external_attr >> 16)
                    or name.endswith(('.mobileprovision', '.p12', '.swift', '.p8', '.appex', '.dylib'))
                    or '/_CodeSignature/' in name or '.framework/' in name):
                raise ValueError('Unexpected application contents')
            if '.appex/' in name or '/PlugIns/' in name:
                from notification_signing import EXTENSION, NAME
                if name not in {APP + EXTENSION + '/' + item for item in ['Info.plist', NAME, 'PkgInfo']}:
                    raise ValueError('Unexpected extension file')
            names.add(name)
        for path in ['Info.plist', 'LiaoqiaoWeb', 'BundledWeb/app.js', 'TelegramWeb/index.html']:
            if APP + path not in names:
                raise ValueError('Incomplete application')


def initial_entitlements(info, data, team, bundle):
    if (info.get('CFBundleIdentifier') != bundle or info.get('CFBundleExecutable') != 'LiaoqiaoWeb'
            or info.get('CFBundleVersion') != str(data['build'])
            or info.get('APNSEnvironment') != 'production' or info.get('CFBundleSupportedPlatforms') != ['iPhoneOS']):
        raise ValueError('Unexpected application identity')
    # Do not inherit capabilities from older versions.
    return {'application-identifier': team + '.' + bundle,
            'com.apple.developer.team-identifier': team,
            'aps-environment': 'production', 'get-task-allow': False}
