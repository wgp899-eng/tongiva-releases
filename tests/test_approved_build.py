import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import approved_build as ab


class ApprovalTests(unittest.TestCase):
    def test_enrollment_stays_independent(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(ab.approval())
            os.environ['IOS_ACTIVATE_APPROVED'] = 'true'
            self.assertRaises(ValueError, ab.approval)

    def test_explicit_review_and_current_base(self):
        import json
        data = json.loads(ab.APPROVAL.read_text())
        env = dict(IOS_APPROVED_RUN=str(data['run']), GITHUB_REF='refs/heads/main',
                   GITHUB_REPOSITORY='wgp899-eng/tongiva-releases', GITHUB_EVENT_NAME='workflow_dispatch')
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(ab.approval(), data)
            for k, v in dict(IOS_APPROVED_RUN='0', GITHUB_REF='refs/heads/topic',
                             GITHUB_EVENT_NAME='schedule', GITHUB_REPOSITORY='fork/other',
                             IOS_USE_CONFIGURED_SOURCE='true', IOS_SOURCE_IPA='other.ipa').items():
                with patch.dict(os.environ, {k: v}):
                    self.assertRaises(ValueError, ab.approval)
        base = dict(build=data['base'], sha256=data['baseSHA256'])
        ab.check_base(data, base)
        self.assertRaises(ValueError, ab.check_base, data, dict(base, build=base['build']+1))
        self.assertRaises(ValueError, ab.check_base, data, dict(base, sha256='0'*64))

    def test_package(self):
        for extra in (None, '../outside', 'key.p12', 'Other.framework/Other', 'link'):
            with tempfile.TemporaryDirectory() as directory:
                package = Path(directory) / ab.FILE
                with zipfile.ZipFile(package, 'w') as archive:
                    for name in ['Info.plist', 'LiaoqiaoWeb', 'BundledWeb/app.js', 'TelegramWeb/index.html'] + ([extra] if extra else []):
                        entry = zipfile.ZipInfo(ab.APP + name)
                        entry.external_attr = (stat.S_IFLNK if name == 'link' else stat.S_IFREG) << 16
                        archive.writestr(entry, b'test')
                data = dict(size=package.stat().st_size, sha256=hashlib.sha256(package.read_bytes()).hexdigest())
                if extra:
                    self.assertRaises(ValueError, ab.validate_package, package, data)
                else:
                    ab.validate_package(package, data)
                    self.assertRaises(ValueError, ab.validate_package, package, dict(data, sha256='0'*64))

    def test_only_production_push(self):
        info = dict(CFBundleIdentifier='app', CFBundleExecutable='LiaoqiaoWeb', CFBundleVersion='2',
                    APNSEnvironment='production', CFBundleSupportedPlatforms=['iPhoneOS'])
        args = (dict(build=2), 'team', 'app')
        self.assertEqual(ab.initial_entitlements(info, *args), {
            'application-identifier':'team.app', 'com.apple.developer.team-identifier':'team',
            'aps-environment':'production', 'get-task-allow':False})
        for k, v in dict(CFBundleIdentifier='other', CFBundleVersion='1', APNSEnvironment='development',
                         CFBundleSupportedPlatforms=['iPhoneSimulator']).items():
            self.assertRaises(ValueError, ab.initial_entitlements, dict(info, **{k:v}), *args)
