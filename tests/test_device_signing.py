import copy
import datetime as dt
import hashlib
import json
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ios_cloud as cloud
from ci.ios_pipeline import feed_bytes


class PublishedSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ipa = self.root / 'current.ipa'
        with zipfile.ZipFile(self.ipa, 'w') as archive:
            archive.writestr('Payload/LiaoqiaoWeb.app/Info.plist', plistlib.dumps({
                'CFBundleIdentifier': cloud.BUNDLE_ID, 'CFBundleVersion': '186'}))
            archive.writestr('Payload/LiaoqiaoWeb.app/embedded.mobileprovision', b'profile')
        self.entitlements = {
            'application-identifier': cloud.TEAM_ID + '.' + cloud.BUNDLE_ID,
            'com.apple.developer.team-identifier': cloud.TEAM_ID,
            'aps-environment': 'production',
        }
        self.provision = {
            'TeamIdentifier': [cloud.TEAM_ID], 'ProvisionedDevices': ['abcd-1234'],
            'ExpirationDate': dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=30),
            'Entitlements': {**self.entitlements, 'get-task-allow': False},
            'DeveloperCertificates': [b'authorized-signer'],
        }
        self.base = {
            'name': 'Tongiva-iOS-v186.ipa', 'url': cloud.ASSET_ROOT + 'Tongiva-iOS-v186.ipa',
            'build': 186, 'size': self.ipa.stat().st_size,
            'sha256': hashlib.sha256(self.ipa.read_bytes()).hexdigest(), 'deviceCount': 1,
            # Existing full builds used the profile's original case.
            'deviceSetSHA256': hashlib.sha256(b'abcd-1234').hexdigest(),
        }
        self.asset = {**self.base, 'state': 'uploaded', 'browser_download_url': self.base['url'],
                      'digest': 'sha256:' + self.base['sha256']}
        self.signer = b'authorized-signer'

    def run_command(self, args):
        if '--verify' in args:
            return b''
        if '--entitlements' in args:
            return plistlib.dumps(self.entitlements)
        prefix = next(str(a).split('=', 1)[1] for a in args if str(a).startswith('--extract-certificates='))
        Path(prefix + '0').write_bytes(self.signer)
        return b''

    def verify(self):
        with patch.object(cloud, 'release', return_value={'assets': [self.asset]}), \
             patch.object(cloud, 'profile', return_value=self.provision), \
             patch.object(cloud, 'run', side_effect=self.run_command):
            cloud.verify_published_source(self.root, self.ipa, self.base)

    def test_current_release_accepts_omitted_false_debug_flag_and_legacy_device_hash(self):
        self.verify()

    def test_current_release_accepts_canonical_device_hash(self):
        self.base['deviceSetSHA256'] = cloud.device_hash(self.provision['ProvisionedDevices'])
        self.verify()

    def test_rejects_asset_digest_mismatch(self):
        self.asset['digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'asset'):
            self.verify()

    def test_rejects_corrupt_package(self):
        self.ipa.write_bytes(self.ipa.read_bytes() + b'corruption')
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.verify()

    def test_rejects_wrong_application_build(self):
        self.base['build'] = 187
        with self.assertRaisesRegex(ValueError, 'identity/build'):
            self.verify()

    def test_rejects_debuggable_release(self):
        self.entitlements['get-task-allow'] = True
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_wrong_team(self):
        self.provision['TeamIdentifier'] = ['OTHER']
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_wrong_device_set(self):
        self.base['deviceSetSHA256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_unauthorized_signer(self):
        self.signer = b'other-signer'
        with self.assertRaisesRegex(ValueError, 'signer'):
            self.verify()

    def test_feature_source_still_rejects_changed_resources(self):
        config = {'sourceBuild': 174, 'resourceSHA256': {'Info.plist': '0' * 64}}
        with patch.object(cloud, 'source_configuration', return_value=config):
            with self.assertRaisesRegex(ValueError, 'differs from configured client resources'):
                cloud.verify_source_snapshot(self.root, self.ipa, 186)

    def test_full_build_device_hash_matches_auto_signing(self):
        devices = ['abcd-1234', 'AB01-ef23']
        feed = json.loads(feed_bytes('Tongiva-iOS-v187.ipa', 187, '1.0', '15.0', 1,
                                    '0' * 64, b'manifest', 'notes', {'ProvisionedDevices': devices}))
        self.assertEqual(feed['deviceSetSHA256'], cloud.device_hash(devices))


if __name__ == '__main__':
    unittest.main()
