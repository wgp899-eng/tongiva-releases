import datetime as dt
import hashlib
from pathlib import Path
import plistlib
import tempfile
import unittest

from notification_signing import NAME, validate_extension, capabilities, CAPABILITY


class ServiceTests(unittest.TestCase):
    def test_service_is_bound_to_the_app_build_certificate_and_devices(self):
        main = dict(CFBundleIdentifier='app', CFBundleVersion='200', CFBundleShortVersionString='1.0',
                    NSUserActivityTypes=['INSendMessageIntent'])
        info = dict(main, CFBundleIdentifier='app.'+NAME, CFBundleExecutable=NAME, CFBundlePackageType='XPC!',
                    NSExtension=dict(NSExtensionPointIdentifier='com.apple.usernotifications.service',
                                     NSExtensionPrincipalClass=NAME+'.NotificationService'))
        profile = dict(TeamIdentifier=['Team'], ProvisionedDevices=['A'], DeveloperCertificates=[b'test'],
                       ExpirationDate=dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)+dt.timedelta(days=1),
                       Entitlements={'application-identifier':'Team.app.'+NAME,'get-task-allow':False})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            file = path / 'Info.plist'
            file.write_bytes(plistlib.dumps(info))
            identity = hashlib.sha1(b'test').hexdigest().upper()
            args = path, main, profile
            _, rights = validate_extension(*args, profile, identity)
            self.assertEqual(rights['keychain-access-groups'], ['Team.app.'+NAME])
            self.assertNotIn(CAPABILITY, rights)
            self.assertTrue(capabilities({},'Team','app')[CAPABILITY])
            for change in [dict(ProvisionedDevices=['B']),dict(DeveloperCertificates=[]),dict(TeamIdentifier=['Bad'])]:
                self.assertRaises(ValueError, validate_extension, *args, dict(profile,**change), identity)
            for change in [dict(CFBundleIdentifier='other'),dict(CFBundleVersion='10'),dict(NSExtension={})]:
                file.write_bytes(plistlib.dumps(dict(info,**change)))
                self.assertRaises(ValueError, validate_extension, *args, profile, identity)
