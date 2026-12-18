"""Sign only the reviewed Telegram notification service, before signing its container."""
import datetime as dt
import hashlib
import plistlib

NAME = 'TelegramNotifications'
EXTENSION = 'PlugIns/' + NAME + '.appex'
CAPABILITY = 'com.apple.developer.usernotifications.communication'


def capabilities(main, team, bundle):
    app = team + '.' + bundle
    return {**main, CAPABILITY: True, 'keychain-access-groups': [app, app + '.' + NAME]}


def validate_extension(path, main, app_profile, ext_profile, identity):
    info = plistlib.loads((path / 'Info.plist').read_bytes())
    bundle = main['CFBundleIdentifier'] + '.' + NAME
    if (info.get('CFBundleIdentifier') != bundle or info.get('CFBundleExecutable') != NAME
            or info.get('CFBundleVersion') != main['CFBundleVersion']
            or info.get('CFBundleShortVersionString') != main['CFBundleShortVersionString']
            or info.get('CFBundlePackageType') != 'XPC!'
            or info.get('NSExtension', {}).get('NSExtensionPointIdentifier') != 'com.apple.usernotifications.service'
            or info['NSExtension'].get('NSExtensionPrincipalClass') != NAME + '.NotificationService'
            or 'INSendMessageIntent' not in main.get('NSUserActivityTypes', [])):
        raise ValueError('Invalid notification service identity')
    team, = app_profile['TeamIdentifier']
    allowed = ext_profile['Entitlements']
    devices = lambda p: {d.upper() for d in p['ProvisionedDevices']}
    if (ext_profile.get('TeamIdentifier') != [team] or ext_profile.get('ProvisionsAllDevices')
            or allowed.get('application-identifier') != team + '.' + bundle
            or allowed.get('get-task-allow') is not False or not devices(app_profile)
            or devices(ext_profile) != devices(app_profile)
            or ext_profile['ExpirationDate'].replace(tzinfo=dt.timezone.utc) <= dt.datetime.now(dt.timezone.utc)
            or identity not in {hashlib.sha1(c).hexdigest().upper() for c in ext_profile['DeveloperCertificates']}):
        raise ValueError('Notification service profile mismatch')
    return info, {'application-identifier': team + '.' + bundle, 'get-task-allow': False,
                  'com.apple.developer.team-identifier': team,
                  'keychain-access-groups': [team + '.' + bundle]}


def sign_notification(path, main, provision, ext_path, identity, build, root):
    from ios_resign import profile, permits, run
    extra = profile(ext_path)
    info, entitlements = validate_extension(path, main, provision, extra, identity)
    if not permits(entitlements, extra['Entitlements']):
        raise ValueError('Missing permission in the notification service profile')
    binary = path / NAME
    run(['xcrun', 'lipo', binary, '-verify_arch', 'arm64'])
    binary.chmod(binary.stat().st_mode | 0o111)
    info['CFBundleVersion'] = str(build)
    (path / 'Info.plist').write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    (path / 'embedded.mobileprovision').write_bytes(ext_path.read_bytes())
    file = root / 'service-entitlements.plist'
    file.write_bytes(plistlib.dumps(entitlements))
    run(['codesign', '--force', '--sign', identity, '--entitlements', file, '--generate-entitlement-der', path])
    run(['codesign', '--verify', '--strict', path])
    if plistlib.loads(run(['codesign', '-d', '--entitlements', ':-', path])) != entitlements:
        raise ValueError('Unexpected notification service entitlements')
