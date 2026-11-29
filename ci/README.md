# iOS build/sign/publish (GitHub-hosted macOS)

`.github/workflows/ios-build.yml` builds or re-signs the iOS app on
`macos-latest`, signs it with the Ad Hoc profile `Tongiva Ad Hoc 6 Devices
20261101T025724Z`, and publishes to the `ios-updates` Release.

Workflow inputs:

- `mode=build`: `xcodebuild archive` + `xcodebuild -exportArchive` from the
  private source repository, then a custom `codesign` pass with
  `Signing/TongivaAdHoc.entitlements`.
- `mode=resign`: download an existing release IPA (default v176) and re-sign
  it. This is the fallback if a future Xcode on the runner cannot build the
  project.
- `publish=false` (default): upload IPA/plist/JSON as workflow artifacts.
- `publish=true`: upload to the `ios-updates` Release, then download the
  published IPA again and verify `codesign`, the profile, entitlements and
  sha256 end-to-end.

Secrets used by the workflow:

- `IOS_DISTRIBUTION_P12` — base64 PKCS#12 (pre-existing in this repository)
- `IOS_P12_PASSWORD` — PKCS#12 password (pre-existing)
- `IOS_PROVISIONING_PROFILE` — base64 Ad Hoc `.mobileprovision`
- `SOURCE_DEPLOY_KEY` — read-only deploy key for the private source repo

The source repo is private (`wgp899-eng/tongiva-ios-source`); the workflow
runs in this public release repository because that is where the signing
secrets and the free macOS runner are configured.

## Automatic enrollment of new devices

`ios-device-publish.yml` extends the currently published release when a newly
registered device is missing from its Ad Hoc profile. Device-only signing
verifies the current feed and immutable GitHub asset SHA-256, original code
signature, signing certificate, provisioning profile, application identity,
entitlements and device set. It preserves that release's application contents
and entitlements while replacing its device profile and increasing the build.
It does not compare a newer full build with an older feature-base resource list.

Explicit feature publication (`use_configured_source` or the explicit source
inputs) continues to require the configured source ZIP and resource hashes.
Changing that option to recover a device-only failure can select an older
feature base; leave source inputs empty for device enrollment.

Full builds and automatic signing use the same uppercase, sorted device-set
fingerprint. Previously published full builds' original-case fingerprints
remain verifiable against the exact devices in their signed profile.

Regression checks: `python3 -m unittest discover -s tests -v`.
