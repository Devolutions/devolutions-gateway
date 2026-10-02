# Devolutions Agent macOS package

The package installs a universal Agent binary at `/Library/PrivilegedHelperTools/com.devolutions.agent` and a system daemon at `/Library/LaunchDaemons/com.devolutions.agent.plist`.

Build an unsigned development package:

```bash
VERSION=2026.3.0 ./devolutions-agent/package/macos/build-package.sh
```

Build, sign, notarize, and staple a release package:

```bash
VERSION=2026.3.0 \
DEVELOPER_ID_APPLICATION='Developer ID Application: Devolutions inc. (TEAMID)' \
DEVELOPER_ID_INSTALLER='Developer ID Installer: Devolutions inc. (TEAMID)' \
NOTARYTOOL_PROFILE='devolutions-notary' \
./devolutions-agent/package/macos/build-package.sh
```

The release process owns the signing identities and the `notarytool` keychain profile. They are not stored in this repository.

Install a signed update through the Agent verification seam:

```bash
sudo /Library/PrivilegedHelperTools/com.devolutions.agent install-update ./DevolutionsAgent.pkg --team-id TEAMID1234
```

The command requires a trusted `Developer ID Installer` signature from the expected Apple Team ID before invoking `/usr/sbin/installer`.
