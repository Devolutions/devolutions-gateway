#!/bin/bash
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$script_dir/../../.." && pwd)"
version="${VERSION:?Set VERSION to the package version}"
output_dir="${OUTPUT_DIR:-$repo_root/artifacts/macos}"
application_identity="${DEVELOPER_ID_APPLICATION:-}"
installer_identity="${DEVELOPER_ID_INSTALLER:-}"
notary_profile="${NOTARYTOOL_PROFILE:-}"
targets=(aarch64-apple-darwin x86_64-apple-darwin)

mkdir -p "$output_dir"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

for target in "${targets[@]}"; do
    rustup target add "$target"
    cargo build --locked --release -p devolutions-agent --target "$target"
done

universal_binary="$work_dir/com.devolutions.agent"
/usr/bin/lipo -create \
    "$repo_root/target/aarch64-apple-darwin/release/devolutions-agent" \
    "$repo_root/target/x86_64-apple-darwin/release/devolutions-agent" \
    -output "$universal_binary"

if [[ -n "$application_identity" ]]; then
    /usr/bin/codesign --force --options runtime --timestamp --sign "$application_identity" "$universal_binary"
    /usr/bin/codesign --verify --strict --verbose=2 "$universal_binary"
fi

package_root="$work_dir/root"
mkdir -p "$package_root/Library/PrivilegedHelperTools" "$package_root/Library/LaunchDaemons"
/usr/bin/install -m 0755 "$universal_binary" "$package_root/Library/PrivilegedHelperTools/com.devolutions.agent"
/usr/bin/install -m 0644 "$script_dir/com.devolutions.agent.plist" "$package_root/Library/LaunchDaemons/com.devolutions.agent.plist"
/bin/chmod 0755 "$script_dir/scripts/preinstall" "$script_dir/scripts/postinstall"

component_package="$work_dir/DevolutionsAgent-component.pkg"
/usr/bin/pkgbuild \
    --root "$package_root" \
    --scripts "$script_dir/scripts" \
    --identifier com.devolutions.agent \
    --version "$version" \
    --install-location / \
    "$component_package"

unsigned_package="$work_dir/DevolutionsAgent-unsigned.pkg"
/usr/bin/productbuild --package "$component_package" "$unsigned_package"
final_package="$output_dir/DevolutionsAgent-$version.pkg"

if [[ -n "$installer_identity" ]]; then
    /usr/bin/productsign --sign "$installer_identity" "$unsigned_package" "$final_package"
else
    /bin/cp "$unsigned_package" "$final_package"
fi

if [[ -n "$notary_profile" ]]; then
    [[ -n "$application_identity" && -n "$installer_identity" ]]
    /usr/bin/xcrun notarytool submit "$final_package" --keychain-profile "$notary_profile" --wait
    /usr/bin/xcrun stapler staple "$final_package"
    /usr/bin/xcrun stapler validate "$final_package"
fi

/usr/sbin/pkgutil --check-signature "$final_package" || [[ -z "$installer_identity" ]]
echo "$final_package"
