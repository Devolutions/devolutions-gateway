use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, bail, ensure};

pub fn install_signed_package(package_path: &Path, expected_team_id: &str) -> anyhow::Result<()> {
    validate_team_id(expected_team_id)?;
    let (_staging_directory, package_path) = stage_package(package_path)?;

    let verification = Command::new("/usr/sbin/pkgutil")
        .arg("--check-signature")
        .arg(&package_path)
        .output()
        .context("run pkgutil signature verification")?;
    let verification_output = format!(
        "{}{}",
        String::from_utf8_lossy(&verification.stdout),
        String::from_utf8_lossy(&verification.stderr)
    );
    ensure!(
        verification.status.success(),
        "package signature is not trusted: {verification_output}"
    );
    ensure!(
        signature_belongs_to_team(&verification_output, expected_team_id),
        "package is not signed by the expected Developer ID Installer team"
    );

    let installation = Command::new("/usr/sbin/installer")
        .args(["-pkg"])
        .arg(&package_path)
        .args(["-target", "/"])
        .output()
        .context("run macOS installer")?;
    if !installation.status.success() {
        bail!(
            "package installation failed: {}{}",
            String::from_utf8_lossy(&installation.stdout),
            String::from_utf8_lossy(&installation.stderr)
        );
    }
    Ok(())
}

fn stage_package(package_path: &Path) -> anyhow::Result<(tempfile::TempDir, PathBuf)> {
    let package_path = package_path.canonicalize().context("resolve update package path")?;
    ensure!(package_path.is_file(), "update package is not a file");
    ensure!(
        package_path.extension().is_some_and(|extension| extension == "pkg"),
        "update package must use the .pkg extension"
    );

    let staging_directory = tempfile::Builder::new()
        .prefix("devolutions-agent-update-")
        .tempdir()
        .context("create private update staging directory")?;
    let staged_package = staging_directory.path().join("update.pkg");
    std::fs::copy(&package_path, &staged_package).context("stage update package")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(&staged_package, std::fs::Permissions::from_mode(0o600))
            .context("protect staged update package")?;
    }

    Ok((staging_directory, staged_package))
}

fn validate_team_id(team_id: &str) -> anyhow::Result<()> {
    ensure!(
        team_id.len() == 10
            && team_id
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()),
        "Apple Team ID must contain exactly 10 uppercase letters or digits"
    );
    Ok(())
}

fn signature_belongs_to_team(output: &str, expected_team_id: &str) -> bool {
    output.contains("Status: signed")
        && output.contains("Developer ID Installer:")
        && output.contains(&format!("({expected_team_id})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_requires_trusted_status_installer_identity_and_team() {
        let output = "Status: signed by a developer certificate issued by Apple for distribution\nCertificate Chain:\n 1. Developer ID Installer: Devolutions inc. (ABC1234567)";

        assert!(signature_belongs_to_team(output, "ABC1234567"));
        assert!(!signature_belongs_to_team(output, "XYZ1234567"));
        assert!(!signature_belongs_to_team(
            &output.replace("Status: signed", "Status: unsigned"),
            "ABC1234567"
        ));
    }

    #[test]
    fn team_id_has_apple_shape() {
        assert!(validate_team_id("ABC1234567").is_ok());
        assert!(validate_team_id("abc1234567").is_err());
        assert!(validate_team_id("ABC123").is_err());
    }

    #[test]
    fn update_is_staged_before_verification_and_installation() {
        let source_directory = tempfile::tempdir().expect("source directory should be created");
        let source = source_directory.path().join("agent.pkg");
        std::fs::write(&source, b"signed package bytes").expect("source package should be written");

        let (staging_directory, staged) = stage_package(&source).expect("package should be staged");

        assert!(staged.starts_with(staging_directory.path()));
        assert_eq!(
            std::fs::read(staged).expect("staged package should be readable"),
            b"signed package bytes"
        );
    }
}
