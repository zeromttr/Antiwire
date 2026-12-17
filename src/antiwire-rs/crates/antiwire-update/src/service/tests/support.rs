//! Deciding whether the daemon can update itself.

use std::path::Path;

use super::test_trust;
use crate::UpdatePaths;
use crate::package::PackageFormat;
use crate::service::UpdateSupport;
use crate::service::support::{Environment, decide, decide_package};

fn environment(release_build: bool, is_service: bool, platform_supported: bool) -> Environment {
    Environment {
        release_build,
        is_service,
        platform_supported,
    }
}

fn reason_of(support: UpdateSupport) -> String {
    match support {
        UpdateSupport::Unsupported { reason, .. } => reason,
        UpdateSupport::Supported { .. } | UpdateSupport::Package { .. } => {
            panic!("expected unsupported")
        }
    }
}

fn layout() -> UpdatePaths {
    UpdatePaths::new("/data", "/install")
}

#[test]
fn supported_only_when_every_requirement_holds() {
    let support = decide(
        &environment(true, true, true),
        Some(test_trust()),
        Some(layout()),
        true,
    );
    assert!(matches!(support, UpdateSupport::Supported { .. }));
}

#[test]
fn reports_the_missing_update_requirement() {
    let standard = environment(true, true, true);
    for (env, trust, expected) in [
        (
            &environment(false, true, true),
            Some(test_trust()),
            "this is a development build",
        ),
        (&standard, None, "this build has no release signing key"),
    ] {
        assert_eq!(
            reason_of(decide(env, trust.clone(), Some(layout()), true)),
            expected
        );
        assert_eq!(
            reason_of(decide_package(
                env,
                trust,
                Path::new("/var/lib/antiwire"),
                Some(PackageFormat::Deb)
            )),
            expected
        );
    }
    for (env, paths, recorded, expected) in [
        (
            &environment(true, false, true),
            Some(layout()),
            true,
            "Antiwire is not running as a service",
        ),
        (
            &environment(true, true, false),
            Some(layout()),
            true,
            "updates are only installed on Windows, macOS, and Linux",
        ),
        (
            &standard,
            None,
            false,
            "Antiwire was not installed in the versioned layout",
        ),
        (
            &standard,
            Some(layout()),
            false,
            "the install state does not record this version as installed",
        ),
    ] {
        assert_eq!(
            reason_of(decide(env, Some(test_trust()), paths, recorded)),
            expected
        );
    }
}

#[test]
fn a_package_install_is_supported() {
    let support = decide_package(
        &environment(true, true, true),
        Some(test_trust()),
        Path::new("/var/lib/antiwire"),
        Some(PackageFormat::Rpm),
    );
    match support {
        UpdateSupport::Package { paths, format, .. } => {
            assert_eq!(format, PackageFormat::Rpm);
            assert_eq!(paths.data_dir(), Path::new("/var/lib/antiwire"));
        }
        _ => panic!("expected a package install"),
    }
}

#[test]
fn an_unpackaged_linux_install_says_how_to_update() {
    let support = decide_package(
        &environment(true, true, true),
        Some(test_trust()),
        Path::new("/var/lib/antiwire"),
        None,
    );
    assert!(reason_of(support).contains(".deb or .rpm"));
}

#[test]
fn unsupported_keeps_trust_for_checks() {
    let support = decide(
        &environment(false, true, true),
        Some(test_trust()),
        Some(layout()),
        true,
    );
    assert!(matches!(
        support,
        UpdateSupport::Unsupported { trust: Some(_), .. }
    ));
}
