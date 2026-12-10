use clap::Parser;

use super::*;

fn patch(args: &[&str]) -> Result<CacheConfig> {
    let sub = Configure::try_parse_from([&["configure", "demo"], args].concat()).unwrap();
    build_patch(&sub)
}

/// Flags that don't mention retention leave the retention period alone, so a
/// token without the retention permission can still use them.
#[test]
fn test_patch_without_retention_flags() {
    let patch = patch(&["--public"]).unwrap();

    assert_eq!(Some(true), patch.is_public);
    assert!(patch.retention_period.is_none());
}

#[test]
fn test_patch_retention_period() {
    let patch = patch(&["--retention-period", "1d"]).unwrap();

    assert!(matches!(
        patch.retention_period,
        Some(RetentionPeriodConfig::Period(86400))
    ));
    assert!(patch.is_public.is_none());
}

#[test]
fn test_patch_reset_retention_period() {
    let patch = patch(&["--reset-retention-period"]).unwrap();

    assert!(matches!(
        patch.retention_period,
        Some(RetentionPeriodConfig::Global)
    ));
}

#[test]
fn test_patch_conflicting_flags() {
    let err = patch(&["--public", "--private"]).unwrap_err();
    assert_eq!(
        "`--public` and `--private` cannot be set at the same time.",
        err.to_string()
    );

    let err = patch(&["--retention-period", "1d", "--reset-retention-period"]).unwrap_err();
    assert_eq!(
        "`--retention-period` and `--reset-retention-period` cannot be set at the same time.",
        err.to_string()
    );
}
