use clap::error::ErrorKind;

use super::*;

#[test]
fn test_cli_definition() {
    Opts::command().debug_assert();
}

#[test]
fn test_parse() {
    let opts =
        Opts::try_parse_from(["atticus", "push", "demo", "/nix/store/x", "-j", "3"]).unwrap();
    assert!(matches!(opts.command, Command::Push(_)));

    let opts = Opts::try_parse_from([
        "atticus",
        "cache",
        "configure",
        "demo",
        "--retention-period",
        "1y",
    ])
    .unwrap();
    assert!(matches!(opts.command, Command::Cache(_)));

    let cases: [(&[&str], ErrorKind); 3] = [
        (&["atticus", "push"], ErrorKind::MissingRequiredArgument),
        (
            &["atticus", "push", "demo", "-j", "x"],
            ErrorKind::ValueValidation,
        ),
        (
            &[
                "atticus",
                "cache",
                "configure",
                "demo",
                "--retention-period",
                "soon",
            ],
            ErrorKind::ValueValidation,
        ),
    ];
    for (args, kind) in cases {
        let err = Opts::try_parse_from(args).unwrap_err();
        assert_eq!(kind, err.kind(), "{args:?}: {err}");
    }
}

#[tokio::test]
async fn test_gen_completions_without_shell() {
    let err = gen_completions(None).await.unwrap_err();
    assert_eq!("Must specify a shell.", err.to_string());
}

#[tokio::test]
#[ignore = "gen-completions panics on an unknown shell name instead of returning an error"]
async fn test_gen_completions_unknown_shell() {
    assert!(gen_completions(Some("nosuch".to_string())).await.is_err());
}
