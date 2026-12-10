use super::*;

fn parse(args: &[&str]) -> Result<Pin, clap::Error> {
    Pin::try_parse_from([&["pin"], args].concat())
}

#[test]
fn test_parse_pin() {
    let pin = parse(&["demo", "keep", "./result"]).unwrap();
    assert!(!pin.list);
    assert!(matches!(pin.cache, CacheRef::DefaultServer(ref c) if c.as_str() == "demo"));
    assert_eq!(Some("keep"), pin.name.as_ref().map(PinName::as_str));
    assert_eq!(Some(PathBuf::from("./result")), pin.path);

    let pin = parse(&["server:demo", "keep", "/nix/store/x"]).unwrap();
    assert!(matches!(
        pin.cache,
        CacheRef::ServerQualified(ref s, ref c) if s.as_str() == "server" && c.as_str() == "demo"
    ));
}

#[test]
fn test_parse_list() {
    for args in [&["--list", "demo"][..], &["demo", "--list"]] {
        let pin = parse(args).unwrap();
        assert!(pin.list);
        assert!(pin.name.is_none());
        assert!(pin.path.is_none());
    }
}

#[test]
fn test_parse_errors() {
    let cases: [&[&str]; 6] = [
        // A pin needs both a name and a path.
        &["demo"],
        &["demo", "keep"],
        // `--list` takes no name or path.
        &["--list", "demo", "keep"],
        &["--list", "demo", "keep", "./result"],
        // Invalid pin name.
        &["demo", "-keep", "./result"],
        &["demo", "a.b", "./result"],
    ];

    for args in cases {
        parse(args).unwrap_err();
    }
}

#[test]
fn test_format_pins() {
    let pins: BTreeMap<PinName, String> = [
        ("release", "/nix/store/b-release"),
        ("a", "/nix/store/a-a-very-long-store-path-name"),
    ]
    .into_iter()
    .map(|(name, path)| (name.parse().unwrap(), path.to_string()))
    .collect();

    assert_eq!(
        format_pins(&pins),
        [
            "      a -> /nix/store/a-a-very-long-store-path-name",
            "release -> /nix/store/b-release",
        ]
    );
    assert!(format_pins(&BTreeMap::new()).is_empty());
}
