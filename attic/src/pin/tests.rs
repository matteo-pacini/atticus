use super::*;

#[test]
fn test_pin_name() {
    for name in ["valid-name", "Another_Valid_Name", "plan9", "a", "0"] {
        assert_eq!(name, PinName::new(name.to_string()).unwrap().as_str());
        assert_eq!(name, name.parse::<PinName>().unwrap().to_string());

        let parsed: PinName = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        assert_eq!(name, parsed.as_str());
        assert_eq!(
            format!("\"{name}\""),
            serde_json::to_string(&parsed).unwrap()
        );
    }

    let bad_names = [
        "",
        "not a valid name",
        "team-*",
        "这布盒里.webp",
        "-ers",
        "_pin",
        "username+pin",
        "a:b",
        "a/b",
        "a.b",
    ];

    for name in bad_names {
        let e = PinName::new(name.to_string()).unwrap_err();
        assert!(
            matches!(e, AtticError::InvalidPinName { .. }),
            "{name}: {e}"
        );
        serde_json::from_str::<PinName>(&format!("\"{name}\"")).unwrap_err();
    }
}

#[test]
fn test_pin_name_boundaries() {
    PinName::new("a".repeat(MAX_NAME_LENGTH)).unwrap();
    PinName::new("a".repeat(MAX_NAME_LENGTH + 1)).unwrap_err();
}
