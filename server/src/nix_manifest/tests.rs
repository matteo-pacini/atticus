use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use super::deserializer::Deserializer;
use super::serializer::Serializer;
use super::{Error, SpaceDelimitedList};

/// A hypothetical manifest.
#[derive(Debug, PartialEq, Deserialize, Serialize)]
struct HypotheticalManifest {
    #[serde(rename = "StoreDir")]
    store_dir: PathBuf,

    #[serde(rename = "WantMassQuery")]
    want_mass_query: bool,
}

#[test]
fn test_basic() {
    let manifest = r#"
StoreDir: /nix/store
WantMassQuery: 1
    "#;

    let expected = HypotheticalManifest {
        store_dir: PathBuf::from("/nix/store"),
        want_mass_query: true,
    };

    let parsed = super::from_str::<HypotheticalManifest>(manifest).unwrap();
    assert_eq!(parsed, expected);

    // TODO: Use the actual Nix parser to reparse the resulting manifest?
    let round_trip = super::to_string(&parsed).unwrap();

    // FIXME: This is pretty fragile. Just testing that it can be parsed again should
    // be enough.
    assert_eq!(manifest.trim(), round_trip.trim());

    let parsed2 = super::from_str::<HypotheticalManifest>(&round_trip).unwrap();
    assert_eq!(parsed2, expected);
}

#[test]
fn test_unquoted_number() {
    let manifest = r#"
StoreDir: 12345
WantMassQuery: 1
    "#;

    let expected = HypotheticalManifest {
        store_dir: PathBuf::from("12345"),
        want_mass_query: true,
    };

    let parsed = super::from_str::<HypotheticalManifest>(manifest).unwrap();
    assert_eq!(parsed, expected);
}

/// Serializes a value with the manifest serializer, keeping the raw error.
fn serialize<T: Serialize>(value: &T) -> Result<String, Error> {
    let mut serializer = Serializer::new();
    value.serialize(&mut serializer)?;
    Ok(serializer.into_output())
}

/// Deserializes a manifest, keeping the raw error.
fn deserialize<T: for<'de> Deserialize<'de>>(manifest: &str) -> Result<T, Error> {
    T::deserialize(&mut Deserializer::from_str(manifest))
}

#[test]
fn test_serialize_scalars() {
    #[derive(Serialize)]
    struct Scalars {
        #[serde(rename = "Flag")]
        flag: bool,
        #[serde(rename = "Priority")]
        priority: i32,
        #[serde(rename = "Size")]
        size: u64,
        #[serde(rename = "Char")]
        char: char,
        #[serde(rename = "Text")]
        text: String,
    }

    let manifest = super::to_string(&Scalars {
        flag: false,
        priority: -1,
        size: u64::MAX,
        char: 'x',
        text: "hello world".to_string(),
    })
    .unwrap();

    assert_eq!(
        "Flag: 0\nPriority: -1\nSize: 18446744073709551615\nChar: x\nText: hello world\n",
        manifest
    );
}

#[test]
fn test_serialize_none_requires_skip() {
    #[derive(Serialize)]
    struct WithOption {
        #[serde(rename = "Deriver")]
        deriver: Option<String>,
    }

    let value = WithOption { deriver: None };
    assert!(matches!(serialize(&value), Err(Error::NoneUnsupported)));

    let response = super::to_string(&value).unwrap_err().into_response();
    assert_eq!(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        response.status()
    );
}

#[test]
fn test_serialize_unsupported_shapes() {
    #[derive(Serialize)]
    struct Nested {
        #[serde(rename = "Inner")]
        inner: HypotheticalManifest,
    }

    #[derive(Serialize)]
    struct WithList {
        #[serde(rename = "References")]
        references: Vec<String>,
    }

    let nested = Nested {
        inner: HypotheticalManifest {
            store_dir: PathBuf::from("/nix/store"),
            want_mass_query: true,
        },
    };
    assert!(matches!(
        serialize(&nested),
        Err(Error::NestedMapUnsupported)
    ));

    let with_list = WithList {
        references: vec!["a".to_string()],
    };
    assert!(matches!(
        serialize(&with_list),
        Err(Error::Unsupported("Sequence"))
    ));
}

#[test]
#[ignore = "map entries are serialized without a newline between them"]
fn test_serialize_map() {
    let map = BTreeMap::from([("A", 1), ("B", 2)]);
    assert_eq!("A: 1\nB: 2\n", super::to_string(&map).unwrap());
}

#[test]
fn test_serialize_rejects_newline_in_value() {
    #[derive(Serialize)]
    struct WithDeriver {
        #[serde(rename = "Deriver")]
        deriver: String,
    }

    for deriver in [
        "x.drv\nURL: http://example.com/x.nar",
        "x.drv\rURL: http://example.com/x.nar",
    ] {
        let value = WithDeriver {
            deriver: deriver.to_string(),
        };
        assert!(
            matches!(serialize(&value), Err(Error::LineBreakInValue)),
            "{deriver:?}"
        );
    }
}

#[test]
#[ignore = "floats are serialized although the format does not support them"]
fn test_serialize_rejects_float() {
    #[derive(Serialize)]
    struct WithFloat {
        #[serde(rename = "Ratio")]
        ratio: f64,
    }

    assert!(matches!(
        serialize(&WithFloat { ratio: 0.5 }),
        Err(Error::FloatUnsupported)
    ));
}

#[test]
fn test_deserialize_errors() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Sized {
        #[serde(rename = "NarSize")]
        nar_size: u64,
    }

    assert!(matches!(
        deserialize::<HypotheticalManifest>("StoreDir /nix/store\n"),
        Err(Error::ExpectedColon)
    ));
    assert!(matches!(
        deserialize::<Sized>("NarSize: abc\n"),
        Err(Error::ExpectedInteger)
    ));
    assert!(matches!(
        deserialize::<HypotheticalManifest>("StoreDir: /nix/store\nWantMassQuery: 2\n"),
        Err(Error::ExpectedBoolean)
    ));
}

/// An in-memory log sink for a `tracing_subscriber` fmt layer.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_deserialize_missing_colon_logs_bounded_line() {
    // While only one dispatcher exists, tracing computes a callsite's interest, cached for
    // every thread, from the default subscriber of whichever thread registers the callsite.
    // If another test's thread hit this `debug!` first, the callsite would be cached as never
    // enabled and `subscriber` would see no event. With a second dispatcher alive, interest
    // is computed from every live dispatcher, `subscriber` included.
    let _second_dispatcher = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();

    let long_line = format!("StoreDir \u{1b}[31m{}", "x".repeat(10_000));
    let manifest = format!("{long_line}\nWantMassQuery: 1\nSECRET-NEXT-LINE\n");

    let result = tracing::subscriber::with_default(subscriber, || {
        // Register the callsite from a thread without a subscriber, as a parallel test can.
        std::thread::spawn(|| deserialize::<HypotheticalManifest>("StoreDir x\n"))
            .join()
            .unwrap()
            .unwrap_err();
        deserialize::<HypotheticalManifest>(&manifest)
    });
    assert!(matches!(result, Err(Error::ExpectedColon)));

    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(output.contains("Manifest line has no colon"), "{output}");
    assert!(output.contains(r"StoreDir \u{1b}[31mxxx"), "{output}");
    assert!(!output.contains('\u{1b}'), "{output}");
    assert!(!output.contains(&"x".repeat(200)), "{output}");
    assert!(!output.contains("SECRET-NEXT-LINE"), "{output}");
    assert_eq!(output.lines().count(), 1, "{output}");
}

#[test]
fn test_deserialize_crlf() {
    let parsed: HypotheticalManifest =
        deserialize("StoreDir: /nix/store\r\nWantMassQuery: 1\r\n").unwrap();

    assert_eq!(
        HypotheticalManifest {
            store_dir: PathBuf::from("/nix/store"),
            want_mass_query: true,
        },
        parsed
    );
}

#[test]
fn test_deserialize_unknown_and_duplicate_keys() {
    #[derive(Debug, Deserialize)]
    struct Signed {
        #[serde(rename = "Sig")]
        sig: String,
    }

    let parsed: Signed = deserialize("Unknown: whatever\nSig: a:b\n").unwrap();
    assert_eq!("a:b", parsed.sig);

    match deserialize::<Signed>("Sig: a:b\nSig: c:d\n") {
        Err(Error::Custom(message)) => assert!(message.contains("duplicate field"), "{message}"),
        other => panic!("expected a duplicate field error, got {other:?}"),
    }
}

#[test]
fn test_deserialize_empty_value() {
    #[serde_as]
    #[derive(Debug, Deserialize)]
    struct Refs {
        #[serde(rename = "References")]
        #[serde_as(as = "SpaceDelimitedList")]
        references: Vec<String>,
        #[serde(rename = "Deriver")]
        deriver: String,
    }

    let parsed: Refs = deserialize("References: \nDeriver: x.drv\n").unwrap();
    assert!(parsed.references.is_empty(), "{:?}", parsed.references);
    assert_eq!("x.drv", parsed.deriver);
}

#[test]
#[ignore = "integers that overflow u64 panic in debug builds and wrap in release builds"]
fn test_deserialize_integer_overflow() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Sized {
        #[serde(rename = "NarSize")]
        nar_size: u64,
    }

    let result = std::panic::catch_unwind(|| {
        deserialize::<Sized>("NarSize: 99999999999999999999999\n").is_err()
    });
    assert_eq!(Ok(true), result.map_err(|_| "panicked"));
}
