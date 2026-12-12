use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tracing_subscriber::prelude::*;

use super::{LogFormat, LogFormatError};

fn format(value: Option<&str>) -> Result<LogFormat, LogFormatError> {
    let vars: HashMap<&str, &str> = value
        .map(|value| ("ATTICUS_LOG_FORMAT", value))
        .into_iter()
        .collect();
    LogFormat::from_lookup(|key| vars.get(key).map(|value| value.to_string()))
}

#[test]
fn text_is_the_default() {
    assert_eq!(format(None).unwrap(), LogFormat::Text);
    assert_eq!(format(Some("")).unwrap(), LogFormat::Text);
    assert_eq!(format(Some("text")).unwrap(), LogFormat::Text);
}

#[test]
fn json_is_accepted_in_any_case() {
    assert_eq!(format(Some("json")).unwrap(), LogFormat::Json);
    assert_eq!(format(Some("JSON")).unwrap(), LogFormat::Json);
}

#[test]
fn other_values_are_rejected() {
    for value in ["yaml", " json", "logfmt"] {
        let error = format(Some(value)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "ATTICUS_LOG_FORMAT is \"{value}\", but only \"text\" and \"json\" are supported"
            )
        );
    }
}

/// A writer into a shared buffer.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn json_writes_one_object_per_event() {
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber =
        tracing_subscriber::registry().with(LogFormat::Json.fmt_layer(move || writer.clone()));

    tracing::subscriber::with_default(subscriber, || {
        let _request = tracing::info_span!("request", method = "PUT").entered();
        let _span = tracing::info_span!("upload_path", cache = "demo").entered();
        tracing::info!(chunks = 3, "Uploaded");
        tracing::warn!("Done");
    });

    let output = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{output}");

    let first = &lines[0];
    assert_eq!(first["level"], "INFO");
    assert_eq!(first["message"], "Uploaded");
    assert_eq!(first["chunks"], 3);
    assert_eq!(first["span"]["name"], "upload_path");
    assert_eq!(first["span"]["cache"], "demo");
    assert_eq!(first["spans"][0]["name"], "request", "{first}");
    assert_eq!(first["spans"][0]["method"], "PUT");
    assert_eq!(first["spans"][1]["name"], "upload_path");
    assert_eq!(first["spans"][1]["cache"], "demo");
    assert_eq!(first["spans"].as_array().unwrap().len(), 2);

    assert_eq!(lines[1]["level"], "WARN");
    assert_eq!(lines[1]["message"], "Done");
}
