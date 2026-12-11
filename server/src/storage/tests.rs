use super::*;

fn samples() -> [RemoteFile; 5] {
    [
        RemoteFile::S3(S3RemoteFile {
            region: "eu-west-1".to_owned(),
            bucket: "my-bucket".to_owned(),
            key: "dir/abc.chunk".to_owned(),
        }),
        RemoteFile::Local(LocalRemoteFile {
            name: "abc.chunk".to_owned(),
        }),
        RemoteFile::Azure(AzureRemoteFile {
            account: "myaccount".to_owned(),
            container: "my-container".to_owned(),
            key: "abc.chunk".to_owned(),
        }),
        RemoteFile::Http(HttpRemoteFile {
            url: "https://example.com/nar/abc".to_owned(),
        }),
        RemoteFile::Gcs(GcsRemoteFile {
            bucket: "my-bucket".to_owned(),
            name: "dir/abc.chunk".to_owned(),
        }),
    ]
}

#[test]
fn remote_file_id() {
    let ids: Vec<_> = samples().iter().map(RemoteFile::remote_file_id).collect();
    assert_eq!(
        ids,
        [
            "s3:eu-west-1/my-bucket/dir/abc.chunk",
            "local:abc.chunk",
            "azure:myaccount/my-container/abc.chunk",
            "http:https://example.com/nar/abc",
            "gcs:my-bucket/dir/abc.chunk",
        ]
    );
}

/// `RemoteFile` is stored as JSON in the database; existing rows depend on this shape.
#[test]
fn remote_file_json_shape() {
    let expected = [
        r#"{"S3":{"region":"eu-west-1","bucket":"my-bucket","key":"dir/abc.chunk"}}"#,
        r#"{"Local":{"name":"abc.chunk"}}"#,
        r#"{"Azure":{"account":"myaccount","container":"my-container","key":"abc.chunk"}}"#,
        r#"{"Http":{"url":"https://example.com/nar/abc"}}"#,
        r#"{"GCS":{"bucket":"my-bucket","name":"dir/abc.chunk"}}"#,
    ];

    for (file, json) in samples().iter().zip(expected) {
        assert_eq!(serde_json::to_string(file).unwrap(), json);
        assert_eq!(&serde_json::from_str::<RemoteFile>(json).unwrap(), file);
    }
}
