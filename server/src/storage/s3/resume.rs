//! Resuming a streamed S3 download whose body broke off.
//!
//! The SDK retries a GetObject request, but not a body that fails after the
//! response has started. By then the NAR's headers have reached the client, so
//! the only way to deliver a complete NAR is to fetch the rest with a `Range`
//! request and keep feeding the same stream.

use std::error::Error;
use std::io;
use std::time::Duration;

use aws_sdk_s3::operation::get_object::{GetObjectOutput, builders::GetObjectFluentBuilder};
use aws_smithy_checksums::body::validate::Error as ChecksumError;
use bytes::Bytes;
use futures::Stream;

#[cfg(test)]
mod tests;

/// How many times one download may be resumed before it fails.
const MAX_RESUMES: u32 = 4;

/// The delay before the first resume. It doubles before each further one.
const FIRST_BACKOFF: Duration = Duration::from_millis(100);

/// Streams the body of `first`, the response to `req`, resuming it with
/// `Range` and `If-Match` requests when it breaks off.
///
/// The stream ends with an error rather than short if the object cannot be
/// read to the end: after [`MAX_RESUMES`] resumes, when a resume request fails
/// (the SDK has already retried it), when the server does not answer with the
/// requested range of the same object, or when a body does not match its
/// checksum.
pub(super) fn resumable_body(
    req: GetObjectFluentBuilder,
    first: GetObjectOutput,
) -> impl Stream<Item = io::Result<Bytes>> + Send {
    async_stream::try_stream! {
        let bucket = req.get_bucket().clone().unwrap_or_default();
        let key = req.get_key().clone().unwrap_or_default();
        let etag = first.e_tag().map(str::to_owned);
        let mut total = first.content_length().and_then(|n| u64::try_from(n).ok());
        let mut body = first.body;
        let mut offset: u64 = 0;
        let mut resumes = 0;

        loop {
            let interruption = match body.try_next().await {
                Ok(Some(bytes)) => {
                    offset += bytes.len() as u64;
                    yield bytes;
                    continue;
                }
                Ok(None) => match total {
                    Some(total) if offset < total => {
                        format!("body ended at byte {offset} of {total}")
                    }
                    _ => break,
                },
                Err(e) => {
                    // The SDK withholds the last data of a body that does not match
                    // its checksum, so a mismatch can come before `total`. The data
                    // already sent may be corrupt, and a range usually has no checksum
                    // to show it.
                    let mismatch = is_checksum_mismatch(&e);
                    let e = error_chain(&e);
                    // At `total`, the body failed after its last byte and nothing is
                    // left to fetch.
                    if mismatch || total.is_some_and(|total| offset >= total) {
                        Err::<(), _>(failed(&bucket, &key, offset, e.clone()))?;
                    }
                    e
                }
            };

            if resumes == MAX_RESUMES {
                let e = format!("gave up after {resumes} resumes: {interruption}");
                Err::<(), _>(failed(&bucket, &key, offset, e))?;
            }
            tracing::warn!(%bucket, %key, offset, error = %interruption, "Resuming S3 download");
            tokio::time::sleep(FIRST_BACKOFF * 2u32.pow(resumes)).await;
            resumes += 1;

            let mut resume = req.clone().range(format!("bytes={offset}-"));
            // Without an ETag nothing guards against a replaced object, but chunk
            // keys are unique per upload and never rewritten.
            if let Some(etag) = &etag {
                resume = resume.if_match(etag);
            }
            let output = resume
                .send()
                .await
                .map_err(|e| failed(&bucket, &key, offset, error_chain(&e)))?;

            // A server that ignores `Range` answers 200 with the whole object,
            // and one that ignores `If-Match` may serve a replaced object:
            // splicing either onto what was sent would corrupt the NAR.
            let size = check_resumed(&output, offset, total, etag.as_deref())
                .map_err(|e| failed(&bucket, &key, offset, e))?;
            total = total.or(size);
            body = output.body;
        }
    }
}

/// Logs why the download of `key` stopped at `offset` and returns the error
/// that ends its stream.
fn failed(bucket: &str, key: &str, offset: u64, error: String) -> io::Error {
    tracing::error!(%bucket, %key, offset, %error, "S3 download failed");
    io::Error::other(format!(
        "S3 download of {key} failed at byte {offset}: {error}"
    ))
}

/// Checks that `output` is the rest of the object, from `offset` on, and
/// returns the object's size from its `Content-Range`, if the server knows it.
fn check_resumed(
    output: &GetObjectOutput,
    offset: u64,
    total: Option<u64>,
    etag: Option<&str>,
) -> Result<Option<u64>, String> {
    let range = output
        .content_range()
        .ok_or("the response has no Content-Range")?;
    let invalid = || format!("invalid Content-Range {range:?}");
    let (span, size) = range
        .strip_prefix("bytes ")
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(invalid)?;
    let (start, end) = span.split_once('-').ok_or_else(invalid)?;
    let start: u64 = start.parse().map_err(|_| invalid())?;
    let end: u64 = end.parse().map_err(|_| invalid())?;
    let size: Option<u64> = match size {
        "*" => None,
        size => Some(size.parse().map_err(|_| invalid())?),
    };
    if end < start || size.is_some_and(|size| end >= size) {
        return Err(invalid());
    }
    if start != offset {
        return Err(format!(
            "Content-Range {range:?} does not start at byte {offset}"
        ));
    }
    if total.is_some() && size != total {
        return Err(format!("Content-Range {range:?} does not match the object"));
    }
    if etag.is_some() && output.e_tag() != etag {
        return Err(format!("the ETag changed to {:?}", output.e_tag()));
    }
    Ok(size)
}

/// Whether `e` or one of its sources is the SDK's checksum mismatch.
fn is_checksum_mismatch(e: &(dyn Error + 'static)) -> bool {
    std::iter::successors(Some(e), |&e| e.source()).any(|e| {
        matches!(
            e.downcast_ref(),
            Some(ChecksumError::ChecksumMismatch { .. })
        )
    })
}

/// Formats an error with its sources: smithy's body errors display only
/// "streaming error".
fn error_chain(e: &dyn Error) -> String {
    let mut chain = e.to_string();
    let mut source = e.source();
    while let Some(e) = source {
        chain.push_str(": ");
        chain.push_str(&e.to_string());
        source = e.source();
    }
    chain
}
