//! Region names that the AWS SDK refuses.
//!
//! The SDK refuses to send a request if its client's region is not a valid host
//! label, such as `eu_west_1`, although the region is not part of the URL when
//! an endpoint is set. An S3-compatible server may use any region name, and
//! expects it in the signature.

use aws_sdk_s3::config::{
    Builder, Region,
    endpoint::{DefaultResolver, Endpoint, EndpointFuture, Params, ResolveEndpoint},
};
use aws_smithy_types::endpoint::EndpointAuthScheme;

/// The region of a client whose own region the SDK refuses. It never reaches
/// the server.
const PLACEHOLDER: &str = "us-east-1";

/// The authentication scheme whose signatures name a region.
const SIGV4: &str = "sigv4";

/// Its property that holds the region to sign with.
const SIGNING_REGION: &str = "signingRegion";

/// Makes the client that `builder` configures sign its requests with `region`.
///
/// `explicit_endpoint` is whether the storage configuration sets the endpoint
/// that `builder` uses. If it does not, a `region` that the SDK refuses is left
/// for the SDK to report.
///
/// This also replaces the endpoint resolver, so that a builder derived from
/// another client does not keep signing with that client's region.
pub(super) fn set_region(builder: Builder, region: &str, explicit_endpoint: bool) -> Builder {
    let refused = Params::builder().region(region).build().is_err();
    if explicit_endpoint && refused {
        builder
            .region(Region::new(PLACEHOLDER))
            .endpoint_resolver(SigningRegionResolver {
                default: DefaultResolver::new(),
                region: region.to_owned(),
            })
    } else {
        builder
            .region(Region::new(region.to_owned()))
            .endpoint_resolver(DefaultResolver::new())
    }
}

/// Resolves the endpoint as the SDK does, but has requests signed with `region`.
#[derive(Debug)]
struct SigningRegionResolver {
    default: DefaultResolver,
    region: String,
}

impl ResolveEndpoint for SigningRegionResolver {
    fn resolve_endpoint<'a>(&'a self, params: &'a Params) -> EndpointFuture<'a> {
        EndpointFuture::new(async move {
            let endpoint = ResolveEndpoint::resolve_endpoint(&self.default, params).await?;
            // Failing here keeps the placeholder out of the signature.
            let scheme = endpoint
                .auth_schemes()
                .iter()
                .find(|scheme| scheme.name() == SIGV4)
                .ok_or("the S3 endpoint has no sigv4 authentication scheme")?;

            // The signer reads the first scheme and property of a name, so the
            // endpoint is built anew rather than added to. For an endpoint with
            // this scheme, the S3 rules set nothing else that the SDK reads.
            let document = scheme.as_document();
            let mut signed = EndpointAuthScheme::with_capacity(SIGV4, 4)
                .put(SIGNING_REGION, self.region.clone());
            for (key, value) in document.as_object().into_iter().flatten() {
                if key != "name" && key != SIGNING_REGION {
                    signed = signed.put(key.clone(), value.clone());
                }
            }
            Ok(Endpoint::builder()
                .url(endpoint.url().to_owned())
                .auth_scheme(signed)
                .build())
        })
    }
}
