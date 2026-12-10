/// The distributor of this Atticus client.
///
/// Taken from `ATTICUS_DISTRIBUTOR` at build time, or else from
/// `ATTIC_DISTRIBUTOR`, or else `unknown`.
///
/// Common values include `nixpkgs`, `atticus` and `dev`.
pub const ATTIC_DISTRIBUTOR: &str = if let Some(distro) = option_env!("ATTICUS_DISTRIBUTOR") {
    distro
} else if let Some(distro) = option_env!("ATTIC_DISTRIBUTOR") {
    distro
} else {
    "unknown"
};
