use std::collections::VecDeque;
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;

use rand::{TryCryptoRng, TryRng};

use super::*;
use crate::access::strength::{KeyStrength, check_key_strength};

/// An "RNG" that fills each request with the next scripted buffer.
struct ScriptedRng(VecDeque<[u8; 32]>);

impl TryRng for ScriptedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!()
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.copy_from_slice(&self.0.pop_front().expect("RNG script exhausted"));
        Ok(())
    }
}

impl TryCryptoRng for ScriptedRng {}

#[tokio::test]
async fn test_write_config_mode() {
    // The mode can only be narrowed by the umask, which this test does not set.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.toml");

    write_config(&path, "listen = \"[::]:8080\"\n")
        .await
        .unwrap();

    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "listen = \"[::]:8080\"\n"
    );
}

#[tokio::test]
async fn test_write_config_existing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.toml");
    std::fs::write(&path, "old").unwrap();

    write_config(&path, "new").await.unwrap_err();

    assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
}

#[test]
fn test_hs256_secret_is_redrawn_if_it_ends_in_zero() {
    let mut ends_in_zero = [0xab; 32];
    ends_in_zero[31] = 0;
    let all_zero = [0; 32];
    let good = [0xcd; 32];
    let mut rng = ScriptedRng(VecDeque::from([ends_in_zero, all_zero, good]));

    assert_eq!(generate_hs256_secret(&mut rng), good);
    assert!(rng.0.is_empty());
}

#[test]
fn test_hs256_secret_is_strong() {
    for _ in 0..1000 {
        let secret = generate_hs256_secret(&mut rand::rng());
        let strength = KeyStrength::of_hs256(&HS256Key::from_bytes(&secret));
        assert_eq!(strength, KeyStrength::Hs256 { effective_len: 32 });
        assert_eq!(check_key_strength(strength).unwrap(), None);
    }
}
