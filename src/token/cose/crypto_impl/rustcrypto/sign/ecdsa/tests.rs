use coset::cbor::Value;
use coset::{iana, CoseKey, CoseKeyBuilder};
use ecdsa::VerifyingKey;
use elliptic_curve::sec1::ToSec1Point;
use p256::NistP256;
use rand::rngs::ThreadRng;

use alloc::vec::Vec;

use crate::error::CoseCipherError;
use crate::token::cose::crypto_impl::rustcrypto::{CoseRustCryptoCipherError, RustCryptoContext};
use crate::token::cose::CoseEc2Key;

type Context = RustCryptoContext<ThreadRng>;

/// Returns (private key, x, y) for a sample P-256 key.
fn p256_key() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let d = [0x42; 32];
    let point = p256::SecretKey::from_slice(&d)
        .unwrap()
        .public_key()
        .to_sec1_point(false);
    (
        d.to_vec(),
        point.x().unwrap().to_vec(),
        point.y().unwrap().to_vec(),
    )
}

fn public_key(
    cose_key: &CoseKey,
) -> Result<VerifyingKey<NistP256>, CoseCipherError<CoseRustCryptoCipherError>> {
    Context::cose_ec2_to_ec_public_key(&CoseEc2Key::try_from(cose_key).unwrap())
}

#[test]
fn compressed_point_matches_uncompressed_point() {
    let (d, x, y) = p256_key();
    let uncompressed = CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_256,
        x.clone(),
        y.clone(),
        d.clone(),
    )
    .build();
    let compressed =
        CoseKeyBuilder::new_ec2_pub_key_y_sign(iana::EllipticCurve::P_256, x, y[31] & 1 == 1)
            .param(iana::Ec2KeyParameter::D as i64, Value::Bytes(d))
            .build();

    assert_eq!(
        public_key(&compressed).unwrap(),
        public_key(&uncompressed).unwrap()
    );
}

#[test]
fn coordinate_with_wrong_length_is_rejected() {
    let (d, mut x, y) = p256_key();
    x.pop();
    let key = CoseKeyBuilder::new_ec2_priv_key(iana::EllipticCurve::P_256, x, y, d).build();

    assert!(matches!(
        public_key(&key),
        Err(CoseCipherError::Other(
            CoseRustCryptoCipherError::InvalidPoint
        ))
    ));
}
