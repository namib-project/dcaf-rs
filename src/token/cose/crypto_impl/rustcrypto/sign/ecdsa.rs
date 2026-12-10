/*
 * Copyright (c) 2024 The NAMIB Project Developers.
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
use coset::{iana, Algorithm};
use digest::const_oid::ObjectIdentifier;
use digest::{Digest, FixedOutput};
use ecdsa::signature::{DigestSigner, Verifier};
use ecdsa::{
    DigestAlgorithm, EcdsaCurve, Signature, SignatureWithOid, SigningKey, VerifyingKey,
    ECDSA_SHA256_OID, ECDSA_SHA384_OID, ECDSA_SHA512_OID,
};
use elliptic_curve::ops::Invert;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::subtle::CtOption;
use elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, PublicKey, Scalar, SecretKey};
use p256::NistP256;
use p384::NistP384;
use rand::CryptoRng;
use sha2::{Sha256, Sha384, Sha512};

use crate::error::CoseCipherError;
use crate::token::cose::crypto_impl::rustcrypto::CoseRustCryptoCipherError;
use crate::token::cose::crypto_impl::rustcrypto::RustCryptoContext;
use crate::token::cose::{CoseEc2Key, CryptoBackend, EllipticCurve};
use alloc::vec::Vec;

impl<RNG: CryptoRng> RustCryptoContext<RNG> {
    /// Perform an ECDSA signature operation with the ECDSA variant given in `algorithm` for the
    /// given `payload` using the provided `key`.
    pub(super) fn sign_ecdsa(
        algorithm: iana::Algorithm,
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        match algorithm {
            iana::Algorithm::ES256 => Self::sign_ecdsa_with_digest::<Sha256>(key, payload),
            iana::Algorithm::ES384 => Self::sign_ecdsa_with_digest::<Sha384>(key, payload),
            iana::Algorithm::ES512 => Self::sign_ecdsa_with_digest::<Sha512>(key, payload),
            a => Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                a,
            ))),
        }
    }

    /// Perform an ECDSA verification operation with the ECDSA variant given in `algorithm` for the
    /// given `payload` and `sig`nature using the provided `key`.
    pub(super) fn verify_ecdsa(
        algorithm: iana::Algorithm,
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
        sig: &[u8],
        payload: &[u8],
    ) -> Result<(), CoseCipherError<<Self as CryptoBackend>::Error>> {
        let oid = match algorithm {
            iana::Algorithm::ES256 => ECDSA_SHA256_OID,
            iana::Algorithm::ES384 => ECDSA_SHA384_OID,
            iana::Algorithm::ES512 => ECDSA_SHA512_OID,
            a => {
                return Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                    a,
                )))
            }
        };

        match &key.crv {
            EllipticCurve::Assigned(iana::EllipticCurve::P_256) => {
                Self::verify_ecdsa_with_curve::<NistP256>(key, oid, sig, payload)
            }
            EllipticCurve::Assigned(iana::EllipticCurve::P_384) => {
                Self::verify_ecdsa_with_curve::<NistP384>(key, oid, sig, payload)
            }
            // P-521 must implement DigestPrimitive in order to be usable in ECDSA, which was only
            // recently added and is not released yet (will come with p521 0.14.0).
            /*EllipticCurve::Assigned(iana::EllipticCurve::P_521) => {
                Self::ecdsa_sign_with_curve::<D, NistP521>(key, payload)
            }*/
            v => Err(CoseCipherError::UnsupportedCurve(v.clone())),
        }
    }

    /// Perform an ECDSA signature operation with the ECDSA hash function `D` for the
    /// given `payload` using the provided `key`.
    fn sign_ecdsa_with_digest<D: Digest + FixedOutput>(
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        match &key.crv {
            EllipticCurve::Assigned(iana::EllipticCurve::P_256) => {
                Self::sign_ecdsa_with_digest_and_curve::<D, NistP256>(key, payload)
            }
            EllipticCurve::Assigned(iana::EllipticCurve::P_384) => {
                Self::sign_ecdsa_with_digest_and_curve::<D, NistP384>(key, payload)
            }
            // P-521 must implement DigestPrimitive in order to be usable in ECDSA, which was only
            // recently added and is not released yet (will come with p521 0.14.0).
            /*EllipticCurve::Assigned(iana::EllipticCurve::P_521) => {
                Self::ecdsa_sign_with_curve::<D, NistP521>(key, payload)
            }*/
            v => Err(CoseCipherError::UnsupportedCurve(v.clone())),
        }
    }

    /// Perform an ECDSA signature operation with the ECDSA hash function `D` and curve `CRV` for
    /// the given `payload` using the provided `key`.
    fn sign_ecdsa_with_digest_and_curve<
        D: Digest + FixedOutput,
        CRV: EcdsaCurve + CurveArithmetic + DigestAlgorithm,
    >(
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>>
    where
        Scalar<CRV>: Invert<Output = CtOption<Scalar<CRV>>>,
    {
        let sign_key = Self::cose_ec2_to_ec_private_key::<CRV>(key)?;
        let signature: Signature<CRV> = sign_key.sign_digest(|digest: &mut D| {
            Digest::update(digest, payload);
        });
        Ok(signature.to_vec())
    }

    /// Perform an ECDSA verification operation with the ECDSA hash function given in `oid` for the
    /// given `payload` and `sig`nature using the provided `key`.
    fn verify_ecdsa_with_curve<CRV: EcdsaCurve + CurveArithmetic + DigestAlgorithm>(
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
        oid: ObjectIdentifier,
        sig: &[u8],
        payload: &[u8],
    ) -> Result<(), CoseCipherError<<Self as CryptoBackend>::Error>>
    where
        FieldBytesSize<CRV>: ModulusSize,
        AffinePoint<CRV>: FromSec1Point<CRV> + ToSec1Point<CRV>,
    {
        let verifying_key = Self::cose_ec2_to_ec_public_key::<CRV>(key)?;
        let signature = SignatureWithOid::new(Signature::<CRV>::from_slice(sig)?, oid)?;
        verifying_key
            .verify(payload, &signature)
            .map_err(CoseCipherError::from)
    }

    /// Convert a public or private COSE EC2 key to its public key RustCrypto representation.
    fn cose_ec2_to_ec_public_key<CRV: EcdsaCurve + CurveArithmetic>(
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
    ) -> Result<VerifyingKey<CRV>, CoseCipherError<<Self as CryptoBackend>::Error>>
    where
        FieldBytesSize<CRV>: ModulusSize,
        AffinePoint<CRV>: FromSec1Point<CRV> + ToSec1Point<CRV>,
    {
        if key.x.is_none() || (key.y.is_none() && key.sign.is_none()) {
            // According to the contract provided by the calling COSE library, D must be set, so we
            // can attempt to reconstruct the public key from the private key.
            SecretKey::from_slice(key.d.expect(
                "invalid EC2 key was provided, at least one of the key parameters must be set",
            ))
            .map(|sc| VerifyingKey::from(sc.public_key()))
            .map_err(CoseCipherError::from)
        } else {
            // x must be Some here due to the previous condition.
            // TODO: if let chain
            let x = key.x.unwrap();
            // SEC 1 point encoding (SEC 1, Section 2.3.3)
            let mut sec1_point = Vec::with_capacity(1 + 2 * x.len());
            if let Some(y) = key.y {
                sec1_point.push(0x04);
                sec1_point.extend_from_slice(x);
                sec1_point.extend_from_slice(y);
            } else {
                sec1_point.push(0x02 | u8::from(key.sign.unwrap()));
                sec1_point.extend_from_slice(x);
            }
            PublicKey::<CRV>::from_sec1_bytes(&sec1_point)
                .map(VerifyingKey::from)
                .map_err(|_| CoseCipherError::Other(CoseRustCryptoCipherError::InvalidPoint))
        }
    }

    /// Convert a private COSE EC2 key to its RustCrypto representation.
    fn cose_ec2_to_ec_private_key<CRV: EcdsaCurve + CurveArithmetic>(
        key: &CoseEc2Key<'_, <Self as CryptoBackend>::Error>,
    ) -> Result<SigningKey<CRV>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        SecretKey::<CRV>::from_slice(
            key.d
                .expect("invalid EC2 private key was provided, key parameter d must be set"),
        )
        .map(SigningKey::<CRV>::from)
        .map_err(CoseCipherError::from)
    }
}

#[cfg(test)]
mod tests;
