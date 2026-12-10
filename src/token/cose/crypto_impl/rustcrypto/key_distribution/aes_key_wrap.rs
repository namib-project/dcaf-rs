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
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_kw::{AesKw, IV_LEN};
use coset::{iana, Algorithm};
use rand::CryptoRng;
use typenum::consts::U16;

use crate::error::CoseCipherError;
use crate::token::cose::{CoseSymmetricKey, CryptoBackend};

use super::RustCryptoContext;
use alloc::vec;
use alloc::vec::Vec;

/// Default initial value for AES key wrap (see RFC 3394, Section 2.2.3.1).
const DEFAULT_IV: [u8; IV_LEN] = [0xA6; IV_LEN];

impl<RNG: CryptoRng> RustCryptoContext<RNG> {
    /// Perform an AES key wrap operation on the key contained in `plaintext` which is wrapped
    /// using the key encryption key `key` using the AES variant provided as `AES`.
    fn aes_key_wrap_with_alg<AES: KeyInit + BlockCipherEncrypt<BlockSize = U16>>(
        key: &CoseSymmetricKey<'_, <Self as CryptoBackend>::Error>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        // Key length must have been validated by caller as per the API contract of
        // `KeyDistributionCryptoBackend`.
        let key_wrap = AesKw::<AES>::new_from_slice(key.k).expect("key length invalid");
        let mut wrapped = vec![0; plaintext.len() + IV_LEN];
        key_wrap.wrap_key(plaintext, &mut wrapped)?;
        Ok(wrapped)
    }

    /// Perform an AES key unwrap operation on the key contained in `ciphertext` which is wrapped
    /// using the key encryption key `key` using the AES variant provided as `AES`.
    fn aes_key_unwrap_with_alg<AES: KeyInit + BlockCipherDecrypt<BlockSize = U16>>(
        key: &CoseSymmetricKey<'_, <Self as CryptoBackend>::Error>,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        // Key length must have been validated by caller as per the API contract of
        // `KeyDistributionCryptoBackend`.
        let key_wrap = AesKw::<AES>::new_from_slice(key.k).expect("key length invalid");
        let mut unwrapped = vec![0; ciphertext.len().saturating_sub(IV_LEN)];
        key_wrap.unwrap_key(ciphertext, &mut unwrapped)?;
        Ok(unwrapped)
    }

    /// Perform an AES key wrap operation on the key contained in `plaintext` which is wrapped
    /// using the key encryption key `key` using the AES variant specified for the given
    /// `algorithm`.
    pub(super) fn aes_key_wrap(
        algorithm: iana::Algorithm,
        key: &CoseSymmetricKey<'_, <Self as CryptoBackend>::Error>,
        plaintext: &[u8],
        iv: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        if iv != DEFAULT_IV {
            // IV for AES key wrap is not set by user, but by dcaf-rs.
            // This indicates some weird/unknown variation of an AES-KW algorithm, or something went
            // really wrong.
            return Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                algorithm,
            )));
        }
        match algorithm {
            iana::Algorithm::A128KW => Self::aes_key_wrap_with_alg::<Aes128>(key, plaintext),
            iana::Algorithm::A192KW => Self::aes_key_wrap_with_alg::<Aes192>(key, plaintext),
            iana::Algorithm::A256KW => Self::aes_key_wrap_with_alg::<Aes256>(key, plaintext),
            a => Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                a,
            ))),
        }
    }

    /// Perform an AES key unwrap operation on the key contained in `ciphertext` which is wrapped
    /// using the key encryption key `key` using the AES variant specified for the given
    /// `algorithm`.
    pub(super) fn aes_key_unwrap(
        algorithm: iana::Algorithm,
        key: &CoseSymmetricKey<'_, <Self as CryptoBackend>::Error>,
        ciphertext: &[u8],
        iv: &[u8],
    ) -> Result<Vec<u8>, CoseCipherError<<Self as CryptoBackend>::Error>> {
        if iv != DEFAULT_IV {
            // IV for AES key wrap is not set by user, but by dcaf-rs.
            // This indicates some weird/unknown variation of an AES-KW algorithm, or something went
            // really wrong.
            return Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                algorithm,
            )));
        }
        match algorithm {
            iana::Algorithm::A128KW => Self::aes_key_unwrap_with_alg::<Aes128>(key, ciphertext),
            iana::Algorithm::A192KW => Self::aes_key_unwrap_with_alg::<Aes192>(key, ciphertext),
            iana::Algorithm::A256KW => Self::aes_key_unwrap_with_alg::<Aes256>(key, ciphertext),
            a => Err(CoseCipherError::UnsupportedAlgorithm(Algorithm::Assigned(
                a,
            ))),
        }
    }
}
