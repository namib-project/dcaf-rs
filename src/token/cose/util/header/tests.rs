/*
 * Copyright (c) 2026 The NAMIB Project Developers.
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
use alloc::string::String;

use coset::{CoseKeyBuilder, HeaderBuilder, iana};

use super::*;

fn mac_create_candidate(key_op: iana::KeyOperation) -> Result<iana::Algorithm, CoseCipherError<String>> {
    let key = CoseKeyBuilder::new_symmetric_key(vec![0; 32])
        .add_key_op(key_op)
        .build();
    let header = HeaderBuilder::new()
        .algorithm(iana::Algorithm::HMAC_256_256)
        .build();
    let operation =
        BTreeSet::from_iter([KeyOperation::Assigned(iana::KeyOperation::MacCreate)]);
    determine_key_candidates(&Some(key), Some(&header), None, operation)
        .next()
        .unwrap()
        .map(|(_, alg)| alg)
        .map_err(|(_, err)| err)
}

#[test]
fn key_permitting_operation_is_candidate() {
    assert!(mac_create_candidate(iana::KeyOperation::MacCreate).is_ok());
}

#[test]
fn key_not_permitting_operation_is_rejected() {
    assert!(matches!(
        mac_create_candidate(iana::KeyOperation::Encrypt),
        Err(CoseCipherError::KeyOperationNotPermitted(..))
    ));
}
