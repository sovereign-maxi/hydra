use std::collections::BTreeMap;

use rustler::{Binary, Encoder, Env, NewBinary, Term};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use frost_secp256k1_tr_unofficial as frost;

// MuSig2 imports (separate secp256k1 version from musig2 crate)
use musig2::{
    BinaryEncoding, FirstRound, KeyAggContext, PartialSignature, PubNonce, SecNonceSpices,
};

// --- Secp256k1 Curve Order ---

const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

// --- DKG Utility Functions ---

/// Multiply the secp256k1 generator point by a 32-byte scalar.
/// Returns {:ok, compressed_point_33} or {:error, reason}.
#[rustler::nif]
fn scalar_mult_generator<'a>(env: Env<'a>, scalar: Binary<'a>) -> Term<'a> {
    if scalar.len() != 32 {
        return make_error(env, "invalid_scalar_size");
    }

    let secret_key = match SecretKey::from_slice(scalar.as_slice()) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_scalar"),
    };

    let secp = Secp256k1::new();
    let public_key = PublicKey::from_secret_key(&secp, &secret_key);
    let pk_bytes = public_key.serialize();

    let mut binary = NewBinary::new(env, 33);
    binary.as_mut_slice().copy_from_slice(&pk_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Add two compressed EC points (33 bytes each).
/// Returns {:ok, compressed_sum_33} or {:error, reason}.
#[rustler::nif]
fn point_add<'a>(env: Env<'a>, point_a: Binary<'a>, point_b: Binary<'a>) -> Term<'a> {
    if point_a.len() != 33 || point_b.len() != 33 {
        return make_error(env, "invalid_point_size");
    }

    let pk_a = match PublicKey::from_slice(point_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_point_a"),
    };

    let pk_b = match PublicKey::from_slice(point_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_point_b"),
    };

    let sum = match pk_a.combine(&pk_b) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "point_addition_failed"),
    };

    let sum_bytes = sum.serialize();
    let mut binary = NewBinary::new(env, 33);
    binary.as_mut_slice().copy_from_slice(&sum_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Multiply a compressed EC point (33 bytes) by a scalar (32 bytes).
/// Returns {:ok, compressed_result_33} or {:error, reason}.
#[rustler::nif]
fn ec_point_mul<'a>(env: Env<'a>, point: Binary<'a>, scalar: Binary<'a>) -> Term<'a> {
    if point.len() != 33 {
        return make_error(env, "invalid_point_size");
    }
    if scalar.len() != 32 {
        return make_error(env, "invalid_scalar_size");
    }

    let pk = match PublicKey::from_slice(point.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_point"),
    };

    // Length already validated above; infallible conversion.
    let scalar_arr: [u8; 32] = scalar.as_slice().try_into().expect("length validated");
    let tweak = match secp256k1::Scalar::from_be_bytes(scalar_arr) {
        Ok(s) => s,
        Err(_) => return make_error(env, "invalid_scalar"),
    };

    match pk.mul_tweak(&Secp256k1::new(), &tweak) {
        Ok(result) => {
            let result_bytes = result.serialize();
            let mut binary = NewBinary::new(env, 33);
            binary.as_mut_slice().copy_from_slice(&result_bytes);
            make_ok_tuple(env, Binary::from(binary).to_term(env))
        }
        Err(_) => make_error(env, "point_multiplication_failed"),
    }
}

/// Compute the group public key by adding a list of commitment points.
/// Takes a list of 33-byte compressed points (the a0 commitments from each guardian).
/// Returns {:ok, compressed_group_pubkey_33} or {:error, reason}.
#[rustler::nif]
fn dkg_compute_group_pubkey<'a>(env: Env<'a>, commitments: Vec<Binary<'a>>) -> Term<'a> {
    if commitments.is_empty() {
        return make_error(env, "empty_commitments");
    }

    // Parse all points first
    let mut points: Vec<PublicKey> = Vec::with_capacity(commitments.len());
    for (i, commitment) in commitments.iter().enumerate() {
        if commitment.len() != 33 {
            return make_error(env, "invalid_commitment_size");
        }
        match PublicKey::from_slice(commitment.as_slice()) {
            Ok(pk) => points.push(pk),
            Err(_) => {
                let _ = i;
                return make_error(env, "invalid_commitment_point");
            }
        }
    }

    // Add all points together
    let refs: Vec<&PublicKey> = points.iter().collect();
    let group_key = match PublicKey::combine_keys(&refs) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "group_key_computation_failed"),
    };

    let gk_bytes = group_key.serialize();
    let mut binary = NewBinary::new(env, 33);
    binary.as_mut_slice().copy_from_slice(&gk_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Verify a Feldman VSS share.
/// Checks that G * share == product(commitment_i ^ (index ^ i)) for i in 0..t
///
/// Arguments:
///   - share: 32-byte secret share scalar
///   - index: signer index (1-indexed, as u16)
///   - commitments: list of 33-byte compressed commitment points [C0, C1, ..., C_{t-1}]
///
/// Returns :ok or {:error, reason}.
#[rustler::nif]
fn dkg_verify_share<'a>(
    env: Env<'a>,
    share: Binary<'a>,
    index: u64,
    commitments: Vec<Binary<'a>>,
) -> Term<'a> {
    if share.len() != 32 {
        return make_error(env, "invalid_share_size");
    }
    if index == 0 {
        return make_error(env, "index_must_be_nonzero");
    }
    if commitments.is_empty() {
        return make_error(env, "empty_commitments");
    }

    // LHS: G * share
    let share_key = match SecretKey::from_slice(share.as_slice()) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_share"),
    };

    let secp = Secp256k1::new();
    let lhs = PublicKey::from_secret_key(&secp, &share_key);

    // RHS: product(C_i ^ (index ^ i)) for i = 0..t-1
    // Start with C_0 (index^0 = 1, so C_0^1 = C_0)
    let c0 = match PublicKey::from_slice(commitments[0].as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_commitment_0"),
    };

    let mut rhs = c0;

    // For i = 1..t-1: compute C_i ^ (index ^ i) and add to running sum
    // Use u256 modular arithmetic against the curve order for correctness
    // at any index/threshold size.
    let order = u256_from_bytes(&SECP256K1_ORDER);
    let index_u256 = u256_from_u64(index);
    let mut power_u256 = index_u256; // index^1

    for (i, commitment) in commitments.iter().enumerate().skip(1) {
        if commitment.len() != 33 {
            return make_error(env, "invalid_commitment_size");
        }

        let ci = match PublicKey::from_slice(commitment.as_slice()) {
            Ok(pk) => pk,
            Err(_) => {
                let _ = i;
                return make_error(env, "invalid_commitment_point");
            }
        };

        // Compute index^i mod order as a scalar
        let power_bytes = u256_to_bytes(power_u256);
        let tweak = match secp256k1::Scalar::from_be_bytes(power_bytes) {
            Ok(s) => s,
            Err(_) => return make_error(env, "scalar_conversion_failed"),
        };

        // C_i * (index^i)
        let ci_powered = match ci.mul_tweak(&secp, &tweak) {
            Ok(pk) => pk,
            Err(_) => return make_error(env, "point_mul_failed"),
        };

        // Running sum
        rhs = match rhs.combine(&ci_powered) {
            Ok(pk) => pk,
            Err(_) => return make_error(env, "point_add_failed"),
        };

        // Update power: index^(i+1) mod order
        power_u256 = u256_mulmod(power_u256, index_u256, order);
    }

    // Compare LHS and RHS (constant-time to prevent timing side-channels).
    if lhs.serialize().ct_eq(&rhs.serialize()).into() {
        make_atom(env, "ok")
    } else {
        make_error(env, "share_verification_failed")
    }
}

/// Add secret shares modulo the secp256k1 curve order.
/// Takes a list of 32-byte share scalars.
/// Returns {:ok, aggregated_share_32} or {:error, reason}.
#[rustler::nif]
fn dkg_aggregate_shares<'a>(env: Env<'a>, shares: Vec<Binary<'a>>) -> Term<'a> {
    if shares.is_empty() {
        return make_error(env, "empty_shares");
    }

    let order = u256_from_bytes(&SECP256K1_ORDER);
    let mut sum = [0u128; 2]; // u256 as [high, low]

    for share in shares.iter() {
        if share.len() != 32 {
            return make_error(env, "invalid_share_size");
        }
        let val = u256_from_bytes(share.as_slice());
        sum = u256_addmod(sum, val, order);
    }

    let mut result_bytes = u256_to_bytes(sum);

    let mut binary = NewBinary::new(env, 32);
    binary.as_mut_slice().copy_from_slice(&result_bytes);
    result_bytes.zeroize();

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Compute Lagrange coefficient for a given signer index in the scalar field.
/// Used for key resharing and signature aggregation.
///
/// L_i(0) = product(x_j / (x_j - x_i)) for j != i, all mod curve order.
///
/// Arguments:
///   - signer_index: the index i (u64, 1-indexed)
///   - all_indices: list of all participant indices (u64, 1-indexed)
///
/// Returns {:ok, coefficient_32} or {:error, reason}.
#[rustler::nif]
fn lagrange_coefficient<'a>(env: Env<'a>, signer_index: u64, all_indices: Vec<u64>) -> Term<'a> {
    if all_indices.is_empty() {
        return make_error(env, "empty_indices");
    }
    if !all_indices.contains(&signer_index) {
        return make_error(env, "signer_not_in_indices");
    }

    let order = u256_from_bytes(&SECP256K1_ORDER);

    // Start with numerator = 1, denominator = 1
    let one = [0u128, 1u128];
    let mut numerator = one;
    let mut denominator = one;

    for &j in all_indices.iter() {
        if j == signer_index {
            continue;
        }

        // numerator *= j
        let j_val = u256_from_u64(j);
        numerator = u256_mulmod(numerator, j_val, order);

        // denominator *= (j - i) mod order
        let diff = if j > signer_index {
            u256_from_u64(j - signer_index)
        } else {
            // (j - i) mod order = order - (i - j)
            let neg = u256_from_u64(signer_index - j);
            u256_submod(order, neg, order)
        };
        denominator = u256_mulmod(denominator, diff, order);
    }

    // coefficient = numerator * denominator^(-1) mod order
    // Fermat's little theorem: inverse = denominator^(order-2) mod order
    let order_minus_2 = u256_sub_small(order, 2);
    let inv = u256_powmod(denominator, order_minus_2, order);
    let coefficient = u256_mulmod(numerator, inv, order);

    let result_bytes = u256_to_bytes(coefficient);

    let mut binary = NewBinary::new(env, 32);
    binary.as_mut_slice().copy_from_slice(&result_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Multiply two 32-byte scalars modulo the secp256k1 curve order.
///
/// Used for threshold scalar multiplication: each guardian computes
/// `lambda_i * challenge * share_i`, then the coordinator sums the
/// results to get `challenge * secret_key`.
///
/// Returns {:ok, result_32} or {:error, reason}.
#[rustler::nif]
fn scalar_mul_mod<'a>(env: Env<'a>, scalar_a: Binary<'a>, scalar_b: Binary<'a>) -> Term<'a> {
    if scalar_a.len() != 32 || scalar_b.len() != 32 {
        return make_error(env, "invalid_scalar_size");
    }

    let order = u256_from_bytes(&SECP256K1_ORDER);
    let a = u256_from_bytes(scalar_a.as_slice());
    let b = u256_from_bytes(scalar_b.as_slice());
    let result = u256_mulmod(a, b, order);
    let result_bytes = u256_to_bytes(result);

    let mut binary = NewBinary::new(env, 32);
    binary.as_mut_slice().copy_from_slice(&result_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Add two 32-byte scalars modulo the secp256k1 curve order.
///
/// Used to aggregate threshold partial results:
/// sum(lambda_i * challenge * share_i) = challenge * secret_key.
///
/// Returns {:ok, result_32} or {:error, reason}.
#[rustler::nif]
fn scalar_add_mod<'a>(env: Env<'a>, scalar_a: Binary<'a>, scalar_b: Binary<'a>) -> Term<'a> {
    if scalar_a.len() != 32 || scalar_b.len() != 32 {
        return make_error(env, "invalid_scalar_size");
    }

    let order = u256_from_bytes(&SECP256K1_ORDER);
    let a = u256_from_bytes(scalar_a.as_slice());
    let b = u256_from_bytes(scalar_b.as_slice());
    let result = u256_addmod(a, b, order);
    let result_bytes = u256_to_bytes(result);

    let mut binary = NewBinary::new(env, 32);
    binary.as_mut_slice().copy_from_slice(&result_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

// --- FROST Signing ---

/// Run a trusted-dealer key generation for FROST.
///
/// This generates key packages for all n participants with threshold t.
/// In production, the DKG ceremony distributes this. The key packages
/// produced are compatible with the same signing protocol.
///
/// Arguments:
///   - n: total number of signers
///   - t: minimum threshold for signing
///
/// Returns {:ok, {group_pubkey_33, key_packages_list, pubkey_package}} where:
///   - group_pubkey_33: 33-byte compressed group verifying key
///   - key_packages_list: list of {index, serialized_key_package} tuples
///   - pubkey_package: serialized PublicKeyPackage (needed for aggregation)
#[rustler::nif]
fn frost_keygen<'a>(env: Env<'a>, n: u16, t: u16) -> Term<'a> {
    if n < 2 || t < 2 || t > n {
        return make_error(env, "invalid_parameters");
    }

    let mut rng = rand::thread_rng();

    let (shares, pubkey_pkg) = match frost::keys::generate_with_dealer(
        n,
        t,
        frost::keys::IdentifierList::Default,
        &mut rng,
    ) {
        Ok(result) => result,
        Err(_) => return make_error(env, "keygen_failed"),
    };

    // Serialize group public key as 33-byte compressed point
    let group_vk = pubkey_pkg.verifying_key();
    let group_vk_bytes = match group_vk.serialize() {
        Ok(b) => b,
        Err(_) => return make_error(env, "group_key_serialization_failed"),
    };
    let mut group_pk_bin = NewBinary::new(env, group_vk_bytes.len());
    group_pk_bin.as_mut_slice().copy_from_slice(&group_vk_bytes);

    // Build key packages and serialize them
    // Identifiers are 1-indexed (1, 2, ..., n) matching Default IdentifierList
    let mut kp_terms: Vec<Term<'a>> = Vec::new();
    for idx in 1u16..=n {
        let identifier = match frost::Identifier::try_from(idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "identifier_failed"),
        };

        let secret_share = match shares.get(&identifier) {
            Some(s) => s,
            None => return make_error(env, "missing_share"),
        };

        let key_package = match frost::keys::KeyPackage::try_from(secret_share.clone()) {
            Ok(kp) => kp,
            Err(_) => return make_error(env, "key_package_conversion_failed"),
        };

        let kp_bytes = match postcard_serialize(&key_package) {
            Ok(b) => b,
            Err(_) => return make_error(env, "key_package_serialization_failed"),
        };

        let idx_term = (idx as u64).encode(env);

        let mut kp_bin = NewBinary::new(env, kp_bytes.len());
        kp_bin.as_mut_slice().copy_from_slice(&kp_bytes);

        let pair =
            rustler::types::tuple::make_tuple(env, &[idx_term, Binary::from(kp_bin).to_term(env)]);
        kp_terms.push(pair);
    }

    // Serialize public key package
    let pubkey_pkg_bytes = match postcard_serialize(&pubkey_pkg) {
        Ok(b) => b,
        Err(_) => return make_error(env, "pubkey_package_serialization_failed"),
    };

    let mut pubkey_pkg_bin = NewBinary::new(env, pubkey_pkg_bytes.len());
    pubkey_pkg_bin
        .as_mut_slice()
        .copy_from_slice(&pubkey_pkg_bytes);

    let kp_list = kp_terms.encode(env);

    let result = rustler::types::tuple::make_tuple(
        env,
        &[
            Binary::from(group_pk_bin).to_term(env),
            kp_list,
            Binary::from(pubkey_pkg_bin).to_term(env),
        ],
    );
    make_ok_tuple(env, result)
}

/// Finalize a FROST DKG ceremony for one signer.
///
/// Every participant ran a Feldman VSS round (random degree-(t-1)
/// polynomial, commitments broadcast, per-peer shares delivered). This
/// function turns the signer's aggregated secret share plus EVERY
/// participant's commitment polynomial into the same artifacts the
/// trusted dealer produces — without any process ever holding more
/// than one share.
///
/// Arguments:
///   - signer_index: this signer's 1-indexed identifier
///   - secret_share: 32-byte aggregated share scalar (sum mod n of the
///     shares every participant dealt to this index)
///   - commitment_polynomials: every participant's Feldman commitment
///     vector, ordered by participant index (element k holds
///     participant k+1's commitments; each is a list of 33-byte
///     compressed points)
///   - min_signers: the ceremony threshold t
///
/// Returns {:ok, {key_package_bytes, pubkey_package_bytes, group_pubkey_33}}
/// where the key package is this signer's alone and the pubkey package +
/// group pubkey are identical on every honest participant's node.
#[rustler::nif]
fn frost_dkg_finalize<'a>(
    env: Env<'a>,
    signer_index: u64,
    secret_share: Binary<'a>,
    commitment_polynomials: Vec<Vec<Binary<'a>>>,
    min_signers: u64,
) -> Term<'a> {
    let n = commitment_polynomials.len();

    if secret_share.len() != 32 {
        return make_error(env, "invalid_share_size");
    }
    if n < 2 {
        return make_error(env, "invalid_commitment_count");
    }
    if signer_index < 1 || signer_index as usize > n {
        return make_error(env, "invalid_signer_index");
    }
    if min_signers < 2 || min_signers as usize > n {
        return make_error(env, "invalid_min_signers");
    }
    if commitment_polynomials.iter().any(|p| p.is_empty()) {
        return make_error(env, "empty_commitments");
    }
    if commitment_polynomials
        .iter()
        .any(|p| p.iter().any(|c| c.len() != 33))
    {
        return make_error(env, "invalid_commitment_size");
    }

    // Rebuild each participant's VSS commitment. Polynomials are ordered
    // by participant index, so position k belongs to Identifier (k+1).
    let mut commitments_map: BTreeMap<
        frost::Identifier,
        frost::keys::VerifiableSecretSharingCommitment,
    > = BTreeMap::new();
    for (pos, polynomial) in commitment_polynomials.iter().enumerate() {
        let id = match frost::Identifier::try_from((pos + 1) as u16) {
            Ok(id) => id,
            Err(_) => return make_error(env, "identifier_failed"),
        };
        let points: Vec<Vec<u8>> = polynomial.iter().map(|c| c.as_slice().to_vec()).collect();
        let vss = match frost::keys::VerifiableSecretSharingCommitment::deserialize(points) {
            Ok(v) => v,
            Err(_) => return make_error(env, "invalid_commitment_point"),
        };
        commitments_map.insert(id, vss);
    }

    // Derive the shared public key package (every verifying share + the
    // group verifying key) purely from the public commitments.
    let commitment_refs: BTreeMap<
        frost::Identifier,
        &frost::keys::VerifiableSecretSharingCommitment,
    > = commitments_map.iter().map(|(k, v)| (*k, v)).collect();
    let pubkey_pkg = match frost::keys::PublicKeyPackage::from_dkg_commitments(&commitment_refs) {
        Ok(pkg) => pkg,
        Err(_) => return make_error(env, "pubkey_package_derivation_failed"),
    };

    let identifier = match frost::Identifier::try_from(signer_index as u16) {
        Ok(id) => id,
        Err(_) => return make_error(env, "identifier_failed"),
    };

    let mut signing_share = match frost::keys::SigningShare::deserialize(secret_share.as_slice()) {
        Ok(s) => s,
        Err(_) => return make_error(env, "invalid_share"),
    };

    // Fail-closed consistency check: the aggregated secret share must
    // open against the verifying share derived from the commitments.
    // A mismatch means a dealer dealt a bad share (or the aggregation
    // was tampered with) — never persist unusable key material.
    let verifying_share = match pubkey_pkg.verifying_shares().get(&identifier) {
        Some(vs) => *vs,
        None => return make_error(env, "missing_verifying_share"),
    };
    if frost::keys::VerifyingShare::from(signing_share) != verifying_share {
        return make_error(env, "share_commitment_mismatch");
    }

    let key_package = frost::keys::KeyPackage::new(
        identifier,
        signing_share,
        verifying_share,
        *pubkey_pkg.verifying_key(),
        min_signers as u16,
    );
    signing_share.zeroize();

    let kp_bytes = match postcard_serialize(&key_package) {
        Ok(b) => b,
        Err(_) => return make_error(env, "key_package_serialization_failed"),
    };
    let pkp_bytes = match postcard_serialize(&pubkey_pkg) {
        Ok(b) => b,
        Err(_) => return make_error(env, "pubkey_package_serialization_failed"),
    };
    let group_vk_bytes = match pubkey_pkg.verifying_key().serialize() {
        Ok(b) => b,
        Err(_) => return make_error(env, "group_key_serialization_failed"),
    };

    let mut kp_bin = NewBinary::new(env, kp_bytes.len());
    kp_bin.as_mut_slice().copy_from_slice(&kp_bytes);
    let mut pkp_bin = NewBinary::new(env, pkp_bytes.len());
    pkp_bin.as_mut_slice().copy_from_slice(&pkp_bytes);
    let mut gk_bin = NewBinary::new(env, group_vk_bytes.len());
    gk_bin.as_mut_slice().copy_from_slice(&group_vk_bytes);

    let result = rustler::types::tuple::make_tuple(
        env,
        &[
            Binary::from(kp_bin).to_term(env),
            Binary::from(pkp_bin).to_term(env),
            Binary::from(gk_bin).to_term(env),
        ],
    );
    make_ok_tuple(env, result)
}

/// Generate FROST Round 1 nonces and commitments.
///
/// Arguments:
///   - key_package: serialized KeyPackage from frost_keygen
///
/// Returns {:ok, {nonces_secret, commitments_public}}.
#[rustler::nif]
fn frost_round1_commit<'a>(env: Env<'a>, key_package: Binary<'a>) -> Term<'a> {
    let mut kp: frost::keys::KeyPackage = match postcard_deserialize(key_package.as_slice()) {
        Ok(kp) => kp,
        Err(_) => return make_error(env, "invalid_key_package"),
    };

    let mut rng = rand::thread_rng();
    let (mut nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
    kp.zeroize();

    let nonces_bytes = match postcard_serialize(&nonces) {
        Ok(b) => b,
        Err(_) => return make_error(env, "nonce_serialization_failed"),
    };
    nonces.zeroize();

    let commitments_bytes = match postcard_serialize(&commitments) {
        Ok(b) => b,
        Err(_) => return make_error(env, "commitment_serialization_failed"),
    };

    let mut nonces_bin = NewBinary::new(env, nonces_bytes.len());
    nonces_bin.as_mut_slice().copy_from_slice(&nonces_bytes);

    let mut commitments_bin = NewBinary::new(env, commitments_bytes.len());
    commitments_bin
        .as_mut_slice()
        .copy_from_slice(&commitments_bytes);

    let nonces_term = Binary::from(nonces_bin).to_term(env);
    let commitments_term = Binary::from(commitments_bin).to_term(env);

    let pair = rustler::types::tuple::make_tuple(env, &[nonces_term, commitments_term]);
    make_ok_tuple(env, pair)
}

/// Generate a FROST Round 2 partial signature.
///
/// Arguments:
///   - key_package: serialized KeyPackage
///   - nonces_secret: serialized SigningNonces from Round 1
///   - message: the message being signed
///   - commitments_list: list of {index, commitments_bytes} from all t signers
///
/// Returns {:ok, {signer_index, partial_sig_bytes}} or {:error, reason}.
#[rustler::nif]
fn frost_round2_sign<'a>(
    env: Env<'a>,
    key_package: Binary<'a>,
    nonces_secret: Binary<'a>,
    message: Binary<'a>,
    commitments_list: Vec<(u16, Binary<'a>)>,
) -> Term<'a> {
    // Build signing commitments map FIRST — malformed peer input
    // returns before any secret material is deserialized.
    let mut signing_commitments = BTreeMap::new();
    for (idx, commitment_bytes) in commitments_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_peer_identifier"),
        };
        let commitment: frost::round1::SigningCommitments =
            match postcard_deserialize(commitment_bytes.as_slice()) {
                Ok(c) => c,
                Err(_) => return make_error(env, "invalid_peer_commitment"),
            };
        signing_commitments.insert(id, commitment);
    }

    let signing_package = frost::SigningPackage::new(signing_commitments, message.as_slice());

    let mut kp: frost::keys::KeyPackage = match postcard_deserialize(key_package.as_slice()) {
        Ok(kp) => kp,
        Err(_) => return make_error(env, "invalid_key_package"),
    };

    let mut nonces: frost::round1::SigningNonces =
        match postcard_deserialize(nonces_secret.as_slice()) {
            Ok(n) => n,
            Err(_) => return make_error(env, "invalid_nonces"),
        };

    let partial_sig = match frost::round2::sign(&signing_package, &nonces, &kp) {
        Ok(sig) => sig,
        Err(e) => {
            let reason = format!("signing_failed_{:?}", e);
            kp.zeroize();
            nonces.zeroize();
            return make_error(env, &reason);
        }
    };

    // Scrub the share + nonces as soon as the partial exists.
    kp.zeroize();
    nonces.zeroize();

    let sig_bytes = match postcard_serialize(&partial_sig) {
        Ok(b) => b,
        Err(_) => return make_error(env, "partial_sig_serialization_failed"),
    };

    let mut binary = NewBinary::new(env, sig_bytes.len());
    binary.as_mut_slice().copy_from_slice(&sig_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Aggregate partial signatures into a final BIP-340 Schnorr signature.
///
/// Arguments:
///   - message: the message that was signed
///   - commitments_list: list of {index, commitments_bytes} from all signers
///   - partial_sigs_list: list of {index, partial_sig_bytes} from t signers
///   - pubkey_package: serialized PublicKeyPackage from frost_keygen
///
/// Returns {:ok, signature_64} or {:error, reason}.
#[rustler::nif]
fn frost_aggregate<'a>(
    env: Env<'a>,
    message: Binary<'a>,
    commitments_list: Vec<(u16, Binary<'a>)>,
    partial_sigs_list: Vec<(u16, Binary<'a>)>,
    pubkey_package: Binary<'a>,
) -> Term<'a> {
    let pubkey_pkg: frost::keys::PublicKeyPackage =
        match postcard_deserialize(pubkey_package.as_slice()) {
            Ok(pkg) => pkg,
            Err(_) => return make_error(env, "invalid_pubkey_package"),
        };

    // Build signing commitments map
    let mut signing_commitments = BTreeMap::new();
    for (idx, commitment_bytes) in commitments_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_peer_identifier"),
        };
        let commitment: frost::round1::SigningCommitments =
            match postcard_deserialize(commitment_bytes.as_slice()) {
                Ok(c) => c,
                Err(_) => return make_error(env, "invalid_commitment"),
            };
        signing_commitments.insert(id, commitment);
    }

    let signing_package = frost::SigningPackage::new(signing_commitments, message.as_slice());

    // Build partial signatures map
    let mut partial_sigs = BTreeMap::new();
    for (idx, sig_bytes) in partial_sigs_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_signer_identifier"),
        };
        let sig: frost::round2::SignatureShare = match postcard_deserialize(sig_bytes.as_slice()) {
            Ok(s) => s,
            Err(_) => return make_error(env, "invalid_partial_signature"),
        };
        partial_sigs.insert(id, sig);
    }

    let group_sig = match frost::aggregate(&signing_package, &partial_sigs, &pubkey_pkg) {
        Ok(sig) => sig,
        Err(e) => {
            let reason = format!("aggregation_failed_{:?}", e);
            return make_error(env, &reason);
        }
    };

    let sig_bytes = match group_sig.serialize() {
        Ok(b) => b,
        Err(_) => return make_error(env, "signature_serialization_failed"),
    };

    let mut binary = NewBinary::new(env, sig_bytes.len());
    binary.as_mut_slice().copy_from_slice(&sig_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Generate a FROST Round 2 partial signature with a BIP-341 Taproot tweak.
///
/// Same as [`frost_round2_sign`] but applies the BIP-341 key tweak specified
/// by `merkle_root` (empty binary = key-path-only tweak, non-empty =
/// tapscript merkle root).
///
/// Arguments:
///   - key_package: serialized KeyPackage
///   - nonces_secret: serialized SigningNonces from Round 1
///   - message: the message being signed (sighash)
///   - commitments_list: list of {index, commitments_bytes} from all t signers
///   - merkle_root: 32-byte tapscript merkle root, or empty binary for
///     key-path-only spends
///
/// Returns {:ok, partial_sig_bytes} or {:error, reason}.
#[rustler::nif]
fn frost_round2_sign_tweaked<'a>(
    env: Env<'a>,
    key_package: Binary<'a>,
    nonces_secret: Binary<'a>,
    message: Binary<'a>,
    commitments_list: Vec<(u16, Binary<'a>)>,
    merkle_root: Binary<'a>,
) -> Term<'a> {
    let mut signing_commitments = BTreeMap::new();
    for (idx, commitment_bytes) in commitments_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_peer_identifier"),
        };
        let commitment: frost::round1::SigningCommitments =
            match postcard_deserialize(commitment_bytes.as_slice()) {
                Ok(c) => c,
                Err(_) => return make_error(env, "invalid_peer_commitment"),
            };
        signing_commitments.insert(id, commitment);
    }

    let signing_package = frost::SigningPackage::new(signing_commitments, message.as_slice());

    let merkle_root_opt: Option<&[u8]> = if merkle_root.as_slice().is_empty() {
        None
    } else {
        Some(merkle_root.as_slice())
    };

    let mut kp: frost::keys::KeyPackage = match postcard_deserialize(key_package.as_slice()) {
        Ok(kp) => kp,
        Err(_) => return make_error(env, "invalid_key_package"),
    };

    let mut nonces: frost::round1::SigningNonces =
        match postcard_deserialize(nonces_secret.as_slice()) {
            Ok(n) => n,
            Err(_) => return make_error(env, "invalid_nonces"),
        };

    let partial_sig =
        match frost::round2::sign_with_tweak(&signing_package, &nonces, &kp, merkle_root_opt) {
            Ok(sig) => sig,
            Err(e) => {
                let reason = format!("signing_failed_{:?}", e);
                kp.zeroize();
                nonces.zeroize();
                return make_error(env, &reason);
            }
        };

    // Scrub the share + nonces as soon as the partial exists.
    kp.zeroize();
    nonces.zeroize();

    let sig_bytes = match postcard_serialize(&partial_sig) {
        Ok(b) => b,
        Err(_) => return make_error(env, "partial_sig_serialization_failed"),
    };

    let mut binary = NewBinary::new(env, sig_bytes.len());
    binary.as_mut_slice().copy_from_slice(&sig_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Aggregate partial signatures into a final BIP-340 Schnorr signature with
/// a BIP-341 Taproot tweak.
///
/// Same as [`frost_aggregate`] but applies the BIP-341 key tweak specified by
/// `merkle_root`. The resulting signature verifies against the tweaked
/// (taproot output) public key derived from the group verifying key and the
/// tapscript merkle root.
///
/// Arguments:
///   - message: the message that was signed
///   - commitments_list: list of {index, commitments_bytes} from all signers
///   - partial_sigs_list: list of {index, partial_sig_bytes} from t signers
///   - pubkey_package: serialized PublicKeyPackage from frost_keygen
///   - merkle_root: 32-byte tapscript merkle root, or empty binary for
///     key-path-only spends
///
/// Returns {:ok, signature_64} or {:error, reason}.
#[rustler::nif]
fn frost_aggregate_tweaked<'a>(
    env: Env<'a>,
    message: Binary<'a>,
    commitments_list: Vec<(u16, Binary<'a>)>,
    partial_sigs_list: Vec<(u16, Binary<'a>)>,
    pubkey_package: Binary<'a>,
    merkle_root: Binary<'a>,
) -> Term<'a> {
    let pubkey_pkg: frost::keys::PublicKeyPackage =
        match postcard_deserialize(pubkey_package.as_slice()) {
            Ok(pkg) => pkg,
            Err(_) => return make_error(env, "invalid_pubkey_package"),
        };

    let mut signing_commitments = BTreeMap::new();
    for (idx, commitment_bytes) in commitments_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_peer_identifier"),
        };
        let commitment: frost::round1::SigningCommitments =
            match postcard_deserialize(commitment_bytes.as_slice()) {
                Ok(c) => c,
                Err(_) => return make_error(env, "invalid_commitment"),
            };
        signing_commitments.insert(id, commitment);
    }

    let signing_package = frost::SigningPackage::new(signing_commitments, message.as_slice());

    let mut partial_sigs = BTreeMap::new();
    for (idx, sig_bytes) in partial_sigs_list.iter() {
        let id = match frost::Identifier::try_from(*idx) {
            Ok(id) => id,
            Err(_) => return make_error(env, "invalid_signer_identifier"),
        };
        let sig: frost::round2::SignatureShare = match postcard_deserialize(sig_bytes.as_slice()) {
            Ok(s) => s,
            Err(_) => return make_error(env, "invalid_partial_signature"),
        };
        partial_sigs.insert(id, sig);
    }

    let merkle_root_opt: Option<&[u8]> = if merkle_root.as_slice().is_empty() {
        None
    } else {
        Some(merkle_root.as_slice())
    };

    let group_sig = match frost::aggregate_with_tweak(
        &signing_package,
        &partial_sigs,
        &pubkey_pkg,
        merkle_root_opt,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            let reason = format!("aggregation_failed_{:?}", e);
            return make_error(env, &reason);
        }
    };

    let sig_bytes = match group_sig.serialize() {
        Ok(b) => b,
        Err(_) => return make_error(env, "signature_serialization_failed"),
    };

    let mut binary = NewBinary::new(env, sig_bytes.len());
    binary.as_mut_slice().copy_from_slice(&sig_bytes);

    make_ok_tuple(env, Binary::from(binary).to_term(env))
}

/// Verify a BIP-340 Schnorr signature against the group public key.
///
/// Arguments:
///   - message: the signed message
///   - signature: 64-byte BIP-340 Schnorr signature
///   - pubkey_package: serialized PublicKeyPackage from frost_keygen
///
/// Returns :ok or {:error, reason}.
#[rustler::nif]
fn frost_verify_signature<'a>(
    env: Env<'a>,
    message: Binary<'a>,
    signature: Binary<'a>,
    pubkey_package: Binary<'a>,
) -> Term<'a> {
    if signature.len() != 64 {
        return make_error(env, "invalid_signature_size");
    }

    let pubkey_pkg: frost::keys::PublicKeyPackage =
        match postcard_deserialize(pubkey_package.as_slice()) {
            Ok(pkg) => pkg,
            Err(_) => return make_error(env, "invalid_pubkey_package"),
        };

    let sig_array: [u8; 64] = match signature.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return make_error(env, "invalid_signature"),
    };

    let sig = match frost::Signature::deserialize(&sig_array) {
        Ok(s) => s,
        Err(_) => return make_error(env, "invalid_signature"),
    };

    match pubkey_pkg.verifying_key().verify(message.as_slice(), &sig) {
        Ok(()) => make_atom(env, "ok"),
        Err(_) => make_error(env, "invalid_signature"),
    }
}

// --- FROST Internal Helpers ---

fn postcard_serialize<T: serde::Serialize>(val: &T) -> Result<Vec<u8>, &'static str> {
    postcard::to_allocvec(val).map_err(|_| "serialization_failed")
}

fn postcard_deserialize<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, &'static str> {
    postcard::from_bytes(bytes).map_err(|_| "deserialization_failed")
}

// --- Helper Functions ---

fn make_ok_tuple<'a>(env: Env<'a>, value: Term<'a>) -> Term<'a> {
    let ok_atom = rustler::types::atom::ok().to_term(env);
    rustler::types::tuple::make_tuple(env, &[ok_atom, value])
}

fn make_error<'a>(env: Env<'a>, reason: &str) -> Term<'a> {
    let error_atom = rustler::types::atom::error().to_term(env);
    let reason_atom = match rustler::types::atom::Atom::from_str(env, reason) {
        Ok(a) => a.to_term(env),
        Err(_) => rustler::types::atom::Atom::from_str(env, "unknown_error")
            .expect("static atom")
            .to_term(env),
    };
    rustler::types::tuple::make_tuple(env, &[error_atom, reason_atom])
}

fn make_atom<'a>(env: Env<'a>, name: &str) -> Term<'a> {
    match rustler::types::atom::Atom::from_str(env, name) {
        Ok(a) => a.to_term(env),
        Err(_) => rustler::types::atom::Atom::from_str(env, "unknown")
            .expect("static atom")
            .to_term(env),
    }
}

// --- 256-bit Modular Arithmetic ---

type U256 = [u128; 2]; // [high, low]

fn u256_from_bytes(bytes: &[u8]) -> U256 {
    let mut high_bytes = [0u8; 16];
    let mut low_bytes = [0u8; 16];
    high_bytes.copy_from_slice(&bytes[0..16]);
    low_bytes.copy_from_slice(&bytes[16..32]);
    [
        u128::from_be_bytes(high_bytes),
        u128::from_be_bytes(low_bytes),
    ]
}

fn u256_to_bytes(val: U256) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[0..16].copy_from_slice(&val[0].to_be_bytes());
    bytes[16..32].copy_from_slice(&val[1].to_be_bytes());
    bytes
}

fn u256_from_u64(val: u64) -> U256 {
    [0u128, val as u128]
}

fn u256_sub_small(a: U256, small: u64) -> U256 {
    let (low, borrow) = a[1].overflowing_sub(small as u128);
    let high = if borrow { a[0] - 1 } else { a[0] };
    [high, low]
}

/// (a + b) mod m
fn u256_addmod(a: U256, b: U256, m: U256) -> U256 {
    // Add with carry
    let (low, carry_low) = a[1].overflowing_add(b[1]);
    let (high, carry_high) = a[0].overflowing_add(b[0]);
    let (high, carry_high2) = high.overflowing_add(if carry_low { 1 } else { 0 });
    let overflow = carry_high || carry_high2;
    let sum = [high, low];

    // If overflowed 256 bits or sum >= m, subtract m
    if overflow || u256_gte(sum, m) {
        u256_submod_raw(sum, m)
    } else {
        sum
    }
}

/// (a - b) mod m (assumes a >= 0, b >= 0, result may need + m)
fn u256_submod(a: U256, b: U256, m: U256) -> U256 {
    if u256_gte(a, b) {
        u256_submod_raw(a, b)
    } else {
        // a - b + m
        let diff = u256_submod_raw(b, a);
        u256_submod_raw(m, diff)
    }
}

fn u256_submod_raw(a: U256, b: U256) -> U256 {
    let (low, borrow) = a[1].overflowing_sub(b[1]);
    let high = a[0]
        .wrapping_sub(b[0])
        .wrapping_sub(if borrow { 1 } else { 0 });
    [high, low]
}

fn u256_gte(a: U256, b: U256) -> bool {
    if a[0] != b[0] {
        a[0] > b[0]
    } else {
        a[1] >= b[1]
    }
}

/// (a * b) mod m using shift-and-add
fn u256_mulmod(a: U256, b: U256, m: U256) -> U256 {
    let mut result = [0u128; 2];
    let mut base = a;

    // Iterate over each bit of b from LSB to MSB
    let b_bytes = u256_to_bytes(b);
    for byte_idx in (0..32).rev() {
        for bit_idx in 0..8 {
            if (b_bytes[byte_idx] >> bit_idx) & 1 == 1 {
                result = u256_addmod(result, base, m);
            }
            base = u256_addmod(base, base, m);
        }
    }

    result
}

/// base^exp mod m using square-and-multiply
fn u256_powmod(base: U256, exp: U256, m: U256) -> U256 {
    let mut result = u256_from_u64(1);
    let mut b = base;

    let exp_bytes = u256_to_bytes(exp);
    for byte_idx in (0..32).rev() {
        for bit_idx in 0..8 {
            if (exp_bytes[byte_idx] >> bit_idx) & 1 == 1 {
                result = u256_mulmod(result, b, m);
            }
            b = u256_mulmod(b, b, m);
        }
    }

    result
}

// --- MuSig2 Two-Party Signing ---

/// Create a MuSig2 signing session and produce a partial signature.
/// Aggregates keys, generates nonce, receives counterparty nonce, signs.
///
/// Returns: {:ok, {our_pub_nonce_66, partial_signature_32}}
#[rustler::nif]
#[allow(clippy::too_many_arguments)]
fn musig2_create_and_sign<'a>(
    env: Env<'a>,
    pubkey_a: Binary<'a>,
    pubkey_b: Binary<'a>,
    seckey: Binary<'a>,
    our_index: usize,
    counterparty_index: usize,
    counterparty_nonce: Binary<'a>,
    message: Binary<'a>,
    nonce_seed: Binary<'a>,
) -> Term<'a> {
    if pubkey_a.len() != 33 || pubkey_b.len() != 33 {
        return make_error(env, "invalid_pubkey_size");
    }
    if seckey.len() != 32 {
        return make_error(env, "invalid_seckey_size");
    }
    if counterparty_nonce.len() != 66 {
        return make_error(env, "invalid_nonce_size");
    }
    if message.len() != 32 {
        return make_error(env, "invalid_message_size");
    }
    if nonce_seed.len() != 32 {
        return make_error(env, "invalid_nonce_seed_size");
    }

    let pk_a = match musig2::secp256k1::PublicKey::from_slice(pubkey_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_a"),
    };
    let pk_b = match musig2::secp256k1::PublicKey::from_slice(pubkey_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_b"),
    };

    let key_agg_ctx = match KeyAggContext::new([pk_a, pk_b]) {
        Ok(ctx) => ctx,
        Err(_) => return make_error(env, "key_aggregation_failed"),
    };

    let cp_nonce = match PubNonce::from_bytes(counterparty_nonce.as_slice()) {
        Ok(n) => n,
        Err(_) => return make_error(env, "invalid_counterparty_nonce"),
    };

    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(seckey.as_slice());
    let sk = match musig2::secp256k1::SecretKey::from_byte_array(sk_bytes) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_secret_key"),
    };

    let mut seed = [0u8; 32];
    seed.copy_from_slice(nonce_seed.as_slice());

    let mut msg_bytes = [0u8; 32];
    msg_bytes.copy_from_slice(message.as_slice());
    let spices = SecNonceSpices::new()
        .with_seckey(sk)
        .with_message(&msg_bytes);

    let mut first_round = match FirstRound::new(key_agg_ctx, seed, our_index, spices) {
        Ok(r) => r,
        Err(_) => return make_error(env, "session_creation_failed"),
    };

    let our_nonce = first_round.our_public_nonce();
    let our_nonce_bytes = our_nonce.to_bytes();

    if first_round
        .receive_nonce(counterparty_index, cp_nonce)
        .is_err()
    {
        return make_error(env, "nonce_receive_failed");
    }

    let second_round = match first_round.finalize(sk, message.as_slice()) {
        Ok(r) => r,
        Err(_) => return make_error(env, "signing_failed"),
    };

    let partial_sig: PartialSignature = second_round.our_signature();
    let sig_bytes = partial_sig.serialize();

    // Zeroize secret material before returning.
    sk_bytes.zeroize();
    seed.zeroize();

    let mut nonce_bin = NewBinary::new(env, 66);
    nonce_bin.as_mut_slice().copy_from_slice(&our_nonce_bytes);

    let mut sig_bin = NewBinary::new(env, 32);
    sig_bin.as_mut_slice().copy_from_slice(&sig_bytes);

    let ok = rustler::types::atom::ok().to_term(env);
    let tuple = rustler::types::tuple::make_tuple(env, &[nonce_bin.into(), sig_bin.into()]);
    rustler::types::tuple::make_tuple(env, &[ok, tuple])
}

/// Generate a MuSig2 public nonce for round 1.
///
/// Returns {:ok, pub_nonce_66}. The caller must remember all inputs
/// to recreate the same deterministic nonce in the signing step.
#[rustler::nif]
fn musig2_create_nonce<'a>(
    env: Env<'a>,
    pubkey_a: Binary<'a>,
    pubkey_b: Binary<'a>,
    seckey: Binary<'a>,
    our_index: usize,
    message: Binary<'a>,
    nonce_seed: Binary<'a>,
) -> Term<'a> {
    if pubkey_a.len() != 33 || pubkey_b.len() != 33 {
        return make_error(env, "invalid_pubkey_size");
    }
    if seckey.len() != 32 {
        return make_error(env, "invalid_seckey_size");
    }
    if message.len() != 32 {
        return make_error(env, "invalid_message_size");
    }
    if nonce_seed.len() != 32 {
        return make_error(env, "invalid_nonce_seed_size");
    }

    let pk_a = match musig2::secp256k1::PublicKey::from_slice(pubkey_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_a"),
    };
    let pk_b = match musig2::secp256k1::PublicKey::from_slice(pubkey_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_b"),
    };

    let key_agg_ctx = match KeyAggContext::new([pk_a, pk_b]) {
        Ok(ctx) => ctx,
        Err(_) => return make_error(env, "key_aggregation_failed"),
    };

    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(seckey.as_slice());
    let sk = match musig2::secp256k1::SecretKey::from_byte_array(sk_bytes) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_secret_key"),
    };

    let mut seed = [0u8; 32];
    seed.copy_from_slice(nonce_seed.as_slice());

    let mut msg_bytes = [0u8; 32];
    msg_bytes.copy_from_slice(message.as_slice());
    let spices = SecNonceSpices::new()
        .with_seckey(sk)
        .with_message(&msg_bytes);

    let first_round = match FirstRound::new(key_agg_ctx, seed, our_index, spices) {
        Ok(r) => r,
        Err(_) => return make_error(env, "session_creation_failed"),
    };

    let our_nonce = first_round.our_public_nonce();
    let our_nonce_bytes = our_nonce.to_bytes();

    // Zeroize secret material before returning.
    sk_bytes.zeroize();
    seed.zeroize();

    let mut nonce_bin = NewBinary::new(env, 66);
    nonce_bin.as_mut_slice().copy_from_slice(&our_nonce_bytes);

    make_ok_tuple(env, Binary::from(nonce_bin).to_term(env))
}

/// Produce a MuSig2 partial signature given the counterparty's public nonce.
///
/// Recreates the same deterministic nonce from identical inputs, then signs.
/// Returns {:ok, partial_signature_32}.
#[rustler::nif]
#[allow(clippy::too_many_arguments)]
fn musig2_partial_sign<'a>(
    env: Env<'a>,
    pubkey_a: Binary<'a>,
    pubkey_b: Binary<'a>,
    seckey: Binary<'a>,
    our_index: usize,
    counterparty_index: usize,
    counterparty_nonce: Binary<'a>,
    message: Binary<'a>,
    nonce_seed: Binary<'a>,
) -> Term<'a> {
    if pubkey_a.len() != 33 || pubkey_b.len() != 33 {
        return make_error(env, "invalid_pubkey_size");
    }
    if seckey.len() != 32 {
        return make_error(env, "invalid_seckey_size");
    }
    if counterparty_nonce.len() != 66 {
        return make_error(env, "invalid_nonce_size");
    }
    if message.len() != 32 {
        return make_error(env, "invalid_message_size");
    }
    if nonce_seed.len() != 32 {
        return make_error(env, "invalid_nonce_seed_size");
    }

    let pk_a = match musig2::secp256k1::PublicKey::from_slice(pubkey_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_a"),
    };
    let pk_b = match musig2::secp256k1::PublicKey::from_slice(pubkey_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_b"),
    };

    let key_agg_ctx = match KeyAggContext::new([pk_a, pk_b]) {
        Ok(ctx) => ctx,
        Err(_) => return make_error(env, "key_aggregation_failed"),
    };

    let cp_nonce = match PubNonce::from_bytes(counterparty_nonce.as_slice()) {
        Ok(n) => n,
        Err(_) => return make_error(env, "invalid_counterparty_nonce"),
    };

    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(seckey.as_slice());
    let sk = match musig2::secp256k1::SecretKey::from_byte_array(sk_bytes) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_secret_key"),
    };

    let mut seed = [0u8; 32];
    seed.copy_from_slice(nonce_seed.as_slice());

    let mut msg_bytes = [0u8; 32];
    msg_bytes.copy_from_slice(message.as_slice());
    let spices = SecNonceSpices::new()
        .with_seckey(sk)
        .with_message(&msg_bytes);

    // Recreate the same deterministic FirstRound; same inputs produce the same nonce.
    let mut first_round = match FirstRound::new(key_agg_ctx, seed, our_index, spices) {
        Ok(r) => r,
        Err(_) => return make_error(env, "session_creation_failed"),
    };

    if first_round
        .receive_nonce(counterparty_index, cp_nonce)
        .is_err()
    {
        return make_error(env, "nonce_receive_failed");
    }

    let second_round = match first_round.finalize(sk, message.as_slice()) {
        Ok(r) => r,
        Err(_) => return make_error(env, "signing_failed"),
    };

    let partial_sig: PartialSignature = second_round.our_signature();
    let sig_bytes = partial_sig.serialize();

    // Zeroize secret material before returning.
    sk_bytes.zeroize();
    seed.zeroize();

    let mut sig_bin = NewBinary::new(env, 32);
    sig_bin.as_mut_slice().copy_from_slice(&sig_bytes);

    make_ok_tuple(env, Binary::from(sig_bin).to_term(env))
}

/// Aggregate two compressed public keys (33 bytes each) into a
/// MuSig2 aggregated x-only public key (32 bytes).
#[rustler::nif]
fn musig2_aggregate_pubkeys<'a>(
    env: Env<'a>,
    pubkey_a: Binary<'a>,
    pubkey_b: Binary<'a>,
) -> Term<'a> {
    if pubkey_a.len() != 33 || pubkey_b.len() != 33 {
        return make_error(env, "invalid_pubkey_size");
    }

    let pk_a = match musig2::secp256k1::PublicKey::from_slice(pubkey_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_a"),
    };
    let pk_b = match musig2::secp256k1::PublicKey::from_slice(pubkey_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_b"),
    };

    let ctx = match KeyAggContext::new([pk_a, pk_b]) {
        Ok(ctx) => ctx,
        Err(_) => return make_error(env, "key_aggregation_failed"),
    };

    let agg_pk: musig2::secp256k1::PublicKey = ctx.aggregated_pubkey();
    let xonly = &agg_pk.serialize()[1..33];

    let mut xonly_bin = NewBinary::new(env, 32);
    xonly_bin.as_mut_slice().copy_from_slice(xonly);

    let ok = rustler::types::atom::ok().to_term(env);
    rustler::types::tuple::make_tuple(env, &[ok, xonly_bin.into()])
}

// --- BIP-327 Tagged Hash Helpers ---

fn bip327_tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let tag_hash: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

/// Decompose a MuSig2 session into nonce scalar + effective challenge.
///
/// Implements BIP-327 key aggregation, nonce aggregation, and challenge
/// computation directly; the secret key never enters this function.
/// Returns the components for threshold signing: the coordinator holds
/// the nonce scalar, and the federation computes `challenge * secret_key`
/// via threshold scalar multiplication.
///
/// Returns {:ok, {pub_nonce_66, nonce_scalar_32, effective_challenge_32}}.
///
/// `signer_pubkey` is mixed into nonce derivation per BIP-327 to bind
/// the nonce to the signer's identity, preventing nonce prediction if
/// the RNG seed has low entropy.
#[rustler::nif]
#[allow(clippy::too_many_arguments)]
fn musig2_prepare_threshold_sign<'a>(
    env: Env<'a>,
    pubkey_a: Binary<'a>,
    pubkey_b: Binary<'a>,
    our_index: usize,
    counterparty_nonce: Binary<'a>,
    message: Binary<'a>,
    nonce_seed: Binary<'a>,
    signer_pubkey: Binary<'a>,
) -> Term<'a> {
    if pubkey_a.len() != 33 || pubkey_b.len() != 33 {
        return make_error(env, "invalid_pubkey_size");
    }
    if counterparty_nonce.len() != 66 {
        return make_error(env, "invalid_nonce_size");
    }
    if message.len() != 32 {
        return make_error(env, "invalid_message_size");
    }
    if nonce_seed.len() != 32 {
        return make_error(env, "invalid_nonce_seed_size");
    }
    if signer_pubkey.len() != 33 {
        return make_error(env, "invalid_signer_pubkey_size");
    }

    let order = u256_from_bytes(&SECP256K1_ORDER);
    let secp = Secp256k1::new();

    // Parse public keys (using Hydra's secp256k1 v0.30 for EC arithmetic).
    let pk_a = match PublicKey::from_slice(pubkey_a.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_a"),
    };
    let pk_b = match PublicKey::from_slice(pubkey_b.as_slice()) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_pubkey_b"),
    };

    // --- Key Aggregation (BIP-327) ---

    // Sort keys lexicographically (on 33-byte compressed serialization).
    let pk_a_bytes = pk_a.serialize();
    let pk_b_bytes = pk_b.serialize();
    let (sorted_first, sorted_second) = if pk_a_bytes <= pk_b_bytes {
        (pk_a_bytes, pk_b_bytes)
    } else {
        (pk_b_bytes, pk_a_bytes)
    };

    // L = H("KeyAgg list" || sorted_pk1 || sorted_pk2)
    let mut l_preimage = Vec::with_capacity(66);
    l_preimage.extend_from_slice(&sorted_first);
    l_preimage.extend_from_slice(&sorted_second);
    let l_hash = bip327_tagged_hash("KeyAgg list", &l_preimage);

    // Key coefficients: second unique key gets coefficient 1.
    let our_pk_bytes = if our_index == 0 {
        pk_a_bytes
    } else {
        pk_b_bytes
    };
    let is_second_unique = our_pk_bytes == sorted_second && sorted_first != sorted_second;

    let our_coeff = if is_second_unique {
        let mut one = [0u8; 32];
        one[31] = 1;
        one
    } else {
        let mut coeff_preimage = Vec::with_capacity(65);
        coeff_preimage.extend_from_slice(&l_hash);
        coeff_preimage.extend_from_slice(&our_pk_bytes);
        let h = bip327_tagged_hash("KeyAgg coefficient", &coeff_preimage);
        let h_u256 = u256_from_bytes(&h);
        u256_to_bytes(u256_addmod(h_u256, [0u128; 2], order))
    };

    // Compute aggregate key Q = sum(a_i * P_i).
    let coeff_a = if pk_a_bytes == sorted_second && sorted_first != sorted_second {
        let mut one = [0u8; 32];
        one[31] = 1;
        one
    } else {
        let mut p = Vec::with_capacity(65);
        p.extend_from_slice(&l_hash);
        p.extend_from_slice(&pk_a_bytes);
        let h = bip327_tagged_hash("KeyAgg coefficient", &p);
        let h_u256 = u256_from_bytes(&h);
        u256_to_bytes(u256_addmod(h_u256, [0u128; 2], order))
    };
    let coeff_b = if pk_b_bytes == sorted_second && sorted_first != sorted_second {
        let mut one = [0u8; 32];
        one[31] = 1;
        one
    } else {
        let mut p = Vec::with_capacity(65);
        p.extend_from_slice(&l_hash);
        p.extend_from_slice(&pk_b_bytes);
        let h = bip327_tagged_hash("KeyAgg coefficient", &p);
        let h_u256 = u256_from_bytes(&h);
        u256_to_bytes(u256_addmod(h_u256, [0u128; 2], order))
    };

    let tweak_a = match secp256k1::Scalar::from_be_bytes(coeff_a) {
        Ok(s) => s,
        Err(_) => return make_error(env, "coefficient_failed"),
    };
    let tweak_b = match secp256k1::Scalar::from_be_bytes(coeff_b) {
        Ok(s) => s,
        Err(_) => return make_error(env, "coefficient_failed"),
    };

    let a_pk_a = match pk_a.mul_tweak(&secp, &tweak_a) {
        Ok(p) => p,
        Err(_) => return make_error(env, "point_mul_failed"),
    };
    let a_pk_b = match pk_b.mul_tweak(&secp, &tweak_b) {
        Ok(p) => p,
        Err(_) => return make_error(env, "point_mul_failed"),
    };
    let q = match a_pk_a.combine(&a_pk_b) {
        Ok(p) => p,
        Err(_) => return make_error(env, "point_add_failed"),
    };

    // Q parity: if Q has odd y, we negate the challenge.
    let q_bytes = q.serialize();
    let q_has_even_y = q_bytes[0] == 0x02;
    let q_xonly = &q_bytes[1..33];

    // --- Nonce Generation ---

    // Generate k1, k2 deterministically from seed + signer pubkey +
    // aggregate key + message. The signer pubkey binds the nonce to the
    // signer's identity per BIP-327; the aggregate key and message bind
    // it to THIS signing session — a repeated seed with a different
    // message must never produce the same nonce (two-signatures-one-
    // nonce key extraction).
    let mut k1_preimage = Vec::with_capacity(130);
    k1_preimage.push(0x01);
    k1_preimage.extend_from_slice(nonce_seed.as_slice());
    k1_preimage.extend_from_slice(signer_pubkey.as_slice());
    k1_preimage.extend_from_slice(q_xonly);
    k1_preimage.extend_from_slice(message.as_slice());
    let k1_hash = bip327_tagged_hash("MuSig/aux", &k1_preimage);
    let k1_u256 = u256_addmod(u256_from_bytes(&k1_hash), [0u128; 2], order);
    let mut k1_bytes = u256_to_bytes(k1_u256);

    let mut k2_preimage = Vec::with_capacity(130);
    k2_preimage.push(0x02);
    k2_preimage.extend_from_slice(nonce_seed.as_slice());
    k2_preimage.extend_from_slice(signer_pubkey.as_slice());
    k2_preimage.extend_from_slice(q_xonly);
    k2_preimage.extend_from_slice(message.as_slice());
    let k2_hash = bip327_tagged_hash("MuSig/aux", &k2_preimage);
    let k2_u256 = u256_addmod(u256_from_bytes(&k2_hash), [0u128; 2], order);
    let mut k2_bytes = u256_to_bytes(k2_u256);

    // Ensure k1, k2 are non-zero.
    if k1_u256 == [0u128; 2] || k2_u256 == [0u128; 2] {
        return make_error(env, "zero_nonce");
    }

    // R1 = k1*G, R2 = k2*G
    let k1_sk = match SecretKey::from_slice(&k1_bytes) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_nonce_scalar"),
    };
    let k2_sk = match SecretKey::from_slice(&k2_bytes) {
        Ok(sk) => sk,
        Err(_) => return make_error(env, "invalid_nonce_scalar"),
    };
    let our_r1 = PublicKey::from_secret_key(&secp, &k1_sk);
    let our_r2 = PublicKey::from_secret_key(&secp, &k2_sk);

    // Our pub_nonce = R1 || R2 (66 bytes, two compressed points).
    let our_pub_nonce_bytes = [our_r1.serialize(), our_r2.serialize()].concat();

    // --- Nonce Aggregation ---

    // Parse counterparty nonce.
    let cp_r1 = match PublicKey::from_slice(&counterparty_nonce.as_slice()[0..33]) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_counterparty_nonce_r1"),
    };
    let cp_r2 = match PublicKey::from_slice(&counterparty_nonce.as_slice()[33..66]) {
        Ok(pk) => pk,
        Err(_) => return make_error(env, "invalid_counterparty_nonce_r2"),
    };

    // Aggregate: agg_R1 = our_R1 + cp_R1, agg_R2 = our_R2 + cp_R2.
    let agg_r1 = match PublicKey::combine_keys(&[&our_r1, &cp_r1]) {
        Ok(p) => p,
        Err(_) => return make_error(env, "nonce_agg_r1_failed"),
    };
    let agg_r2 = match PublicKey::combine_keys(&[&our_r2, &cp_r2]) {
        Ok(p) => p,
        Err(_) => return make_error(env, "nonce_agg_r2_failed"),
    };

    // Serialized aggregate nonce for b computation.
    let agg_nonce_bytes = [agg_r1.serialize(), agg_r2.serialize()].concat();

    // b = H("MuSig/noncecoef" || agg_nonce || Q_xonly || m)
    let mut b_preimage = Vec::with_capacity(130);
    b_preimage.extend_from_slice(&agg_nonce_bytes);
    b_preimage.extend_from_slice(q_xonly);
    b_preimage.extend_from_slice(message.as_slice());
    let b_hash = bip327_tagged_hash("MuSig/noncecoef", &b_preimage);
    let b_u256 = u256_addmod(u256_from_bytes(&b_hash), [0u128; 2], order);
    let b_bytes = u256_to_bytes(b_u256);

    // R = agg_R1 + b * agg_R2
    let b_scalar = match secp256k1::Scalar::from_be_bytes(b_bytes) {
        Ok(s) => s,
        Err(_) => return make_error(env, "b_scalar_failed"),
    };
    let b_times_r2 = match agg_r2.mul_tweak(&secp, &b_scalar) {
        Ok(p) => p,
        Err(_) => return make_error(env, "b_mul_r2_failed"),
    };
    let r_point = match agg_r1.combine(&b_times_r2) {
        Ok(p) => p,
        Err(_) => return make_error(env, "r_combine_failed"),
    };

    // R parity: if R has odd y, we negate the nonce scalar.
    let r_serialized = r_point.serialize();
    let r_has_even_y = r_serialized[0] == 0x02;
    let r_xonly = &r_serialized[1..33];

    // --- Effective Nonce Scalar ---

    // k_eff = k1 + b * k2 (mod order)
    let bk2 = u256_mulmod(b_u256, k2_u256, order);
    let mut k_eff = u256_addmod(k1_u256, bk2, order);

    // If R has odd y, negate k_eff.
    if !r_has_even_y {
        k_eff = u256_submod([0u128; 2], k_eff, order);
    }

    // --- BIP-340 Challenge ---

    // e = H("BIP0340/challenge" || R_x || Q_x || m)
    let mut e_preimage = Vec::with_capacity(96);
    e_preimage.extend_from_slice(r_xonly);
    e_preimage.extend_from_slice(q_xonly);
    e_preimage.extend_from_slice(message.as_slice());
    let e_hash = bip327_tagged_hash("BIP0340/challenge", &e_preimage);
    let e_u256 = u256_addmod(u256_from_bytes(&e_hash), [0u128; 2], order);

    // --- Effective Challenge ---

    // c_eff = e * a_ours (mod order)
    let a_u256 = u256_from_bytes(&our_coeff);
    let mut c_eff = u256_mulmod(e_u256, a_u256, order);

    // If Q has odd y, negate c_eff (BIP-327 gacc factor).
    if !q_has_even_y {
        c_eff = u256_submod([0u128; 2], c_eff, order);
    }

    // --- Return (pub_nonce, nonce_scalar, effective_challenge) ---

    let mut k_eff_bytes = u256_to_bytes(k_eff);
    let c_eff_bytes = u256_to_bytes(c_eff);

    // Zeroize nonce scalars. `k_eff_bytes` is copied to the return
    // binary below, then scrubbed from the stack.
    k1_bytes.zeroize();
    k2_bytes.zeroize();

    let mut nonce_bin = NewBinary::new(env, 66);
    nonce_bin
        .as_mut_slice()
        .copy_from_slice(&our_pub_nonce_bytes);

    let mut k_bin = NewBinary::new(env, 32);
    k_bin.as_mut_slice().copy_from_slice(&k_eff_bytes);
    k_eff_bytes.zeroize();

    let mut c_bin = NewBinary::new(env, 32);
    c_bin.as_mut_slice().copy_from_slice(&c_eff_bytes);

    let ok = rustler::types::atom::ok().to_term(env);
    let tuple =
        rustler::types::tuple::make_tuple(env, &[nonce_bin.into(), k_bin.into(), c_bin.into()]);
    rustler::types::tuple::make_tuple(env, &[ok, tuple])
}

// --- NIF Registration ---

rustler::init!("Elixir.Hydra.NIF");

// --- Tests ---

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_u256_from_to_bytes() {
        let bytes = SECP256K1_ORDER;
        let val = u256_from_bytes(&bytes);
        let back = u256_to_bytes(val);
        assert_eq!(bytes, back);
    }

    #[test]
    fn test_u256_addmod_no_overflow() {
        let a = u256_from_u64(100);
        let b = u256_from_u64(200);
        let m = u256_from_u64(1000);
        let result = u256_addmod(a, b, m);
        assert_eq!(u256_to_bytes(result), u256_to_bytes(u256_from_u64(300)));
    }

    #[test]
    fn test_u256_addmod_with_reduction() {
        let a = u256_from_u64(900);
        let b = u256_from_u64(200);
        let m = u256_from_u64(1000);
        let result = u256_addmod(a, b, m);
        assert_eq!(u256_to_bytes(result), u256_to_bytes(u256_from_u64(100)));
    }

    #[test]
    fn test_u256_mulmod() {
        let a = u256_from_u64(7);
        let b = u256_from_u64(13);
        let m = u256_from_u64(10);
        let result = u256_mulmod(a, b, m);
        // 7 * 13 = 91, 91 mod 10 = 1
        assert_eq!(u256_to_bytes(result), u256_to_bytes(u256_from_u64(1)));
    }

    #[test]
    fn test_u256_powmod() {
        // 3^5 mod 7 = 243 mod 7 = 5
        let base = u256_from_u64(3);
        let exp = u256_from_u64(5);
        let m = u256_from_u64(7);
        let result = u256_powmod(base, exp, m);
        assert_eq!(u256_to_bytes(result), u256_to_bytes(u256_from_u64(5)));
    }
}
