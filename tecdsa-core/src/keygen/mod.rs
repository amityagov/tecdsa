//! Distributed key generation (Protocol 2, spec §6.2): four messages, S–C.
//!
//! 1. S → C `KgMsg1`: nonce and commitment `B = RO(ssid, S, X₂)`.
//! 2. C → S `KgMsg2`: `X₁`, ephemeral DF tuple, `ψ_df*`, `ψ_dlog`.
//! 3. S → C `KgMsg3`: `X₂`, `E`, `ψ_dlenc`.
//! 4. C verifies and outputs.
use alloc::vec::Vec;
use crypto_bigint::BoxedUint;
use k256::{ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    arith::monty::Modulus,
    curve::{decode_point, decode_scalar, encode_point, encode_scalar},
    error::{Error, Result},
    params::Params,
    setup::VerifiedSetup,
    ssid::Ssid,
    transcript::{Transcript, uint_from_be, uint_to_be},
    zk::df::DfStatement,
};

pub mod client;
pub mod server;

pub use client::{ClientKeygen0, ClientKeygen1};
pub use server::{ServerKeygen0, ServerKeygen1};

/// The client must finish within this time after sending `KgMsg2` (spec §6.2, step 2).
pub const KEYGEN_TIMEOUT_MS: u64 = 60_000;

/// Monotonic millisecond clock supplied by the application (the core is `no_std`).
pub trait Clock {
    fn now_ms(&self) -> u64;
}

/// Base transcript of one keygen session for `role` (`"S"` or `"C"`).
pub(crate) fn tx_base(params: &Params, ssid: &Ssid, role: &str) -> Transcript {
    let mut t = Transcript::new("keygen");
    t.append("params_id", &[params.id as u8]);
    t.append("ssid", &ssid.encode());
    t.append("role", role.as_bytes());
    t
}

/// `B = RO(ssid, S, X₂)` (domain `ro/kg-commit`, spec §10.3).
pub(crate) fn commitment(params: &Params, ssid: &Ssid, x2_pub: &ProjectivePoint) -> [u8; 32] {
    let mut t = Transcript::new("ro/kg-commit");
    t.append("params_id", &[params.id as u8]);
    t.append("ssid", &ssid.encode());
    t.append("S", ssid.server_id());
    t.append("X2", &encode_point(x2_pub));
    t.challenge("B").seed()
}

/// Fixed-width element `< bound` (canonical) as an integer.
pub(crate) fn canonical_uint(bytes: &[u8], len: usize, bound: &BoxedUint) -> Result<BoxedUint> {
    if bytes.len() != len {
        return Err(Error::InvalidEncoding);
    }
    let x = uint_from_be(bytes, bound.bits_precision())?;
    let b = crate::arith::sbig::resized(bound, x.bits_precision());
    if x.cmp_vartime(&b) != core::cmp::Ordering::Less {
        return Err(Error::OutOfRange);
    }
    Ok(x)
}

/// Decodes the client's ephemeral tuple `(M̂, v, u1, u2)` with strict length and range checks.
pub(crate) fn decode_client_tuple(
    params: &Params,
    m_hat: &[u8],
    v: &[u8],
    u1: &[u8],
    u2: &[u8],
) -> Result<DfStatement> {
    let len = params.n_client as usize / 8;
    if m_hat.len() != len {
        return Err(Error::InvalidEncoding);
    }
    let m = uint_from_be(m_hat, params.n_client)?;
    if m.bits_vartime() != params.n_client {
        return Err(Error::OutOfRange);
    }
    Modulus::new(m.clone())?;
    let vv = canonical_uint(v, len, &m)?;
    let a = canonical_uint(u1, len, &m)?;
    let b = canonical_uint(u2, len, &m)?;
    DfStatement::client(&m, &vv, &a, &b)
}

pub(crate) fn encode_client_tuple(params: &Params, st: &DfStatement) -> Result<[Vec<u8>; 4]> {
    let len = params.n_client as usize / 8;
    let enc = |r: &crate::arith::monty::Residue| uint_to_be(&r.retrieve(), len);
    Ok([
        uint_to_be(st.n_hat.modulus().as_ref(), len)?,
        enc(&st.t)?,
        enc(&st.s1)?,
        enc(&st.s2)?,
    ])
}

fn key_id(x_pub: &ProjectivePoint, e: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(encode_point(x_pub));
    h.update(e);
    h.finalize().into()
}

/// Domain separator of [`chain_code`].
const CHAIN_CODE_DOMAIN: &[u8] = b"tecdsa-1ole/hd-chain-code/v1";

/// Public BIP32 chain code of a key: `SHA-256(domain ‖ X ‖ E)`. Both sides derive the same
/// value from the shared keygen output, so no extra round is needed. It is public, as in
/// BIP32, and does not depend on any secret.
fn chain_code(x_pub: &ProjectivePoint, e: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHAIN_CODE_DOMAIN);
    h.update(encode_point(x_pub));
    h.update(e);
    h.finalize().into()
}

/// Share format without a setup binding (0.2.x and earlier). Still read; never written for a
/// bound share.
const SHARE_VERSION_UNBOUND: u8 = 0x01;
/// Share format that carries the hash of the setup the key was generated under.
const SHARE_VERSION_BOUND: u8 = 0x02;
/// Share format of a moved key (reshare): also carries the chain code of the original key.
const SHARE_VERSION_MOVED: u8 = 0x03;

/// What identifies a key for its addresses: the joint public key and the chain code. Moving the
/// key to a new client (spec §6.4) keeps both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyOrigin {
    pub public_key: ProjectivePoint,
    pub chain_code: [u8; 32],
}

/// `ssid` of a run that produces a key: an ordinary key generation, or a reshare of `origin`.
pub(crate) fn run_ssid(
    sid: [u8; 32],
    server_id: &[u8],
    client_id: &[u8],
    nonce: &[u8; 32],
    origin: Option<&KeyOrigin>,
) -> Result<Ssid> {
    match origin {
        None => Ssid::keygen(sid, server_id, client_id, nonce),
        Some(o) => Ssid::reshare(
            sid,
            server_id,
            client_id,
            nonce,
            &encode_point(&o.public_key),
            &o.chain_code,
        ),
    }
}

/// `E ∈ Z*_{N²}` for the Paillier key of `setup`, with the exact encoded length.
fn check_e_for_setup(e: &[u8], setup: &VerifiedSetup) -> Result<()> {
    let pk = setup.paillier_pk();
    let len = (2 * setup.params().n_rsa as usize).div_ceil(8);
    let e_int = canonical_uint(e, len, pk.mod_n2().modulus().as_ref())?;
    pk.check_ciphertext(&e_int)?;
    Ok(())
}

macro_rules! key_share {
    ($name:ident, $field:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(ZeroizeOnDrop)]
        pub struct $name {
            $field: Scalar,
            #[zeroize(skip)]
            x_pub: ProjectivePoint,
            /// `E` as fixed-width big-endian (`⌈2·n_rsa/8⌉` bytes).
            #[zeroize(skip)]
            e: Vec<u8>,
            /// Hash of the setup this share belongs to; `None` for a share stored before 0.3.0
            /// that has not been bound yet.
            #[zeroize(skip)]
            setup_hash: Option<[u8; 32]>,
            /// Chain code of the original key, for a share made by a reshare; `None` for a share
            /// of an ordinary key generation, whose chain code is the hash of `X` and `E`.
            #[zeroize(skip)]
            moved_chain_code: Option<[u8; 32]>,
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(***)"))
            }
        }

        impl $name {
            pub(crate) fn new(
                $field: Scalar,
                x_pub: ProjectivePoint,
                e: Vec<u8>,
                setup_hash: [u8; 32],
                moved_chain_code: Option<[u8; 32]>,
            ) -> Self {
                Self {
                    $field,
                    x_pub,
                    e,
                    setup_hash: Some(setup_hash),
                    moved_chain_code,
                }
            }
            /// Joint public key `X = X₁·X₂`.
            pub fn public_key(&self) -> &ProjectivePoint {
                &self.x_pub
            }
            /// The Paillier ciphertext `E` (fixed-width bytes).
            pub fn e_bytes(&self) -> &[u8] {
                &self.e
            }
            /// Public chain code for HD derivation, identical on both sides. A reshare keeps it.
            pub fn chain_code(&self) -> [u8; 32] {
                self.moved_chain_code
                    .unwrap_or_else(|| chain_code(&self.x_pub, &self.e))
            }
            /// The public key and the chain code of the key.
            pub fn origin(&self) -> KeyOrigin {
                KeyOrigin {
                    public_key: self.x_pub,
                    chain_code: self.chain_code(),
                }
            }
            /// `SHA-256(X ‖ E)`, the `key_id` of sign sessions.
            pub fn key_id(&self) -> [u8; 32] {
                key_id(&self.x_pub, &self.e)
            }
            /// Hash of the setup the share is bound to, or `None` for a share from before 0.3.0
            /// that still needs [`Self::bind_setup`].
            pub fn setup_hash(&self) -> Option<[u8; 32]> {
                self.setup_hash
            }
            /// Refuses to use the share with any setup but its own. `E` was proven well formed
            /// only for the Paillier key of the setup of its key generation; under another key
            /// the signing masks no longer hide the client's values.
            pub(crate) fn check_setup(&self, setup: &VerifiedSetup) -> Result<()> {
                match self.setup_hash {
                    None => Err(Error::ShareNotBound),
                    Some(h) if h == setup.hash() => Ok(()),
                    Some(_) => Err(Error::SetupMismatch),
                }
            }
            /// One-time migration of a share stored before 0.3.0: binds it to `setup`.
            ///
            /// The share itself cannot tell which setup it came from, so the caller must be sure
            /// that `setup` is the one the key was generated under: on a client, a setup whose
            /// hash the application pinned; on a server, its own setup. Binding to another
            /// party's setup gives that party what the binding is meant to protect.
            ///
            /// Binding again to the same setup is a no-op; a share bound to another setup is
            /// refused with [`Error::SetupMismatch`]. Store the result with `replace`.
            pub fn bind_setup(&mut self, setup: &VerifiedSetup) -> Result<()> {
                match self.setup_hash {
                    Some(h) if h == setup.hash() => Ok(()),
                    Some(_) => Err(Error::SetupMismatch),
                    None => {
                        check_e_for_setup(&self.e, setup)?;
                        self.setup_hash = Some(setup.hash());
                        Ok(())
                    }
                }
            }
            #[allow(dead_code)]
            pub(crate) fn secret(&self) -> &Scalar {
                &self.$field
            }
            /// Explicit export for a `SecretStore`:
            /// `0x02 ‖ share(32) ‖ X(33) ‖ setup hash(32) ‖ E`, or the old
            /// `0x01 ‖ share(32) ‖ X(33) ‖ E` while the share is not bound. A share made by a
            /// reshare is `0x03 ‖ share(32) ‖ X(33) ‖ setup hash(32) ‖ chain code(32) ‖ E`.
            pub fn export_secret(&self) -> Zeroizing<Vec<u8>> {
                let mut out =
                    Zeroizing::new(Vec::with_capacity(1 + 32 + 33 + 32 + 32 + self.e.len()));
                // A moved share is always bound: a reshare makes it under a setup.
                out.push(match (self.setup_hash, self.moved_chain_code) {
                    (Some(_), Some(_)) => SHARE_VERSION_MOVED,
                    (Some(_), None) => SHARE_VERSION_BOUND,
                    (None, _) => SHARE_VERSION_UNBOUND,
                });
                out.extend_from_slice(&encode_scalar(&self.$field));
                out.extend_from_slice(&encode_point(&self.x_pub));
                if let Some(h) = &self.setup_hash {
                    out.extend_from_slice(h);
                    if let Some(c) = &self.moved_chain_code {
                        out.extend_from_slice(c);
                    }
                }
                out.extend_from_slice(&self.e);
                out
            }
            /// Reads all formats. A share in the old format comes back unbound and cannot sign
            /// until [`Self::bind_setup`] is called.
            pub fn import_secret(bytes: &[u8], params: &Params) -> Result<Self> {
                let elen = (2 * params.n_rsa as usize).div_ceil(8);
                let (hlen, clen) = match bytes.first() {
                    Some(&SHARE_VERSION_UNBOUND) => (0, 0),
                    Some(&SHARE_VERSION_BOUND) => (32, 0),
                    Some(&SHARE_VERSION_MOVED) => (32, 32),
                    _ => return Err(Error::InvalidEncoding),
                };
                if bytes.len() != 1 + 32 + 33 + hlen + clen + elen {
                    return Err(Error::InvalidEncoding);
                }
                let setup_hash = match hlen {
                    0 => None,
                    _ => Some(
                        bytes[66..98]
                            .try_into()
                            .map_err(|_| Error::InvalidEncoding)?,
                    ),
                };
                let moved_chain_code = match clen {
                    0 => None,
                    _ => Some(
                        bytes[98..130]
                            .try_into()
                            .map_err(|_| Error::InvalidEncoding)?,
                    ),
                };
                Ok(Self {
                    $field: decode_scalar(&bytes[1..33])?,
                    x_pub: decode_point(&bytes[33..66])?,
                    e: bytes[66 + hlen + clen..].to_vec(),
                    setup_hash,
                    moved_chain_code,
                })
            }
        }
    };
}

key_share!(
    ClientKeyShare,
    x1,
    "Client output of keygen: `x₁`, `X`, `E`."
);
key_share!(
    ServerKeyShare,
    x2,
    "Server output of keygen: `x₂ = x₂′ mod q`, `X`, `E`."
);

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{
        arith::sbig::SBig,
        params::PARAMS_128,
        testutil::{TestClock, fx, params},
    };
    use core::cell::Cell;
    use k256::ProjectivePoint;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;

    fn run(seed: u64) -> (ClientKeyShare, ServerKeyShare) {
        let p = params();
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let clock = TestClock(Cell::new(1_000));
        let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &fx().data, b"client-1").unwrap();
        let (c1, m2) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, b"client-1", &m1).unwrap();
        let (server_share, m3) = s1.on_msg2(&mut rng, &m2).unwrap();
        let client_share = c1.on_msg3(&clock, &m3).unwrap();
        (client_share, server_share)
    }

    #[test]
    fn chain_code_is_shared_and_key_bound() {
        let (c, s) = run(5);
        assert_eq!(c.chain_code(), s.chain_code());
        let (c2, _) = run(6);
        assert_ne!(c.chain_code(), c2.chain_code());
        assert_ne!(c.chain_code(), c.key_id());
    }

    #[test]
    fn honest_keygen() {
        let (c, s) = run(5);
        assert_eq!(c.public_key(), s.public_key());
        assert_eq!(c.e_bytes(), s.e_bytes());
        assert_eq!(c.key_id(), s.key_id());
        let sum = *c.secret() + *s.secret();
        assert_eq!(ProjectivePoint::GENERATOR * sum, *c.public_key());
        // E decrypts to x₂′ (mod N), which reduces to x₂ mod q
        let pk = fx().data.paillier_pk().unwrap();
        let e = pk
            .check_ciphertext(&uint_from_be(s.e_bytes(), 1024).unwrap())
            .unwrap();
        let m = fx().sk.paillier_sk().dec(&e).unwrap();
        // signed interpretation: values above N/2 are negative
        let n = pk.n().clone();
        let half = n.shr_vartime(1).unwrap();
        let signed = if m.cmp_vartime(&half) == core::cmp::Ordering::Greater {
            SBig::from_uint(crate::arith::sbig::resized(&m, n.bits_precision()))
                .sub(&SBig::from_uint(n))
        } else {
            SBig::from_uint(m)
        };
        assert_eq!(crate::curve::sbig_to_scalar(&signed).unwrap(), *s.secret());
        assert_eq!(std::format!("{c:?}"), "ClientKeyShare(***)");
        // export / import
        let back = ServerKeyShare::import_secret(&s.export_secret(), &params()).unwrap();
        assert_eq!(back.key_id(), s.key_id());
        assert_eq!(*back.secret(), *s.secret());
        assert!(ClientKeyShare::import_secret(&c.export_secret()[1..], &params()).is_err());
    }

    #[test]
    fn two_sessions_differ() {
        let (a, _) = run(5);
        let (b, _) = run(6);
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn tampered_messages_are_rejected() {
        let p = params();
        let clock = TestClock(Cell::new(0));
        let mut rng = ChaCha8Rng::seed_from_u64(9);
        let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &fx().data, b"client-1").unwrap();
        let (c1, m2) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, b"client-1", &m1).unwrap();

        // KgMsg2 corruption: server must reject (decode or verification).
        let positions = [
            4,
            20,
            60,
            100,
            200,
            300,
            m2.len() / 2,
            m2.len() - 40,
            m2.len() - 1,
        ];
        for &i in positions.iter().filter(|i| **i < m2.len()) {
            let mut bad = m2.clone();
            bad[i] ^= 0x01;
            let s = clone_server_state(&s1);
            assert!(s.on_msg2(&mut rng, &bad).is_err(), "msg2 flip at {i}");
        }
        // truncated / extended / wrong envelope
        assert!(
            clone_server_state(&s1)
                .on_msg2(&mut rng, &m2[..m2.len() - 1])
                .is_err()
        );
        let mut longer = m2.clone();
        longer.push(0);
        assert!(clone_server_state(&s1).on_msg2(&mut rng, &longer).is_err());
        let mut wrong_type = m2.clone();
        wrong_type[3] = 3;
        assert!(
            clone_server_state(&s1)
                .on_msg2(&mut rng, &wrong_type)
                .is_err()
        );

        let (_, m3) = s1.on_msg2(&mut rng, &m2).unwrap();
        // KgMsg3 corruption: client must reject.
        let positions = [
            4,
            10,
            40,
            100,
            200,
            300,
            m3.len() / 2,
            m3.len() - 100,
            m3.len() - 1,
        ];
        for &i in positions.iter().filter(|i| **i < m3.len()) {
            let mut bad = m3.clone();
            bad[i] ^= 0x01;
            assert!(
                clone_client_state(&c1).on_msg3(&clock, &bad).is_err(),
                "msg3 flip at {i}"
            );
        }
        assert!(c1.on_msg3(&clock, &m3).is_ok());
    }

    #[test]
    fn timer_and_session_binding() {
        let p = params();
        let mut rng = ChaCha8Rng::seed_from_u64(10);
        let clock = TestClock(Cell::new(0));
        let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &fx().data, b"client-1").unwrap();
        let (c1, m2) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, b"client-1", &m1).unwrap();
        let (_, m3) = s1.on_msg2(&mut rng, &m2).unwrap();

        // exactly at the limit passes, one millisecond later fails
        clock.0.set(KEYGEN_TIMEOUT_MS);
        assert!(clone_client_state(&c1).on_msg3(&clock, &m3).is_ok());
        clock.0.set(KEYGEN_TIMEOUT_MS + 1);
        assert_eq!(
            clone_client_state(&c1).on_msg3(&clock, &m3).unwrap_err(),
            Error::Timeout
        );

        // a client with another id cannot use the session's messages (ssid mismatch)
        clock.0.set(0);
        let (s2, m1b) = ServerKeygen0::start(&mut rng, &p, &fx().data, b"client-1").unwrap();
        let (c2, m2b) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, b"client-OTHER", &m1b).unwrap();
        assert!(s2.on_msg2(&mut rng, &m2b).is_err());
        drop(c2);

        // KgMsg3 of another session is rejected by the client
        let (s3, m1c) = ServerKeygen0::start(&mut rng, &p, &fx().data, b"client-1").unwrap();
        let (c3, m2c) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, b"client-1", &m1c).unwrap();
        let (_, m3c) = s3.on_msg2(&mut rng, &m2c).unwrap();
        assert!(c3.on_msg3(&clock, &m3).is_err());
        let _ = m3c;
    }

    // States are consumed by value in the API; tests need copies to try many corruptions.
    fn clone_server_state(s: &ServerKeygen1) -> ServerKeygen1 {
        s.test_clone()
    }
    fn clone_client_state(s: &ClientKeygen1) -> ClientKeygen1 {
        s.test_clone()
    }

    #[test]
    #[ignore = "full-size: run with --release --ignored --nocapture"]
    fn full_size_keygen() {
        use crate::setup::server_setup;
        use std::time::Instant;
        let p = PARAMS_128;
        let mut rng = ChaCha8Rng::seed_from_u64(77);
        let (data, _sk) = server_setup(&mut rng, &p, [1u8; 32], b"server").unwrap();
        let setup = data.verify(&p).unwrap();
        let clock = TestClock(Cell::new(0));
        let t = Instant::now();
        let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &data, b"client").unwrap();
        let t_s1 = t.elapsed();
        let t = Instant::now();
        let (c1, m2) = ClientKeygen0::on_msg1(&mut rng, &clock, &setup, b"client", &m1).unwrap();
        let t_c = t.elapsed();
        let t = Instant::now();
        let (ss, m3) = s1.on_msg2(&mut rng, &m2).unwrap();
        let t_s2 = t.elapsed();
        let t = Instant::now();
        let cs = c1.on_msg3(&clock, &m3).unwrap();
        let t_c2 = t.elapsed();
        assert_eq!(cs.public_key(), ss.public_key());
        std::eprintln!(
            "keygen: S1 {t_s1:?} ({} B) | C step 2 {t_c:?} ({} B) | S step 3 {t_s2:?} ({} B) | C step 4 {t_c2:?}",
            m1.len(),
            m2.len(),
            m3.len()
        );
    }
}
