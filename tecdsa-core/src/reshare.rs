//! Moving a key to a new client: fresh shares of the same secret (spec §6.4).
//!
//! # Not audited
//!
//! **This code has never been audited, by anyone, internally or externally.** It is behind the
//! `dangerous-key-reshare` feature for that reason. It changes how key shares are produced: a
//! mistake here can leak a key or make it unusable. Do not protect real funds with it before an
//! independent review of this module, of the reshare mode of key generation and of `SPEC.md` §6.4.
//! The rest of the crate is not audited either (`docs/AUDIT.md`); this part has had even less
//! scrutiny.
//!
//! The client `C` and the server `S` hold `x = x₁ + x₂ (mod q)`, `X = g^x`. To give the key to a new
//! client `C′` without copying `x₁` (the additive redistribution of the reference implementation):
//!
//! 1. `C` splits its share, `x₁ = a₁ + a₂`, and sends `a₁` to `C′` and `a₂` to `S`
//!    ([`ClientKeyShare::split_for_reshare`]).
//! 2. `S` splits its share, `x₂ = b₁ + b₂`, sends `b₁` to `C′` and keeps `b₂`
//!    ([`ServerKeyShare::split_for_reshare`]).
//! 3. `C′` and `S` run key generation in reshare mode ([`crate::keygen::ClientKeygen0::on_msg1_reshare`],
//!    [`crate::keygen::ServerKeygen0::start_reshare`]) with the targets `x₁′ = a₁ + b₁` and
//!    `x₂″ = a₂ + b₂` ([`ReshareTarget::new`]). The run is the ordinary one with the same proofs; the
//!    shares are the targets instead of fresh samples, and both sides refuse the result unless
//!    `X₁′·X₂″ = X`.
//!
//! `x₁′ + x₂″ = x`, so the key, its addresses and its signatures stay the same. Neither old party
//! learns `x₁′`: `C` never sees `b₁` and `S` never sees `a₁`. A wrong or forged piece only makes the
//! public key check fail; it cannot produce a share of another key.
//!
//! What stays with the application:
//!
//! - **Transport.** A piece is a secret: send it only encrypted to its recipient and authenticated
//!   by its sender. `S` must also check that the request to move the key comes from its owner;
//!   otherwise anyone who can ask moves the key to a device of their choice.
//! - **The old shares.** The new key has its own `E` and `key_id`, and the old pair `(x₁, x₂)` keeps
//!   signing until both old shares are deleted. Keep them only when the old client is meant to keep
//!   the key (a second device next to the first).
//! - **The chain code.** [`ClientKeyShare::chain_code`] hashes `E`, which is new, so it differs from
//!   the chain code of the original key. Derive child keys of a reshared key with the chain code of
//!   the original key, or the addresses change.
use crypto_bigint::{BoxedUint, NonZero};
use k256::{ProjectivePoint, Scalar};
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    arith::sbig::{SBig, resized},
    curve::{decode_scalar, encode_scalar, is_identity, order, random_nonzero_scalar},
    error::{Error, Result},
    keygen::{ClientKeyShare, ServerKeyShare},
    params::Params,
    transcript::uint_from_be,
};

/// One additive piece of a share, sent from an old party to a new one. Secret.
#[derive(ZeroizeOnDrop)]
pub struct ResharePiece(Scalar);

impl core::fmt::Debug for ResharePiece {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResharePiece(***)")
    }
}

impl ResharePiece {
    /// 32-byte big-endian scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(encode_scalar(&self.0))
    }

    /// Reads a canonical scalar (`< q`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(decode_scalar(bytes)?))
    }
}

/// The old client's share split in two: `x₁ = to_new_client + to_server`.
#[derive(Debug)]
pub struct ClientSplit {
    pub to_new_client: ResharePiece,
    pub to_server: ResharePiece,
}

/// The server's share split in two: `x₂ = to_new_client + kept`.
#[derive(Debug)]
pub struct ServerSplit {
    pub to_new_client: ResharePiece,
    pub kept: ResharePiece,
}

/// `share = r + (share − r)` with `r` uniform and non-zero, so each piece alone is uniform.
fn split<R: CryptoRng + ?Sized>(rng: &mut R, share: &Scalar) -> (ResharePiece, ResharePiece) {
    let r = random_nonzero_scalar(rng);
    (ResharePiece(r), ResharePiece(share - &r))
}

impl ClientKeyShare {
    /// Step 1 of a reshare: splits `x₁` for the new client and the server.
    pub fn split_for_reshare<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> ClientSplit {
        let (to_new_client, to_server) = split(rng, self.secret());
        ClientSplit {
            to_new_client,
            to_server,
        }
    }
}

impl ServerKeyShare {
    /// Step 2 of a reshare: splits `x₂` into the piece for the new client and the piece the server
    /// keeps.
    pub fn split_for_reshare<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> ServerSplit {
        let (to_new_client, kept) = split(rng, self.secret());
        ServerSplit {
            to_new_client,
            kept,
        }
    }
}

/// The share one side of a reshare must end up with, and the public key the run must produce.
#[derive(ZeroizeOnDrop)]
pub struct ReshareTarget {
    share: Scalar,
    #[zeroize(skip)]
    x_pub: ProjectivePoint,
}

impl core::fmt::Debug for ReshareTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReshareTarget(***)")
    }
}

impl ReshareTarget {
    /// Sums the two pieces a side received: on the new client the pieces from the old client and
    /// from the server, on the server the piece from the old client and the piece it kept. `x_pub`
    /// is the key being moved: the server takes it from its own share, the new client from a source
    /// it trusts (never from the old client or the pieces).
    pub fn new(
        first: &ResharePiece,
        second: &ResharePiece,
        x_pub: &ProjectivePoint,
    ) -> Result<Self> {
        let share = first.0 + second.0;
        // A zero share has the identity as its public share, which key generation refuses; with
        // honest pieces it happens with probability 1/q.
        if bool::from(k256::elliptic_curve::Field::is_zero(&share)) || is_identity(x_pub) {
            return Err(Error::VerificationFailed);
        }
        Ok(Self {
            share,
            x_pub: *x_pub,
        })
    }

    pub(crate) fn share(&self) -> &Scalar {
        &self.share
    }

    /// The key the run must produce.
    pub fn public_key(&self) -> &ProjectivePoint {
        &self.x_pub
    }
}

/// The server's integer share for a reshare: `x₂′ = x₂″ + q·t` with `t ← {−k+2, …, k−1}`,
/// `k = ⌊2^{n_x−1}/q⌋`.
///
/// Key generation samples `x₂′ ← ±2^{n_x}`; the proofs need `x₂′` in that range, and the slack
/// above `q` (`ν_leak` bits) is what hides `x₂ = x₂′ mod q` when bits of `x₂′` leak. Here
/// `x₂′ mod q` is fixed, and `x₂′` is uniform over its residue class inside `±2^{n_x}` except for
/// at most four values at the ends of the interval: the statistical distance from the distribution
/// of key generation conditioned on the same residue is below `2/(k−1)`, about `2^{−62}` for
/// `n_x = 320`. Every candidate is in range by construction, so nothing is rejected and the time
/// does not depend on the share.
pub(crate) fn lift_server_share<R: CryptoRng + ?Sized>(
    rng: &mut R,
    params: &Params,
    x2: &Scalar,
) -> Result<SBig> {
    let n = params.n_x();
    let prec = n + 64;
    let q = resized(&order(), prec);
    let q_nz = Option::<NonZero<BoxedUint>>::from(q.to_nz()).ok_or(Error::InvalidModulus)?;
    // k = ⌊2^{n−1}/q⌋ is public.
    let half = BoxedUint::one_with_precision(prec).shl(n - 1);
    let k = half.wrapping_div_vartime(&q_nz);
    if k.cmp_vartime(resized(&BoxedUint::from(2u8), prec)) != core::cmp::Ordering::Greater {
        // The range must hold at least one multiple of q on each side.
        return Err(Error::OutOfRange);
    }
    // size = 2k − 2, so random_in_size gives t ∈ {−k+2, …, k−1}.
    let size = k.wrapping_sub(BoxedUint::one_with_precision(prec)).shl(1);
    let t = Zeroizing::new(SBig::random_in_size(rng, &size)?);
    let r = Zeroizing::new(SBig::from_uint(uint_from_be(
        &*Zeroizing::new(encode_scalar(x2)),
        256,
    )?));
    let qt = Zeroizing::new(SBig::from_uint(q).mul(&t));
    // |r + q·t| ≤ q−1 + q·(k−1) < q·k ≤ 2^{n−1}: always in ±2^{n}.
    Ok(r.add(&qt))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{
        arith::sbig::SRange,
        curve::sbig_to_scalar,
        hd::HdPath,
        keygen::{ClientKeygen0, ServerKeygen0},
        params::PARAMS_128,
        sign::{ClientSign, ServerSign0, Signature},
        testutil::{TestClock, fx, keygen, params},
    };
    use core::cell::Cell;
    use k256::ecdsa::{VerifyingKey, signature::hazmat::PrehashVerifier};
    use rand_chacha::ChaCha8Rng;
    use rand_core::{Rng, SeedableRng};

    const NEW_CLIENT: &[u8] = b"client-2";

    /// The whole move: split on both old sides, then key generation of the new client in reshare
    /// mode. Returns the new client's and the server's new shares.
    fn reshare(
        rng: &mut ChaCha8Rng,
        c: &ClientKeyShare,
        s: &ServerKeyShare,
    ) -> Result<(ClientKeyShare, ServerKeyShare)> {
        let cs = c.split_for_reshare(rng);
        let ss = s.split_for_reshare(rng);
        let new_client = ReshareTarget::new(&cs.to_new_client, &ss.to_new_client, c.public_key())?;
        let server = ReshareTarget::new(&cs.to_server, &ss.kept, s.public_key())?;
        run(rng, &new_client, &server)
    }

    fn run(
        rng: &mut ChaCha8Rng,
        new_client: &ReshareTarget,
        server: &ReshareTarget,
    ) -> Result<(ClientKeyShare, ServerKeyShare)> {
        let p = params();
        let clock = TestClock(Cell::new(1_000));
        let (s1, m1) = ServerKeygen0::start_reshare(rng, &p, &fx().data, NEW_CLIENT, server)?;
        let (c1, m2) =
            ClientKeygen0::on_msg1_reshare(rng, &clock, &fx().setup, NEW_CLIENT, &m1, new_client)?;
        let (s_new, m3) = s1.on_msg2(rng, &m2)?;
        let c_new = c1.on_msg3(&clock, &m3)?;
        Ok((c_new, s_new))
    }

    fn sign(
        rng: &mut ChaCha8Rng,
        c: &ClientKeyShare,
        s: &ServerKeyShare,
        client_id: &[u8],
        digest: &[u8; 32],
        hd: Option<&HdPath>,
    ) -> Result<Signature> {
        let (s1, m1) = ServerSign0::start(rng, &fx().server_view, s, client_id, digest, hd)?;
        let m2 = ClientSign::respond(rng, &fx().setup, c, client_id, digest, &m1, hd)?;
        let (sig, _) = s1.finish(&fx().server_view, fx().sk.paillier_sk(), &m2)?;
        Ok(sig)
    }

    fn digest(rng: &mut ChaCha8Rng) -> [u8; 32] {
        let mut d = [0u8; 32];
        rng.fill_bytes(&mut d);
        d
    }

    #[test]
    fn reshared_key_signs_under_the_same_public_key() {
        let (c, s) = keygen(31);
        let mut rng = ChaCha8Rng::seed_from_u64(31);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();

        assert_eq!(c2.public_key(), c.public_key());
        assert_eq!(s2.public_key(), s.public_key());
        // fresh shares of the same secret, under a new E
        assert_ne!(c2.secret(), c.secret());
        assert_ne!(s2.secret(), s.secret());
        assert_eq!(*c2.secret() + *s2.secret(), *c.secret() + *s.secret());
        assert_ne!(c2.e_bytes(), c.e_bytes());
        assert_ne!(c2.key_id(), c.key_id());
        assert_eq!(c2.key_id(), s2.key_id());
        assert_eq!(c2.setup_hash(), Some(fx().setup.hash()));

        let vk = VerifyingKey::from_affine(c.public_key().to_affine()).unwrap();
        for _ in 0..5 {
            let d = digest(&mut rng);
            let sig = sign(&mut rng, &c2, &s2, NEW_CLIENT, &d, None).unwrap();
            vk.verify_prehash(&d, &sig.to_ecdsa().unwrap()).unwrap();
        }
        // the old pair is untouched and still signs until the application deletes it
        let d = digest(&mut rng);
        let sig = sign(&mut rng, &c, &s, b"client-1", &d, None).unwrap();
        vk.verify_prehash(&d, &sig.to_ecdsa().unwrap()).unwrap();
    }

    #[test]
    fn old_and_new_shares_do_not_mix() {
        let (c, s) = keygen(32);
        let mut rng = ChaCha8Rng::seed_from_u64(32);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();
        let d = digest(&mut rng);
        // an old share with a new one: different E, so the signature cannot be completed
        assert!(sign(&mut rng, &c, &s2, b"client-1", &d, None).is_err());
        assert!(sign(&mut rng, &c2, &s, NEW_CLIENT, &d, None).is_err());
    }

    #[test]
    fn derived_keys_need_the_original_chain_code() {
        let (c, s) = keygen(33);
        let mut rng = ChaCha8Rng::seed_from_u64(33);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();
        let path = [44, 60, 0, 0, 7];
        assert_ne!(c2.chain_code(), c.chain_code());

        let hd = HdPath::new(c.chain_code(), path.to_vec()).unwrap();
        let child = crate::hd::derive_child_public_key(
            &crate::curve::encode_point(c.public_key()),
            c.chain_code(),
            path.to_vec(),
        )
        .unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&child).unwrap();
        let d = digest(&mut rng);
        let sig = sign(&mut rng, &c2, &s2, NEW_CLIENT, &d, Some(&hd)).unwrap();
        vk.verify_prehash(&d, &sig.to_ecdsa().unwrap()).unwrap();

        // the new key's own chain code gives other addresses
        let other = crate::hd::derive_child_public_key(
            &crate::curve::encode_point(c2.public_key()),
            c2.chain_code(),
            path.to_vec(),
        )
        .unwrap();
        assert_ne!(other, child);
    }

    #[test]
    fn a_wrong_piece_fails_the_public_key_check() {
        let (c, s) = keygen(34);
        let mut rng = ChaCha8Rng::seed_from_u64(34);
        let cs = c.split_for_reshare(&mut rng);
        let ss = s.split_for_reshare(&mut rng);
        let forged = ResharePiece(random_nonzero_scalar(&mut rng));

        // the new client gets a forged piece instead of the server's
        let new_client = ReshareTarget::new(&cs.to_new_client, &forged, c.public_key()).unwrap();
        let server = ReshareTarget::new(&cs.to_server, &ss.kept, s.public_key()).unwrap();
        assert_eq!(
            run(&mut rng, &new_client, &server).err(),
            Some(Error::VerificationFailed)
        );

        // the server gets a forged piece instead of the old client's
        let new_client =
            ReshareTarget::new(&cs.to_new_client, &ss.to_new_client, c.public_key()).unwrap();
        let server = ReshareTarget::new(&forged, &ss.kept, s.public_key()).unwrap();
        assert_eq!(
            run(&mut rng, &new_client, &server).err(),
            Some(Error::VerificationFailed)
        );
    }

    #[test]
    fn both_sides_check_the_public_key() {
        let (c, s) = keygen(35);
        let (other, _) = keygen(36);
        let mut rng = ChaCha8Rng::seed_from_u64(35);
        let p = params();
        let clock = TestClock(Cell::new(1_000));
        let cs = c.split_for_reshare(&mut rng);
        let ss = s.split_for_reshare(&mut rng);
        let honest_client =
            ReshareTarget::new(&cs.to_new_client, &ss.to_new_client, c.public_key()).unwrap();
        let honest_server = ReshareTarget::new(&cs.to_server, &ss.kept, s.public_key()).unwrap();
        // right shares, wrong expected key on one side only
        let lying_client =
            ReshareTarget::new(&cs.to_new_client, &ss.to_new_client, other.public_key()).unwrap();
        let lying_server = ReshareTarget::new(&cs.to_server, &ss.kept, other.public_key()).unwrap();

        // the server expects another key: it refuses KgMsg2
        let (s1, m1) =
            ServerKeygen0::start_reshare(&mut rng, &p, &fx().data, NEW_CLIENT, &lying_server)
                .unwrap();
        let (_, m2) = ClientKeygen0::on_msg1_reshare(
            &mut rng,
            &clock,
            &fx().setup,
            NEW_CLIENT,
            &m1,
            &honest_client,
        )
        .unwrap();
        assert_eq!(
            s1.on_msg2(&mut rng, &m2).err(),
            Some(Error::VerificationFailed)
        );

        // the client expects another key: it refuses KgMsg3
        let (s1, m1) =
            ServerKeygen0::start_reshare(&mut rng, &p, &fx().data, NEW_CLIENT, &honest_server)
                .unwrap();
        let (c1, m2) = ClientKeygen0::on_msg1_reshare(
            &mut rng,
            &clock,
            &fx().setup,
            NEW_CLIENT,
            &m1,
            &lying_client,
        )
        .unwrap();
        // the client's X₁′ is right, so the server accepts; only the client refuses
        let (_, m3) = s1.on_msg2(&mut rng, &m2).unwrap();
        assert_eq!(
            c1.on_msg3(&clock, &m3).err(),
            Some(Error::VerificationFailed)
        );
    }

    #[test]
    fn a_reshare_can_be_repeated() {
        let (c, s) = keygen(37);
        let mut rng = ChaCha8Rng::seed_from_u64(37);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();
        let (c3, s3) = reshare(&mut rng, &c2, &s2).unwrap();
        assert_eq!(c3.public_key(), c.public_key());
        let vk = VerifyingKey::from_affine(c.public_key().to_affine()).unwrap();
        let d = digest(&mut rng);
        let sig = sign(&mut rng, &c3, &s3, NEW_CLIENT, &d, None).unwrap();
        vk.verify_prehash(&d, &sig.to_ecdsa().unwrap()).unwrap();
    }

    #[test]
    fn pieces_round_trip_and_hide_the_share() {
        let (c, _) = keygen(38);
        let mut rng = ChaCha8Rng::seed_from_u64(38);
        let a = c.split_for_reshare(&mut rng);
        let b = c.split_for_reshare(&mut rng);
        assert_eq!(a.to_new_client.0 + a.to_server.0, *c.secret());
        // two splits of one share are independent
        assert_ne!(a.to_new_client.0, b.to_new_client.0);
        assert_ne!(a.to_new_client.0, *c.secret());
        let back = ResharePiece::from_bytes(&*a.to_server.to_bytes()).unwrap();
        assert_eq!(back.0, a.to_server.0);
        assert!(ResharePiece::from_bytes(&[0xff; 32]).is_err());
        assert!(ResharePiece::from_bytes(&[1; 31]).is_err());
        assert_eq!(std::format!("{:?}", a.to_server), "ResharePiece(***)");
    }

    #[test]
    fn a_zero_target_is_refused() {
        let (c, _) = keygen(39);
        let mut rng = ChaCha8Rng::seed_from_u64(39);
        let a = ResharePiece(random_nonzero_scalar(&mut rng));
        let minus_a = ResharePiece(-a.0);
        assert!(ReshareTarget::new(&a, &minus_a, c.public_key()).is_err());
        let b = ResharePiece(random_nonzero_scalar(&mut rng));
        assert!(ReshareTarget::new(&a, &b, &ProjectivePoint::IDENTITY).is_err());
    }

    #[test]
    fn lifted_share_keeps_the_residue_and_the_range() {
        let mut rng = ChaCha8Rng::seed_from_u64(40);
        for p in [params(), PARAMS_128] {
            let range = SRange::pm_pow2(p.n_x());
            let mut negative = 0;
            for _ in 0..200 {
                let x2 = random_nonzero_scalar(&mut rng);
                let lifted = lift_server_share(&mut rng, &p, &x2).unwrap();
                assert!(lifted.in_range(range));
                assert_eq!(sbig_to_scalar(&lifted).unwrap(), x2);
                negative += usize::from(bool::from(lifted.is_neg()));
            }
            // both signs occur, as for x₂′ of key generation
            assert!((60..140).contains(&negative), "{negative} negative of 200");
        }
        // the ends of the interval: the largest residue and zero
        let p = params();
        for x2 in [-Scalar::ONE, Scalar::ZERO, Scalar::ONE] {
            for _ in 0..50 {
                let lifted = lift_server_share(&mut rng, &p, &x2).unwrap();
                assert!(lifted.in_range(SRange::pm_pow2(p.n_x())));
                assert_eq!(sbig_to_scalar(&lifted).unwrap(), x2);
            }
        }
    }

    #[test]
    fn e_of_the_new_key_decrypts_to_the_lifted_share() {
        let (c, s) = keygen(41);
        let mut rng = ChaCha8Rng::seed_from_u64(41);
        let (_, s2) = reshare(&mut rng, &c, &s).unwrap();
        let pk = fx().data.paillier_pk().unwrap();
        let e = pk
            .check_ciphertext(&uint_from_be(s2.e_bytes(), 2 * params().n_rsa).unwrap())
            .unwrap();
        let m = fx().sk.paillier_sk().dec(&e).unwrap();
        let n = pk.n().clone();
        let half = n.shr_vartime(1).unwrap();
        let signed = if m.cmp_vartime(&half) == core::cmp::Ordering::Greater {
            SBig::from_uint(crate::arith::sbig::resized(&m, n.bits_precision()))
                .sub(&SBig::from_uint(n))
        } else {
            SBig::from_uint(m)
        };
        assert!(signed.in_range(SRange::pm_pow2(params().n_x())));
        assert_eq!(sbig_to_scalar(&signed).unwrap(), *s2.secret());
    }
}
