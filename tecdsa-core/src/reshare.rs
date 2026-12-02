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
//! 1. `C` splits its share, `x₁ = a₁ + a₂`: `a₁` goes to `C′`, `a₂` to `S`
//!    ([`ClientKeyShare::split_for_reshare`]).
//! 2. `S` splits its share, `x₂ = b₁ + b₂`, keeps `b₂`, starts key generation in reshare mode with
//!    `x₂″ = a₂ + b₂` and sends `b₁` and `KgMsg1` to `C′` ([`ServerKeyShare::start_reshare`]).
//! 3. `C′` answers with `x₁′ = a₁ + b₁` ([`crate::keygen::ClientKeygen0::on_msg1_reshare`]). The run
//!    is the ordinary one with the same proofs; the shares are these sums instead of fresh samples,
//!    and both sides refuse the result unless `X₁′·X₂″ = X`.
//!
//! `x₁′ + x₂″ = x`, so the key and its signatures stay the same. Neither old party learns `x₁′`:
//! `C` never sees `b₁` and `S` never sees `a₁`. A wrong or forged piece only makes the public key
//! check fail; it cannot produce a share of another key.
//!
//! **The chain code** is not a parameter. A share knows the chain code of its key, the pieces carry
//! it, the new shares keep it. The new client requires both pieces and the key it was told to expect
//! to agree, and the `ssid` of the run binds the mode, `X` and the chain code, so a server with
//! another one fails the proofs.
//!
//! What stays with the application:
//!
//! - **Transport.** A piece is a secret: send it only encrypted to its recipient and authenticated
//!   by its sender, and name the session and the recipient in the envelope (a piece itself names only
//!   its key and its role). A server that could replace the piece of `C` for `C′` would choose `x₁′`.
//! - **Authorisation.** `S` must check that the owner of the key asked for the move; otherwise
//!   anyone who can ask moves the key to a device of their choice.
//! - **The old pair** `(x₁, x₂)` keeps signing until `S` erases `x₂`. Keep it when the old client is
//!   meant to keep the key (a new user next to the first). Erase it, in backups too, when the shares
//!   are regenerated, but only after the new pair has made a signature: `S` has its new share before
//!   `C′` has stored its own.
use crypto_bigint::{BoxedUint, NonZero};
use k256::Scalar;
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    arith::sbig::{SBig, resized},
    curve::{
        decode_point, decode_scalar, encode_point, encode_scalar, order, random_nonzero_scalar,
    },
    error::{Error, Result},
    keygen::{ClientKeyShare, KeyOrigin, ServerKeyShare, ServerKeygen0, ServerKeygen1},
    params::Params,
    setup::SetupData,
    transcript::uint_from_be,
};

const PIECE_VERSION: u8 = 0x01;
/// Length of an encoded piece: `version ‖ role ‖ X(33) ‖ chain code(32) ‖ scalar(32)`.
pub const PIECE_LEN: usize = 1 + 1 + 33 + 32 + 32;

/// One additive piece of a share, with the key it belongs to. Secret. `ROLE` says who sends it to
/// whom, so one piece cannot be taken for another.
#[derive(ZeroizeOnDrop)]
pub struct ResharePiece<const ROLE: u8> {
    scalar: Scalar,
    #[zeroize(skip)]
    origin: KeyOrigin,
}

/// `a₁`: from the old client to the new one.
pub type OldClientPiece = ResharePiece<1>;
/// `a₂`: from the old client to the server.
pub type ServerBoundPiece = ResharePiece<2>;
/// `b₁`: from the server to the new client.
pub type ServerPiece = ResharePiece<3>;

impl<const ROLE: u8> core::fmt::Debug for ResharePiece<ROLE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResharePiece(***)")
    }
}

impl<const ROLE: u8> ResharePiece<ROLE> {
    /// The key the piece belongs to, as its sender knows it.
    pub fn origin(&self) -> &KeyOrigin {
        &self.origin
    }

    /// `version ‖ role ‖ X ‖ chain code ‖ scalar`.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PIECE_LEN]> {
        let mut out = Zeroizing::new([0u8; PIECE_LEN]);
        out[0] = PIECE_VERSION;
        out[1] = ROLE;
        out[2..35].copy_from_slice(&encode_point(&self.origin.public_key));
        out[35..67].copy_from_slice(&self.origin.chain_code);
        out[67..].copy_from_slice(&*Zeroizing::new(encode_scalar(&self.scalar)));
        out
    }

    /// Strict: another length, version or role, a point off the curve or a scalar `≥ q` is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PIECE_LEN || bytes[0] != PIECE_VERSION || bytes[1] != ROLE {
            return Err(Error::InvalidEncoding);
        }
        let origin = KeyOrigin {
            public_key: decode_point(&bytes[2..35])?,
            chain_code: bytes[35..67]
                .try_into()
                .map_err(|_| Error::InvalidEncoding)?,
        };
        Ok(Self {
            scalar: decode_scalar(&bytes[67..])?,
            origin,
        })
    }
}

/// The old client's share split in two: `x₁ = to_new_client + to_server`. Together they are the
/// share.
#[derive(Debug)]
pub struct ClientSplit {
    pub to_new_client: OldClientPiece,
    pub to_server: ServerBoundPiece,
}

/// `share = r + (share − r)` with `r` uniform and non-zero, so each piece alone hides the share.
fn split<R: CryptoRng + ?Sized, const A: u8, const B: u8>(
    rng: &mut R,
    share: &Scalar,
    origin: KeyOrigin,
) -> (ResharePiece<A>, ResharePiece<B>) {
    let first = ResharePiece {
        scalar: random_nonzero_scalar(rng),
        origin,
    };
    let second = ResharePiece {
        scalar: share - &first.scalar,
        origin,
    };
    (first, second)
}

/// The sum of two pieces of one key. Zero has the identity as its public share, which key
/// generation refuses; with honest pieces it happens with probability `1/q`.
pub(crate) fn combine<const A: u8, const B: u8>(
    first: &ResharePiece<A>,
    second: &ResharePiece<B>,
) -> Result<Zeroizing<Scalar>> {
    let sum = Zeroizing::new(first.scalar + second.scalar);
    if first.origin != second.origin || bool::from(sum.is_zero()) {
        return Err(Error::VerificationFailed);
    }
    Ok(sum)
}

impl ClientKeyShare {
    /// Step 1 of a reshare: splits `x₁` for the new client and the server.
    pub fn split_for_reshare<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> ClientSplit {
        let (to_new_client, to_server) = split(rng, self.secret(), self.origin());
        ClientSplit {
            to_new_client,
            to_server,
        }
    }
}

impl ServerKeyShare {
    /// Step 2 of a reshare: splits `x₂`, sums the kept half with the old client's piece and starts
    /// the run. Returns the state for [`ServerKeygen1::on_msg2`], `KgMsg1` and the piece for the new
    /// client. `b₂` never leaves this call, and every call splits afresh.
    ///
    /// The key and its chain code are those of this share; a piece of another key is refused.
    /// `setup` may differ from the setup of this share.
    pub fn start_reshare<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        params: &Params,
        setup: &SetupData,
        client_id: &[u8],
        from_old_client: &ServerBoundPiece,
    ) -> Result<(ServerKeygen1, alloc::vec::Vec<u8>, ServerPiece)> {
        let (to_new_client, kept): (ServerPiece, ResharePiece<0>) =
            split(rng, self.secret(), self.origin());
        let x2 = combine(from_old_client, &kept)?;
        let x2p = lift_server_share(rng, params, &x2)?;
        let (state, msg1) =
            ServerKeygen0::start_with(rng, params, setup, client_id, Some((x2p, self.origin())))?;
        Ok((state, msg1, to_new_client))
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

    /// The whole move. Returns the new client's and the server's new shares.
    fn reshare(
        rng: &mut ChaCha8Rng,
        c: &ClientKeyShare,
        s: &ServerKeyShare,
    ) -> Result<(ClientKeyShare, ServerKeyShare)> {
        let cs = c.split_for_reshare(rng);
        let (s1, m1, from_server) =
            s.start_reshare(rng, &params(), &fx().data, NEW_CLIENT, &cs.to_server)?;
        finish(rng, s1, &m1, &cs.to_new_client, &from_server, &c.origin())
    }

    fn finish(
        rng: &mut ChaCha8Rng,
        s1: ServerKeygen1,
        m1: &[u8],
        from_old: &OldClientPiece,
        from_server: &ServerPiece,
        expected: &KeyOrigin,
    ) -> Result<(ClientKeyShare, ServerKeyShare)> {
        let clock = TestClock(Cell::new(1_000));
        let (c1, m2) = ClientKeygen0::on_msg1_reshare(
            rng,
            &clock,
            &fx().setup,
            NEW_CLIENT,
            m1,
            from_old,
            from_server,
            expected,
        )?;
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
    fn the_chain_code_and_derived_keys_stay() {
        let (c, s) = keygen(33);
        let mut rng = ChaCha8Rng::seed_from_u64(33);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();
        // a second move keeps the chain code of the first key, not of the second
        let (c3, s3) = reshare(&mut rng, &c2, &s2).unwrap();
        for o in [c2.origin(), s2.origin(), c3.origin(), s3.origin()] {
            assert_eq!(o, c.origin());
        }
        let path = [44, 60, 0, 0, 7];
        let child = crate::hd::derive_child_public_key(
            &encode_point(c.public_key()),
            c.chain_code(),
            path.to_vec(),
        )
        .unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&child).unwrap();
        let hd = HdPath::new(c3.chain_code(), path.to_vec()).unwrap();
        let d = digest(&mut rng);
        let sig = sign(&mut rng, &c3, &s3, NEW_CLIENT, &d, Some(&hd)).unwrap();
        vk.verify_prehash(&d, &sig.to_ecdsa().unwrap()).unwrap();
    }

    #[test]
    fn a_moved_share_round_trips_in_format_3_and_an_ordinary_one_stays_in_format_2() {
        let (c, s) = keygen(42);
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let p = params();
        assert_eq!(c.export_secret()[0], 2);
        let (c2, s2) = reshare(&mut rng, &c, &s).unwrap();
        let bytes = c2.export_secret();
        assert_eq!(bytes[0], 3);
        let c2 = ClientKeyShare::import_secret(&bytes, &p).unwrap();
        let s2 = ServerKeyShare::import_secret(&s2.export_secret(), &p).unwrap();
        assert_eq!(c2.origin(), c.origin());
        assert_eq!(c2.setup_hash(), Some(fx().setup.hash()));
        let d = digest(&mut rng);
        sign(&mut rng, &c2, &s2, NEW_CLIENT, &d, None).unwrap();
        // neither format is read as the other
        for v in [1, 2] {
            let mut bad = bytes.to_vec();
            bad[0] = v;
            assert!(ClientKeyShare::import_secret(&bad, &p).is_err());
        }
        assert!(ClientKeyShare::import_secret(&bytes[..bytes.len() - 1], &p).is_err());
        let mut short = c.export_secret().to_vec();
        short[0] = 3;
        assert!(ClientKeyShare::import_secret(&short, &p).is_err());
    }

    /// The same piece with a changed scalar or origin.
    fn forged<const R: u8>(
        p: &ResharePiece<R>,
        f: impl Fn(&mut [u8; PIECE_LEN]),
    ) -> ResharePiece<R> {
        let mut b = p.to_bytes();
        f(&mut b);
        ResharePiece::from_bytes(&b[..]).unwrap()
    }

    #[test]
    fn a_wrong_scalar_fails_the_public_key_check() {
        let (c, s) = keygen(34);
        let mut rng = ChaCha8Rng::seed_from_u64(34);
        let p = params();
        let cs = c.split_for_reshare(&mut rng);
        let flip = |b: &mut [u8; PIECE_LEN]| b[PIECE_LEN - 1] ^= 1;

        for who in 0..3 {
            let a2 = match who {
                0 => forged(&cs.to_server, flip),
                _ => forged(&cs.to_server, |_| ()),
            };
            let (s1, m1, b1) = s
                .start_reshare(&mut rng, &p, &fx().data, NEW_CLIENT, &a2)
                .unwrap();
            let b1 = if who == 1 { forged(&b1, flip) } else { b1 };
            let a1 = match who {
                2 => forged(&cs.to_new_client, flip),
                _ => forged(&cs.to_new_client, |_| ()),
            };
            assert_eq!(
                finish(&mut rng, s1, &m1, &a1, &b1, &c.origin()).err(),
                Some(Error::VerificationFailed),
                "piece {who}"
            );
        }
    }

    #[test]
    fn another_key_or_chain_code_is_refused() {
        let (c, s) = keygen(35);
        let (other, other_s) = keygen(36);
        let mut rng = ChaCha8Rng::seed_from_u64(35);
        let p = params();
        let cs = c.split_for_reshare(&mut rng);
        let cc = |b: &mut [u8; PIECE_LEN]| b[40] ^= 1;

        // the server refuses a piece with another chain code or of another key
        for (server, piece) in [
            (&s, forged(&cs.to_server, cc)),
            (&other_s, forged(&cs.to_server, |_| ())),
        ] {
            assert_eq!(
                server
                    .start_reshare(&mut rng, &p, &fx().data, NEW_CLIENT, &piece)
                    .err(),
                Some(Error::VerificationFailed)
            );
        }

        let mut wrong = c.origin();
        wrong.chain_code[0] ^= 1;
        let good = |x: &OldClientPiece| forged(x, |_| ());
        let start = |rng: &mut ChaCha8Rng| {
            s.start_reshare(rng, &p, &fx().data, NEW_CLIENT, &cs.to_server)
                .unwrap()
        };
        // the new client refuses pieces that differ from what it expects, or from each other
        for expected in [wrong, other.origin()] {
            let (s1, m1, b1) = start(&mut rng);
            let a1 = good(&cs.to_new_client);
            assert!(finish(&mut rng, s1, &m1, &a1, &b1, &expected).is_err());
        }
        let (s1, m1, b1) = start(&mut rng);
        let a1 = forged(&cs.to_new_client, cc);
        assert!(finish(&mut rng, s1, &m1, &a1, &b1, &c.origin()).is_err());
        let (s1, m1, b1) = start(&mut rng);
        let a1 = good(&cs.to_new_client);
        let b1 = forged(&b1, cc);
        assert!(finish(&mut rng, s1, &m1, &a1, &b1, &c.origin()).is_err());
    }

    #[test]
    fn the_session_binds_the_chain_code_and_the_mode() {
        let (c, s) = keygen(43);
        let mut rng = ChaCha8Rng::seed_from_u64(43);
        let p = params();
        let clock = TestClock(Cell::new(1_000));
        let cs = c.split_for_reshare(&mut rng);
        // Everything the client holds says another chain code, consistently: only the ssid of the
        // server tells. The shares and X are right.
        let change = |b: &mut [u8; PIECE_LEN]| b[35] ^= 1;
        let mut lie = c.origin();
        lie.chain_code[0] ^= 1;
        let (s1, m1, b1) = s
            .start_reshare(&mut rng, &p, &fx().data, NEW_CLIENT, &cs.to_server)
            .unwrap();
        let a1 = forged(&cs.to_new_client, change);
        let b1_lie = forged(&b1, change);
        let (_, m2) = ClientKeygen0::on_msg1_reshare(
            &mut rng,
            &clock,
            &fx().setup,
            NEW_CLIENT,
            &m1,
            &a1,
            &b1_lie,
            &lie,
        )
        .unwrap();
        assert!(s1.test_clone().on_msg2(&mut rng, &m2).is_err());
        // an ordinary client in a reshare session
        let (_, m2) =
            ClientKeygen0::on_msg1(&mut rng, &clock, &fx().setup, NEW_CLIENT, &m1).unwrap();
        assert!(s1.on_msg2(&mut rng, &m2).is_err());
        // a reshare client in an ordinary session
        let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &fx().data, NEW_CLIENT).unwrap();
        let (_, m2) = ClientKeygen0::on_msg1_reshare(
            &mut rng,
            &clock,
            &fx().setup,
            NEW_CLIENT,
            &m1,
            &cs.to_new_client,
            &b1,
            &c.origin(),
        )
        .unwrap();
        assert!(s1.on_msg2(&mut rng, &m2).is_err());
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
        assert_eq!(a.to_new_client.scalar + a.to_server.scalar, *c.secret());
        // two splits of one share are independent
        assert_ne!(a.to_new_client.scalar, b.to_new_client.scalar);
        assert_ne!(a.to_new_client.scalar, *c.secret());
        let bytes = a.to_server.to_bytes();
        let back = ServerBoundPiece::from_bytes(&bytes[..]).unwrap();
        assert_eq!(back.scalar, a.to_server.scalar);
        assert_eq!(*back.origin(), c.origin());
        // another role, version, length, point or scalar is refused
        assert!(OldClientPiece::from_bytes(&bytes[..]).is_err());
        assert!(ServerPiece::from_bytes(&bytes[..]).is_err());
        assert!(ServerBoundPiece::from_bytes(&bytes[1..]).is_err());
        for (range, value) in [(0..1, 9u8), (2..35, 0xff), (67..PIECE_LEN, 0xff)] {
            let mut bad = bytes.to_vec();
            bad[range].fill(value);
            assert!(ServerBoundPiece::from_bytes(&bad).is_err());
        }
        assert_eq!(std::format!("{:?}", a.to_server), "ResharePiece(***)");
    }

    #[test]
    fn a_zero_sum_is_refused() {
        let (c, _) = keygen(39);
        let mut rng = ChaCha8Rng::seed_from_u64(39);
        let a = c.split_for_reshare(&mut rng).to_new_client;
        let minus = ServerPiece {
            scalar: -a.scalar,
            origin: c.origin(),
        };
        assert!(combine(&a, &minus).is_err());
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
