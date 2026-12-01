//! Server side of Protocol 2.
use alloc::vec::Vec;
use k256::ProjectivePoint;
use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;

use super::{ServerKeyShare, commitment, decode_client_tuple, tx_base};
#[cfg(feature = "dangerous-key-reshare")]
use crate::reshare::{ReshareTarget, lift_server_share};
use crate::{
    arith::sbig::{SBig, SRange},
    curve::{decode_point, encode_point, is_identity, sbig_to_scalar},
    error::{Error, Result},
    messages::{KgMsg1, KgMsg2, KgMsg3},
    paillier::PaillierPk,
    params::Params,
    setup::SetupData,
    ssid::Ssid,
    transcript::uint_to_be,
    zk::{
        df_star::DfStarProof,
        dlenc::{DlencProof, DlencStatement, DlencWitness},
        dlog::DlogProof,
    },
};

/// Entry point: step 1 of the server.
pub struct ServerKeygen0;

impl ServerKeygen0 {
    /// Samples `x₂′ ← ±2^{n_x}`, returns the state and `KgMsg1` (envelope bytes).
    pub fn start<R: CryptoRng + ?Sized>(
        rng: &mut R,
        params: &Params,
        setup: &SetupData,
        client_id: &[u8],
    ) -> Result<(ServerKeygen1, Vec<u8>)> {
        Self::start_with(rng, params, setup, client_id, None)
    }

    /// Reshare mode (spec §6.4), **not audited**: the server's share is `target` instead of a
    /// fresh sample (`x₂′ ≡ x₂″ mod q`, still in `±2^{n_x}`), and [`ServerKeygen1::on_msg2`]
    /// refuses a client whose `X₁′` does not complete `target`'s public key.
    #[cfg(feature = "dangerous-key-reshare")]
    pub fn start_reshare<R: CryptoRng + ?Sized>(
        rng: &mut R,
        params: &Params,
        setup: &SetupData,
        client_id: &[u8],
        target: &ReshareTarget,
    ) -> Result<(ServerKeygen1, Vec<u8>)> {
        let x2p = lift_server_share(rng, params, target.share())?;
        Self::start_with(
            rng,
            params,
            setup,
            client_id,
            Some((x2p, *target.public_key())),
        )
    }

    /// `fixed`: the share `x₂′` and the key the run must produce, for a reshare; `None` samples
    /// `x₂′` as key generation does.
    fn start_with<R: CryptoRng + ?Sized>(
        rng: &mut R,
        params: &Params,
        setup: &SetupData,
        client_id: &[u8],
        fixed: Option<(SBig, ProjectivePoint)>,
    ) -> Result<(ServerKeygen1, Vec<u8>)> {
        let pk = setup.paillier_pk()?;
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);
        let ssid = Ssid::keygen(setup.hash()?, &setup.server_id, client_id, &nonce)?;
        let (x2p, expected_x) = match fixed {
            None => (SBig::random_in(rng, SRange::pm_pow2(params.n_x())), None),
            Some((x2p, x_pub)) => (x2p, Some(x_pub)),
        };
        let x2_pub = ProjectivePoint::GENERATOR * sbig_to_scalar(&x2p)?;
        let b = commitment(params, &ssid, &x2_pub);
        let msg = KgMsg1 {
            kg_nonce: nonce.to_vec(),
            b: b.to_vec(),
        }
        .encode(params)?;
        Ok((
            ServerKeygen1 {
                params: *params,
                ssid,
                pk,
                x2p,
                x2_pub,
                expected_x,
            },
            msg,
        ))
    }
}

/// State after `KgMsg1` was sent; consumed by [`ServerKeygen1::on_msg2`].
#[derive(ZeroizeOnDrop)]
pub struct ServerKeygen1 {
    #[zeroize(skip)]
    params: Params,
    #[zeroize(skip)]
    ssid: Ssid,
    #[zeroize(skip)]
    pk: PaillierPk,
    x2p: SBig,
    #[zeroize(skip)]
    x2_pub: ProjectivePoint,
    /// The key a reshare must produce; `None` for an ordinary key generation.
    #[zeroize(skip)]
    expected_x: Option<ProjectivePoint>,
}

impl ServerKeygen1 {
    /// Steps 2–3: verifies `ψ_df*` and `ψ_dlog`, produces `KgMsg3` and the server's key share.
    /// In reshare mode it also checks that `X₁′·X₂″` is the key being moved.
    pub fn on_msg2<R: CryptoRng + ?Sized>(
        self,
        rng: &mut R,
        msg2: &[u8],
    ) -> Result<(ServerKeyShare, Vec<u8>)> {
        let params = &self.params;
        let m = KgMsg2::decode(msg2, params)?;
        let x1_pub = decode_point(&m.x1)?;
        let client = decode_client_tuple(params, &m.m_hat, &m.v, &m.u1, &m.u2)?;
        let psi_df = DfStarProof::decode(&m.psi_df_star, params)?;
        let psi_dlog = DlogProof::decode(&m.psi_dlog, params)?;

        let tx_c = tx_base(params, &self.ssid, "C");
        psi_df.verify(&tx_c, params, &client)?;
        psi_dlog.verify(&tx_c, params, &x1_pub)?;
        let x_pub = x1_pub + self.x2_pub;
        if is_identity(&x_pub) || self.expected_x.is_some_and(|x| x != x_pub) {
            return Err(Error::VerificationFailed);
        }

        let beta = SBig::random_in(rng, SRange::pm_pow2(params.n_lambda()));
        let e_ct = self.pk.enc(&self.x2p, &beta, params.n_lambda())?;
        let tx_s = tx_base(params, &self.ssid, "S");
        let stmt = DlencStatement {
            x_pub: &self.x2_pub,
            e_ct: &e_ct,
            pk: &self.pk,
            client: &client,
        };
        let psi = DlencProof::prove(
            rng,
            &tx_s,
            params,
            &stmt,
            &DlencWitness::new(self.x2p.clone(), beta),
        )?;

        let e_len = (2 * params.n_rsa as usize).div_ceil(8);
        let e_bytes = uint_to_be(&e_ct.retrieve(), e_len)?;
        let msg3 = KgMsg3 {
            x2: encode_point(&self.x2_pub).to_vec(),
            e: e_bytes.clone(),
            psi_dlenc: psi.encode(params)?,
        }
        .encode(params)?;
        let share =
            ServerKeyShare::new(sbig_to_scalar(&self.x2p)?, x_pub, e_bytes, self.ssid.sid());
        Ok((share, msg3))
    }
}

#[cfg(test)]
impl ServerKeygen1 {
    pub(crate) fn test_clone(&self) -> Self {
        Self {
            params: self.params,
            ssid: self.ssid.clone(),
            pk: self.pk.clone(),
            x2p: self.x2p.clone(),
            x2_pub: self.x2_pub,
            expected_x: self.expected_x,
        }
    }
}
