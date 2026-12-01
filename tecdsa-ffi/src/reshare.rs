//! Moving a key to a new phone (feature `dangerous-key-reshare`, `docs/SPEC.md` §6.4).
//!
//! **Never audited, by anyone.** See the `reshare` module of `tecdsa-core`; do not use it for real
//! funds before an independent review.
//!
//! The old phone calls [`client_reshare_split`] and sends one piece to the new phone and one to the
//! server. The server splits its own share with `tecdsa-core`. The new phone runs [`ClientReshare`]:
//! it is key generation with the server, `msg1` in, `msg2` out, `finish(msg3)`, but the share it
//! ends with is the sum of its two pieces and the run fails unless the key is the one being moved.
//!
//! Unlike the rest of this crate, the pieces cross the FFI boundary: the application carries them
//! to the other parties. **Together the two pieces of a split are the share.** Encrypt each one for
//! its recipient at once, authenticate it as coming from this device, and never store or log them.
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use tecdsa_core::{
    curve::decode_point,
    keygen::{ClientKeyShare, ClientKeygen0, ClientKeygen1},
    reshare::{ResharePiece, ReshareTarget},
};
use zeroize::Zeroizing;

use crate::{
    ClientSetup, KeygenResult, MonotonicClock, Profile, SecretStore, StoreAdapter, TecdsaError,
    chain_code_key, load_share, rng,
};

/// The two pieces of the old phone's share (32 bytes each). Secret, and together they are the
/// share: encrypt each one for its recipient at once and drop both.
#[derive(uniffi::Record)]
pub struct ClientReshareSplit {
    /// For the new phone.
    pub to_new_client: Vec<u8>,
    /// For the server.
    pub to_server: Vec<u8>,
}

/// Old phone: splits the share of `wallet_id` for a move to a new phone. The stored share is not
/// changed and keeps signing; delete it once the move is confirmed, unless this phone is meant to
/// keep the key.
#[uniffi::export]
pub fn client_reshare_split(
    store: Arc<dyn SecretStore>,
    wallet_id: String,
    profile: Profile,
) -> Result<ClientReshareSplit, TecdsaError> {
    let share = load_share(store, &wallet_id, profile)?;
    let split = share.split_for_reshare(&mut rng());
    Ok(ClientReshareSplit {
        to_new_client: split.to_new_client.to_bytes().to_vec(),
        to_server: split.to_server.to_bytes().to_vec(),
    })
}

/// New phone: key generation that ends with a share of an existing key.
#[derive(uniffi::Object)]
pub struct ClientReshare {
    state: Mutex<Option<(ClientKeygen1, MonotonicClock)>>,
    msg2: Vec<u8>,
    chain_code: [u8; 32],
}

#[uniffi::export]
impl ClientReshare {
    /// Starts the run on `KgMsg1` of the server's reshare session.
    ///
    /// - `setup` must come from `ClientSetup::verify_pinned` (else `SetupNotPinned`): the new phone
    ///   has no earlier session with this server to trust it by.
    /// - `piece_from_old_client`, `piece_from_server`: the decrypted pieces (32 bytes each).
    /// - `public_key` (33 bytes) and `chain_code` (32 bytes) of the key being moved, from a source
    ///   the application trusts: never from the old phone or the pieces. The run fails unless it
    ///   produces `public_key`; `chain_code` is kept for HD derivation, since the new share's own
    ///   chain code differs (it hashes the new `E`).
    #[uniffi::constructor]
    pub fn start(
        setup: Arc<ClientSetup>,
        client_id: Vec<u8>,
        msg1: Vec<u8>,
        piece_from_old_client: Vec<u8>,
        piece_from_server: Vec<u8>,
        public_key: Vec<u8>,
        chain_code: Vec<u8>,
    ) -> Result<Arc<Self>, TecdsaError> {
        if !setup.pinned {
            return Err(TecdsaError::SetupNotPinned);
        }
        let piece_from_old_client = Zeroizing::new(piece_from_old_client);
        let piece_from_server = Zeroizing::new(piece_from_server);
        let chain_code: [u8; 32] = chain_code
            .try_into()
            .map_err(|_| TecdsaError::InvalidInput)?;
        let target = ReshareTarget::new(
            &ResharePiece::from_bytes(&piece_from_old_client)?,
            &ResharePiece::from_bytes(&piece_from_server)?,
            &decode_point(&public_key)?,
        )?;
        let clock = MonotonicClock(Instant::now());
        let (next, msg2) = ClientKeygen0::on_msg1_reshare(
            &mut rng(),
            &clock,
            &setup.inner,
            &client_id,
            &msg1,
            &target,
        )?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some((next, clock))),
            msg2,
            chain_code,
        }))
    }

    /// `KgMsg2` for the server.
    pub fn msg2(&self) -> Vec<u8> {
        self.msg2.clone()
    }

    /// Processes `KgMsg3`, stores the share and the original chain code under `wallet_id` and
    /// returns the public data. Fails with `AlreadyExists` and writes nothing if the wallet already
    /// exists in `store`. The session can be finished only once.
    pub fn finish(
        &self,
        msg3: Vec<u8>,
        wallet_id: String,
        store: Arc<dyn SecretStore>,
    ) -> Result<KeygenResult, TecdsaError> {
        let (next, clock) = self
            .state
            .lock()
            .map_err(|_| TecdsaError::Internal)?
            .take()
            .ok_or(TecdsaError::SessionConsumed)?;
        let share = next.on_msg3(&clock, &msg3)?;
        save_with_chain_code(&share, &self.chain_code, &wallet_id, store)?;
        Ok(KeygenResult {
            public_key: tecdsa_core::curve::encode_point(share.public_key()).to_vec(),
            key_id: share.key_id().to_vec(),
        })
    }
}

/// Writes the chain code first and the share second, so a stored share always has its chain code.
/// The chain code key is checked to be free first; if the share cannot be written (a share already
/// exists under `wallet_id`, or the store fails), the chain code written here is removed again.
fn save_with_chain_code(
    share: &ClientKeyShare,
    chain_code: &[u8; 32],
    wallet_id: &str,
    store: Arc<dyn SecretStore>,
) -> Result<(), TecdsaError> {
    let key = chain_code_key(wallet_id);
    if store.get(key.clone())?.is_some() {
        return Err(TecdsaError::AlreadyExists);
    }
    store.put(key.clone(), chain_code.to_vec())?;
    if let Err(e) = share.save(&StoreAdapter(store.clone()), wallet_id) {
        let _ = store.delete(key);
        return Err(e.into());
    }
    Ok(())
}
