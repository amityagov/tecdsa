//! Moving a key to a new phone (feature `dangerous-key-reshare`, `docs/SPEC.md` §6.4).
//!
//! **Never audited, by anyone.** See the `reshare` module of `tecdsa-core`; do not use it for real
//! funds before an independent review.
//!
//! The old phone calls [`client_reshare_split`] and sends one piece to the new phone and one to the
//! server. The server starts the run with
//! `ServerKeyShare::start_reshare` of `tecdsa-core`, which makes the second piece for the new phone. The new phone runs [`ClientReshare`]:
//! it is key generation with the server, `msg1` in, `msg2` out, `finish(msg3)`, but the share it
//! ends with is the sum of its two pieces and the run fails unless the key is the one being moved.
//!
//! Unlike the rest of this crate, the pieces cross the FFI boundary: the application carries them
//! to the other parties. **Together the two pieces of a split are the share.** Encrypt each one for
//! its recipient at once, authenticate it as coming from this device, and never store or log them.
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tecdsa_core::{
    curve::decode_point,
    keygen::{ClientKeygen0, ClientKeygen1, KeyOrigin},
    reshare::{OldClientPiece, ServerPiece},
};
use zeroize::Zeroizing;

use crate::{
    ClientSetup, KeygenResult, MonotonicClock, Profile, SecretStore, StoreAdapter, TecdsaError,
    load_share, rng,
};

/// The two pieces of the old phone's share. Secret, and together they are the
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
}

#[uniffi::export]
impl ClientReshare {
    /// Starts the run on `KgMsg1` of the server's reshare session.
    ///
    /// - `setup` must come from `ClientSetup::verify_pinned` (else `SetupNotPinned`): the new phone
    ///   has no earlier session with this server to trust it by.
    /// - `piece_from_old_client`, `piece_from_server`: the decrypted pieces.
    /// - `expected_public_key` (33 bytes) and `expected_chain_code` (32 bytes) of the key being
    ///   moved, from a source the application trusts. They are only compared with what the pieces
    ///   say: a difference fails with `Verification`, and they cannot put another key or chain code
    ///   into the wallet.
    #[allow(clippy::too_many_arguments)]
    #[uniffi::constructor]
    pub fn start(
        setup: Arc<ClientSetup>,
        client_id: Vec<u8>,
        msg1: Vec<u8>,
        piece_from_old_client: Vec<u8>,
        piece_from_server: Vec<u8>,
        expected_public_key: Vec<u8>,
        expected_chain_code: Vec<u8>,
    ) -> Result<Arc<Self>, TecdsaError> {
        if !setup.pinned {
            return Err(TecdsaError::SetupNotPinned);
        }
        let piece_from_old_client = Zeroizing::new(piece_from_old_client);
        let piece_from_server = Zeroizing::new(piece_from_server);
        let expected = KeyOrigin {
            public_key: decode_point(&expected_public_key)?,
            chain_code: expected_chain_code
                .try_into()
                .map_err(|_| TecdsaError::InvalidInput)?,
        };
        let from_old_client = OldClientPiece::from_bytes(&piece_from_old_client)?;
        let from_server = ServerPiece::from_bytes(&piece_from_server)?;
        let clock = MonotonicClock(Instant::now());
        let (next, msg2) = ClientKeygen0::on_msg1_reshare(
            &mut rng(),
            &clock,
            &setup.inner,
            &client_id,
            &msg1,
            &from_old_client,
            &from_server,
            &expected,
        )?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some((next, clock))),
            msg2,
        }))
    }

    /// `KgMsg2` for the server.
    pub fn msg2(&self) -> Vec<u8> {
        self.msg2.clone()
    }

    /// Processes `KgMsg3`, stores the share under `wallet_id` and returns the public data. Fails with
    /// `AlreadyExists` and keeps the old share if the wallet already has one. The session can be
    /// finished only once.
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
        share.save(&StoreAdapter(store), &wallet_id)?;
        Ok(KeygenResult {
            public_key: tecdsa_core::curve::encode_point(share.public_key()).to_vec(),
            key_id: share.key_id().to_vec(),
        })
    }
}
