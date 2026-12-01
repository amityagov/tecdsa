//! Swift (and other) bindings for the client side of `tecdsa-core` via UniFFI.
//!
//! The client share never crosses the FFI boundary: it is written to and read from the
//! application's [`SecretStore`] (Keychain on iOS) inside this crate.
#![forbid(unsafe_code)]

use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use getrandom::{SysRng, rand_core::UnwrapErr};
use tecdsa_core::{
    error::Error as CoreError,
    hd::HdPath,
    keygen::{ClientKeyShare, ClientKeygen0, Clock},
    params::{PARAMS_112, PARAMS_128, Params},
    setup::{SetupData, VerifiedSetup},
    sign::ClientSign,
    store::SecretStore as CoreStore,
};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// `true` when this library was built with the in-process benchmark server. A product build must
/// assert that it is `false` at start-up.
#[uniffi::export]
pub fn bench_server_enabled() -> bool {
    cfg!(feature = "bench-server")
}

/// `true` when this library was built with the unaudited `dangerous-key-reshare` feature (moving
/// a key to a new phone). It has never been audited, by anyone.
#[uniffi::export]
pub fn key_reshare_enabled() -> bool {
    cfg!(feature = "dangerous-key-reshare")
}

#[cfg(feature = "dangerous-key-reshare")]
mod reshare;
#[cfg(feature = "dangerous-key-reshare")]
pub use reshare::{ClientReshare, ClientReshareSplit, client_reshare_split};

#[cfg(feature = "bench-server")]
mod bench_server;
#[cfg(feature = "bench-server")]
pub use bench_server::BenchServer;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum TecdsaError {
    #[error("verification failed")]
    Verification,
    #[error("session timed out")]
    Timeout,
    #[error("invalid input")]
    InvalidInput,
    #[error("secret not found")]
    NotFound,
    #[error("secret store failure")]
    Storage,
    #[error("a wallet with this id already exists")]
    AlreadyExists,
    #[error("session already used")]
    SessionConsumed,
    #[error("the wallet belongs to another server setup")]
    SetupMismatch,
    #[error("the wallet must be migrated with client_migrate_share first")]
    ShareNotBound,
    #[error("this call needs a setup created with verify_pinned")]
    SetupNotPinned,
    #[error("internal error")]
    Internal,
}

impl From<CoreError> for TecdsaError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::VerificationFailed => Self::Verification,
            CoreError::Timeout => Self::Timeout,
            CoreError::NotFound => Self::NotFound,
            CoreError::Storage => Self::Storage,
            CoreError::AlreadyExists => Self::AlreadyExists,
            CoreError::SetupMismatch => Self::SetupMismatch,
            CoreError::ShareNotBound => Self::ShareNotBound,
            CoreError::InvalidEncoding | CoreError::OutOfRange | CoreError::InvalidModulus => {
                Self::InvalidInput
            }
            _ => Self::Internal,
        }
    }
}

#[derive(Clone, Copy, uniffi::Enum)]
pub enum Profile {
    /// 128-bit security.
    P128,
    /// 112-bit security.
    P112,
}

fn params(p: Profile) -> Params {
    match p {
        Profile::P128 => PARAMS_128,
        Profile::P112 => PARAMS_112,
    }
}

/// Application-provided secret storage (iOS Keychain, Android Keystore, ...).
#[uniffi::export(with_foreign)]
pub trait SecretStore: Send + Sync {
    fn put(&self, key: String, value: Vec<u8>) -> Result<(), TecdsaError>;
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, TecdsaError>;
    fn delete(&self, key: String) -> Result<(), TecdsaError>;
}

struct StoreAdapter(Arc<dyn SecretStore>);

impl CoreStore for StoreAdapter {
    fn put(&self, key: &str, value: &[u8]) -> Result<(), CoreError> {
        self.0
            .put(key.into(), value.to_vec())
            .map_err(|_| CoreError::Storage)
    }
    fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
        self.0
            .get(key.into())
            .map(|o| o.map(Zeroizing::new))
            .map_err(|_| CoreError::Storage)
    }
    fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.0.delete(key.into()).map_err(|_| CoreError::Storage)
    }
}

struct MonotonicClock(Instant);

impl Clock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn digest32(d: &[u8]) -> Result<[u8; 32], TecdsaError> {
    d.try_into().map_err(|_| TecdsaError::InvalidInput)
}

/// The server's setup after the (expensive, ≈1–4 s on a phone) proof verification, with
/// precomputed tables (≈7 MiB). Create once per server and reuse for all sessions.
#[derive(uniffi::Object)]
pub struct ClientSetup {
    inner: VerifiedSetup,
    profile: Profile,
    /// Created by `verify_pinned`: the application vouched for this exact setup.
    pinned: bool,
}

#[uniffi::export]
impl ClientSetup {
    /// Verifies `SetupData` received from the server (FR-S7). Run off the main thread.
    #[uniffi::constructor]
    pub fn verify(setup_bytes: Vec<u8>, profile: Profile) -> Result<Arc<Self>, TecdsaError> {
        let p = params(profile);
        let data = SetupData::from_bytes(&setup_bytes, &p)?;
        let inner = data.verify(&p)?.with_tables();
        Ok(Arc::new(Self {
            inner,
            profile,
            pinned: false,
        }))
    }

    /// Like `verify`, but first checks that the setup is the one the application pinned
    /// (`expected_hash`, from `hash()` of a setup it trusts). This is the call to use in a product:
    /// `verify` alone accepts the setup of any server, as long as it is well formed.
    #[uniffi::constructor]
    pub fn verify_pinned(
        setup_bytes: Vec<u8>,
        expected_hash: Vec<u8>,
        profile: Profile,
    ) -> Result<Arc<Self>, TecdsaError> {
        let p = params(profile);
        let data = SetupData::from_bytes(&setup_bytes, &p)?;
        if data.hash()?.as_slice() != expected_hash.as_slice() {
            return Err(TecdsaError::Verification);
        }
        let inner = data.verify(&p)?.with_tables();
        Ok(Arc::new(Self {
            inner,
            profile,
            pinned: true,
        }))
    }

    /// SHA-256 of the setup; pin it to detect server changes.
    pub fn hash(&self) -> Vec<u8> {
        self.inner.hash().to_vec()
    }
}

/// Result of a finished key generation.
#[derive(uniffi::Record)]
pub struct KeygenResult {
    /// Compressed SEC1 public key `X` (33 bytes).
    pub public_key: Vec<u8>,
    /// `SHA-256(X ‖ E)`.
    pub key_id: Vec<u8>,
}

/// Client side of key generation: `msg1` in, `msg2` out, then `finish(msg3)`.
#[derive(uniffi::Object)]
pub struct ClientKeygen {
    state: Mutex<Option<(ClientKeygen0Next, MonotonicClock)>>,
    msg2: Vec<u8>,
}

type ClientKeygen0Next = tecdsa_core::keygen::ClientKeygen1;

#[uniffi::export]
impl ClientKeygen {
    #[uniffi::constructor]
    pub fn start(
        setup: Arc<ClientSetup>,
        client_id: Vec<u8>,
        msg1: Vec<u8>,
    ) -> Result<Arc<Self>, TecdsaError> {
        let clock = MonotonicClock(Instant::now());
        let (next, msg2) =
            ClientKeygen0::on_msg1(&mut rng(), &clock, &setup.inner, &client_id, &msg1)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some((next, clock))),
            msg2,
        }))
    }

    /// `KgMsg2` for the server.
    pub fn msg2(&self) -> Vec<u8> {
        self.msg2.clone()
    }

    /// Processes `KgMsg3`, stores the share under `wallet_id` and returns the public data.
    /// Fails with `AlreadyExists` and keeps the old share if the wallet already has one.
    /// The session can be finished only once.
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

fn load_share(
    store: Arc<dyn SecretStore>,
    wallet_id: &str,
    profile: Profile,
) -> Result<ClientKeyShare, TecdsaError> {
    Ok(ClientKeyShare::load(
        &StoreAdapter(store),
        wallet_id,
        &params(profile),
    )?)
}

/// One-time migration of a wallet created before 0.3.0.
///
/// Since 0.3.0 a stored share names the server setup it was generated under, and signing refuses
/// any other setup. A share stored by an earlier version has no such record and fails to sign
/// with `ShareNotBound` until this call binds it to `setup` and rewrites it in the store.
///
/// The share cannot tell which setup it came from, so `setup` must come from `verify_pinned`,
/// with a hash the application trusts for this wallet; a setup from plain `verify` is refused
/// with `SetupNotPinned`. Calling it again for a migrated wallet does nothing; a wallet bound to
/// another setup fails with `SetupMismatch`.
#[uniffi::export]
pub fn client_migrate_share(
    setup: Arc<ClientSetup>,
    store: Arc<dyn SecretStore>,
    wallet_id: String,
) -> Result<(), TecdsaError> {
    if !setup.pinned {
        return Err(TecdsaError::SetupNotPinned);
    }
    let mut share = load_share(store.clone(), &wallet_id, setup.profile)?;
    if share.setup_hash().is_some() {
        // Already bound: only confirm it is this setup, and leave the store alone.
        return Ok(share.bind_setup(&setup.inner)?);
    }
    share.bind_setup(&setup.inner)?;
    share.replace(&StoreAdapter(store), &wallet_id)?;
    Ok(())
}

/// Public key (33 bytes, compressed) of a stored wallet.
#[uniffi::export]
pub fn client_public_key(
    store: Arc<dyn SecretStore>,
    wallet_id: String,
    profile: Profile,
) -> Result<Vec<u8>, TecdsaError> {
    let share = load_share(store, &wallet_id, profile)?;
    Ok(tecdsa_core::curve::encode_point(share.public_key()).to_vec())
}

/// Store key of the chain code a wallet keeps from the key it was moved from (reshare). A wallet
/// from an ordinary key generation has none.
pub(crate) fn chain_code_key(wallet_id: &str) -> String {
    format!("tecdsa/chain-code/{wallet_id}")
}

/// Public chain code (32 bytes) of a stored wallet for HD derivation. For a wallet that received
/// its key by a move to this phone it is the chain code of the original key, so the derived
/// addresses do not change; this is read in every build, with the reshare feature or without.
#[uniffi::export]
pub fn client_chain_code(
    store: Arc<dyn SecretStore>,
    wallet_id: String,
    profile: Profile,
) -> Result<Vec<u8>, TecdsaError> {
    let share = load_share(store.clone(), &wallet_id, profile)?;
    match store.get(chain_code_key(&wallet_id))? {
        Some(kept) if kept.len() == 32 => Ok(kept),
        Some(_) => Err(TecdsaError::InvalidInput),
        None => Ok(share.chain_code().to_vec()),
    }
}

/// BIP32 derivation request: chain code (32 bytes) and non-hardened child indices.
#[derive(uniffi::Record)]
pub struct HdPathArg {
    pub chain_code: Vec<u8>,
    pub path: Vec<u32>,
}

pub(crate) fn hd_from(arg: Option<HdPathArg>) -> Result<Option<HdPath>, TecdsaError> {
    arg.map(|a| {
        let chain: [u8; 32] = a
            .chain_code
            .try_into()
            .map_err(|_| TecdsaError::InvalidInput)?;
        Ok(HdPath::new(chain, a.path)?)
    })
    .transpose()
}

/// Signing, client step: `SignMsg1` in, `SignMsg2` out. Stateless; sessions run in parallel.
#[uniffi::export]
pub fn client_sign(
    setup: Arc<ClientSetup>,
    store: Arc<dyn SecretStore>,
    wallet_id: String,
    client_id: Vec<u8>,
    digest: Vec<u8>,
    msg1: Vec<u8>,
    hd: Option<HdPathArg>,
) -> Result<Vec<u8>, TecdsaError> {
    let hd = hd_from(hd)?;
    let share = load_share(store, &wallet_id, setup.profile)?;
    Ok(ClientSign::respond(
        &mut rng(),
        &setup.inner,
        &share,
        &client_id,
        &digest32(&digest)?,
        &msg1,
        hd.as_ref(),
    )?)
}

/// A signature accepted by the client.
#[derive(uniffi::Record)]
pub struct SignatureBytes {
    /// `r ‖ s`, 64 bytes, low-s.
    pub rs: Vec<u8>,
    pub recovery_id: u8,
}

/// Optional final step: checks the server's `SignMsg3` against the wallet's key.
#[uniffi::export]
pub fn client_verify_signature(
    store: Arc<dyn SecretStore>,
    wallet_id: String,
    profile: Profile,
    digest: Vec<u8>,
    msg3: Vec<u8>,
    hd: Option<HdPathArg>,
) -> Result<SignatureBytes, TecdsaError> {
    let hd = hd_from(hd)?;
    let share = load_share(store, &wallet_id, profile)?;
    let sig = ClientSign::verify_final(
        &params(profile),
        &share,
        &digest32(&digest)?,
        &msg3,
        hd.as_ref(),
    )?;
    Ok(SignatureBytes {
        rs: sig.to_bytes().to_vec(),
        recovery_id: sig.recid,
    })
}
