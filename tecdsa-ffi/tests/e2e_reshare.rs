#![cfg(feature = "dangerous-key-reshare")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Moving a key to a new phone through the FFI layer at full size (feature `dangerous-key-reshare`,
//! never audited): the old and the new phone use the UniFFI API, the server is the Rust core.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use rand_core::Rng;
use tecdsa_core::{
    curve::encode_point,
    hd::{HdPath, derive_child_public_key},
    keygen::{ServerKeyShare, ServerKeygen0},
    params::PARAMS_128,
    reshare::{ResharePiece, ReshareTarget},
    setup::{ServerSetupSecret, SetupData, server_setup},
    sign::ServerSign0,
};
use tecdsa_ffi::*;

#[derive(Default)]
struct Mem(Mutex<BTreeMap<String, Vec<u8>>>);

impl SecretStore for Mem {
    fn put(&self, key: String, value: Vec<u8>) -> Result<(), TecdsaError> {
        self.0.lock().unwrap().insert(key, value);
        Ok(())
    }
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, TecdsaError> {
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }
    fn delete(&self, key: String) -> Result<(), TecdsaError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

type Rand = getrandom::rand_core::UnwrapErr<getrandom::SysRng>;

/// The new phone's run against the server; returns the server's new share and the result.
#[allow(clippy::too_many_arguments)]
fn new_phone(
    rng: &mut Rand,
    data: &SetupData,
    setup: &Arc<ClientSetup>,
    from_old: Vec<u8>,
    server_target: &ReshareTarget,
    from_server: Vec<u8>,
    public_key: Vec<u8>,
    chain_code: Vec<u8>,
    store: &Arc<dyn SecretStore>,
) -> Result<(ServerKeyShare, KeygenResult), TecdsaError> {
    let (s1, m1) =
        ServerKeygen0::start_reshare(rng, &PARAMS_128, data, b"client-2", server_target).unwrap();
    let kg = ClientReshare::start(
        setup.clone(),
        b"client-2".to_vec(),
        m1,
        from_old,
        from_server,
        public_key,
        chain_code,
    )?;
    let (server_share, m3) = s1.on_msg2(rng, &kg.msg2()).unwrap();
    let res = kg.finish(m3.clone(), "w1".into(), store.clone())?;
    assert!(matches!(
        kg.finish(m3, "w1".into(), store.clone()),
        Err(TecdsaError::SessionConsumed)
    ));
    Ok((server_share, res))
}

#[allow(clippy::too_many_arguments)]
fn sign_and_verify(
    rng: &mut Rand,
    data: &SetupData,
    sk: &ServerSetupSecret,
    setup: &Arc<ClientSetup>,
    server_share: &ServerKeyShare,
    store: &Arc<dyn SecretStore>,
    client_id: &[u8],
    hd: Option<(&HdPath, &[u8])>,
) {
    let view = data.assume_verified(&PARAMS_128).unwrap().with_tables();
    let mut d = [0u8; 32];
    rng.fill_bytes(&mut d);
    let (st, m1) =
        ServerSign0::start(rng, &view, server_share, client_id, &d, hd.map(|h| h.0)).unwrap();
    let arg = hd.map(|(h, _)| HdPathArg {
        chain_code: h.chain_code().to_vec(),
        path: h.path().to_vec(),
    });
    let m2 = client_sign(
        setup.clone(),
        store.clone(),
        "w1".into(),
        client_id.to_vec(),
        d.to_vec(),
        m1,
        arg,
    )
    .unwrap();
    let (sig, _) = st.finish(&view, sk.paillier_sk(), &m2).unwrap();
    let key = match hd {
        Some((_, child)) => child.to_vec(),
        None => encode_point(server_share.public_key()).to_vec(),
    };
    VerifyingKey::from_sec1_bytes(&key)
        .unwrap()
        .verify_prehash(&d, &Signature::from_slice(&sig.to_bytes()).unwrap())
        .unwrap();
}

#[test]
fn a_key_moves_to_a_new_phone_through_ffi() {
    assert!(key_reshare_enabled());
    let p = PARAMS_128;
    let mut rng: Rand = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let (data, sk) = server_setup(&mut rng, &p, [5u8; 32], b"server").unwrap();
    let hash = data.hash().unwrap().to_vec();
    let pinned =
        ClientSetup::verify_pinned(data.to_bytes().unwrap(), hash.clone(), Profile::P128).unwrap();
    let unpinned = ClientSetup::verify(data.to_bytes().unwrap(), Profile::P128).unwrap();

    // The old phone gets a key the ordinary way.
    let old_store: Arc<dyn SecretStore> = Arc::new(Mem::default());
    let (s1, m1) = ServerKeygen0::start(&mut rng, &p, &data, b"client-1").unwrap();
    let kg = ClientKeygen::start(pinned.clone(), b"client-1".to_vec(), m1).unwrap();
    let (old_server, m3) = s1.on_msg2(&mut rng, &kg.msg2()).unwrap();
    let old = kg.finish(m3, "w1".into(), old_store.clone()).unwrap();
    let chain = client_chain_code(old_store.clone(), "w1".into(), Profile::P128).unwrap();

    // The old phone and the server split their shares.
    let split = client_reshare_split(old_store.clone(), "w1".into(), Profile::P128).unwrap();
    assert_eq!(split.to_new_client.len(), 32);
    assert_ne!(split.to_new_client, split.to_server);
    let ss = old_server.split_for_reshare(&mut rng);
    let server_target = ReshareTarget::new(
        &ResharePiece::from_bytes(&split.to_server).unwrap(),
        &ss.kept,
        old_server.public_key(),
    )
    .unwrap();
    let from_server = ss.to_new_client.to_bytes().to_vec();

    // A setup that is not pinned is refused before anything runs.
    let (_, m1) =
        ServerKeygen0::start_reshare(&mut rng, &p, &data, b"client-2", &server_target).unwrap();
    assert!(matches!(
        ClientReshare::start(
            unpinned,
            b"client-2".to_vec(),
            m1,
            split.to_new_client.clone(),
            from_server.clone(),
            old.public_key.clone(),
            chain.clone(),
        ),
        Err(TecdsaError::SetupNotPinned)
    ));

    // The new phone is told another key: it refuses the result and stores nothing.
    let other_store: Arc<dyn SecretStore> = Arc::new(Mem::default());
    let other_key =
        encode_point(&(*old_server.public_key() + k256::ProjectivePoint::GENERATOR)).to_vec();
    assert!(matches!(
        new_phone(
            &mut rng,
            &data,
            &pinned,
            split.to_new_client.clone(),
            &server_target,
            from_server.clone(),
            other_key,
            chain.clone(),
            &other_store,
        )
        .err(),
        Some(TecdsaError::Verification)
    ));
    assert!(matches!(
        client_public_key(other_store.clone(), "w1".into(), Profile::P128),
        Err(TecdsaError::NotFound)
    ));

    // The honest move.
    let new_store: Arc<dyn SecretStore> = Arc::new(Mem::default());
    let (new_server, res) = new_phone(
        &mut rng,
        &data,
        &pinned,
        split.to_new_client.clone(),
        &server_target,
        from_server.clone(),
        old.public_key.clone(),
        chain.clone(),
        &new_store,
    )
    .unwrap();
    assert_eq!(res.public_key, old.public_key);
    assert_ne!(res.key_id, old.key_id);
    // The new phone derives with the original chain code, so the addresses stay.
    assert_eq!(
        client_chain_code(new_store.clone(), "w1".into(), Profile::P128).unwrap(),
        chain
    );

    sign_and_verify(
        &mut rng,
        &data,
        &sk,
        &pinned,
        &new_server,
        &new_store,
        b"client-2",
        None,
    );
    let chain32: [u8; 32] = chain.clone().try_into().unwrap();
    let path = vec![44u32, 60, 0, 0, 9];
    let hd = HdPath::new(chain32, path.clone()).unwrap();
    let child = derive_child_public_key(&old.public_key, chain32, path).unwrap();
    sign_and_verify(
        &mut rng,
        &data,
        &sk,
        &pinned,
        &new_server,
        &new_store,
        b"client-2",
        Some((&hd, &child)),
    );
    // The old phone keeps signing until the application deletes its share.
    sign_and_verify(
        &mut rng,
        &data,
        &sk,
        &pinned,
        &old_server,
        &old_store,
        b"client-1",
        None,
    );

    // A second move into the same wallet changes nothing.
    let before = new_store.get("tecdsa/chain-code/w1".into()).unwrap();
    assert!(matches!(
        new_phone(
            &mut rng,
            &data,
            &pinned,
            split.to_new_client.clone(),
            &server_target,
            from_server.clone(),
            old.public_key.clone(),
            vec![9u8; 32],
            &new_store,
        )
        .err(),
        Some(TecdsaError::AlreadyExists)
    ));
    assert_eq!(
        new_store.get("tecdsa/chain-code/w1".into()).unwrap(),
        before
    );

    // A move into a wallet that has a share but no kept chain code fails and leaves no chain code.
    assert!(matches!(
        new_phone(
            &mut rng,
            &data,
            &pinned,
            split.to_new_client.clone(),
            &server_target,
            from_server,
            old.public_key.clone(),
            chain.clone(),
            &old_store,
        )
        .err(),
        Some(TecdsaError::AlreadyExists)
    ));
    assert_eq!(old_store.get("tecdsa/chain-code/w1".into()).unwrap(), None);
    assert_eq!(
        client_chain_code(old_store, "w1".into(), Profile::P128).unwrap(),
        chain
    );
}
