//! Decision 0023: one hybrid ciphersuite, nothing else.

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use thrum_core::envelope::{Kind, MESSAGE_MAX_BYTES, Outgoing, decode_envelope};
use thrum_core::membership::ServerRoster;
use thrum_core::mls::{CIPHERSUITE, DeviceCrypto, MlsError, key_package_binding};

const CLASSICAL: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

fn roster_of(devices: &[&DeviceCrypto]) -> ServerRoster {
    let mut roster = ServerRoster::new();
    for device in devices {
        roster.add_device(device.identity(), Some(device.signature_key()));
    }
    roster
}

/// A classical member built straight on OpenMLS, as a client from before
/// the switch (or a hostile one) would.
struct Classical {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl Classical {
    fn new(identity: &str) -> Self {
        let signer = SignatureKeyPair::new(CLASSICAL.signature_algorithm()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer,
            credential,
        }
    }

    fn key_package(&self) -> Vec<u8> {
        KeyPackage::builder()
            .build(
                CLASSICAL,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .unwrap()
            .key_package()
            .tls_serialize_detached()
            .unwrap()
    }
}

#[test]
fn the_one_suite_is_the_hybrid_one() {
    assert_eq!(
        CIPHERSUITE,
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519
    );
    assert_eq!(CIPHERSUITE as u16, 0x0010);
}

#[test]
fn every_key_package_and_group_uses_the_hybrid_suite() {
    let alice = DeviceCrypto::generate("alice#a1".into());
    let bob = DeviceCrypto::generate("bob#b1".into());
    for package in [
        bob.new_key_package().unwrap(),
        bob.new_last_resort_key_package().unwrap(),
    ] {
        let parsed = KeyPackageIn::tls_deserialize_exact_bytes(&package)
            .unwrap()
            .validate(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
            )
            .unwrap();
        assert_eq!(parsed.ciphersuite(), CIPHERSUITE);
        assert_eq!(
            parsed.leaf_node().capabilities().ciphersuites(),
            &[CIPHERSUITE.into()],
            "a leaf claims no suite Thrum refuses"
        );
        assert!(key_package_binding(&package).is_ok());
    }

    alice.create_group("conv").unwrap();
    assert_eq!(alice.group_ciphersuite("conv").unwrap(), 0x0010);
    let (_commit, welcome) = alice
        .add_members("conv", &[bob.new_key_package().unwrap()])
        .unwrap();
    bob.process_welcome("conv", &welcome.unwrap(), &roster_of(&[&alice, &bob]))
        .unwrap();
    assert_eq!(bob.group_ciphersuite("conv").unwrap(), 0x0010);

    // Messages still flow both ways under the hybrid suite.
    let wire = bob.encrypt("conv", b"hello").unwrap();
    let incoming = alice
        .process_incoming("conv", &wire, &roster_of(&[&alice, &bob]))
        .unwrap();
    assert_eq!(
        incoming,
        thrum_core::mls::Incoming::Application {
            sender: "bob#b1".into(),
            payload: b"hello".to_vec()
        }
    );
}

#[test]
fn a_classical_key_package_is_refused_everywhere() {
    let alice = DeviceCrypto::generate("alice#a1".into());
    let carol = Classical::new("carol#c1");
    let package = carol.key_package();

    // The server's check at upload.
    assert!(matches!(
        key_package_binding(&package),
        Err(MlsError::WrongCiphersuite(0x0001))
    ));
    // A client before it adds anyone.
    assert!(matches!(
        alice.key_package_identity(&package),
        Err(MlsError::WrongCiphersuite(0x0001))
    ));
    let mut roster = roster_of(&[&alice]);
    roster.add_device("carol#c1", None);
    assert!(
        alice
            .check_key_package(&package, "carol#c1", &roster)
            .unwrap_err()
            .contains("0x0001")
    );
    alice.create_group("conv").unwrap();
    assert!(matches!(
        alice.add_members("conv", std::slice::from_ref(&package)),
        Err(MlsError::WrongCiphersuite(0x0001))
    ));
    assert!(matches!(
        alice.stage_add_members("conv", std::slice::from_ref(&package), &[]),
        Err(MlsError::WrongCiphersuite(0x0001))
    ));
    assert!(!alice.holds_key_package(&package).unwrap());
    // Nothing changed, and the group goes on.
    assert_eq!(alice.group_members("conv").unwrap(), vec!["alice#a1"]);
    let bob = DeviceCrypto::generate("bob#b1".into());
    let (_commit, welcome) = alice
        .add_members("conv", &[bob.new_key_package().unwrap()])
        .unwrap();
    bob.process_welcome("conv", &welcome.unwrap(), &roster_of(&[&alice, &bob]))
        .unwrap();
}

#[test]
fn a_classical_welcome_is_refused() {
    let carol = Classical::new("carol#c1");
    let dave = Classical::new("dave#d1");
    let mut group = MlsGroup::new_with_group_id(
        &carol.provider,
        &carol.signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(CLASSICAL)
            .use_ratchet_tree_extension(true)
            .build(),
        GroupId::from_slice(b"conv"),
        carol.credential.clone(),
    )
    .unwrap();
    let dave_package = KeyPackageIn::tls_deserialize_exact_bytes(&dave.key_package())
        .unwrap()
        .validate(carol.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let (_commit, welcome, _) = group
        .add_members(&carol.provider, &carol.signer, &[dave_package])
        .unwrap();
    let MlsMessageBodyOut::Welcome(welcome) = welcome.body() else {
        panic!("a welcome");
    };
    let welcome = welcome.tls_serialize_detached().unwrap();

    let bob = DeviceCrypto::generate("bob#b1".into());
    let _ = bob.new_key_package().unwrap();
    assert!(matches!(
        bob.process_welcome("conv", &welcome, &ServerRoster::new()),
        Err(MlsError::WrongCiphersuite(0x0001))
    ));
    assert!(!bob.has_group("conv").unwrap());
}

#[test]
fn state_from_before_the_switch_is_refused_with_a_clear_error() {
    let bob = DeviceCrypto::generate("bob#b1".into());
    let _ = bob.new_key_package().unwrap();
    let current = bob.to_json().unwrap();
    assert!(DeviceCrypto::from_json(&current).is_ok());

    let mut value: serde_json::Value = serde_json::from_str(&current).unwrap();
    assert_eq!(value["ciphersuite"], 0x0010);
    value.as_object_mut().unwrap().remove("ciphersuite");
    let unmarked = value.to_string();
    value["ciphersuite"] = 0x0001.into();
    let classical = value.to_string();
    // The number this suite had before the draft that OpenMLS 0.10 follows.
    value["ciphersuite"] = 0x004F.into();
    let renumbered = value.to_string();
    for old in [unmarked, classical, renumbered] {
        let error = DeviceCrypto::from_json(&old).err().expect("refused");
        assert!(matches!(error, MlsError::OldState));
        assert!(error.to_string().contains("start over"), "{error}");
    }

    // The two-file layout of the first versions is old too.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("identity.json"), "{}").unwrap();
    std::fs::write(dir.path().join("storage.json"), "{}").unwrap();
    assert!(matches!(
        DeviceCrypto::load(dir.path()),
        Err(MlsError::OldState)
    ));
    // A device saved now loads again.
    let dir = tempfile::tempdir().unwrap();
    bob.save(dir.path()).unwrap();
    assert_eq!(DeviceCrypto::load(dir.path()).unwrap().identity(), "bob#b1");
}

/// The default caps (50 members, 20 devices each) allow 1,000 leaves. A
/// Welcome that brings the last device into such a group is far past the
/// relay's message limit, so it goes as a blob, and the device can join
/// from the bytes the blob holds.
#[test]
fn a_welcome_for_a_thousand_leaves_travels_as_a_blob_and_opens() {
    const LEAVES: usize = 1_000;
    let admin = DeviceCrypto::generate("u0#d0".into());
    let devices: Vec<DeviceCrypto> = (1..LEAVES)
        .map(|n| DeviceCrypto::generate(format!("u{}#d{}", n / 20, n % 20)))
        .collect();
    let mut roster = ServerRoster::new();
    roster.add_device(admin.identity(), Some(admin.signature_key()));
    for device in &devices {
        roster.add_device(device.identity(), Some(device.signature_key()));
    }
    admin.create_group("big").unwrap();
    let (others, last) = devices.split_at(LEAVES - 2);
    let packages: Vec<Vec<u8>> = others
        .iter()
        .map(|device| device.new_key_package().unwrap())
        .collect();
    admin.add_members("big", &packages).unwrap();
    let joiner = &last[0];
    let (_commit, welcome) = admin
        .add_members("big", &[joiner.new_key_package().unwrap()])
        .unwrap();
    let welcome = welcome.unwrap();
    assert_eq!(admin.group_members("big").unwrap().len(), LEAVES);
    assert!(welcome.len() > MESSAGE_MAX_BYTES, "{} bytes", welcome.len());

    let outgoing = Outgoing::new(Kind::Welcome, &welcome, MESSAGE_MAX_BYTES);
    assert!(outgoing.payload.len() < 512);
    let (blob, stored) = outgoing.blob.expect("sent as a blob");
    let envelope = decode_envelope(&outgoing.payload).unwrap();
    assert_eq!(envelope.blob(), Some(&blob));
    assert!(blob.matches(&stored));

    assert_eq!(
        joiner.process_welcome("big", &stored, &roster).unwrap(),
        "big"
    );
    assert_eq!(joiner.group_members("big").unwrap().len(), LEAVES);
    assert_eq!(
        joiner.group_epoch("big").unwrap(),
        admin.group_epoch("big").unwrap()
    );
}
