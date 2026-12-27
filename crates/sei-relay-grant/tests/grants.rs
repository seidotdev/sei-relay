use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::Signer;
use sei_relay_grant::{
    Error, SigningKey, Verified, VerifyingKey, device_grant, peer_of, provisional_grant,
    space_certificate, space_of, verify,
};
use serde_json::Value;

/// What `vectors.json` holds.
struct Vectors {
    service: SigningKey,
    keys: Vec<(u8, VerifyingKey)>,
    space: SigningKey,
    device: [u8; 32],
    account: [u8; 16],
    now: u64,
    expires_at: u64,
    space_certificate: String,
    device_grant: String,
    provisional_grant: String,
}

fn vectors() -> Vectors {
    let file: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let text = |at: &str| file.pointer(at).unwrap().as_str().unwrap().to_owned();
    let bytes = |at: &str| HEXLOWER.decode(text(at).as_bytes()).unwrap();
    let key = |at: &str| bytes(at).try_into().unwrap();
    let service = SigningKey::from_bytes(&key("/service/secret"));
    let space = SigningKey::from_bytes(&key("/space/secret"));
    assert_eq!(space.verifying_key().to_bytes(), key("/space/public"));
    Vectors {
        keys: vec![(
            file["service"]["number"].as_u64().unwrap() as u8,
            VerifyingKey::from_bytes(&key("/service/public")).unwrap(),
        )],
        service,
        space,
        device: key("/device/public"),
        account: bytes("/account").try_into().unwrap(),
        now: file["now"].as_u64().unwrap(),
        expires_at: file["expires_at"].as_u64().unwrap(),
        space_certificate: text("/space_certificate"),
        device_grant: text("/device_grant"),
        provisional_grant: text("/provisional_grant"),
    }
}

impl Vectors {
    fn space(&self) -> [u8; 32] {
        self.space.verifying_key().to_bytes()
    }

    /// Each kind: the grant, who shows it, who signs it, and its purpose as the layout names it.
    fn kinds(&self) -> [(&str, [u8; 32], &SigningKey, &str); 3] {
        [
            (
                &self.space_certificate,
                self.space(),
                &self.service,
                "sei-relay-space-certificate-v1",
            ),
            (
                &self.device_grant,
                self.device,
                &self.space,
                "sei-relay-device-grant-v1",
            ),
            (
                &self.provisional_grant,
                self.device,
                &self.space,
                "sei-relay-provisional-grant-v1",
            ),
        ]
    }

    fn check(&self, grant: &str, peer: &[u8; 32]) -> Result<Verified, Error> {
        verify(grant, peer, self.now, &self.keys)
    }
}

fn unsigned(grant: &str) -> Vec<u8> {
    let mut bytes = BASE64URL_NOPAD.decode(grant.as_bytes()).unwrap();
    bytes.truncate(bytes.len() - 64);
    bytes
}

/// Signs any bytes, also those that the crate would never issue.
fn signed(by: &SigningKey, purpose: &str, body: &[u8]) -> String {
    let signature = by.sign(&[purpose.as_bytes(), &[0], body].concat());
    BASE64URL_NOPAD.encode(&[body, &signature.to_bytes()].concat())
}

/// Grants outlive releases: an old one must stay readable, and a new one must not change.
#[test]
fn the_vectors_are_issued_and_verified_as_they_stand() {
    let v = vectors();
    let space = v.space();

    let certificate = space_certificate(&v.service, v.keys[0].0, &v.account, &space);
    assert_eq!(certificate, v.space_certificate);
    assert_eq!(
        verify(&v.space_certificate, &space, v.now, &v.keys),
        Ok(Verified::Space { account: v.account })
    );

    assert_eq!(device_grant(&v.space, &v.device), v.device_grant);
    assert_eq!(
        verify(&v.device_grant, &v.device, v.now, &[]),
        Ok(Verified::Device { space })
    );

    assert_eq!(provisional_grant(&v.space, v.now), v.provisional_grant);
    let expires_at = v.expires_at;
    assert_eq!(
        verify(&v.provisional_grant, &v.device, v.now, &[]),
        Ok(Verified::Provisional { space, expires_at })
    );
}

#[test]
fn every_change_of_one_byte_is_refused() {
    let v = vectors();
    for (grant, peer, ..) in v.kinds() {
        let bytes = BASE64URL_NOPAD.decode(grant.as_bytes()).unwrap();
        for at in 0..bytes.len() {
            for change in 1..=255 {
                let mut changed = bytes.clone();
                changed[at] ^= change;
                let changed = BASE64URL_NOPAD.encode(&changed);
                assert!(v.check(&changed, &peer).is_err(), "byte {at} of {grant}");
            }
        }
    }
}

#[test]
fn a_signature_for_one_purpose_is_refused_for_another() {
    let v = vectors();
    for (grant, peer, by, purpose) in v.kinds() {
        let body = unsigned(grant);
        assert_eq!(signed(by, purpose, &body), grant);
        for (_, _, _, other) in v.kinds() {
            if other != purpose {
                assert_eq!(
                    v.check(&signed(by, other, &body), &peer),
                    Err(Error::BadSignature),
                    "{purpose} with the signature of {other}"
                );
            }
        }
    }
}

#[test]
fn a_certificate_needs_the_key_that_it_names() {
    let v = vectors();
    let space = v.space();
    let number = v.keys[0].0;
    let next = SigningKey::from_bytes(&[9; 32]);
    let next_number = number + 1;
    let keys = [v.keys[0], (next_number, next.verifying_key())];
    let by = |service, number| space_certificate(service, number, &v.account, &space);
    let check = |grant: &str, keys: &[_]| verify(grant, &space, v.now, keys);

    let account = v.account;
    assert_eq!(
        check(&by(&next, next_number), &keys),
        Ok(Verified::Space { account })
    );
    assert_eq!(
        check(&by(&next, next_number), &keys[..1]),
        Err(Error::UnknownKey)
    );
    assert_eq!(check(&v.space_certificate, &[]), Err(Error::UnknownKey));
    assert_eq!(check(&by(&next, number), &keys), Err(Error::BadSignature));
    assert_eq!(
        check(&by(&v.service, next_number), &keys),
        Err(Error::BadSignature)
    );
}

#[test]
fn a_grant_that_names_its_owner_is_refused_from_anybody_else() {
    let v = vectors();
    assert_eq!(
        v.check(&v.space_certificate, &v.device),
        Err(Error::WrongPeer)
    );
    assert_eq!(v.check(&v.device_grant, &v.space()), Err(Error::WrongPeer));
}

#[test]
fn a_provisional_grant_is_refused_from_its_end_on() {
    let v = vectors();
    let at = |now| verify(&v.provisional_grant, &v.device, now, &[]);
    assert!(at(v.expires_at - 1).is_ok());
    assert_eq!(at(v.expires_at), Err(Error::Expired));
    assert_eq!(at(u64::MAX), Err(Error::Expired));
}

#[test]
fn an_unknown_version_is_refused_even_when_signed() {
    let v = vectors();
    for (grant, peer, by, purpose) in v.kinds() {
        for version in [0, 2, 255] {
            let mut body = unsigned(grant);
            body[0] = version;
            assert_eq!(
                v.check(&signed(by, purpose, &body), &peer),
                Err(Error::UnknownVersion)
            );
        }
    }
}

#[test]
fn a_grant_of_another_length_is_refused_even_when_signed() {
    let v = vectors();
    for (grant, peer, by, purpose) in v.kinds() {
        let body = unsigned(grant);
        let longer = signed(by, purpose, &[&body[..], &[0]].concat());
        let shorter = signed(by, purpose, &body[..body.len() - 1]);
        let refused = [Err(Error::Malformed), Err(Error::TooLong)];
        assert!(refused.contains(&v.check(&longer, &peer)), "{longer}");
        assert_eq!(v.check(&shorter, &peer), Err(Error::Malformed));
        for length in 0..grant.len() {
            assert!(v.check(&grant[..length], &peer).is_err(), "{length}");
        }
    }
    let long = "A".repeat(sei_relay_grant::MAX_LEN + 1);
    assert_eq!(v.check(&long, &v.device), Err(Error::TooLong));
}

#[test]
fn a_grant_has_one_text() {
    let v = vectors();
    for (grant, peer, ..) in v.kinds() {
        assert!(
            grant
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        );
        let standard = grant.replace('-', "+").replace('_', "/");
        assert_ne!(standard, grant);
        for other in [
            standard,
            format!("{grant}="),
            format!("{grant}\n"),
            format!(" {grant}"),
        ] {
            assert!(v.check(&other, &peer).is_err(), "{other:?}");
        }
    }
}

/// Ed25519 as it is often checked lets others change a signature, or forge one for a weak key.
#[test]
fn a_signature_that_somebody_else_can_make_is_refused() {
    let v = vectors();

    // The same signature with the order of the group added to its second half.
    let order =
        HEXLOWER.decode(b"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    for (grant, peer, ..) in v.kinds() {
        let mut bytes = BASE64URL_NOPAD.decode(grant.as_bytes()).unwrap();
        let half = bytes.len() - 32;
        let mut carry = 0;
        for (byte, add) in bytes[half..].iter_mut().zip(order.as_ref().unwrap()) {
            let sum = u16::from(*byte) + u16::from(*add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(
            v.check(&BASE64URL_NOPAD.encode(&bytes), &peer),
            Err(Error::BadSignature)
        );
    }

    // A key without a private half: this signature fits it and every text.
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let end = v.expires_at.to_be_bytes();
    let forged = [&[1][..], &neutral, &end, &neutral, &[0; 32]].concat();
    assert_eq!(
        v.check(&BASE64URL_NOPAD.encode(&forged), &v.device),
        Err(Error::BadSignature)
    );
}

#[test]
fn a_space_knows_its_own_certificate() {
    let v = vectors();
    let certificate = &v.space_certificate;
    assert_eq!(space_of(certificate), Some(v.space()));
    let longer = format!("{certificate}AAAA");
    let newer = format!("Ag{}", &certificate[2..]);
    for other in [
        "",
        "nonsense",
        &certificate[4..],
        &longer,
        &newer,
        &v.device_grant,
        &v.provisional_grant,
    ] {
        assert_eq!(space_of(other), None, "{other}");
    }
}

/// A relay finds the Space with this before anybody has proved a key.
#[test]
fn a_grant_names_whom_it_is_for() {
    let v = vectors();
    assert_eq!(peer_of(&v.space_certificate), Some(v.space()));
    assert_eq!(peer_of(&v.device_grant), Some(v.device));
    let cut = &v.device_grant[..100];
    for nobody in [&v.provisional_grant, "", "nonsense", cut] {
        assert_eq!(peer_of(nobody), None, "{nobody}");
    }
}
