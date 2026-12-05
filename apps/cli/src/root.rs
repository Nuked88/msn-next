//! Chiavi per dispositivo.
//!
//! Finché tutti i dispositivi di un account condividono una sola chiave, chi
//! ne ruba uno ha gli stessi poteri degli altri: un contatto non può
//! distinguere la revoca vera da una falsa. Qui l'account ha una chiave
//! principale che nasce dal codice di recupero dell'utente e non resta su
//! nessun dispositivo. Firma due cose: il certificato di un dispositivo e la
//! lista delle revoche. Un dispositivo certificato può collegarne un altro
//! (firma lui il certificato successivo della catena), ma non può revocare:
//! per quello serve il codice.

use crate::crypto::{self, AccountIdentity, MlDsaIdentity};
use crate::invite;
use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
use libp2p::{identity::Keypair, PeerId};
use msnnext_protocol::{AccountProof, DeviceCert, RevocationList};
use std::{collections::HashSet, error::Error};
use zeroize::Zeroizing;

/// Parole del codice di recupero: 128 bit di entropia più 4 di controllo.
const CODE_WORDS: usize = 12;
/// Dispositivi collegati uno dall'altro, al massimo.
pub(crate) const MAX_CHAIN: usize = 8;
pub(crate) const MAX_REVOKED: usize = 256;

/// Genera un codice di recupero nuovo: dodici parole della lista degli
/// inviti (bastano le prime quattro lettere di ognuna).
pub(crate) fn generate_code() -> Zeroizing<String> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(entropy.as_mut());
    encode_code(&entropy)
}

fn checksum(entropy: &[u8; 16]) -> u8 {
    blake3::derive_key("msnnext recovery code checksum v1", entropy)[0] >> 4
}

/// 132 bit (128 di entropia, 4 di controllo) in dodici gruppi da 11.
fn encode_code(entropy: &[u8; 16]) -> Zeroizing<String> {
    let mut bits = Zeroizing::new([0u8; 17]);
    bits[..16].copy_from_slice(entropy);
    bits[16] = checksum(entropy) << 4;
    let words = invite::words();
    let mut code = Zeroizing::new(String::new());
    for index in 0..CODE_WORDS {
        let mut value = 0usize;
        for bit in index * 11..index * 11 + 11 {
            value = (value << 1) | usize::from(bits[bit / 8] >> (7 - bit % 8) & 1);
        }
        if index > 0 {
            code.push('-');
        }
        code.push_str(words[value]);
    }
    code
}

fn decode_code(code: &str) -> Result<Zeroizing<[u8; 16]>, &'static str> {
    const INVALID: &str = "codice di recupero non valido";
    let indexes = code
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|part| !part.is_empty())
        .map(|word| invite::word_index(word).ok_or(INVALID))
        .collect::<Result<Vec<_>, _>>()?;
    if indexes.len() != CODE_WORDS {
        return Err(INVALID);
    }
    let mut bits = Zeroizing::new([0u8; 17]);
    for (index, word) in indexes.iter().enumerate() {
        for offset in 0..11 {
            let bit = index * 11 + offset;
            if word >> (10 - offset) & 1 == 1 {
                bits[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
    }
    let mut entropy = Zeroizing::new([0u8; 16]);
    entropy.copy_from_slice(&bits[..16]);
    if checksum(&entropy) != bits[16] >> 4 {
        return Err(INVALID);
    }
    Ok(entropy)
}

pub(crate) fn root_id(classic_public_key: &[u8], ml_dsa_public_key: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"msnnext account root v1");
    hasher.update(classic_public_key);
    hasher.update(ml_dsa_public_key);
    hasher.finalize().to_hex().to_string()
}

fn cert_payload(
    root: &str,
    issuer: &str,
    device: &str,
    ml_dsa_public_key: &[u8],
    issued_at_ms: u64,
) -> Vec<u8> {
    let mut payload = b"msnnext device certificate v1".to_vec();
    for part in [root.as_bytes(), issuer.as_bytes(), device.as_bytes()] {
        payload.extend_from_slice(&(part.len() as u32).to_be_bytes());
        payload.extend_from_slice(part);
    }
    payload.extend_from_slice(&(ml_dsa_public_key.len() as u32).to_be_bytes());
    payload.extend_from_slice(ml_dsa_public_key);
    payload.extend_from_slice(&issued_at_ms.to_be_bytes());
    payload
}

fn revocations_payload(
    root: &str,
    version: u64,
    revoked: &[String],
    not_before_ms: u64,
) -> Vec<u8> {
    let mut payload = b"msnnext device revocations v1".to_vec();
    payload.extend_from_slice(&(root.len() as u32).to_be_bytes());
    payload.extend_from_slice(root.as_bytes());
    payload.extend_from_slice(&version.to_be_bytes());
    payload.extend_from_slice(&not_before_ms.to_be_bytes());
    for peer in revoked {
        payload.extend_from_slice(&(peer.len() as u32).to_be_bytes());
        payload.extend_from_slice(peer.as_bytes());
    }
    payload
}

/// La chiave principale, ricavata dal codice di recupero. Vive solo per il
/// tempo di una firma.
pub(crate) struct RootIdentity(AccountIdentity);

impl RootIdentity {
    pub(crate) fn from_code(code: &str) -> Result<Self, Box<dyn Error>> {
        let entropy = decode_code(code)?;
        let seed = Zeroizing::new(blake3::derive_key(
            "msnnext recovery code root v1",
            entropy.as_ref(),
        ));
        Ok(Self(AccountIdentity::from_account_key(&seed)?))
    }

    /// Solo per i test: una chiave principale da un seme fisso.
    #[cfg(test)]
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(AccountIdentity::from_account_key(seed).unwrap())
    }

    pub(crate) fn public_keys(&self) -> (Vec<u8>, Vec<u8>) {
        self.0.public_keys()
    }

    pub(crate) fn id(&self) -> String {
        let (classic, ml_dsa) = self.public_keys();
        root_id(&classic, &ml_dsa)
    }

    /// Certificato firmato direttamente dalla chiave principale.
    pub(crate) fn certify(
        &self,
        device: PeerId,
        ml_dsa_public_key: &[u8],
        issued_at_ms: u64,
    ) -> Result<DeviceCert, Box<dyn Error>> {
        let id = self.id();
        let device = device.to_string();
        let payload = cert_payload(&id, &id, &device, ml_dsa_public_key, issued_at_ms);
        let (classic_signature, ml_dsa_signature) = self.0.sign_both(&payload)?;
        Ok(DeviceCert {
            device,
            ml_dsa_public_key: ml_dsa_public_key.to_vec(),
            issued_at_ms,
            classic_signature,
            ml_dsa_signature,
        })
    }

    pub(crate) fn revocations(
        &self,
        version: u64,
        mut revoked: Vec<String>,
        not_before_ms: u64,
    ) -> Result<RevocationList, Box<dyn Error>> {
        revoked.sort();
        revoked.dedup();
        revoked.truncate(MAX_REVOKED);
        let payload = revocations_payload(&self.id(), version, &revoked, not_before_ms);
        let (classic_signature, ml_dsa_signature) = self.0.sign_both(&payload)?;
        Ok(RevocationList {
            version,
            revoked,
            not_before_ms,
            classic_signature,
            ml_dsa_signature,
        })
    }
}

/// Un dispositivo già certificato ne collega un altro: firma con le proprie
/// chiavi (quella del peer id e la sua ML-DSA) il certificato successivo.
pub(crate) fn endorse(
    root: &str,
    issuer: &Keypair,
    issuer_ml_dsa: &MlDsaIdentity,
    device: PeerId,
    ml_dsa_public_key: &[u8],
    issued_at_ms: u64,
) -> Result<DeviceCert, Box<dyn Error>> {
    let issuer_peer = PeerId::from(issuer.public()).to_string();
    let device = device.to_string();
    let payload = cert_payload(root, &issuer_peer, &device, ml_dsa_public_key, issued_at_ms);
    Ok(DeviceCert {
        device,
        ml_dsa_public_key: ml_dsa_public_key.to_vec(),
        issued_at_ms,
        classic_signature: issuer.sign(&payload)?,
        ml_dsa_signature: issuer_ml_dsa.sign(&payload)?,
    })
}

/// La chiave Ed25519 di un peer è dentro il suo peer id.
fn peer_public_key(peer: &PeerId) -> Option<libp2p::identity::PublicKey> {
    let multihash: &libp2p::multihash::Multihash<64> = peer.as_ref();
    (multihash.code() == 0)
        .then(|| libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest()).ok())
        .flatten()
}

pub(crate) fn verify_revocations(proof_root: (&[u8], &[u8]), list: &RevocationList) -> bool {
    if list.revoked.len() > MAX_REVOKED || list.revoked.iter().any(|peer| peer.len() > 128) {
        return false;
    }
    let id = root_id(proof_root.0, proof_root.1);
    crypto::verify_both(
        proof_root.0,
        proof_root.1,
        &revocations_payload(&id, list.version, &list.revoked, list.not_before_ms),
        &list.classic_signature,
        &list.ml_dsa_signature,
    )
}

/// Verifica la catena fino a `device` e ritorna i peer che la compongono.
/// Non guarda le revoche: quelle le applica chi chiama, con la lista più
/// recente che conosce.
pub(crate) fn verify_chain(
    proof_root: (&[u8], &[u8]),
    chain: &[DeviceCert],
    device: PeerId,
) -> Option<Vec<PeerId>> {
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return None;
    }
    let id = root_id(proof_root.0, proof_root.1);
    let mut peers = Vec::with_capacity(chain.len());
    let mut issuer: Option<(PeerId, &[u8])> = None;
    for cert in chain {
        let peer = cert.device.parse::<PeerId>().ok()?;
        let valid = match issuer {
            None => crypto::verify_both(
                proof_root.0,
                proof_root.1,
                &cert_payload(
                    &id,
                    &id,
                    &cert.device,
                    &cert.ml_dsa_public_key,
                    cert.issued_at_ms,
                ),
                &cert.classic_signature,
                &cert.ml_dsa_signature,
            ),
            Some((issuer_peer, issuer_ml_dsa)) => {
                let payload = cert_payload(
                    &id,
                    &issuer_peer.to_string(),
                    &cert.device,
                    &cert.ml_dsa_public_key,
                    cert.issued_at_ms,
                );
                peer_public_key(&issuer_peer)
                    .is_some_and(|key| key.verify(&payload, &cert.classic_signature))
                    && MlDsaIdentity::verify(issuer_ml_dsa, &payload, &cert.ml_dsa_signature)
            }
        };
        if !valid || peers.contains(&peer) {
            return None;
        }
        peers.push(peer);
        issuer = Some((peer, &cert.ml_dsa_public_key));
    }
    (peers.last() == Some(&device)).then_some(peers)
}

/// `true` se la catena passa da un dispositivo revocato o contiene un
/// certificato emesso prima del limite: cade anche tutto ciò che quel
/// dispositivo aveva collegato.
pub(crate) fn chain_revoked(
    chain: &[DeviceCert],
    revoked: &HashSet<String>,
    not_before_ms: u64,
) -> bool {
    chain
        .iter()
        .any(|cert| revoked.contains(&cert.device) || cert.issued_at_ms < not_before_ms)
}

/// Esito della verifica di una prova di account.
pub(crate) struct VerifiedProof {
    /// Id dell'account: hash delle chiavi pubbliche principali.
    pub(crate) account: String,
}

/// Verifica catena e firma delle revoche. Non applica le revoche: lo fa chi
/// chiama, con la lista più recente che conosce per quell'account.
pub(crate) fn verify_proof(proof: &AccountProof, device: PeerId) -> Option<VerifiedProof> {
    let keys = (
        proof.classic_public_key.as_slice(),
        proof.ml_dsa_public_key.as_slice(),
    );
    verify_chain(keys, &proof.chain, device)?;
    if !verify_revocations(keys, &proof.revocations) {
        return None;
    }
    Some(VerifiedProof {
        account: root_id(keys.0, keys.1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> (Keypair, MlDsaIdentity, PeerId) {
        let keypair = Keypair::generate_ed25519();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let peer = PeerId::from(keypair.public());
        (keypair, MlDsaIdentity::from_seed(&seed).unwrap(), peer)
    }

    #[test]
    fn recovery_code_round_trips_and_rejects_typos() {
        for _ in 0..50 {
            let code = generate_code();
            assert_eq!(code.split('-').count(), 12);
            let entropy = decode_code(&code).unwrap();
            assert_eq!(*encode_code(&entropy), *code);
            // Maiuscole, spazi e sole prime quattro lettere.
            let sloppy = code
                .split('-')
                .map(|word| word[..4].to_uppercase())
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(*decode_code(&sloppy).unwrap(), *entropy);
        }
        let code = generate_code();
        let mut words = code.split('-').collect::<Vec<_>>();
        let other = invite::words()
            .iter()
            .find(|word| **word != words[3])
            .unwrap();
        words[3] = other;
        // Una parola sbagliata passa il controllo solo una volta su 16.
        let wrong = (0..2048)
            .filter(|index| {
                let mut attempt = words.clone();
                attempt[3] = invite::words()[*index];
                decode_code(&attempt.join("-")).is_ok()
            })
            .count();
        assert!(wrong < 2048 / 8, "controllo troppo debole: {wrong}");
        assert!(decode_code("uno due tre").is_err());
        assert_eq!(
            RootIdentity::from_code(&code).unwrap().id(),
            RootIdentity::from_code(&code.to_uppercase()).unwrap().id()
        );
    }

    #[test]
    fn chain_reaches_devices_linked_by_other_devices() {
        let root = RootIdentity::from_code(&generate_code()).unwrap();
        let keys = root.public_keys();
        let keys = (keys.0.as_slice(), keys.1.as_slice());
        let (pc, pc_ml_dsa, pc_peer) = device();
        let (_, phone_ml_dsa, phone_peer) = device();
        let first = root.certify(pc_peer, pc_ml_dsa.public_key(), 100).unwrap();
        let second = endorse(
            &root.id(),
            &pc,
            &pc_ml_dsa,
            phone_peer,
            phone_ml_dsa.public_key(),
            200,
        )
        .unwrap();
        let chain = vec![first.clone(), second.clone()];
        assert_eq!(
            verify_chain(keys, &chain, phone_peer),
            Some(vec![pc_peer, phone_peer])
        );
        // La catena vale solo per il dispositivo a cui arriva.
        assert_eq!(verify_chain(keys, &chain, pc_peer), None);
        assert_eq!(
            verify_chain(keys, std::slice::from_ref(&second), phone_peer),
            None
        );
        // Un estraneo non può collegare dispositivi a un account altrui.
        let (stranger, stranger_ml_dsa, _) = device();
        let (_, forged_ml_dsa, forged_peer) = device();
        let forged = endorse(
            &root.id(),
            &stranger,
            &stranger_ml_dsa,
            forged_peer,
            forged_ml_dsa.public_key(),
            300,
        )
        .unwrap();
        assert_eq!(
            verify_chain(keys, &[first.clone(), forged], forged_peer),
            None
        );
        // Né cambiare la chiave ML-DSA di un certificato.
        let mut tampered = second;
        tampered.ml_dsa_public_key = stranger_ml_dsa.public_key().to_vec();
        assert_eq!(verify_chain(keys, &[first, tampered], phone_peer), None);
    }

    #[test]
    fn only_the_root_can_revoke_and_revocation_covers_linked_devices() {
        let code = generate_code();
        let root = RootIdentity::from_code(&code).unwrap();
        let keys = root.public_keys();
        let keys = (keys.0.as_slice(), keys.1.as_slice());
        let (stolen, stolen_ml_dsa, stolen_peer) = device();
        let (_, added_ml_dsa, added_peer) = device();
        let chain = vec![
            root.certify(stolen_peer, stolen_ml_dsa.public_key(), 100)
                .unwrap(),
            endorse(
                &root.id(),
                &stolen,
                &stolen_ml_dsa,
                added_peer,
                added_ml_dsa.public_key(),
                200,
            )
            .unwrap(),
        ];
        let list = root
            .revocations(2, vec![stolen_peer.to_string()], 0)
            .unwrap();
        assert!(verify_revocations(keys, &list));
        let revoked = list.revoked.iter().cloned().collect::<HashSet<_>>();
        // Cade anche il dispositivo che quello rubato aveva collegato.
        assert!(chain_revoked(&chain, &revoked, 0));
        assert!(!chain_revoked(&chain, &HashSet::new(), 0));
        // Recupero dell'account: tutto ciò che è stato emesso prima cade.
        assert!(chain_revoked(&chain[..1], &HashSet::new(), 150));

        // Una lista ritoccata, o firmata da un'altra chiave, non vale.
        let mut edited = list.clone();
        edited.revoked.clear();
        assert!(!verify_revocations(keys, &edited));
        let other = RootIdentity::from_code(&generate_code()).unwrap();
        let foreign = other
            .revocations(9, vec![added_peer.to_string()], 0)
            .unwrap();
        assert!(!verify_revocations(keys, &foreign));
    }
}
