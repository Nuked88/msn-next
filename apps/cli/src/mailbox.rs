//! Casella offline: un messaggio per un contatto non raggiungibile viene
//! lasciato, cifrato, sul relay, che lo consegna al destinatario quando torna.
//!
//! Il relay vede solo per chi è il messaggio e quanto pesa. Il contenuto è
//! cifrato per la chiave di casella del destinatario (X25519 + ML-KEM-768,
//! annunciata dentro il canale cifrato) e firmato dal mittente con la chiave
//! del peer id e con quella ML-DSA già fissata nell'handshake.
//!
//! A differenza di una sessione, qui non c'è scambio interattivo: la
//! segretezza futura dipende dal ricambio periodico della chiave di casella
//! (`ROTATE_AFTER_MS`), non da ogni singolo messaggio.

use crate::crypto::MlDsaIdentity;
use aws_lc_rs::{
    agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519},
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
    rand::SystemRandom,
};
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, OsRng, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use msnnext_protocol::{ChatEvent, MailboxKey};
use serde::{Deserialize, Serialize};
use std::error::Error;
use zeroize::Zeroizing;

const VERSION: u16 = 1;
/// Dopo quanto la chiave di casella viene sostituita da una nuova.
pub(crate) const ROTATE_AFTER_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Per quanto una chiave sostituita decifra ancora (messaggi già depositati).
pub(crate) const KEEP_RETIRED_MS: u64 = 45 * 24 * 60 * 60 * 1000;
/// Dimensione massima di un messaggio depositato.
pub(crate) const MAX_BLOB_BYTES: usize = 96 * 1024;

/// Richieste al relay. `Fetch` e `Ack` valgono per il peer che le manda: la
/// connessione libp2p ne autentica il peer id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum MailboxRequest {
    Put {
        recipient: String,
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    },
    Fetch,
    Ack {
        ids: Vec<[u8; 16]>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum MailboxResponse {
    Stored,
    Messages(Vec<StoredMessage>),
    Done,
    Rejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredMessage {
    pub(crate) id: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub(crate) blob: Vec<u8>,
}

/// Parte segreta di una chiave di casella, conservata nella cronologia cifrata.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct MailboxSecret {
    pub(crate) created_at_ms: u64,
    x25519: [u8; 32],
    #[serde(with = "serde_bytes")]
    ml_kem: Vec<u8>,
    /// La parte pubblica va tenuta accanto: una chiave ML-KEM ricaricata
    /// dai suoi byte segreti non sa più ricavarla.
    #[serde(with = "serde_bytes")]
    ml_kem_public: Vec<u8>,
}

impl MailboxSecret {
    pub(crate) fn generate(now_ms: u64) -> Result<Self, Box<dyn Error>> {
        let mut x25519 = [0u8; 32];
        OsRng.fill_bytes(&mut x25519);
        let key = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| "generazione chiave di casella fallita")?;
        let ml_kem = key
            .key_bytes()
            .map_err(|_| "chiave di casella non esportabile")?
            .as_ref()
            .to_vec();
        let ml_kem_public = key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| "chiave di casella non esportabile")?
            .as_ref()
            .to_vec();
        Ok(Self {
            created_at_ms: now_ms,
            x25519,
            ml_kem,
            ml_kem_public,
        })
    }

    pub(crate) fn public(&self) -> Result<MailboxKey, Box<dyn Error>> {
        let x25519 = PrivateKey::from_private_key(&X25519, &self.x25519)
            .map_err(|_| "chiave di casella non valida")?
            .compute_public_key()
            .map_err(|_| "chiave di casella non valida")?
            .as_ref()
            .try_into()
            .map_err(|_| "chiave di casella non valida")?;
        Ok(MailboxKey {
            x25519,
            ml_kem: self.ml_kem_public.clone(),
        })
    }
}

/// Busta depositata sul relay.
#[derive(Serialize, Deserialize)]
struct Sealed {
    version: u16,
    x25519_public_key: [u8; 32],
    #[serde(with = "serde_bytes")]
    ml_kem_ciphertext: Vec<u8>,
    nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// Contenuto cifrato: l'evento e chi lo manda, con le sue firme.
#[derive(Serialize, Deserialize)]
struct Letter {
    /// Chiave pubblica del peer id del mittente (protobuf libp2p).
    #[serde(with = "serde_bytes")]
    sender_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_dsa_public_key: Vec<u8>,
    sent_at_ms: u64,
    #[serde(with = "serde_bytes")]
    event: Vec<u8>,
    #[serde(with = "serde_bytes")]
    classic_signature: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ml_dsa_signature: Vec<u8>,
}

/// Un messaggio aperto dalla casella. Il chiamante deve ancora controllare
/// che `ml_dsa_public_key` sia quella fissata per `sender`.
pub(crate) struct Opened {
    pub(crate) sender: PeerId,
    pub(crate) ml_dsa_public_key: Vec<u8>,
    pub(crate) sent_at_ms: u64,
    pub(crate) event: ChatEvent,
}

/// Ciò che le firme coprono: mittente, destinatario, le chiavi effimere di
/// questa busta e l'evento. Una busta non si può riusare per un altro
/// destinatario né con un'altra cifratura.
fn transcript(
    sender: PeerId,
    recipient: PeerId,
    x25519_public_key: &[u8; 32],
    ml_kem_ciphertext: &[u8],
    sent_at_ms: u64,
    event: &[u8],
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key("msnnext mailbox letter v1");
    for part in [
        sender.to_bytes().as_slice(),
        recipient.to_bytes().as_slice(),
        x25519_public_key,
        ml_kem_ciphertext,
        &sent_at_ms.to_be_bytes(),
        event,
    ] {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().as_bytes().to_vec()
}

fn seal_key(
    ml_kem_secret: &[u8],
    x25519_secret: &[u8],
    x25519_public_key: &[u8; 32],
    ml_kem_ciphertext: &[u8],
    recipient: PeerId,
) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new(Vec::new());
    material.extend_from_slice(ml_kem_secret);
    material.extend_from_slice(x25519_secret);
    material.extend_from_slice(x25519_public_key);
    material.extend_from_slice(ml_kem_ciphertext);
    material.extend_from_slice(&recipient.to_bytes());
    Zeroizing::new(blake3::derive_key(
        "msnnext mailbox X25519MLKEM768 key v1",
        &material,
    ))
}

/// Cifra `event` per la casella di `recipient` e lo firma come `identity`.
pub(crate) fn seal(
    identity: &Keypair,
    ml_dsa: &MlDsaIdentity,
    recipient: PeerId,
    recipient_key: &MailboxKey,
    event: &ChatEvent,
    sent_at_ms: u64,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let failed = |_| "cifratura per la casella fallita";
    let (ml_kem_ciphertext, ml_kem_secret) =
        EncapsulationKey::new(&ML_KEM_768, &recipient_key.ml_kem)
            .map_err(|_| "chiave di casella del contatto non valida")?
            .encapsulate()
            .map_err(failed)?;
    let ephemeral = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).map_err(failed)?;
    let x25519_public_key: [u8; 32] = ephemeral
        .compute_public_key()
        .map_err(failed)?
        .as_ref()
        .try_into()
        .map_err(|_| "cifratura per la casella fallita")?;
    let x25519_secret = agreement::agree_ephemeral(
        ephemeral,
        UnparsedPublicKey::new(&X25519, recipient_key.x25519),
        "cifratura per la casella fallita",
        |secret| Ok(Zeroizing::new(secret.to_vec())),
    )?;
    let sender = PeerId::from(identity.public());
    let event = cbor4ii::serde::to_vec(Vec::new(), event)?;
    let signed = transcript(
        sender,
        recipient,
        &x25519_public_key,
        ml_kem_ciphertext.as_ref(),
        sent_at_ms,
        &event,
    );
    let letter = Letter {
        sender_public_key: identity.public().encode_protobuf(),
        ml_dsa_public_key: ml_dsa.public_key().to_vec(),
        sent_at_ms,
        event,
        classic_signature: identity.sign(&signed)?,
        ml_dsa_signature: ml_dsa.sign(&signed)?,
    };
    let key = seal_key(
        ml_kem_secret.as_ref(),
        &x25519_secret,
        &x25519_public_key,
        ml_kem_ciphertext.as_ref(),
        recipient,
    );
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &cbor4ii::serde::to_vec(Vec::new(), &letter)?,
                aad: b"msnnext mailbox v1",
            },
        )
        .map_err(|_| "cifratura per la casella fallita")?;
    let blob = cbor4ii::serde::to_vec(
        Vec::new(),
        &Sealed {
            version: VERSION,
            x25519_public_key,
            ml_kem_ciphertext: ml_kem_ciphertext.as_ref().to_vec(),
            nonce,
            ciphertext,
        },
    )?;
    if blob.len() > MAX_BLOB_BYTES {
        return Err("messaggio troppo grande per la casella".into());
    }
    Ok(blob)
}

/// Apre una busta con una delle chiavi di casella di questo dispositivo e
/// verifica le firme del mittente.
pub(crate) fn open(
    secrets: &[MailboxSecret],
    recipient: PeerId,
    blob: &[u8],
) -> Result<Opened, Box<dyn Error>> {
    let sealed: Sealed = cbor4ii::serde::from_slice(blob)?;
    if sealed.version != VERSION {
        return Err("versione della casella non supportata".into());
    }
    let letter = secrets
        .iter()
        .find_map(|secret| open_with(secret, recipient, &sealed).ok())
        .ok_or("messaggio della casella non decifrabile")?;
    let public_key = PublicKey::try_decode_protobuf(&letter.sender_public_key)?;
    let sender = PeerId::from(&public_key);
    let signed = transcript(
        sender,
        recipient,
        &sealed.x25519_public_key,
        &sealed.ml_kem_ciphertext,
        letter.sent_at_ms,
        &letter.event,
    );
    if !public_key.verify(&signed, &letter.classic_signature)
        || !MlDsaIdentity::verify(&letter.ml_dsa_public_key, &signed, &letter.ml_dsa_signature)
    {
        return Err("firma del messaggio della casella non valida".into());
    }
    Ok(Opened {
        sender,
        ml_dsa_public_key: letter.ml_dsa_public_key,
        sent_at_ms: letter.sent_at_ms,
        event: cbor4ii::serde::from_slice(&letter.event)?,
    })
}

fn open_with(
    secret: &MailboxSecret,
    recipient: PeerId,
    sealed: &Sealed,
) -> Result<Letter, Box<dyn Error>> {
    let failed = |_| "messaggio della casella non decifrabile";
    let ml_kem_secret = DecapsulationKey::new(&ML_KEM_768, &secret.ml_kem)
        .map_err(|_| "chiave di casella non valida")?
        .decapsulate(Ciphertext::from(sealed.ml_kem_ciphertext.as_slice()))
        .map_err(failed)?;
    let private = PrivateKey::from_private_key(&X25519, &secret.x25519)
        .map_err(|_| "chiave di casella non valida")?;
    let x25519_secret = agreement::agree(
        &private,
        UnparsedPublicKey::new(&X25519, sealed.x25519_public_key),
        "messaggio della casella non decifrabile",
        |secret| Ok(Zeroizing::new(secret.to_vec())),
    )?;
    let key = seal_key(
        ml_kem_secret.as_ref(),
        &x25519_secret,
        &sealed.x25519_public_key,
        &sealed.ml_kem_ciphertext,
        recipient,
    );
    let plaintext = XChaCha20Poly1305::new((&*key).into())
        .decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad: b"msnnext mailbox v1",
            },
        )
        .map_err(|_| "messaggio della casella non decifrabile")?;
    Ok(cbor4ii::serde::from_slice(&plaintext)?)
}

/// Identificatore di una busta sul relay: stesso contenuto, stesso id.
pub(crate) fn blob_id(blob: &[u8]) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&blake3::hash(blob).as_bytes()[..16]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use msnnext_protocol::TextMessage;

    fn text(body: &str) -> ChatEvent {
        ChatEvent::Text(TextMessage {
            text: body.into(),
            emoticons: Vec::new(),
            id: [7; 16],
            timestamp_ms: 1,
            reply_to: None,
            edited_at_ms: 0,
        })
    }

    #[test]
    fn a_letter_opens_only_for_its_recipient_and_keeps_the_sender() {
        let alice = Keypair::generate_ed25519();
        let alice_ml_dsa = MlDsaIdentity::from_seed(&[1; 32]).unwrap();
        let bob = PeerId::from(Keypair::generate_ed25519().public());
        let bob_secret = MailboxSecret::generate(10).unwrap();
        let blob = seal(
            &alice,
            &alice_ml_dsa,
            bob,
            &bob_secret.public().unwrap(),
            &text("a dopo"),
            42,
        )
        .unwrap();

        let opened = open(std::slice::from_ref(&bob_secret), bob, &blob).unwrap();
        assert_eq!(opened.sender, PeerId::from(alice.public()));
        assert_eq!(opened.ml_dsa_public_key, alice_ml_dsa.public_key());
        assert_eq!(opened.sent_at_ms, 42);
        assert_eq!(opened.event, text("a dopo"));

        // Un'altra chiave, o un altro destinatario, non la apre.
        let other = MailboxSecret::generate(11).unwrap();
        assert!(open(std::slice::from_ref(&other), bob, &blob).is_err());
        let mallory = PeerId::from(Keypair::generate_ed25519().public());
        assert!(open(std::slice::from_ref(&bob_secret), mallory, &blob).is_err());
        // Una chiave sostituita ma ancora conservata sì.
        assert!(open(&[other, bob_secret.clone()], bob, &blob).is_ok());
        // Manomessa: rifiutata.
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(std::slice::from_ref(&bob_secret), bob, &tampered).is_err());
        assert_eq!(blob_id(&blob), blob_id(&blob.clone()));
    }
}
