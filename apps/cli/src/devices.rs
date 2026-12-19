use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, OsRng},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use libp2p::PeerId;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::HashSet, error::Error, time::Duration};

use crate::{history::SyncRecord, root};
use msnnext_protocol::{
    AccountProof, AttachmentChunk, AttachmentManifest, DeviceCert, EmoticonOffer, EmoticonSpan,
    RevocationList,
};

pub const PAIRING_VALIDITY: Duration = Duration::from_secs(10 * 60);
pub const MAX_SYNC_RECORDS: usize = 500;
/// Tetto ai dispositivi certificati che un account tiene nel proprio stato.
const MAX_ACCOUNT_DEVICES: usize = 32;
const DEVICE_LINK_PREFIX: &str = "msnnext://device/";

/// Chiave a 32 byte dentro i messaggi fra dispositivi: sul filo è identica a
/// un `[u8; 32]`, ma non finisce mai in un log o in un messaggio d'errore
/// tramite `{:?}`.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Secret(pub [u8; 32]);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

impl From<[u8; 32]> for Secret {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Stato pubblico dell'account, uguale su tutti i suoi dispositivi: le chiavi
/// pubbliche principali (quella privata esiste solo nel codice di recupero
/// dell'utente), le revoche firmate e la catena di certificati di ogni
/// dispositivo collegato.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AccountRoot {
    pub classic_public_key: Vec<u8>,
    pub ml_dsa_public_key: Vec<u8>,
    pub revocations: RevocationList,
    pub chains: Vec<Vec<DeviceCert>>,
}

impl AccountRoot {
    fn keys(&self) -> (&[u8], &[u8]) {
        (&self.classic_public_key, &self.ml_dsa_public_key)
    }

    pub fn id(&self) -> String {
        root::root_id(&self.classic_public_key, &self.ml_dsa_public_key)
    }

    pub fn chain_for(&self, peer: PeerId) -> Option<&Vec<DeviceCert>> {
        let peer = peer.to_string();
        self.chains
            .iter()
            .find(|chain| chain.last().is_some_and(|cert| cert.device == peer))
    }

    /// La prova che `peer` presenta ai contatti.
    pub fn proof_for(&self, peer: PeerId) -> Option<AccountProof> {
        Some(AccountProof {
            classic_public_key: self.classic_public_key.clone(),
            ml_dsa_public_key: self.ml_dsa_public_key.clone(),
            chain: self.chain_for(peer)?.clone(),
            revocations: self.revocations.clone(),
        })
    }

    pub fn revoked(&self) -> HashSet<String> {
        self.revocations.revoked.iter().cloned().collect()
    }

    /// `true` se `peer` ha una catena valida e non revocata.
    pub fn trusts(&self, peer: PeerId) -> bool {
        self.chain_for(peer).is_some_and(|chain| {
            root::verify_chain(self.keys(), chain, peer).is_some()
                && !root::chain_revoked(chain, &self.revoked(), self.revocations.not_before_ms)
        })
    }

    /// Scarta le catene non valide o revocate. `false` se le revoche non sono
    /// firmate dalla chiave principale: lo stato intero non è credibile.
    pub fn sanitize(&mut self) -> bool {
        if !root::verify_revocations(self.keys(), &self.revocations) {
            return false;
        }
        let keys = (
            self.classic_public_key.clone(),
            self.ml_dsa_public_key.clone(),
        );
        let revoked = self.revoked();
        let not_before_ms = self.revocations.not_before_ms;
        let mut seen = HashSet::new();
        self.chains.retain(|chain| {
            let Some(device) = chain
                .last()
                .and_then(|cert| cert.device.parse::<PeerId>().ok())
            else {
                return false;
            };
            seen.len() < MAX_ACCOUNT_DEVICES
                && root::verify_chain((&keys.0, &keys.1), chain, device).is_some()
                && !root::chain_revoked(chain, &revoked, not_before_ms)
                && seen.insert(device)
        });
        self.chains.sort_by(|left, right| {
            left.last()
                .map(|c| &c.device)
                .cmp(&right.last().map(|c| &c.device))
        });
        true
    }

    pub fn add_chain(&mut self, chain: Vec<DeviceCert>) {
        let device = chain.last().map(|cert| cert.device.clone());
        self.chains
            .retain(|known| known.last().map(|cert| cert.device.clone()) != device);
        self.chains.push(chain);
    }

    /// Unisce lo stato ricevuto da un altro dispositivo: vale la lista di
    /// revoche più recente e si sommano le catene ancora valide. Ritorna
    /// `true` se qualcosa è cambiato.
    pub fn merge(&mut self, mut other: AccountRoot) -> bool {
        if other.id() != self.id() || !other.sanitize() {
            return false;
        }
        let before = self.stamp();
        if other.revocations.version > self.revocations.version {
            self.revocations = other.revocations.clone();
        }
        self.sanitize();
        for chain in other.chains {
            let known = chain
                .last()
                .and_then(|cert| cert.device.parse::<PeerId>().ok())
                .is_some_and(|device| self.chain_for(device).is_some());
            if !known {
                self.chains.push(chain);
            }
        }
        self.sanitize();
        self.stamp() != before
    }

    /// Impronta dello stato: due dispositivi con la stessa impronta non hanno
    /// nulla da scambiarsi.
    pub fn stamp(&self) -> [u8; 32] {
        cbor4ii::serde::to_vec(Vec::new(), self)
            .map(|bytes| *blake3::hash(&bytes).as_bytes())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceDescriptor {
    pub peer_id: String,
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PairingLink {
    pub version: u8,
    pub inviter: DeviceDescriptor,
    pub secret: Secret,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SealedDeviceMessage {
    pub version: u8,
    pub key_id: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum DeviceRequest {
    Pair {
        device: DeviceDescriptor,
        records: Vec<SyncRecord>,
        /// Chiave ML-DSA del dispositivo che si collega: finisce nel suo
        /// certificato.
        ml_dsa_public_key: Vec<u8>,
    },
    Sync {
        device: DeviceDescriptor,
        after_seq: u64,
        records: Vec<SyncRecord>,
        /// Impronta dello stato dell'account di chi chiede: se è diversa, la
        /// risposta porta lo stato di chi risponde.
        root_stamp: [u8; 32],
    },
    /// Chiede a un dispositivo collegato di consegnare un messaggio di testo a
    /// un contatto che il dispositivo mittente non riesce a raggiungere.
    RelayText {
        target: String,
        id: [u8; 16],
        text: String,
        /// Assenti nelle richieste dei client precedenti: il dispositivo che
        /// consegna usa allora i propri trigger.
        #[serde(default)]
        emoticons: Vec<EmoticonSpan>,
        #[serde(default)]
        offers: Vec<EmoticonOffer>,
    },
    /// Un dispositivo dell'account ne ha revocati altri e ha cambiato la
    /// chiave di sincronizzazione. Sigillato con la chiave precedente: chi lo
    /// riceve lo applica solo se le revoche sono firmate dalla chiave
    /// principale e chi lo manda è ancora un dispositivo valido.
    RotateAccount { rotation: AccountRotation },
    /// Chiede a un proprio dispositivo un allegato che qui manca: senza
    /// `index` la descrizione del file, con `index` quel pezzo.
    FetchAttachment { id: [u8; 32], index: Option<u32> },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RevokedDevice {
    pub peer_id: String,
    pub name: String,
}

/// Nuova chiave di sincronizzazione e stato dell'account con le revoche
/// firmate dalla chiave principale.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountRotation {
    pub account_key: Secret,
    pub revoked: Vec<RevokedDevice>,
    pub root: AccountRoot,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum DeviceResponse {
    Paired {
        account_key: Secret,
        root: AccountRoot,
        devices: Vec<DeviceDescriptor>,
        records: Vec<SyncRecord>,
        latest_seq: u64,
        accepted_through: u64,
    },
    Synced {
        /// Presente solo se l'impronta della richiesta era diversa.
        root: Option<AccountRoot>,
        records: Vec<SyncRecord>,
        latest_seq: u64,
        accepted_through: u64,
    },
    Rejected(String),
    /// Esito di una richiesta RelayText: consegnato/accodato dal dispositivo.
    RelayResult {
        id: [u8; 16],
        delivered: bool,
    },
    /// La rotazione è arrivata.
    RotationPending,
    /// Risposta a un Sync sigillato con una chiave di account ritirata: il
    /// dispositivo che lo manda deve prima adottare la chiave nuova.
    RotationRequired {
        rotation: AccountRotation,
    },
    AttachmentManifest(AttachmentManifest),
    AttachmentChunk(AttachmentChunk),
}

pub fn create_pairing_link(
    inviter: DeviceDescriptor,
    now_ms: u64,
) -> Result<(String, PairingLink), Box<dyn Error>> {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let link = PairingLink {
        version: 1,
        inviter,
        secret: secret.into(),
        expires_at_ms: now_ms + PAIRING_VALIDITY.as_millis() as u64,
    };
    let encoded = cbor4ii::serde::to_vec(Vec::new(), &link)?;
    Ok((
        format!("{DEVICE_LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(encoded)),
        link,
    ))
}

pub fn parse_pairing_link(value: &str, now_ms: u64) -> Result<PairingLink, Box<dyn Error>> {
    let encoded = value
        .trim()
        .strip_prefix(DEVICE_LINK_PREFIX)
        .ok_or("link dispositivo non valido")?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
    let link: PairingLink = cbor4ii::serde::from_slice(&bytes)?;
    if link.version != 1 || link.expires_at_ms < now_ms {
        return Err("link dispositivo scaduto o non supportato".into());
    }
    if link.inviter.peer_id.parse::<libp2p::PeerId>().is_err()
        || link.inviter.name.trim().is_empty()
        || link.inviter.addresses.is_empty()
    {
        return Err("link dispositivo incompleto".into());
    }
    for address in &link.inviter.addresses {
        address.parse::<libp2p::Multiaddr>()?;
    }
    Ok(link)
}

pub fn key_id(key: &[u8; 32]) -> [u8; 16] {
    let hash = blake3::hash(key);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

pub fn seal<T: Serialize>(
    key: &[u8; 32],
    value: &T,
) -> Result<SealedDeviceMessage, Box<dyn Error>> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let plaintext = cbor4ii::serde::to_vec(Vec::new(), value)?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| "cifratura sincronizzazione fallita")?;
    Ok(SealedDeviceMessage {
        version: 1,
        key_id: key_id(key),
        nonce,
        ciphertext,
    })
}

pub fn open<T: DeserializeOwned>(
    key: &[u8; 32],
    message: &SealedDeviceMessage,
) -> Result<T, Box<dyn Error>> {
    if message.version != 1 || message.key_id != key_id(key) {
        return Err("chiave sincronizzazione non riconosciuta".into());
    }
    let plaintext = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&message.nonce),
            message.ciphertext.as_ref(),
        )
        .map_err(|_| "sincronizzazione non autenticata")?;
    Ok(cbor4ii::serde::from_slice(&plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit #25: tanti messaggi lunghi superavano il limite di 1 MiB del
    /// codec cbor e il sync si bloccava.
    #[test]
    fn sync_batches_fit_the_request_limit() {
        let path =
            std::env::temp_dir().join(format!("msnnext-sync-size-{}.db", std::process::id()));
        std::fs::remove_file(&path).ok();
        let history = crate::history::History::open(&path, [9; 32]).unwrap();
        let long = "é".repeat(msnnext_protocol::MAX_TEXT_BYTES / 2);
        // 150 messaggi da 16 KB bastano a superare 1 MiB di parecchio.
        for index in 0..150 {
            history
                .record("alice", "in", "text", &long, index as u64)
                .unwrap();
        }
        let mut cursor = 0;
        let mut batches = 0;
        loop {
            let records = history
                .sync_records_since(cursor, MAX_SYNC_RECORDS)
                .unwrap();
            let Some(last) = records.last() else { break };
            cursor = last.seq;
            batches += 1;
            let request = DeviceRequest::Sync {
                device: DeviceDescriptor {
                    peer_id: "peer".into(),
                    name: "PC".into(),
                    addresses: Vec::new(),
                },
                after_seq: 0,
                records,
                root_stamp: [0; 32],
            };
            let sealed = seal(&[1; 32], &request).unwrap();
            let encoded = cbor4ii::serde::to_vec(Vec::new(), &sealed).unwrap();
            assert!(
                encoded.len() < 1024 * 1024,
                "batch da {} byte",
                encoded.len()
            );
        }
        assert!(batches > 1);
        assert_eq!(cursor, history.latest_sync_seq().unwrap());
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn pairing_links_expire_and_round_trip() {
        let descriptor = DeviceDescriptor {
            peer_id: libp2p::identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id()
                .to_string(),
            name: "Portatile".into(),
            addresses: vec!["/ip4/127.0.0.1/udp/4040/quic-v1".into()],
        };
        let (encoded, link) = create_pairing_link(descriptor, 100).unwrap();
        assert_eq!(
            parse_pairing_link(&encoded, 101).unwrap().secret,
            link.secret
        );
        assert!(parse_pairing_link(&encoded, link.expires_at_ms + 1).is_err());
    }

    #[test]
    fn sealed_messages_require_the_same_key() {
        let message = seal(&[7; 32], &"cronologia").unwrap();
        assert_eq!(open::<String>(&[7; 32], &message).unwrap(), "cronologia");
        assert!(open::<String>(&[8; 32], &message).is_err());
    }
}
