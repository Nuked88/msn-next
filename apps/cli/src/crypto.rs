use aws_lc_rs::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
    rand::SystemRandom,
    signature::{KeyPair, VerificationAlgorithm},
    unstable::signature::{PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING},
};
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, OsRng, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use libp2p::{identity::ed25519, PeerId};
use msnnext_protocol::{AccountProof, AccountRotation};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const HYBRID_HANDSHAKE_VERSION: u16 = 1;
const RATCHET_VERSION: u16 = 1;
/// Chiavi di messaggi saltati conservate per la consegna fuori ordine. Oltre
/// questo numero si scartano le più vecchie: quei messaggi, se arrivano,
/// vengono rifiutati, ma la sessione continua ad avanzare.
const MAX_SKIPPED_MESSAGE_KEYS: u64 = 64;
/// Buco massimo accettato in un singolo salto in avanti. Un salto più grande
/// viene rifiutato e il mittente rifà l'handshake.
const MAX_MESSAGE_GAP: u64 = 4096;

pub(crate) struct MlDsaIdentity(PqdsaKeyPair);

impl MlDsaIdentity {
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self, Box<dyn Error>> {
        Ok(Self(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)?))
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let length = self.0.sign(message, &mut signature)?;
        signature.truncate(length);
        Ok(signature)
    }

    pub(crate) fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        ML_DSA_65.verify_sig(public_key, message, signature).is_ok()
    }
}

/// Identità dell'account (non del singolo dispositivo): derivata dalla chiave
/// di account condivisa fra i dispositivi collegati. Firma un certificato per
/// ogni dispositivo, così i contatti riconoscono i dispositivi di un account
/// già noto senza doverli approvare di nuovo. La chiave di account non lascia
/// mai il dispositivo: viaggiano solo chiavi pubbliche e firme.
pub(crate) struct AccountIdentity {
    classic: ed25519::Keypair,
    ml_dsa: MlDsaIdentity,
}

impl AccountIdentity {
    pub(crate) fn from_account_key(account_key: &[u8; 32]) -> Result<Self, Box<dyn Error>> {
        let mut classic_seed = blake3::derive_key("msnnext account identity v1", account_key);
        let classic =
            ed25519::Keypair::from(ed25519::SecretKey::try_from_bytes(&mut classic_seed)?);
        classic_seed.zeroize();
        let ml_dsa_seed =
            Zeroizing::new(blake3::derive_key("msnnext account ml-dsa v1", account_key));
        let ml_dsa = MlDsaIdentity::from_seed(&ml_dsa_seed)?;
        Ok(Self { classic, ml_dsa })
    }

    /// Identificatore stabile dell'account: hash delle due chiavi pubbliche.
    pub(crate) fn id(&self) -> String {
        account_id(&self.classic.public().to_bytes(), self.ml_dsa.public_key())
    }

    pub(crate) fn proof(&self, device: PeerId) -> Result<AccountProof, Box<dyn Error>> {
        let classic_public_key = self.classic.public().to_bytes().to_vec();
        let ml_dsa_public_key = self.ml_dsa.public_key().to_vec();
        let payload = account_proof_payload(&classic_public_key, &ml_dsa_public_key, device);
        Ok(AccountProof {
            classic_signature: self.classic.sign(&payload),
            ml_dsa_signature: self.ml_dsa.sign(&payload)?,
            classic_public_key,
            ml_dsa_public_key,
            rotations: Vec::new(),
        })
    }

    /// Avviso di rotazione firmato da QUESTA identità (quella ritirata):
    /// indica l'account `successor` e i dispositivi revocati.
    pub(crate) fn rotation(
        &self,
        successor: &str,
        revoked: Vec<String>,
    ) -> Result<AccountRotation, Box<dyn Error>> {
        let classic_public_key = self.classic.public().to_bytes().to_vec();
        let ml_dsa_public_key = self.ml_dsa.public_key().to_vec();
        let payload =
            account_rotation_payload(&classic_public_key, &ml_dsa_public_key, successor, &revoked);
        Ok(AccountRotation {
            classic_signature: self.classic.sign(&payload),
            ml_dsa_signature: self.ml_dsa.sign(&payload)?,
            classic_public_key,
            ml_dsa_public_key,
            revoked,
        })
    }
}

/// Verifica che `rotation` indichi proprio `successor` e restituisce l'id
/// dell'account ritirato che l'ha firmata.
pub(crate) fn verify_account_rotation(
    rotation: &AccountRotation,
    successor: &str,
) -> Option<String> {
    if rotation.revoked.len() > MAX_ROTATION_REVOKED
        || rotation.revoked.iter().any(|peer| peer.len() > 128)
    {
        return None;
    }
    let payload = account_rotation_payload(
        &rotation.classic_public_key,
        &rotation.ml_dsa_public_key,
        successor,
        &rotation.revoked,
    );
    let classic = ed25519::PublicKey::try_from_bytes(&rotation.classic_public_key).ok()?;
    if !classic.verify(&payload, &rotation.classic_signature) {
        return None;
    }
    if !MlDsaIdentity::verify(
        &rotation.ml_dsa_public_key,
        &payload,
        &rotation.ml_dsa_signature,
    ) {
        return None;
    }
    Some(account_id(
        &rotation.classic_public_key,
        &rotation.ml_dsa_public_key,
    ))
}

/// Dispositivi revocati elencati in un avviso di rotazione, al massimo.
pub(crate) const MAX_ROTATION_REVOKED: usize = 32;

fn account_rotation_payload(
    classic: &[u8],
    ml_dsa: &[u8],
    successor: &str,
    revoked: &[String],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(classic.len() + ml_dsa.len() + 256);
    payload.extend_from_slice(b"msnnext account rotation v1");
    payload.extend_from_slice(classic);
    payload.extend_from_slice(ml_dsa);
    payload.extend_from_slice(&(successor.len() as u32).to_be_bytes());
    payload.extend_from_slice(successor.as_bytes());
    for peer in revoked {
        payload.extend_from_slice(&(peer.len() as u32).to_be_bytes());
        payload.extend_from_slice(peer.as_bytes());
    }
    payload
}

/// Verifica che `proof` certifichi proprio `device` e restituisce l'id
/// dell'account. Il peer id firmato impedisce di riusare la prova di un altro
/// dispositivo: chi la rigioca da un peer diverso fallisce la verifica.
pub(crate) fn verify_account_proof(proof: &AccountProof, device: PeerId) -> Option<String> {
    let payload =
        account_proof_payload(&proof.classic_public_key, &proof.ml_dsa_public_key, device);
    let classic = ed25519::PublicKey::try_from_bytes(&proof.classic_public_key).ok()?;
    if !classic.verify(&payload, &proof.classic_signature) {
        return None;
    }
    if !MlDsaIdentity::verify(&proof.ml_dsa_public_key, &payload, &proof.ml_dsa_signature) {
        return None;
    }
    Some(account_id(
        &proof.classic_public_key,
        &proof.ml_dsa_public_key,
    ))
}

fn account_proof_payload(classic: &[u8], ml_dsa: &[u8], device: PeerId) -> Vec<u8> {
    let mut payload = Vec::with_capacity(classic.len() + ml_dsa.len() + 64);
    payload.extend_from_slice(b"msnnext account device v1");
    payload.extend_from_slice(classic);
    payload.extend_from_slice(ml_dsa);
    payload.extend_from_slice(&device.to_bytes());
    payload
}

fn account_id(classic: &[u8], ml_dsa: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"msnnext account id v1");
    hasher.update(classic);
    hasher.update(ml_dsa);
    hasher.finalize().to_hex().to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HybridClientHello {
    pub(crate) version: u16,
    pub(crate) ml_kem_public_key: Vec<u8>,
    pub(crate) x25519_public_key: [u8; 32],
    /// Firma ML-DSA dell'hello. `default`: i client più vecchi non la inviano.
    #[serde(default)]
    pub(crate) auth: Option<HandshakeAuth>,
    /// Rinnovo di una sessione già attiva: il responder tiene la vecchia
    /// finché non riceve il primo messaggio cifrato con la nuova.
    #[serde(default)]
    pub(crate) rekey: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HybridServerHello {
    pub(crate) version: u16,
    pub(crate) ml_kem_ciphertext: Vec<u8>,
    pub(crate) x25519_public_key: [u8; 32],
    #[serde(default)]
    pub(crate) auth: Option<HandshakeAuth>,
}

/// Autenticazione post-quantum dell'handshake: la chiave ML-DSA del
/// dispositivo firma le chiavi effimere e i due peer id. Senza questa firma
/// l'identità del peer veniva solo da Noise/Ed25519, che un attaccante
/// quantistico può falsificare.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HandshakeAuth {
    pub(crate) ml_dsa_public_key: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// Esito di un handshake: la chiave di sessione e, se il peer ha firmato,
/// la sua chiave pubblica ML-DSA già verificata (da confrontare con quella
/// fissata per quel peer).
pub(crate) struct Handshaked {
    pub(crate) key: SessionKey,
    pub(crate) peer_ml_dsa_key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum HybridResponse {
    Accepted(HybridServerHello),
    Rejected(String),
}

pub(crate) struct HybridInitiator {
    ml_kem_private_key: DecapsulationKey,
    x25519_private_key: EphemeralPrivateKey,
    client_hello: HybridClientHello,
    initiator_peer: PeerId,
    responder_peer: PeerId,
}

#[derive(ZeroizeOnDrop)]
pub(crate) struct SessionKey([u8; 32]);

impl SessionKey {
    #[cfg(test)]
    pub(crate) fn random_for_test() -> Self {
        let mut key = [0; 32];
        OsRng.fill_bytes(&mut key);
        Self(key)
    }

    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RatchetMessage {
    pub(crate) version: u16,
    pub(crate) number: u64,
    pub(crate) nonce: [u8; 24],
    pub(crate) ciphertext: Vec<u8>,
}

#[derive(ZeroizeOnDrop)]
pub(crate) struct RatchetSession {
    send_chain: [u8; 32],
    receive_chain: [u8; 32],
    send_number: u64,
    receive_number: u64,
    skipped_message_keys: Vec<(u64, [u8; 32])>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RatchetError {
    UnsupportedVersion,
    OutOfOrder,
    Authentication,
}

impl fmt::Display for RatchetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => formatter.write_str("versione ratchet non supportata"),
            Self::OutOfOrder => formatter.write_str("numero messaggio ratchet non valido"),
            Self::Authentication => formatter.write_str("autenticazione messaggio fallita"),
        }
    }
}

impl Error for RatchetError {}

impl RatchetSession {
    pub(crate) fn new(root: SessionKey, local_peer: PeerId, remote_peer: PeerId) -> Self {
        let (initiator, responder) = if should_initiate(local_peer, remote_peer) {
            (local_peer, remote_peer)
        } else {
            (remote_peer, local_peer)
        };
        let mut material = Zeroizing::new(Vec::with_capacity(32 + 2 * 64));
        material.extend_from_slice(&root.0);
        material.extend_from_slice(&initiator.to_bytes());
        material.extend_from_slice(&responder.to_bytes());
        let initiator_send = blake3::derive_key("msnnext ratchet initiator send v1", &material);
        let responder_send = blake3::derive_key("msnnext ratchet responder send v1", &material);
        let (send_chain, receive_chain) = if local_peer == initiator {
            (initiator_send, responder_send)
        } else {
            (responder_send, initiator_send)
        };
        Self {
            send_chain,
            receive_chain,
            send_number: 0,
            receive_number: 0,
            skipped_message_keys: Vec::new(),
        }
    }

    /// Messaggi cifrati o decifrati con questa sessione: oltre una soglia la
    /// sessione va rinnovata con un nuovo handshake.
    pub(crate) fn messages(&self) -> u64 {
        self.send_number.saturating_add(self.receive_number)
    }

    pub(crate) fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<RatchetMessage, RatchetError> {
        let number = self
            .send_number
            .checked_add(1)
            .ok_or(RatchetError::OutOfOrder)?;
        let message_key = Zeroizing::new(ratchet_message_key(&self.send_chain, number));
        let cipher = XChaCha20Poly1305::new((&*message_key).into());
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &ratchet_associated_data(number, associated_data),
                },
            )
            .map_err(|_| RatchetError::Authentication)?;
        self.send_chain = advance_chain(&self.send_chain);
        self.send_number = number;
        Ok(RatchetMessage {
            version: RATCHET_VERSION,
            number,
            nonce,
            ciphertext,
        })
    }

    pub(crate) fn decrypt(
        &mut self,
        message: &RatchetMessage,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        if message.version != RATCHET_VERSION {
            return Err(RatchetError::UnsupportedVersion);
        }
        if message.number <= self.receive_number {
            let position = self
                .skipped_message_keys
                .iter()
                .position(|(number, _)| *number == message.number)
                .ok_or(RatchetError::OutOfOrder)?;
            let message_key = Zeroizing::new(self.skipped_message_keys[position].1);
            let plaintext = decrypt_ratchet_message(message, associated_data, &message_key)?;
            // `remove` (non `swap_remove`) mantiene l'ordine: le chiavi più
            // vecchie restano in testa e sono le prime a essere scartate.
            let (_, mut used) = self.skipped_message_keys.remove(position);
            used.zeroize();
            return Ok(plaintext);
        }

        let gap = message.number - self.receive_number;
        if gap > MAX_MESSAGE_GAP {
            return Err(RatchetError::OutOfOrder);
        }

        // Dei messaggi saltati servono solo le chiavi degli ultimi
        // MAX_SKIPPED_MESSAGE_KEYS: quelli più vecchi si considerano persi.
        // Prima un buco oltre il limite bloccava la sessione per sempre.
        let first_kept = message
            .number
            .saturating_sub(MAX_SKIPPED_MESSAGE_KEYS)
            .max(self.receive_number + 1);
        let mut next_chain = Zeroizing::new(self.receive_chain);
        let mut skipped = Vec::new();
        for number in self.receive_number + 1..message.number {
            if number >= first_kept {
                skipped.push((number, ratchet_message_key(&next_chain, number)));
            }
            *next_chain = advance_chain(&next_chain);
        }
        let message_key = Zeroizing::new(ratchet_message_key(&next_chain, message.number));
        let plaintext = match decrypt_ratchet_message(message, associated_data, &message_key) {
            Ok(plaintext) => plaintext,
            Err(error) => {
                for (_, key) in &mut skipped {
                    key.zeroize();
                }
                return Err(error);
            }
        };
        *next_chain = advance_chain(&next_chain);

        self.receive_chain = *next_chain;
        self.receive_number = message.number;
        self.skipped_message_keys.extend(skipped);
        let excess = self
            .skipped_message_keys
            .len()
            .saturating_sub(MAX_SKIPPED_MESSAGE_KEYS as usize);
        for (_, mut expired) in self.skipped_message_keys.drain(..excess) {
            expired.zeroize();
        }
        Ok(plaintext)
    }
}

fn decrypt_ratchet_message(
    message: &RatchetMessage,
    associated_data: &[u8],
    message_key: &[u8; 32],
) -> Result<Vec<u8>, RatchetError> {
    let cipher = XChaCha20Poly1305::new(message_key.into());
    cipher
        .decrypt(
            XNonce::from_slice(&message.nonce),
            Payload {
                msg: &message.ciphertext,
                aad: &ratchet_associated_data(message.number, associated_data),
            },
        )
        .map_err(|_| RatchetError::Authentication)
}

fn ratchet_message_key(chain: &[u8; 32], number: u64) -> [u8; 32] {
    let mut material = Vec::with_capacity(40);
    material.extend_from_slice(chain);
    material.extend_from_slice(&number.to_be_bytes());
    blake3::derive_key("msnnext ratchet message key v1", &material)
}

fn advance_chain(chain: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("msnnext ratchet chain step v1", chain)
}

fn ratchet_associated_data(number: u64, associated_data: &[u8]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(10 + associated_data.len());
    bound.extend_from_slice(&RATCHET_VERSION.to_be_bytes());
    bound.extend_from_slice(&number.to_be_bytes());
    bound.extend_from_slice(associated_data);
    bound
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HybridError {
    UnsupportedVersion,
    CryptoOperation,
    Authentication,
}

impl fmt::Display for HybridError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => formatter.write_str("versione handshake non supportata"),
            Self::CryptoOperation => formatter.write_str("operazione crittografica fallita"),
            Self::Authentication => formatter.write_str("firma ML-DSA dell'handshake non valida"),
        }
    }
}

impl Error for HybridError {}

pub(crate) fn should_initiate(local: PeerId, remote: PeerId) -> bool {
    local < remote
}

pub(crate) fn accepts_inbound(local: PeerId, remote: PeerId) -> bool {
    should_initiate(remote, local)
}

pub(crate) fn needs_outbound_handshake(
    local: PeerId,
    remote: PeerId,
    established: bool,
    pending: bool,
) -> bool {
    should_initiate(local, remote) && !established && !pending
}

impl HybridInitiator {
    pub(crate) fn start(
        initiator_peer: PeerId,
        responder_peer: PeerId,
        identity: &MlDsaIdentity,
        rekey: bool,
    ) -> Result<(Self, HybridClientHello), HybridError> {
        let ml_kem_private_key =
            DecapsulationKey::generate(&ML_KEM_768).map_err(|_| HybridError::CryptoOperation)?;
        let ml_kem_public_key = ml_kem_private_key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| HybridError::CryptoOperation)?
            .as_ref()
            .to_vec();

        let random = SystemRandom::new();
        let x25519_private_key = EphemeralPrivateKey::generate(&X25519, &random)
            .map_err(|_| HybridError::CryptoOperation)?;
        let x25519_public_key = x25519_private_key
            .compute_public_key()
            .map_err(|_| HybridError::CryptoOperation)?
            .as_ref()
            .try_into()
            .map_err(|_| HybridError::CryptoOperation)?;

        let mut client_hello = HybridClientHello {
            version: HYBRID_HANDSHAKE_VERSION,
            ml_kem_public_key,
            x25519_public_key,
            auth: None,
            rekey,
        };
        client_hello.auth = Some(sign_handshake(
            identity,
            &client_transcript(&client_hello, initiator_peer, responder_peer),
        )?);
        Ok((
            Self {
                ml_kem_private_key,
                x25519_private_key,
                client_hello: client_hello.clone(),
                initiator_peer,
                responder_peer,
            },
            client_hello,
        ))
    }

    /// Se l'handshake rinnova una sessione già attiva.
    pub(crate) fn rekey(&self) -> bool {
        self.client_hello.rekey
    }

    pub(crate) fn finish(
        self,
        server_hello: &HybridServerHello,
    ) -> Result<Handshaked, HybridError> {
        ensure_version(server_hello.version)?;
        let peer_ml_dsa_key = verify_handshake(
            server_hello.auth.as_ref(),
            &server_transcript(
                &self.client_hello,
                server_hello,
                self.initiator_peer,
                self.responder_peer,
            ),
        )?;
        let ml_kem_secret = self
            .ml_kem_private_key
            .decapsulate(Ciphertext::from(server_hello.ml_kem_ciphertext.as_slice()))
            .map_err(|_| HybridError::CryptoOperation)?;
        let x25519_secret = agree_x25519(self.x25519_private_key, &server_hello.x25519_public_key)?;
        Ok(Handshaked {
            key: derive_session_key(
                &self.client_hello,
                server_hello,
                ml_kem_secret.as_ref(),
                &x25519_secret,
                self.initiator_peer,
                self.responder_peer,
            ),
            peer_ml_dsa_key,
        })
    }
}

pub(crate) fn respond(
    client_hello: &HybridClientHello,
    initiator_peer: PeerId,
    responder_peer: PeerId,
    identity: &MlDsaIdentity,
) -> Result<(HybridServerHello, Handshaked), HybridError> {
    ensure_version(client_hello.version)?;
    let peer_ml_dsa_key = verify_handshake(
        client_hello.auth.as_ref(),
        &client_transcript(client_hello, initiator_peer, responder_peer),
    )?;
    let ml_kem_public_key = EncapsulationKey::new(&ML_KEM_768, &client_hello.ml_kem_public_key)
        .map_err(|_| HybridError::CryptoOperation)?;
    let (ml_kem_ciphertext, ml_kem_secret) = ml_kem_public_key
        .encapsulate()
        .map_err(|_| HybridError::CryptoOperation)?;

    let random = SystemRandom::new();
    let x25519_private_key = EphemeralPrivateKey::generate(&X25519, &random)
        .map_err(|_| HybridError::CryptoOperation)?;
    let x25519_public_key = x25519_private_key
        .compute_public_key()
        .map_err(|_| HybridError::CryptoOperation)?
        .as_ref()
        .try_into()
        .map_err(|_| HybridError::CryptoOperation)?;
    let x25519_secret = agree_x25519(x25519_private_key, &client_hello.x25519_public_key)?;

    let mut server_hello = HybridServerHello {
        version: HYBRID_HANDSHAKE_VERSION,
        ml_kem_ciphertext: ml_kem_ciphertext.as_ref().to_vec(),
        x25519_public_key,
        auth: None,
    };
    server_hello.auth = Some(sign_handshake(
        identity,
        &server_transcript(client_hello, &server_hello, initiator_peer, responder_peer),
    )?);
    let session_key = derive_session_key(
        client_hello,
        &server_hello,
        ml_kem_secret.as_ref(),
        &x25519_secret,
        initiator_peer,
        responder_peer,
    );
    Ok((
        server_hello,
        Handshaked {
            key: session_key,
            peer_ml_dsa_key,
        },
    ))
}

fn sign_handshake(
    identity: &MlDsaIdentity,
    transcript: &[u8],
) -> Result<HandshakeAuth, HybridError> {
    Ok(HandshakeAuth {
        ml_dsa_public_key: identity.public_key().to_vec(),
        signature: identity
            .sign(transcript)
            .map_err(|_| HybridError::CryptoOperation)?,
    })
}

/// Verifica la firma, se c'è. Una firma presente ma sbagliata fa fallire
/// l'handshake; una assente (client vecchio) lo lascia decidere al chiamante,
/// che conosce la chiave fissata per quel peer.
fn verify_handshake(
    auth: Option<&HandshakeAuth>,
    transcript: &[u8],
) -> Result<Option<Vec<u8>>, HybridError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    if MlDsaIdentity::verify(&auth.ml_dsa_public_key, transcript, &auth.signature) {
        Ok(Some(auth.ml_dsa_public_key.clone()))
    } else {
        Err(HybridError::Authentication)
    }
}

fn client_transcript(
    hello: &HybridClientHello,
    initiator_peer: PeerId,
    responder_peer: PeerId,
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(hello.ml_kem_public_key.len() + 192);
    transcript.extend_from_slice(b"msnnext hybrid client hello v1");
    transcript.extend_from_slice(&initiator_peer.to_bytes());
    transcript.extend_from_slice(&responder_peer.to_bytes());
    transcript.extend_from_slice(&hello.version.to_be_bytes());
    transcript.extend_from_slice(&hello.ml_kem_public_key);
    transcript.extend_from_slice(&hello.x25519_public_key);
    transcript.push(hello.rekey as u8);
    transcript
}

/// Il responder firma anche l'hello del client: la firma vale solo per
/// questo scambio e non si può riusare con chiavi effimere diverse.
fn server_transcript(
    client_hello: &HybridClientHello,
    server_hello: &HybridServerHello,
    initiator_peer: PeerId,
    responder_peer: PeerId,
) -> Vec<u8> {
    let mut transcript = client_transcript(client_hello, initiator_peer, responder_peer);
    transcript.extend_from_slice(b"msnnext hybrid server hello v1");
    transcript.extend_from_slice(&server_hello.version.to_be_bytes());
    transcript.extend_from_slice(&server_hello.ml_kem_ciphertext);
    transcript.extend_from_slice(&server_hello.x25519_public_key);
    transcript
}

fn ensure_version(version: u16) -> Result<(), HybridError> {
    if version == HYBRID_HANDSHAKE_VERSION {
        Ok(())
    } else {
        Err(HybridError::UnsupportedVersion)
    }
}

fn agree_x25519(
    private_key: EphemeralPrivateKey,
    peer_public_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, HybridError> {
    agreement::agree_ephemeral(
        private_key,
        UnparsedPublicKey::new(&X25519, peer_public_key),
        HybridError::CryptoOperation,
        |secret| Ok(Zeroizing::new(secret.to_vec())),
    )
}

fn derive_session_key(
    client_hello: &HybridClientHello,
    server_hello: &HybridServerHello,
    ml_kem_secret: &[u8],
    x25519_secret: &[u8],
    initiator_peer: PeerId,
    responder_peer: PeerId,
) -> SessionKey {
    let initiator_peer = initiator_peer.to_bytes();
    let responder_peer = responder_peer.to_bytes();
    let mut material = Zeroizing::new(Vec::with_capacity(
        ml_kem_secret.len()
            + x25519_secret.len()
            + client_hello.ml_kem_public_key.len()
            + server_hello.ml_kem_ciphertext.len()
            + initiator_peer.len()
            + responder_peer.len()
            + 68,
    ));
    material.extend_from_slice(ml_kem_secret);
    material.extend_from_slice(x25519_secret);
    material.extend_from_slice(&initiator_peer);
    material.extend_from_slice(&responder_peer);
    material.extend_from_slice(&client_hello.version.to_be_bytes());
    material.extend_from_slice(&client_hello.ml_kem_public_key);
    material.extend_from_slice(&client_hello.x25519_public_key);
    material.extend_from_slice(&server_hello.version.to_be_bytes());
    material.extend_from_slice(&server_hello.ml_kem_ciphertext);
    material.extend_from_slice(&server_hello.x25519_public_key);
    SessionKey(blake3::derive_key(
        "msnnext X25519MLKEM768 session key v1",
        &material,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_proof_binds_the_device_peer() {
        let account = AccountIdentity::from_account_key(&[3; 32]).unwrap();
        let device = PeerId::from(libp2p::identity::Keypair::generate_ed25519().public());
        let other = PeerId::from(libp2p::identity::Keypair::generate_ed25519().public());
        let proof = account.proof(device).unwrap();

        assert_eq!(verify_account_proof(&proof, device), Some(account.id()));
        // Prova rigiocata da un altro peer: rifiutata.
        assert!(verify_account_proof(&proof, other).is_none());
        // Stessa chiave di account su un altro dispositivo: stesso id.
        let second = AccountIdentity::from_account_key(&[3; 32]).unwrap();
        assert_eq!(second.id(), account.id());
        assert_ne!(
            AccountIdentity::from_account_key(&[4; 32]).unwrap().id(),
            account.id()
        );

        let mut tampered = proof.clone();
        tampered.classic_signature[0] ^= 1;
        assert!(verify_account_proof(&tampered, device).is_none());
        let mut tampered = proof;
        tampered.ml_dsa_signature[0] ^= 1;
        assert!(verify_account_proof(&tampered, device).is_none());
    }

    use libp2p::{identity::Keypair, PeerId};

    #[test]
    fn ml_dsa_identity_signatures_reject_tampering() {
        let identity = MlDsaIdentity::from_seed(&[9; 32]).unwrap();
        let signature = identity.sign(b"contatto").unwrap();
        assert!(MlDsaIdentity::verify(
            identity.public_key(),
            b"contatto",
            &signature
        ));
        assert!(!MlDsaIdentity::verify(
            identity.public_key(),
            b"contatto alterato",
            &signature
        ));
    }

    fn identity(seed: u8) -> MlDsaIdentity {
        MlDsaIdentity::from_seed(&[seed; 32]).unwrap()
    }

    fn peers() -> (PeerId, PeerId) {
        (
            PeerId::from(Keypair::generate_ed25519().public()),
            PeerId::from(Keypair::generate_ed25519().public()),
        )
    }

    #[test]
    fn hybrid_handshake_derives_the_same_session_key() {
        let (alice, bob) = peers();
        let (initiator, client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        let (server_hello, responder_key) =
            respond(&client_hello, alice, bob, &identity(2)).unwrap();
        let initiator_key = initiator.finish(&server_hello).unwrap();

        assert_eq!(initiator_key.key.as_bytes(), responder_key.key.as_bytes());
        assert_ne!(initiator_key.key.as_bytes(), &[0; 32]);
        // Ciascun lato riceve la chiave ML-DSA verificata dell'altro.
        assert_eq!(
            initiator_key.peer_ml_dsa_key.as_deref(),
            Some(identity(2).public_key())
        );
        assert_eq!(
            responder_key.peer_ml_dsa_key.as_deref(),
            Some(identity(1).public_key())
        );
    }

    #[test]
    fn hybrid_handshake_rejects_unknown_version() {
        let (alice, bob) = peers();
        let (_, mut client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        client_hello.version += 1;

        match respond(&client_hello, alice, bob, &identity(2)) {
            Err(error) => assert_eq!(error, HybridError::UnsupportedVersion),
            Ok(_) => panic!("una versione sconosciuta non deve essere accettata"),
        }
    }

    #[test]
    fn hybrid_handshake_messages_round_trip_on_the_wire() {
        let (alice, bob) = peers();
        let (_, client_hello) = HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        let encoded = cbor4ii::serde::to_vec(Vec::new(), &client_hello).unwrap();
        let decoded: HybridClientHello = cbor4ii::serde::from_slice(&encoded).unwrap();

        assert_eq!(decoded, client_hello);
    }

    #[test]
    fn hybrid_handshake_binds_both_peer_ids() {
        let (alice, bob) = peers();
        let mallory = PeerId::from(Keypair::generate_ed25519().public());
        let (initiator, client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        // La firma ML-DSA copre i peer id: un hello girato a un altro
        // peer non passa la verifica.
        assert_eq!(
            respond(&client_hello, mallory, bob, &identity(2)).err(),
            Some(HybridError::Authentication)
        );
        // Anche senza firma (client vecchio) la chiave resta legata ai peer.
        let mut legacy_hello = client_hello;
        legacy_hello.auth = None;
        let (mut server_hello, wrong_peer_key) =
            respond(&legacy_hello, mallory, bob, &identity(2)).unwrap();
        server_hello.auth = None;
        let initiator_key = initiator.finish(&server_hello).unwrap();

        assert_ne!(initiator_key.key.as_bytes(), wrong_peer_key.key.as_bytes());
    }

    #[test]
    fn hybrid_handshake_rejects_forged_ml_dsa_signatures() {
        let (alice, bob) = peers();
        // Un attaccante che falsifica Ed25519 sostituisce le chiavi effimere
        // del client ma non può rifare la firma ML-DSA di Alice.
        let (_, mut client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        let (_, attacker_hello) = HybridInitiator::start(alice, bob, &identity(9), false).unwrap();
        client_hello.x25519_public_key = attacker_hello.x25519_public_key;
        assert_eq!(
            respond(&client_hello, alice, bob, &identity(2)).err(),
            Some(HybridError::Authentication)
        );

        // Lo stesso per la risposta del server.
        let (initiator, client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        let (mut server_hello, _) = respond(&client_hello, alice, bob, &identity(2)).unwrap();
        server_hello.x25519_public_key = attacker_hello.x25519_public_key;
        assert_eq!(
            initiator.finish(&server_hello).err(),
            Some(HybridError::Authentication)
        );
    }

    #[test]
    fn hybrid_handshake_signature_covers_the_rekey_flag() {
        let (alice, bob) = peers();
        let (_, mut client_hello) = HybridInitiator::start(alice, bob, &identity(1), true).unwrap();
        client_hello.rekey = false;
        assert_eq!(
            respond(&client_hello, alice, bob, &identity(2)).err(),
            Some(HybridError::Authentication)
        );
    }

    #[test]
    fn hybrid_handshake_accepts_unsigned_hellos_from_older_clients() {
        let (alice, bob) = peers();
        let (initiator, mut client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        client_hello.auth = None;
        let (server_hello, responder_key) =
            respond(&client_hello, alice, bob, &identity(2)).unwrap();
        // Nessuna chiave verificata: la decisione passa al chiamante.
        assert!(responder_key.peer_ml_dsa_key.is_none());
        let initiator_key = initiator.finish(&server_hello).unwrap();
        assert_eq!(initiator_key.key.as_bytes(), responder_key.key.as_bytes());

        // Un hello serializzato da un client vecchio (senza i campi nuovi)
        // si decodifica ancora.
        #[derive(Serialize)]
        struct OldHello {
            version: u16,
            ml_kem_public_key: Vec<u8>,
            x25519_public_key: [u8; 32],
        }
        let old = cbor4ii::serde::to_vec(
            Vec::new(),
            &OldHello {
                version: client_hello.version,
                ml_kem_public_key: client_hello.ml_kem_public_key.clone(),
                x25519_public_key: client_hello.x25519_public_key,
            },
        )
        .unwrap();
        let decoded: HybridClientHello = cbor4ii::serde::from_slice(&old).unwrap();
        assert!(decoded.auth.is_none() && !decoded.rekey);
    }

    #[test]
    fn hybrid_handshake_rejects_all_zero_x25519_key() {
        let (alice, bob) = peers();
        let (_, mut client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        client_hello.x25519_public_key = [0; 32];

        assert!(respond(&client_hello, alice, bob, &identity(2)).is_err());
    }

    #[test]
    fn hybrid_handshake_rejects_malformed_ml_kem_key() {
        let (alice, bob) = peers();
        let (_, mut client_hello) =
            HybridInitiator::start(alice, bob, &identity(1), false).unwrap();
        client_hello.ml_kem_public_key.truncate(32);

        assert!(respond(&client_hello, alice, bob, &identity(2)).is_err());
    }

    #[test]
    fn exactly_one_peer_initiates_the_handshake() {
        let first = PeerId::from(Keypair::generate_ed25519().public());
        let second = PeerId::from(Keypair::generate_ed25519().public());

        assert_ne!(
            should_initiate(first, second),
            should_initiate(second, first)
        );
    }

    #[test]
    fn responder_only_accepts_the_deterministic_initiator() {
        let (first, second) = peers();
        let (initiator, responder) = if should_initiate(first, second) {
            (first, second)
        } else {
            (second, first)
        };

        assert!(accepts_inbound(responder, initiator));
        assert!(!accepts_inbound(initiator, responder));
    }

    #[test]
    fn valid_peer_event_starts_a_missing_handshake() {
        let (first, second) = peers();
        let (initiator, responder) = if should_initiate(first, second) {
            (first, second)
        } else {
            (second, first)
        };

        assert!(needs_outbound_handshake(initiator, responder, false, false));
        assert!(!needs_outbound_handshake(initiator, responder, false, true));
        assert!(!needs_outbound_handshake(initiator, responder, true, false));
    }

    #[test]
    fn symmetric_ratchet_encrypts_in_both_directions() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([7; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([7; 32]), bob, alice);

        let to_bob = alice_session.encrypt(b"ciao Bob", b"conversation").unwrap();
        assert_eq!(
            bob_session.decrypt(&to_bob, b"conversation").unwrap(),
            b"ciao Bob"
        );

        let to_alice = bob_session.encrypt(b"ciao Alice", b"conversation").unwrap();
        assert_eq!(
            alice_session.decrypt(&to_alice, b"conversation").unwrap(),
            b"ciao Alice"
        );
    }

    #[test]
    fn symmetric_ratchet_rejects_replayed_messages() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([9; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([9; 32]), bob, alice);
        let encrypted = alice_session
            .encrypt(b"una volta", b"conversation")
            .unwrap();

        assert!(bob_session.decrypt(&encrypted, b"conversation").is_ok());
        assert_eq!(
            bob_session.decrypt(&encrypted, b"conversation"),
            Err(RatchetError::OutOfOrder)
        );
    }

    #[test]
    fn symmetric_ratchet_authenticates_context_without_advancing_on_failure() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([11; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([11; 32]), bob, alice);
        let encrypted = alice_session
            .encrypt(b"segreto", b"conversation-a")
            .unwrap();

        assert_eq!(
            bob_session.decrypt(&encrypted, b"conversation-b"),
            Err(RatchetError::Authentication)
        );
        assert_eq!(
            bob_session.decrypt(&encrypted, b"conversation-a").unwrap(),
            b"segreto"
        );
    }

    #[test]
    fn symmetric_ratchet_accepts_bounded_out_of_order_delivery() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([13; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([13; 32]), bob, alice);
        let first = alice_session.encrypt(b"primo", b"conversation").unwrap();
        let second = alice_session.encrypt(b"secondo", b"conversation").unwrap();

        assert_eq!(
            bob_session.decrypt(&second, b"conversation").unwrap(),
            b"secondo"
        );
        assert_eq!(
            bob_session.decrypt(&first, b"conversation").unwrap(),
            b"primo"
        );
        assert_eq!(
            bob_session.decrypt(&first, b"conversation"),
            Err(RatchetError::OutOfOrder)
        );
    }

    /// Audit #4: dopo 64 messaggi persi la sessione rifiutava per sempre ogni
    /// nuovo buco. Ora le chiavi più vecchie scadono e la sessione avanza.
    #[test]
    fn symmetric_ratchet_recovers_after_many_lost_messages() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([15; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([15; 32]), bob, alice);
        let lost = (0..100)
            .map(|_| alice_session.encrypt(b"perso", b"conversation").unwrap())
            .collect::<Vec<_>>();
        let after = alice_session.encrypt(b"dopo", b"conversation").unwrap();

        assert_eq!(
            bob_session.decrypt(&after, b"conversation").unwrap(),
            b"dopo"
        );
        // I più recenti dei messaggi persi si possono ancora leggere...
        assert_eq!(
            bob_session.decrypt(&lost[99], b"conversation").unwrap(),
            b"perso"
        );
        // ...quelli fuori dalla finestra sono scaduti.
        assert_eq!(
            bob_session.decrypt(&lost[0], b"conversation"),
            Err(RatchetError::OutOfOrder)
        );
        // E la sessione continua a funzionare.
        let next = alice_session.encrypt(b"ancora", b"conversation").unwrap();
        assert_eq!(
            bob_session.decrypt(&next, b"conversation").unwrap(),
            b"ancora"
        );
    }

    #[test]
    fn symmetric_ratchet_keeps_advancing_with_repeated_gaps() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([16; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([16; 32]), bob, alice);
        let messages = (0..130)
            .map(|_| alice_session.encrypt(b"x", b"conversation").unwrap())
            .collect::<Vec<_>>();

        for index in (1..130).step_by(2) {
            assert!(bob_session
                .decrypt(&messages[index], b"conversation")
                .is_ok());
        }
        assert!(bob_session.skipped_message_keys.len() as u64 <= MAX_SKIPPED_MESSAGE_KEYS);
        assert!(bob_session.decrypt(&messages[128], b"conversation").is_ok());
        assert_eq!(
            bob_session.decrypt(&messages[0], b"conversation"),
            Err(RatchetError::OutOfOrder)
        );
    }

    #[test]
    fn symmetric_ratchet_rejects_huge_gap_without_advancing() {
        let (alice, bob) = peers();
        let mut alice_session = RatchetSession::new(SessionKey([17; 32]), alice, bob);
        let mut bob_session = RatchetSession::new(SessionKey([17; 32]), bob, alice);
        for _ in 0..MAX_MESSAGE_GAP {
            alice_session.encrypt(b"x", b"conversation").unwrap();
        }
        let far = alice_session.encrypt(b"lontano", b"conversation").unwrap();
        assert_eq!(
            bob_session.decrypt(&far, b"conversation"),
            Err(RatchetError::OutOfOrder)
        );
        assert_eq!(bob_session.receive_number, 0);
    }
}
