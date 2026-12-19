mod attachments;
mod blocking;
mod bot;
mod connectivity;
mod contacts;
mod crypto;
mod decoy;
mod devices;
mod extras;
mod gate;
mod history;
mod images;
mod invite;
mod mailbox;
mod offline;
mod on_chat;
mod on_contacts;
mod on_devices;
mod on_groups;
mod on_messages;
mod on_network;
mod pull;
mod root;
mod search;

use attachments::{
    build_manifest, read_chunk, validate_manifest, CompletedAttachment, Completion, FinalizeJob,
    Receiver,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use connectivity::{relay_route, split_peer_address, FallbackPlanner, Recovery};
use crypto::{
    accepts_inbound, needs_outbound_handshake, respond as respond_hybrid, should_initiate,
    HybridInitiator, HybridResponse, RatchetMessage, RatchetSession, SessionKey,
};
pub use decoy::seed_decoy_history;
use devices::{
    AccountRoot, AccountRotation, DeviceDescriptor, DeviceRequest, DeviceResponse, PairingLink,
    RevokedDevice, SealedDeviceMessage,
};
pub use extras::{ClientExtras, ClientReaction, ClientReply, Conversation};
use futures::StreamExt;
use history::{ContactEntry, DeviceEntry, GroupChatEntry, History, SyncOperation};
use libp2p::{
    autonat,
    core::transport::ListenerId,
    dcutr, identify,
    identity::Keypair,
    kad, mdns,
    multiaddr::Protocol,
    noise, ping, relay,
    request_response::{self, ProtocolSupport},
    swarm::{
        behaviour::toggle::Toggle,
        dial_opts::{DialOpts, PeerCondition},
        NetworkBehaviour, SwarmEvent,
    },
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
pub use msnnext_protocol::MAX_TEXT_BYTES;
use msnnext_protocol::{
    resolve_emoticons, validate_text_message, validate_triggers, AccountProof, AttachmentCancel,
    AttachmentManifest, AvatarRequest, AvatarUpdate, ChatEvent, DeleteRequest, Emoticon,
    EmoticonOffer, EmoticonSpan, Envelope, GroupAttachmentOffer, GroupBan, GroupDefinition,
    GroupLeave, GroupRelayMessage, GroupTextMessage, MailboxKey, Mime, Nudge, NudgeRateLimit,
    PresenceUpdate, ProtocolResponse, RevocationList, TextMessage, Trigger, PROTOCOL_VERSION,
};
use root::RootIdentity;
pub use search::ClientSearchHit;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fs,
    future::pending,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::mpsc,
    time::{sleep_until, Instant},
};
use zeroize::Zeroizing;

// Emoticons stay tiny and atomic; regular attachments use the resumable chunk protocol.
const MAX_EMOTICON_BYTES: usize = 350_000;
const MAX_EMOTICON_SIDE: usize = 512;
const MAX_REQUEST_RETRIES: u8 = 2;
const CHAT_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const TEXT_HISTORY_PREFIX: &str = "msnnext-text-v1:";
/// Richieste di contatto mostrate e in attesa di risposta.
const MAX_PENDING_CONTACT_REQUESTS: usize = 20;
const MAX_PENDING_INBOUND_OFFERS: usize = 8;
/// Indirizzi esterni confermati tramite identify.
const MAX_EXTERNAL_ADDRESSES: usize = 16;
/// Emoticon ricevute in attesa di salvataggio (fino a ~350 KB l'una).
const MAX_PENDING_EMOTICONS: usize = 64;
/// Avatar annunciati in attesa di essere richiesti.
const MAX_WANTED_AVATARS: usize = 256;
const ATTACHMENT_DECISION_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Messaggi caricati per volta in una conversazione; i precedenti arrivano
/// a pagine su richiesta della UI.
const HISTORY_PAGE: usize = 100;
/// Entro quanto un messaggio deve essere confermato prima del reinvio. Il
/// timeout di libp2p è unico per il protocollo cifrato e vale 5 minuti per
/// via delle offerte di file: per i messaggi lo accorciamo noi.
const MESSAGE_ACK_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 20 });
const DELIVERY_CHECK_INTERVAL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

/// Evento cifrato in attesa di conferma: destinatario, evento, tentativi e
/// istante di invio (ms).
type PendingMessage = (PeerId, ChatEvent, u8, u64);
const RELAY_MAX_CIRCUIT_BYTES: u64 = attachments::MAX_FILE_BYTES + 64 * 1024 * 1024;
/// Basta per 5 GB anche a ~250 KB/s; oltre, il trasferimento riprende su un
/// nuovo circuito grazie al resume a chunk.
const RELAY_MAX_CIRCUIT_DURATION: Duration = Duration::from_secs(6 * 60 * 60);
/// Circuiti aperti per peer sorgente: limita quanto un singolo estraneo può
/// occupare il relay pubblico. Chi nasconde il proprio IP ne apre uno per
/// ogni contatto online, quindi 8 non bastavano.
const RELAY_MAX_CIRCUITS_PER_PEER: usize = 32;
/// I default di libp2p (16 circuiti, 128 prenotazioni) bastano a pochi
/// utenti: oltre, chi è dietro NAT resta irraggiungibile.
const RELAY_MAX_CIRCUITS: usize = 1024;
const RELAY_MAX_RESERVATIONS: usize = 4096;
const DEFAULT_RELAY_ADDRESS: &str =
    "/ip4/173.212.233.151/tcp/4001/p2p/12D3KooWCQBCLXYhjkhay3hXTrhrNF8ZjRLd8qHL2nD2iufais4k";
type AccountKeyStore = Arc<dyn Fn([u8; 32]) -> Result<(), String> + Send + Sync>;

#[derive(Debug)]
pub enum ClientCommand {
    SendText {
        peer: PeerId,
        text: String,
        /// Id del messaggio a cui si risponde.
        reply_to: Option<String>,
    },
    /// Modifica un proprio messaggio di testo (entro la stessa finestra
    /// della cancellazione per tutti).
    EditMessage {
        target: Conversation,
        event_id: String,
        text: String,
    },
    /// Reagisce a un messaggio; `emoji` vuota toglie la reazione.
    React {
        target: Conversation,
        event_id: String,
        emoji: String,
    },
    /// Avvisa il contatto che si sta scrivendo (o che si è smesso).
    SetTyping {
        peer: PeerId,
        active: bool,
    },
    SendNudge {
        peer: PeerId,
    },
    SendFile {
        peer: PeerId,
        path: PathBuf,
    },
    CreateEmoticon {
        path: PathBuf,
        trigger: String,
    },
    SaveEmoticon {
        asset_id: String,
        trigger: String,
    },
    UpdateEmoticon {
        asset_id: String,
        trigger: String,
    },
    DeleteEmoticon {
        asset_id: String,
    },
    ImportContactLink {
        link: String,
    },
    RenameContact {
        peer: PeerId,
        name: String,
    },
    DeleteContact {
        peer: PeerId,
    },
    ClearConversation {
        peer: PeerId,
    },
    CreateChatGroup {
        name: String,
        members: Vec<PeerId>,
    },
    ModerateGroup {
        group_id: String,
        peer: PeerId,
        action: GroupModeration,
    },
    SendGroupText {
        group_id: String,
        text: String,
        /// Id del messaggio a cui si risponde.
        reply_to: Option<String>,
    },
    SendGroupFile {
        group_id: String,
        path: PathBuf,
    },
    ClearGroupConversation {
        group_id: String,
    },
    /// Pagina di messaggi precedenti a `before_event_id` in una chat.
    LoadOlderMessages {
        peer: PeerId,
        before_event_id: String,
    },
    LoadOlderGroupMessages {
        group_id: String,
        before_event_id: String,
    },
    DeleteChatGroup {
        group_id: String,
    },
    /// Rinomina (proprietario o amministratori), aggiunge o toglie
    /// partecipanti (solo il proprietario).
    UpdateGroup {
        group_id: String,
        name: Option<String>,
        add: Vec<PeerId>,
        remove: Vec<PeerId>,
    },
    /// Esce dal gruppo. Se esce il proprietario, il gruppo passa al primo
    /// amministratore (o al primo partecipante).
    LeaveGroup {
        group_id: String,
    },
    ReadAttachment {
        id: String,
        mime: String,
        /// Solo anteprima ridotta (immagini), per il messaggio in chat.
        thumbnail: bool,
    },
    ExportAttachment {
        id: String,
        path: PathBuf,
    },
    /// Annulla gli invii di file di una conversazione (id del contatto o
    /// `group:<id>`); senza conversazione, tutti.
    CancelFileTransfers {
        conversation: Option<String>,
    },
    AcceptAttachment {
        offer_id: u64,
    },
    RejectAttachment {
        offer_id: u64,
    },
    AcceptContactRequest {
        peer: PeerId,
    },
    RejectContactRequest {
        peer: PeerId,
    },
    RequestPendingContactRequests,
    DeleteMessageForMe {
        event_id: String,
    },
    DeleteMessageForEveryone {
        peer: PeerId,
        event_id: String,
    },
    DeleteGroupMessageForEveryone {
        group_id: String,
        event_id: String,
    },
    SetAutoAcceptExtensions {
        extensions: Vec<String>,
    },
    SetPresenceStatus {
        status: String,
    },
    SetNotificationMute {
        conversation: String,
        muted: bool,
        until_ms: Option<u64>,
    },
    /// Cerca nel testo dei messaggi salvati.
    SearchMessages {
        query: String,
    },
    /// Blocca o sblocca un contatto senza toglierlo dalla rubrica.
    SetContactBlocked {
        peer: PeerId,
        blocked: bool,
    },
    /// L'utente ha letto la conversazione (`peer:<id>` o `group:<id>`).
    MarkRead {
        conversation: String,
    },
    RequestContactLink,
    /// Crea un codice d'invito corto (sostituisce quello precedente).
    CreateInvite,
    CancelInvite,
    /// Usa il codice d'invito mostrato da un'altra persona.
    JoinInvite {
        code: String,
    },
    RequestDeviceLink,
    ImportDeviceLink {
        link: String,
    },
    UpdateDisplayName {
        name: String,
    },
    /// L'immagine del profilo è cambiata (o è stata tolta): la rilegge e lo
    /// annuncia ai contatti, che chiedono la nuova versione.
    RefreshAvatar,
    /// Esclude un dispositivo collegato (perso, venduto). Serve il codice di
    /// recupero: la revoca è firmata dalla chiave principale, così nessun
    /// dispositivo, nemmeno uno rubato, può revocare gli altri.
    RevokeDevice {
        peer: PeerId,
        recovery_code: String,
    },
    /// Crea la chiave principale dell'account e mostra una volta sola il
    /// codice di recupero da cui deriva.
    CreateRecoveryCode,
    /// Riprende l'account su questo dispositivo con il codice di recupero,
    /// escludendo tutti i dispositivi collegati prima.
    RecoverAccount {
        code: String,
    },
    /// Chiede lo stato di sicurezza dell'account (evento `AccountSecurity`).
    RequestAccountSecurity,
    /// Solo test: dimentica la sessione cifrata con un peer, come dopo un
    /// riavvio dell'altro lato o un handshake concorrente.
    #[cfg(test)]
    ForgetSession {
        peer: PeerId,
    },
    /// Solo test: sostituisce la sessione con una dalle chiavi sbagliate, come
    /// dopo una perdita di sincronizzazione del ratchet.
    #[cfg(test)]
    ScrambleSession {
        peer: PeerId,
    },
    /// Solo test: gestisce i messaggi in arrivo ma non risponde, come se la
    /// conferma si perdesse per strada.
    #[cfg(test)]
    WithholdAcks {
        enabled: bool,
    },
    Shutdown,
}

impl ClientCommand {
    pub fn peer(&self) -> Option<PeerId> {
        match self {
            Self::SendText { peer, .. }
            | Self::SetTyping { peer, .. }
            | Self::SendNudge { peer }
            | Self::SendFile { peer, .. }
            | Self::RenameContact { peer, .. }
            | Self::DeleteContact { peer }
            | Self::AcceptContactRequest { peer }
            | Self::RejectContactRequest { peer }
            | Self::DeleteMessageForEveryone { peer, .. }
            | Self::LoadOlderMessages { peer, .. }
            | Self::ClearConversation { peer } => Some(*peer),
            #[cfg(test)]
            Self::ForgetSession { peer } | Self::ScrambleSession { peer } => Some(*peer),
            #[cfg(test)]
            Self::WithholdAcks { .. } => None,
            Self::CreateEmoticon { .. }
            | Self::DeleteMessageForMe { .. }
            | Self::SetAutoAcceptExtensions { .. }
            | Self::SetPresenceStatus { .. }
            | Self::SaveEmoticon { .. }
            | Self::UpdateEmoticon { .. }
            | Self::DeleteEmoticon { .. }
            | Self::CreateChatGroup { .. }
            | Self::ModerateGroup { .. }
            | Self::SendGroupText { .. }
            | Self::EditMessage { .. }
            | Self::React { .. }
            | Self::SendGroupFile { .. }
            | Self::ClearGroupConversation { .. }
            | Self::LoadOlderGroupMessages { .. }
            | Self::DeleteChatGroup { .. }
            | Self::UpdateGroup { .. }
            | Self::LeaveGroup { .. }
            | Self::ReadAttachment { .. }
            | Self::ExportAttachment { .. }
            | Self::CancelFileTransfers { .. }
            | Self::AcceptAttachment { .. }
            | Self::RejectAttachment { .. }
            | Self::RequestPendingContactRequests
            | Self::SetNotificationMute { .. }
            | Self::SetContactBlocked { .. }
            | Self::SearchMessages { .. }
            | Self::MarkRead { .. }
            | Self::DeleteGroupMessageForEveryone { .. }
            | Self::ImportContactLink { .. }
            | Self::RequestContactLink
            | Self::CreateInvite
            | Self::CancelInvite
            | Self::JoinInvite { .. }
            | Self::RequestDeviceLink
            | Self::ImportDeviceLink { .. }
            | Self::UpdateDisplayName { .. }
            | Self::RefreshAvatar
            | Self::RevokeDevice { .. }
            | Self::CreateRecoveryCode
            | Self::RecoverAccount { .. }
            | Self::RequestAccountSecurity
            | Self::Shutdown => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum GroupModeration {
    SetAdmin(bool),
    SetSilenced(bool),
    Ban(Option<u64>),
    Unban,
}

const NOT_IN_GROUP: &str = "non fai più parte di questo gruppo";
const PAIRING_WITH_CONTACT: &str =
    "questo codice appartiene a un tuo contatto: è un altro account e non si può collegare";
const PAIRING_WITHOUT_RECOVERY_CODE: &str =
    "prima di collegare un dispositivo crea il codice di recupero dell'account";
const PAIRING_NOT_CERTIFIABLE: &str =
    "questo dispositivo non può certificarne altri: è stato revocato o la catena è troppo lunga";
const PAIRING_WITH_LOCAL_DATA: &str =
    "questo dispositivo ha già chat o contatti di un altro account: esci dall'account prima di collegarlo";

pub fn parse_peer_id(value: &str) -> Result<PeerId, String> {
    value
        .parse()
        .map_err(|error| format!("peer id non valido: {error}"))
}

/// Cosa mostra un codice dispositivo prima di usarlo: l'interfaccia lo fa
/// vedere all'utente per chiedere conferma.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkPreview {
    pub name: String,
    pub peer_id: String,
    pub expires_at_ms: u64,
}

pub fn preview_device_link(link: &str) -> Result<DeviceLinkPreview, String> {
    let pairing = devices::parse_pairing_link(link, now_ms()).map_err(|error| error.to_string())?;
    Ok(DeviceLinkPreview {
        name: pairing.inviter.name,
        peer_id: pairing.inviter.peer_id,
        expires_at_ms: pairing.expires_at_ms,
    })
}

/// Chiave SQLCipher della cronologia locale, derivata dall'identità.
fn history_key(identity_bytes: &[u8]) -> [u8; 32] {
    blake3::derive_key("msnnext local history v1", identity_bytes)
}

pub fn generate_secret() -> [u8; 32] {
    let mut secret = [0; 32];
    OsRng.fill_bytes(&mut secret);
    secret
}

pub fn rekey_history_database(
    path: &Path,
    old_identity: &[u8],
    new_identity: &[u8],
) -> Result<(), Box<dyn Error>> {
    let old_key = blake3::derive_key("msnnext local history v1", old_identity);
    let new_key = blake3::derive_key("msnnext local history v1", new_identity);
    history::rekey_database(path, old_key, new_key)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientContact {
    pub peer_id: String,
    pub name: String,
    pub online: bool,
    pub secure: bool,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientDevice {
    pub peer_id: String,
    pub name: String,
    pub online: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientMessage {
    pub peer_id: String,
    pub direction: String,
    pub kind: String,
    pub body: String,
    pub timestamp_ms: u64,
    pub emoticons: Vec<ClientEmoticonSpan>,
    pub attachment_id: Option<String>,
    pub attachment_mime: Option<String>,
    /// Id condiviso del messaggio (per la cancellazione). `None` per eventi
    /// legacy senza id.
    #[serde(default)]
    pub event_id: Option<String>,
    /// Vero se inviato tramite un dispositivo collegato perché il canale
    /// cifrato diretto con il contatto non era disponibile.
    #[serde(default)]
    pub relayed: bool,
    /// Testo inviato che aspetta ancora la conferma del destinatario (in
    /// coda perché offline, o appena partito). La conferma è la risposta
    /// cifrata che il protocollo manda già per ogni messaggio.
    #[serde(default)]
    pub pending: bool,
    /// Risposta, reazioni, modifica.
    #[serde(flatten)]
    pub extras: ClientExtras,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEmoticonSpan {
    pub start: u32,
    pub end: u32,
    pub asset_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEmoticon {
    pub asset_id: String,
    pub name: String,
    pub trigger: String,
    pub mime: String,
    pub data_url: String,
    pub animated: bool,
    pub saved: bool,
    /// Id con cui i contatti si riferiscono a questa emoticon: una ricevuta e
    /// poi salvata ha un id nuovo (quello dei byte ricodificati), ma i
    /// messaggi di chi l'ha mandata usano ancora quello originale.
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientGroupChat {
    pub id: String,
    pub name: String,
    pub owner_peer_id: String,
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub silenced: Vec<String>,
    pub bans: Vec<ClientGroupBan>,
    /// Nomi dei partecipanti indicati dal proprietario (peer id -> nome).
    pub member_names: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientGroupBan {
    pub peer_id: String,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientGroupMessage {
    pub group_id: String,
    pub sender_peer_id: String,
    pub direction: String,
    pub kind: String,
    pub body: String,
    pub timestamp_ms: u64,
    pub emoticons: Vec<ClientEmoticonSpan>,
    pub attachment_id: Option<String>,
    pub attachment_mime: Option<String>,
    /// Id in cronologia: serve alla UI per chiedere i messaggi precedenti.
    pub event_id: Option<String>,
    /// Risposta, reazioni, modifica.
    #[serde(flatten)]
    pub extras: ClientExtras,
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ClientEvent {
    Started {
        peer_id: String,
        display_name: String,
        fingerprint: String,
    },
    ContactUpdated {
        contact: ClientContact,
    },
    ContactRequest {
        peer_id: String,
        name: String,
        /// Impronta da confrontare con l'altra persona prima di accettare.
        fingerprint: String,
        /// Ha usato un nostro codice d'invito: la scheda è già verificata,
        /// ma l'ultima parola resta all'utente (il codice può essere rubato).
        via_invite: bool,
    },
    MessageDeleted {
        peer_id: String,
        event_id: String,
    },
    /// Il testo di un messaggio è stato modificato dal suo autore.
    /// `peer_id` è il contatto o `group:<id>`.
    MessageEdited {
        peer_id: String,
        event_id: String,
        body: String,
        emoticons: Vec<ClientEmoticonSpan>,
    },
    /// Tutte le reazioni a un messaggio, dopo un cambiamento.
    MessageReactions {
        peer_id: String,
        event_id: String,
        reactions: Vec<ClientReaction>,
    },
    ContactTyping {
        peer_id: String,
        active: bool,
    },
    /// Un messaggio inviato non è stato consegnato (rifiutato o tentativi
    /// esauriti).
    MessageFailed {
        peer_id: String,
        event_id: String,
        reason: String,
    },
    /// Il destinatario ha confermato la ricezione di un testo inviato.
    MessageDelivered {
        peer_id: String,
        event_id: String,
    },
    /// Messaggi non letti per conversazione (`peer:<id>` o `group:<id>`):
    /// all'avvio e quando un altro dispositivo dell'account legge una chat.
    /// Le conversazioni assenti non hanno non letti.
    UnreadCounts {
        counts: HashMap<String, u64>,
    },
    /// All'avvio: i testi inviati ancora in coda (destinatario non raggiunto).
    PendingMessages {
        event_ids: Vec<String>,
    },
    ContactStatus {
        peer_id: String,
        status: String,
    },
    /// Il contatto si è presentato come bot (o non più): solo per il badge.
    ContactKind {
        peer_id: String,
        bot: bool,
    },
    ConversationLoaded {
        peer_id: String,
        messages: Vec<ClientMessage>,
    },
    Message {
        message: ClientMessage,
    },
    EmoticonCatalog {
        emoticons: Vec<ClientEmoticon>,
    },
    EmoticonOffered {
        peer_id: String,
        emoticon: ClientEmoticon,
    },
    EmoticonRemoved {
        asset_id: String,
    },
    /// La raccolta di emoticon è cambiata su un altro dispositivo dell'account.
    EmoticonsSynced {
        emoticons: Vec<ClientEmoticon>,
        removed: Vec<String>,
    },
    /// Nome o immagine del profilo cambiati su un altro dispositivo
    /// dell'account (o all'avvio, se il nome salvato era rimasto indietro).
    OwnProfileChanged {
        display_name: String,
        avatar_changed: bool,
    },
    /// Conversazioni silenziate dell'account (stato completo).
    NotificationMutes {
        mutes: HashMap<String, Option<u64>>,
    },
    /// Avatar di un contatto, già ricodificato in locale; `None` se l'ha tolto.
    ContactAvatar {
        peer_id: String,
        data_url: Option<String>,
    },
    ContactLink {
        link: String,
        qr_link: String,
    },
    DeviceLink {
        link: String,
        qr_link: String,
        expires_at_ms: u64,
    },
    /// Codice d'invito da mostrare o dettare all'altra persona.
    Invite {
        code: String,
        expires_at_ms: u64,
    },
    /// Invito concluso: il contatto è in rubrica da entrambe le parti.
    InviteCompleted {
        peer_id: String,
        name: String,
        /// `true` dal lato di chi ha creato il codice: ora deve accettare la
        /// richiesta; `false` da chi l'ha inserito: attende quella conferma.
        inviter: bool,
    },
    /// L'invito mostrato (`inviter`) o quello inserito è fallito.
    InviteFailed {
        inviter: bool,
        message: String,
    },
    DevicesUpdated {
        devices: Vec<ClientDevice>,
    },
    DeviceSynchronized {
        peer_id: String,
        applied: usize,
        paired: bool,
    },
    /// Il codice di recupero appena creato: va mostrato una volta sola e
    /// non resta salvato da nessuna parte.
    RecoveryCodeCreated {
        code: String,
    },
    /// Stato di sicurezza dell'account su questo dispositivo.
    AccountSecurity {
        /// L'account ha una chiave principale (un codice di recupero).
        has_recovery_code: bool,
        /// Questo dispositivo ha un certificato valido e non revocato.
        certified: bool,
    },
    DeviceRevoked {
        peer_id: String,
    },
    AttachmentReceived {
        peer_id: String,
        id: String,
        filename: String,
        mime: String,
    },
    GroupAttachmentReceived {
        group_id: String,
        id: String,
        filename: String,
        mime: String,
    },
    AttachmentSent {
        peer_id: String,
        filename: String,
    },
    AttachmentProgress {
        filename: String,
        completed_chunks: usize,
        total_chunks: usize,
    },
    AttachmentTransfersCancelled,
    /// Il mittente ha annullato un file in arrivo; `offer_id` se l'offerta
    /// era ancora in attesa di risposta.
    IncomingAttachmentCancelled {
        peer_id: String,
        attachment_id: String,
        offer_id: Option<u64>,
    },
    /// Un invio di file si è fermato senza arrivare: la UI chiude la barra di
    /// avanzamento di quel file e mostra il motivo.
    AttachmentFailed {
        filename: String,
        reason: String,
    },
    IncomingAttachmentOffered {
        offer_id: u64,
        peer_id: String,
        filename: String,
        mime: String,
        size: u64,
        group_id: Option<String>,
    },
    SearchResults {
        query: String,
        hits: Vec<ClientSearchHit>,
    },
    /// Contatti bloccati adesso (restano in rubrica).
    BlockedContacts {
        peers: Vec<String>,
    },
    ContactRemoved {
        peer_id: String,
        /// "deleted", "rejected", "merged" (era un duplicato della stessa
        /// persona) o "withdrawn" (richiesta ritirata): la UI avvisa solo
        /// quando serve, e con il messaggio giusto.
        reason: String,
    },
    ConversationCleared {
        peer_id: String,
    },
    GroupChatsUpdated {
        groups: Vec<ClientGroupChat>,
    },
    GroupConversationLoaded {
        group_id: String,
        messages: Vec<ClientGroupMessage>,
    },
    /// Messaggi più vecchi di quelli già mostrati; `has_more` dice se ce ne
    /// sono altri ancora.
    OlderMessagesLoaded {
        peer_id: String,
        messages: Vec<ClientMessage>,
        has_more: bool,
    },
    OlderGroupMessagesLoaded {
        group_id: String,
        messages: Vec<ClientGroupMessage>,
        has_more: bool,
    },
    GroupMessage {
        message: ClientGroupMessage,
    },
    GroupConversationCleared {
        group_id: String,
    },
    AttachmentOpened {
        id: String,
        data_url: String,
        thumbnail: bool,
    },
    AttachmentExported {
        path: String,
    },
    Error {
        message: String,
    },
    Ready,
    Stopped,
}

/// In un modulo a parte solo per poter zittire un avviso che nasce dentro
/// il codice generato dalla derive di libp2p (toolchain recenti).
mod behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    pub(crate) struct Behaviour {
        pub(crate) chat: request_response::cbor::Behaviour<Envelope, ProtocolResponse>,
        pub(crate) secure_chat: request_response::cbor::Behaviour<RatchetMessage, ProtocolResponse>,
        pub(crate) handshake:
            request_response::cbor::Behaviour<crypto::HybridClientHello, HybridResponse>,
        pub(crate) devices:
            request_response::cbor::Behaviour<SealedDeviceMessage, SealedDeviceMessage>,
        pub(crate) invite:
            request_response::cbor::Behaviour<invite::InviteRequest, invite::InviteResponse>,
        pub(crate) mailbox:
            request_response::cbor::Behaviour<mailbox::MailboxRequest, mailbox::MailboxResponse>,
        pub(crate) mdns: Toggle<mdns::tokio::Behaviour>,
        pub(crate) identify: identify::Behaviour,
        pub(crate) kad: kad::Behaviour<kad::store::MemoryStore>,
        pub(crate) autonat: autonat::Behaviour,
        pub(crate) relay_client: relay::client::Behaviour,
        pub(crate) relay_server: Toggle<relay::Behaviour>,
        pub(crate) dcutr: Toggle<dcutr::Behaviour>,
        pub(crate) ping: ping::Behaviour,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

/// Ricerca e scambio per un codice d'invito inserito dall'utente.
struct InviteJoin {
    code: invite::InviteCode,
    query: Option<kad::QueryId>,
    /// Provider trovati nella DHT e non ancora provati.
    candidates: VecDeque<PeerId>,
    tried: HashSet<PeerId>,
    current: Option<PeerId>,
    session: Option<invite::JoinSession>,
    /// Scheda di chi invita già verificata, in attesa del suo `Finished`.
    card: Option<contacts::InviteCard>,
    /// Ultimo errore di un candidato, mostrato se non ne restano altri.
    last_error: Option<String>,
}

struct PendingOffer {
    peer: PeerId,
    path: PathBuf,
    manifest: AttachmentManifest,
    retries: u8,
    group_id: Option<[u8; 16]>,
}

struct PendingTransfer {
    peer: PeerId,
    path: PathBuf,
    manifest: AttachmentManifest,
    group_id: Option<[u8; 16]>,
    remaining: VecDeque<u32>,
    current: u32,
    retries: u8,
    completed: usize,
    total: usize,
}

struct PendingInboundOffer {
    peer: PeerId,
    request_id: request_response::InboundRequestId,
    event: ChatEvent,
    channel: request_response::ResponseChannel<ProtocolResponse>,
}

enum PendingDeviceRequest {
    Pair {
        peer: PeerId,
        key: [u8; 32],
    },
    Sync {
        peer: PeerId,
    },
    Relay {
        peer: PeerId,
        target: PeerId,
        message: TextMessage,
    },
    /// Avviso di rotazione a un altro dispositivo: sigillato con la chiave
    /// ormai ritirata, la risposta non porta informazioni.
    Rotate,
}

struct PendingPairing {
    secret: [u8; 32],
    expires_at_ms: u64,
}

struct Incoming<'a> {
    pending_emoticons: &'a mut HashMap<[u8; 32], Emoticon>,
    emotes: &'a Path,
    avatars: &'a images::AvatarCache,
    image_jobs: &'a images::ImageJobs,
    /// Contatti di cui serve chiedere l'avatar annunciato nella presence.
    wanted_avatars: &'a mut HashMap<PeerId, [u8; 32]>,
    /// Contatti che ci hanno chiesto il nostro avatar.
    avatar_requests: &'a mut HashSet<PeerId>,
    events: &'a mpsc::UnboundedSender<ClientEvent>,
    nudge_limits: &'a mut HashMap<PeerId, NudgeRateLimit>,
    attachments: &'a mut Receiver,
    history: &'a History,
    notifications: bool,
    notification_mutes: &'a HashMap<String, Option<u64>>,
    peer_names: &'a mut HashMap<PeerId, String>,
    local_peer_id: PeerId,
    incoming_attachments: &'a mut HashMap<(PeerId, [u8; 32]), HashSet<Option<String>>>,
    vault_jobs: &'a mpsc::UnboundedSender<VaultJobDone>,
    /// I nostri dispositivi collegati (per riconoscerci nei gruppi).
    own_devices: &'a HashMap<PeerId, DeviceEntry>,
    /// Il nostro nome, per le menzioni `@nome` nei gruppi.
    own_name: &'a str,
    /// Dispositivo collegato di un contatto -> il contatto in rubrica.
    contact_aliases: &'a HashMap<PeerId, PeerId>,
}

struct SyncConnections<'a> {
    swarm: &'a mut Swarm<Behaviour>,
    online_contacts: &'a HashSet<PeerId>,
    online_devices: &'a HashSet<PeerId>,
    dialing: &'a mut HashSet<PeerId>,
    bootstrap_fallbacks: &'a mut HashMap<PeerId, VecDeque<Multiaddr>>,
    fallback_planner: &'a mut FallbackPlanner,
    pending_dht: &'a mut HashMap<kad::QueryId, PeerId>,
}

/// Come il nodo si mostra in rete.
struct SwarmOptions {
    relay_server: bool,
    lan_discovery: bool,
    /// `Some`: modalità "nascondi il mio IP". Connessioni dirette solo verso
    /// questi indirizzi di infrastruttura; con i contatti si parla via relay.
    only_dial: Option<Vec<Multiaddr>>,
}

fn build_behaviour(
    key: &Keypair,
    relay_client: relay::client::Behaviour,
    options: &SwarmOptions,
) -> Result<Behaviour, Box<dyn Error + Send + Sync>> {
    let local_peer_id = PeerId::from(key.public());
    let relay_server_enabled = options.relay_server;
    let direct = options.only_dial.is_none();
    let mdns = Toggle::from(
        (options.lan_discovery && direct)
            .then(|| mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id))
            .transpose()?,
    );
    let mut kad = kad::Behaviour::with_config(
        local_peer_id,
        kad::store::MemoryStore::new(local_peer_id),
        kad::Config::new(StreamProtocol::new("/msnnext/kad/1")),
    );
    if relay_server_enabled {
        kad.set_mode(Some(kad::Mode::Server));
    }
    Ok(Behaviour {
        chat: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/chat/1"),
                ProtocolSupport::Full,
            )],
            request_response::Config::default(),
        ),
        secure_chat: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/chat/2"),
                ProtocolSupport::Full,
            )],
            request_response::Config::default().with_request_timeout(ATTACHMENT_DECISION_TIMEOUT),
        ),
        handshake: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/handshake/1"),
                ProtocolSupport::Full,
            )],
            request_response::Config::default(),
        ),
        devices: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/devices/1"),
                ProtocolSupport::Full,
            )],
            request_response::Config::default(),
        ),
        // Il mininodo trova gli inviti nella DHT ma non ne accetta.
        invite: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/invite/1"),
                if relay_server_enabled {
                    ProtocolSupport::Outbound
                } else {
                    ProtocolSupport::Full
                },
            )],
            request_response::Config::default(),
        ),
        // Casella offline: il relay la serve, i client la usano soltanto.
        mailbox: request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/msnnext/mailbox/1"),
                if relay_server_enabled {
                    ProtocolSupport::Inbound
                } else {
                    ProtocolSupport::Outbound
                },
            )],
            request_response::Config::default(),
        ),
        mdns,
        identify: identify::Behaviour::new(identify::Config::new(
            "/msnnext/id/1".into(),
            key.public(),
        )),
        kad,
        autonat: autonat::Behaviour::new(local_peer_id, autonat::Config::default()),
        relay_client,
        relay_server: Toggle::from(relay_server_enabled.then(|| {
            relay::Behaviour::new(
                local_peer_id,
                relay::Config {
                    max_circuit_bytes: RELAY_MAX_CIRCUIT_BYTES,
                    max_circuit_duration: RELAY_MAX_CIRCUIT_DURATION,
                    max_circuits_per_peer: RELAY_MAX_CIRCUITS_PER_PEER,
                    max_circuits: RELAY_MAX_CIRCUITS,
                    max_reservations: RELAY_MAX_RESERVATIONS,
                    ..relay::Config::default()
                },
            )
        })),
        // Il passaggio a una connessione diretta rivelerebbe l'IP al
        // contatto: in modalità nascosta non si tenta nemmeno.
        dcutr: Toggle::from(direct.then(|| dcutr::Behaviour::new(local_peer_id))),
        ping: ping::Behaviour::new(ping::Config::new()),
    })
}

fn build_swarm(
    identity: Keypair,
    options: SwarmOptions,
) -> Result<Swarm<Behaviour>, Box<dyn Error>> {
    let builder = libp2p::SwarmBuilder::with_existing_identity(identity).with_tokio();
    let Some(allowed) = options.only_dial.clone() else {
        return Ok(builder
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_quic()
            .with_relay_client(noise::Config::new, yamux::Config::default)?
            .with_behaviour(|key, relay_client| build_behaviour(key, relay_client, &options))?
            .with_swarm_config(|config| config.with_idle_connection_timeout(CHAT_IDLE_TIMEOUT))
            .build());
    };
    use libp2p::core::{muxing::StreamMuxerBox, upgrade::Version};
    use libp2p::Transport as _;
    let quic_allowed = allowed.clone();
    Ok(builder
        .with_other_transport(|key| {
            Ok::<_, Box<dyn Error + Send + Sync>>(gate::Gated::new(
                tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
                    .upgrade(Version::V1Lazy)
                    .authenticate(noise::Config::new(key)?)
                    .multiplex(yamux::Config::default())
                    .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
                    .boxed(),
                allowed,
            ))
        })?
        .with_other_transport(|key| {
            gate::Gated::new(
                libp2p::quic::tokio::Transport::new(libp2p::quic::Config::new(key))
                    .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)))
                    .boxed(),
                quic_allowed,
            )
        })?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| build_behaviour(key, relay_client, &options))?
        .with_swarm_config(|config| config.with_idle_connection_timeout(CHAT_IDLE_TIMEOUT))
        .build())
}

struct CliLogger;

impl log::Log for CliLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info && metadata.target().starts_with("msnnext")
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if record.level() <= log::Level::Warn {
            eprintln!("{}", record.args());
        } else {
            println!("{}", record.args());
        }
    }

    fn flush(&self) {}
}

#[tokio::main]
pub async fn run_cli() -> Result<(), Box<dyn Error>> {
    // La GUI raccoglie i log con tauri-plugin-log; da terminale li stampiamo.
    let mut raw_args = std::env::args().skip(1).peekable();
    if raw_args.peek().map(String::as_str) == Some("bot") {
        // Chi guida il bot può tenere stdin aperto anche dopo lo spegnimento
        // del nodo: uscendo subito il runtime non aspetta quella lettura.
        let result = bot::run_bot(raw_args.skip(1)).await;
        if let Err(error) = &result {
            eprintln!("{error}");
        }
        std::process::exit(i32::from(result.is_err()));
    }
    if log::set_logger(&CliLogger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    let args = ClientConfig::parse()?;
    let (_command_tx, command_rx) = mpsc::unbounded_channel();
    // Da terminale nessuno legge gli eventi: con il ricevitore vivo si
    // accumulerebbero in memoria per tutta la vita del processo.
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    drop(event_rx);
    run(args, command_rx, event_tx).await
}

/// Avvia il nodo e lo fa girare finché non riceve `Shutdown`. Qualunque sia
/// l'esito, l'ultimo evento emesso è `Stopped`: la UI non deve mai restare
/// "online" con un nodo che non gira più.
pub async fn run(
    args: ClientConfig,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    events: mpsc::UnboundedSender<ClientEvent>,
) -> Result<(), Box<dyn Error>> {
    let result = run_node(args, commands, events.clone()).await;
    if let Err(error) = &result {
        let _ = events.send(ClientEvent::Error {
            message: format!("il nodo di rete si è arrestato: {error}"),
        });
    }
    let _ = events.send(ClientEvent::Stopped);
    result
}

async fn run_node(
    args: ClientConfig,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    events: mpsc::UnboundedSender<ClientEvent>,
) -> Result<(), Box<dyn Error>> {
    let identity = match args.identity_bytes {
        Some(ref bytes) => Keypair::from_protobuf_encoding(bytes)?,
        None => load_or_create_identity(&args.identity)?,
    };
    let ml_dsa_seed = match args.ml_dsa_seed {
        Some(seed) => seed,
        None => load_or_create_secret(&args.identity.with_extension("mldsa.key"))?,
    };
    let ml_dsa_identity = crypto::MlDsaIdentity::from_seed(&ml_dsa_seed)?;
    let contact_identity = identity.clone();
    let identity_bytes = identity.to_protobuf_encoding()?;
    let account_key = args
        .account_key
        .unwrap_or_else(|| blake3::derive_key("msnnext account root v1", &identity_bytes));
    let history_key = history_key(&identity_bytes);
    let attachment_key = blake3::derive_key("msnnext attachment vault v1", &identity_bytes);
    let image_cache_key = images::CacheKey::new(blake3::derive_key(
        "msnnext image cache v1",
        &identity_bytes,
    ));
    let history = History::open(&args.history, history_key)?;
    let persisted_contacts = history.contacts()?;
    let ignored_contacts = history
        .ignored_contacts()?
        .into_iter()
        .filter_map(|peer| peer.parse::<PeerId>().ok())
        .collect::<HashSet<_>>();
    let local_peer_id = PeerId::from(identity.public());
    // Stato dell'account: chiavi pubbliche principali, revoche e certificati
    // dei dispositivi. La prova che ne esce fa riconoscere ai contatti i
    // nostri dispositivi senza doverli approvare di nuovo.
    let account_root = history
        .account_root()?
        .filter(|root| root.clone().sanitize());
    let account_proof = own_account_proof(&account_root, local_peer_id);
    // "Nascondi il mio IP": nessun ascolto diretto e chiamate solo verso
    // relay e bootstrap. Senza un relay configurato non avrebbe senso.
    let hide_ip = args.hides_ip();
    let mut swarm = build_swarm(
        identity,
        SwarmOptions {
            relay_server: args.relay_server,
            lan_discovery: args.lan_discovery,
            only_dial: hide_ip.then(|| {
                args.relays
                    .iter()
                    .chain(&args.bootstrap)
                    .chain(&args.connect)
                    .cloned()
                    .collect()
            }),
        },
    )?;

    if !hide_ip {
        swarm.listen_on(args.listen.clone())?;
        swarm.listen_on(args.listen_tcp.clone())?;
    }
    if let Some(address) = args.connect.clone() {
        swarm.dial(address)?;
    }
    let bootstrap_peers = args
        .bootstrap
        .iter()
        .filter_map(|address| split_peer_address(address).ok().map(|(peer, _)| peer))
        .collect::<HashSet<_>>();
    for address in &args.bootstrap {
        let (peer, base) = split_peer_address(address)?;
        swarm.behaviour_mut().kad.add_address(&peer, base);
        if let Err(error) = swarm.dial(address.clone()) {
            log::warn!("bootstrap non raggiungibile {peer}: {error}");
        }
    }
    if !args.bootstrap.is_empty() {
        swarm.behaviour_mut().kad.bootstrap()?;
    }
    let relay_addresses = args
        .relays
        .iter()
        .map(|address| split_peer_address(address).map(|(peer, _)| (peer, address.clone())))
        .collect::<Result<HashMap<_, _>, _>>()?;
    for address in &args.relays {
        let (peer, _) = split_peer_address(address)?;
        if !bootstrap_peers.contains(&peer) {
            if let Err(error) = swarm.dial(address.clone()) {
                log::warn!("relay non raggiungibile {address}: {error}");
            }
        }
    }

    log::info!("peer: {local_peer_id}");
    if args.read_stdin {
        log::info!("comandi: text <messaggio> | emote <trigger> <file> | file <percorso> | contact qr | contact export/import <file> | nudge | history | quit");
    }
    let display_name = reconcile_profile_name(&history, &args.name);
    let _ = events.send(ClientEvent::Started {
        peer_id: local_peer_id.to_string(),
        display_name: display_name.clone(),
        fingerprint: peer_fingerprint(local_peer_id),
    });

    let lines = BufReader::new(tokio::io::stdin()).lines();
    let peers = HashSet::new();
    let mut dialing = HashSet::new();
    let mdns_dialing = HashSet::new();
    // Peer che ci hanno contattato ma non sono ancora contatti: in attesa che
    // l'utente accetti/rifiuti (niente auto-aggiunta senza consenso).
    let pending_contact_requests = HashMap::<PeerId, String>::new();
    // Account dimostrato da chi è ancora in attesa di approvazione: alla
    // conferma lega subito la persona, così i suoi altri dispositivi non
    // chiedono una seconda approvazione.
    let pending_accounts = HashMap::<PeerId, String>::new();
    let reconnect_at = HashMap::<PeerId, Instant>::new();
    let reconnect_attempts = HashMap::<PeerId, u8>::new();
    let mut bootstrap_fallbacks = HashMap::<PeerId, VecDeque<Multiaddr>>::new();
    let mut known_contacts = HashSet::<PeerId>::new();
    // Dispositivi collegati dei contatti: un contatto è una persona, non un
    // singolo peer.
    let mut contact_devices = ContactDevices::default();
    contact_devices
        .revocations
        .extend(history.account_revocations()?);
    let infrastructure_peers = args
        .bootstrap
        .iter()
        .chain(&args.relays)
        .filter_map(|address| split_peer_address(address).ok().map(|(peer, _)| peer))
        .collect::<HashSet<_>>();
    let manual_peer = args
        .connect
        .as_ref()
        .and_then(|address| split_peer_address(address).ok().map(|(peer, _)| peer));
    if let Some(peer) = manual_peer {
        known_contacts.insert(peer);
    }
    let accept_unclassified_manual = args.connect.is_some() && manual_peer.is_none();
    let mut fallback_planner = FallbackPlanner::new(args.relays.clone());
    let mut pending_dht = HashMap::<kad::QueryId, PeerId>::new();
    let requested_relay_reservations = HashMap::<PeerId, ListenerId>::new();
    reencode_saved_emoticons(&args.emotes);
    let triggers = load_triggers(&args.emotes)?;
    let nudge_limits = HashMap::<PeerId, NudgeRateLimit>::new();
    let incoming_nudge_limits = HashMap::<PeerId, NudgeRateLimit>::new();
    let notification_mutes = history.notification_mutes()?;
    let sent_numbers = HashMap::<PeerId, u64>::new();
    let pending_offers = HashMap::<request_response::OutboundRequestId, PendingOffer>::new();
    let pending_transfers = HashMap::<request_response::OutboundRequestId, PendingTransfer>::new();
    let pending_handshakes = Handshakes::new(
        crypto::MlDsaIdentity::from_seed(&ml_dsa_seed)?,
        args.session_rekey_interval,
    );
    // Tentativi di handshake per peer: consente il retry se il primo invio
    // fallisce (frequente su mobile finché la connessione non è stabile).
    let handshake_retries = HashMap::<PeerId, u8>::new();
    // Affidabilità messaggi: coda per-peer quando la sessione non è pronta, e
    // tracciamento (peer, evento, tentativi, invio) per retry e timeout.
    // I messaggi rimasti in coda alla chiusura precedente ripartono da qui.
    let (outbox, saved_outbox) = load_outbox(&history);
    let recent_events = RecentEvents::default();
    let pending_messages = HashMap::<request_response::OutboundRequestId, PendingMessage>::new();
    let delivery_tick = tokio::time::interval(DELIVERY_CHECK_INTERVAL);
    #[cfg(test)]
    let withhold_acks = false;
    #[cfg(test)]
    let held_responses = Vec::new();
    // Estensioni (minuscole, senza punto) accettate automaticamente. Vuoto = off.
    let auto_accept_extensions = HashSet::<String>::new();
    // Stato di presenza comunicato ai contatti: "online" | "busy" | "away".
    let mailbox_state = offline::State::new(&history, args.mailbox && !args.relay_server)?;
    let presence_status = OwnPresence {
        status: String::from("online"),
        bot: args.bot,
        mailbox: mailbox_state.public_key(),
    };
    let mut mailbox_tick = tokio::time::interval(offline::TICK);
    mailbox_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // (peer, chiave, rinnovo di una sessione attiva)
    let pending_inbound_handshakes =
        HashMap::<request_response::InboundRequestId, (PeerId, SessionKey, bool)>::new();
    let sessions = HashMap::<PeerId, RatchetSession>::new();
    // Errori di decifratura consecutivi per peer: oltre una soglia la sessione
    // è considerata rotta e si rifà l'handshake invece di rifiutare per sempre.
    let decrypt_failures = HashMap::<PeerId, u8>::new();
    let shared_emoticons = HashSet::<(PeerId, [u8; 32])>::new();
    // Offerte di file pronte per un contatto connesso ma ancora senza
    // sessione cifrata: partono quando l'handshake si completa.
    let waiting_offers = HashMap::<PeerId, Vec<PendingOffer>>::new();
    let pending_emoticons = HashMap::<[u8; 32], Emoticon>::new();
    let avatar_cache = images::AvatarCache::new(args.avatars.clone(), image_cache_key);
    let image_jobs = images::ImageJobs::default();
    let wanted_avatars = HashMap::<PeerId, [u8; 32]>::new();
    let avatar_requests = HashSet::<PeerId>::new();
    let own_avatar = load_own_avatar(args.avatar.as_deref());
    let own_avatar_id = own_avatar.as_ref().map(|avatar| avatar.avatar_id);
    reconcile_profile_avatar(&history, args.avatar.as_deref(), &own_avatar);
    images::prune_received_emoticons(&args.emotes);
    let attachment_receiver = Receiver::new(args.downloads.clone(), attachment_key);
    // Lavoro pesante sui file (hash in invio, verifica finale in ricezione)
    // fuori dal loop: i risultati tornano su questi canali.
    let (prepared_files_tx, prepared_files) = mpsc::unbounded_channel::<PreparedFile>();
    let (vault_jobs_tx, vault_jobs) = mpsc::unbounded_channel::<VaultJobDone>();
    let incoming_attachments = HashMap::<(PeerId, [u8; 32]), HashSet<Option<String>>>::new();
    let pending_inbound_offers = HashMap::<u64, PendingInboundOffer>::new();
    let inbound_offer_counter = 0_u64;
    let mut peer_names = HashMap::<PeerId, String>::new();
    let nudge_counter = 0_u64;
    let stdin_open = args.read_stdin;
    let commands_open = true;
    let contact_link_requested = false;
    let device_link_requested = false;
    let pending_pairings = HashMap::<[u8; 16], PendingPairing>::new();
    let pending_pair_targets = HashMap::<PeerId, PairingLink>::new();
    let active_invite = None::<invite::ActiveInvite>;
    let invite_join = None::<InviteJoin>;
    let pending_invite_cards = HashMap::<PeerId, contacts::InviteCard>::new();
    let pending_device_requests =
        HashMap::<request_response::OutboundRequestId, PendingDeviceRequest>::new();
    let online_devices = HashSet::<PeerId>::new();
    let known_devices = history
        .devices()?
        .into_iter()
        .filter_map(|device| {
            device
                .peer
                .parse::<PeerId>()
                .ok()
                .map(|peer| (peer, device))
        })
        .collect::<HashMap<_, _>>();
    let mut device_sync_tick = tokio::time::interval(Duration::from_secs(2));
    device_sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Riconciliatore handshake: periodicamente ripara le sessioni mancanti verso
    // contatti connessi (l'iniziatore ritenta, il responder ri-annuncia la
    // presence per sbloccare anche un iniziatore con build vecchia).
    let mut handshake_tick = tokio::time::interval(Duration::from_secs(3));
    handshake_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    for contact in persisted_contacts {
        let restored = if contact.link.is_empty() {
            contact
                .peer
                .parse::<PeerId>()
                .map(|peer_id| (contact.name.clone(), peer_id, Vec::new()))
                .map_err(|error| error.to_string())
        } else {
            contacts::import_link(&contact.link).map_err(|error| error.to_string())
        };
        let (name, peer_id, addresses) = match restored {
            Ok(restored) => restored,
            Err(error) => {
                let _ = events.send(ClientEvent::Error {
                    message: format!("contatto salvato non valido: {} ({error})", contact.name),
                });
                continue;
            }
        };
        if known_devices.contains_key(&peer_id) {
            history.delete_contact(&peer_id.to_string())?;
            continue;
        }
        if !contact.account_id.is_empty() {
            contact_devices.bind(peer_id, contact.account_id.clone());
        }
        peer_names.insert(peer_id, name.clone());
        // Un contatto bloccato si vede in rubrica ma non lo si cerca in rete.
        let blocked = ignored_contacts.contains(&peer_id);
        if !blocked {
            known_contacts.insert(peer_id);
        }
        let _ = events.send(ClientEvent::ContactUpdated {
            contact: ClientContact {
                peer_id: peer_id.to_string(),
                name,
                online: false,
                secure: false,
                fingerprint: peer_fingerprint(peer_id),
            },
        });
        let messages = conversation_messages(&history, &peer_id.to_string())?;
        let _ = events.send(ClientEvent::ConversationLoaded {
            peer_id: peer_id.to_string(),
            messages,
        });
        if !addresses.is_empty() && !blocked {
            connect_contact(
                &mut swarm,
                peer_id,
                addresses,
                &mut dialing,
                &mut bootstrap_fallbacks,
                &mut fallback_planner,
                &mut pending_dht,
            );
        }
    }
    blocking::announce(&history, &events);
    send_devices(&known_devices, &online_devices, &events);
    for (peer, device) in &known_devices {
        let addresses = device
            .addresses
            .iter()
            .filter_map(|address| address.parse::<Multiaddr>().ok())
            .collect();
        connect_contact(
            &mut swarm,
            *peer,
            addresses,
            &mut dialing,
            &mut bootstrap_fallbacks,
            &mut fallback_planner,
            &mut pending_dht,
        );
    }
    let group_chats = history.group_chats()?;
    send_group_chats(&group_chats, &events);
    for group in &group_chats {
        let messages = group_conversation_messages(&history, &group.id, None)?;
        let _ = events.send(ClientEvent::GroupConversationLoaded {
            group_id: group.id.clone(),
            messages,
        });
    }
    let emoticons = triggers
        .iter()
        .filter_map(|trigger| {
            load_emoticon_offer(&args.emotes, trigger)
                .ok()
                .map(|offer| client_emoticon(&args.emotes, &offer, &trigger.text))
        })
        .collect();
    let _ = events.send(ClientEvent::EmoticonCatalog { emoticons });
    for contact in history.contacts()? {
        if let Some(data_url) = avatar_cache.data_url(&contact.peer) {
            let _ = events.send(ClientEvent::ContactAvatar {
                peer_id: contact.peer,
                data_url: Some(data_url),
            });
        }
    }
    let _ = events.send(ClientEvent::UnreadCounts {
        counts: history.unread_counts()?,
    });
    let pending_texts = outbox
        .values()
        .flatten()
        .filter_map(|(event, _)| match event {
            ChatEvent::Text(message) => Some(hex_group_id(&message.id)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if !pending_texts.is_empty() {
        let _ = events.send(ClientEvent::PendingMessages {
            event_ids: pending_texts,
        });
    }
    let _ = events.send(ClientEvent::Ready);

    let revoked_devices = history
        .revoked_devices()?
        .into_iter()
        .filter_map(|(peer, _)| peer.parse::<PeerId>().ok())
        .collect::<HashSet<_>>();
    let mut node = Node {
        revoked_devices,
        ml_dsa_identity,
        contact_identity,
        account_key,
        history,
        ignored_contacts,
        local_peer_id,
        account_root,
        account_proof,
        announce_account: false,
        swarm,
        relay_addresses,
        display_name,
        lines,
        peers,
        dialing,
        mdns_dialing,
        pending_contact_requests,
        pending_accounts,
        reconnect_at,
        reconnect_attempts,
        bootstrap_fallbacks,
        known_contacts,
        contact_devices,
        infrastructure_peers,
        accept_unclassified_manual,
        fallback_planner,
        pending_dht,
        requested_relay_reservations,
        triggers,
        nudge_limits,
        incoming_nudge_limits,
        notification_mutes,
        sent_numbers,
        pending_offers,
        pending_transfers,
        pending_handshakes,
        handshake_retries,
        outbox,
        saved_outbox,
        recent_events,
        pending_messages,
        delivery_tick,
        #[cfg(test)]
        withhold_acks,
        #[cfg(test)]
        held_responses,
        auto_accept_extensions,
        presence_status,
        pending_inbound_handshakes,
        sessions,
        decrypt_failures,
        shared_emoticons,
        waiting_offers,
        pending_emoticons,
        avatar_cache,
        image_jobs,
        wanted_avatars,
        avatar_requests,
        own_avatar,
        own_avatar_id,
        attachment_receiver,
        prepared_files_tx,
        prepared_files,
        vault_jobs_tx,
        vault_jobs,
        incoming_attachments,
        pending_inbound_offers,
        inbound_offer_counter,
        peer_names,
        nudge_counter,
        stdin_open,
        commands_open,
        contact_link_requested,
        device_link_requested,
        pending_pairings,
        pending_pair_targets,
        active_invite,
        invite_join,
        pending_invite_cards,
        pending_device_requests,
        online_devices,
        known_devices,
        account_state_seeded: false,
        device_sync_tick,
        handshake_tick,
        mailbox: mailbox_state,
        pulls: pull::State::default(),
        mailbox_tick,
        args,
        commands,
        events,
    };
    loop {
        let next_reconnect = node
            .reconnect_at
            .iter()
            .min_by_key(|(_, deadline)| **deadline)
            .map(|(peer, deadline)| (*peer, *deadline));
        // Ogni evento è gestito in un metodo a sé: un errore (SQLite, link
        // malformato, dati di sync non validi...) diventa un ClientEvent::Error
        // e il nodo continua a girare invece di spegnersi.
        let step: Result<LoopFlow, Box<dyn Error>> = async {
            tokio::select! {
            Some(prepared) = node.prepared_files.recv() => node.on_prepared_file(prepared),
            Some(done) = node.vault_jobs.recv() => node.on_vault_job(done),
            _ = node.device_sync_tick.tick(), if !node.online_devices.is_empty() => node.on_device_sync_tick(),
            _ = node.delivery_tick.tick(), if !node.pending_messages.is_empty() => node.on_delivery_tick(),
            _ = node.handshake_tick.tick(), if !node.peers.is_empty() => node.on_handshake_tick(),
            _ = node.mailbox_tick.tick() => node.on_mailbox_tick(),
            _ = wait_for_reconnect(next_reconnect.map(|(_, deadline)| deadline)) => node.on_reconnect_due(next_reconnect),
            line = node.lines.next_line(), if node.stdin_open => node.on_stdin_line(line?),
            command = node.commands.recv(), if node.commands_open => node.on_command(command),
            event = node.swarm.select_next_some() => node.on_swarm_event(event),
            }
        }
        .await;
        node.save_outbox();
        match step {
            Ok(LoopFlow::Continue) => {}
            Ok(LoopFlow::Stop) => break,
            Err(error) => report_loop_error(&node.events, error.as_ref()),
        }
    }
    Ok(())
}

/// Messaggi in uscita salvati su disco al massimo: oltre, i più recenti
/// restano solo in memoria.
const MAX_SAVED_OUTBOX: usize = 5_000;

/// Solo ciò che l'utente ha scritto (o cancellato per tutti) sopravvive a un
/// riavvio; trilli, presence e offerte di file no. Ritorna l'id dell'evento.
fn outbox_id(event: &ChatEvent) -> Option<[u8; 16]> {
    match event {
        ChatEvent::Text(message) => Some(message.id),
        ChatEvent::GroupText(group) => Some(group.message.id),
        ChatEvent::GroupRelay(relay) => Some(relay.message.message.id),
        ChatEvent::GroupLeave(leave) => Some(leave.id),
        ChatEvent::DeleteMessage(request) => Some(request.id),
        ChatEvent::EditMessage(request) => Some(request.op),
        ChatEvent::Reaction(reaction) => Some(reaction.op),
        _ => None,
    }
    .filter(|id| *id != [0; 16])
}

type Outbox = HashMap<PeerId, VecDeque<(ChatEvent, u8)>>;

fn outbox_entry_mark(peer: &PeerId, event: &ChatEvent) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let id = outbox_id(event)?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    peer.hash(&mut hasher);
    id.hash(&mut hasher);
    std::mem::discriminant(event).hash(&mut hasher);
    Some(hasher.finish())
}

/// Impronta economica di ciò che andrebbe salvato: numero di voci e XOR dei
/// loro hash. Cambia quando un messaggio entra in coda o viene confermato.
fn outbox_mark(
    outbox: &Outbox,
    pending: &HashMap<request_response::OutboundRequestId, PendingMessage>,
) -> (usize, u64) {
    let queued = outbox
        .iter()
        .flat_map(|(peer, queue)| queue.iter().map(move |(event, _)| (peer, event)));
    let sent = pending.values().map(|(peer, event, _, _)| (peer, event));
    queued
        .chain(sent)
        .filter_map(|(peer, event)| outbox_entry_mark(peer, event))
        .fold((0, 0), |(count, mark), entry| (count + 1, mark ^ entry))
}

/// Le voci da salvare: prima ciò che è già partito e aspetta conferma, poi
/// la coda, ciascuna come (destinatario, evento) serializzato.
fn outbox_entries(
    outbox: &Outbox,
    pending: &HashMap<request_response::OutboundRequestId, PendingMessage>,
) -> Vec<Vec<u8>> {
    let mut sent = pending
        .values()
        .map(|(peer, event, _, sent_at)| (*sent_at, peer, event))
        .collect::<Vec<_>>();
    sent.sort_by_key(|(sent_at, _, _)| *sent_at);
    let queued = outbox
        .iter()
        .flat_map(|(peer, queue)| queue.iter().map(move |(event, _)| (peer, event)));
    sent.into_iter()
        .map(|(_, peer, event)| (peer, event))
        .chain(queued)
        .filter(|(_, event)| outbox_id(event).is_some())
        .take(MAX_SAVED_OUTBOX)
        .filter_map(|(peer, event)| {
            cbor4ii::serde::to_vec(Vec::new(), &(peer.to_string(), event)).ok()
        })
        .collect()
}

fn load_outbox(history: &History) -> (Outbox, (usize, u64)) {
    let mut outbox = Outbox::new();
    for entry in history.load_outbox().unwrap_or_default() {
        let Ok((peer, event)) = cbor4ii::serde::from_slice::<(String, ChatEvent)>(&entry) else {
            continue;
        };
        let Ok(peer) = peer.parse::<PeerId>() else {
            continue;
        };
        if outbox_id(&event).is_some() {
            outbox.entry(peer).or_default().push_back((event, 0));
        }
    }
    let mark = outbox_mark(&outbox, &HashMap::new());
    (outbox, mark)
}

/// Id degli eventi ricevuti di recente che la cronologia non permette di
/// riconoscere (messaggi di gruppo, trilli): un reinvio dopo una conferma
/// persa non li mostra due volte.
#[derive(Default)]
struct RecentEvents {
    order: VecDeque<(PeerId, [u8; 16])>,
    seen: HashSet<(PeerId, [u8; 16])>,
}

impl RecentEvents {
    const CAPACITY: usize = 1024;

    fn key(peer: PeerId, event: &ChatEvent) -> Option<(PeerId, [u8; 16])> {
        match event {
            ChatEvent::GroupText(group) => Some(group.message.id),
            ChatEvent::GroupRelay(relay) => Some(relay.message.message.id),
            ChatEvent::Nudge(nudge) => Some(nudge.id),
            _ => None,
        }
        .filter(|id| *id != [0; 16])
        .map(|id| (peer, id))
    }

    fn contains(&self, peer: PeerId, event: &ChatEvent) -> bool {
        Self::key(peer, event).is_some_and(|key| self.seen.contains(&key))
    }

    fn remember(&mut self, peer: PeerId, event: &ChatEvent) {
        let Some(key) = Self::key(peer, event) else {
            return;
        };
        if self.seen.insert(key) {
            self.order.push_back(key);
            if self.order.len() > Self::CAPACITY {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }
}

/// Stato del nodo tra un evento e l'altro del loop di `run_node`. Ogni
/// sorgente di eventi ha il suo gestore qui sotto.
struct Node {
    ml_dsa_identity: crypto::MlDsaIdentity,
    contact_identity: Keypair,
    account_key: [u8; 32],
    history: History,
    ignored_contacts: HashSet<PeerId>,
    local_peer_id: PeerId,
    account_root: Option<AccountRoot>,
    account_proof: Option<AccountProof>,
    /// La prova di account è cambiata: va riannunciata ai contatti connessi.
    announce_account: bool,
    swarm: Swarm<Behaviour>,
    relay_addresses: HashMap<PeerId, Multiaddr>,
    display_name: String,
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::io::Stdin>>,
    peers: HashSet<PeerId>,
    dialing: HashSet<PeerId>,
    mdns_dialing: HashSet<PeerId>,
    pending_contact_requests: HashMap<PeerId, String>,
    pending_accounts: HashMap<PeerId, String>,
    reconnect_at: HashMap<PeerId, Instant>,
    reconnect_attempts: HashMap<PeerId, u8>,
    bootstrap_fallbacks: HashMap<PeerId, VecDeque<Multiaddr>>,
    known_contacts: HashSet<PeerId>,
    contact_devices: ContactDevices,
    infrastructure_peers: HashSet<PeerId>,
    accept_unclassified_manual: bool,
    fallback_planner: FallbackPlanner,
    pending_dht: HashMap<kad::QueryId, PeerId>,
    /// Ascolto `/p2p-circuit` aperto su ciascun relay: se si chiude (rete
    /// caduta, app in background) va richiesto di nuovo.
    requested_relay_reservations: HashMap<PeerId, ListenerId>,
    triggers: Vec<Trigger>,
    nudge_limits: HashMap<PeerId, NudgeRateLimit>,
    incoming_nudge_limits: HashMap<PeerId, NudgeRateLimit>,
    notification_mutes: HashMap<String, Option<u64>>,
    sent_numbers: HashMap<PeerId, u64>,
    pending_offers: HashMap<request_response::OutboundRequestId, PendingOffer>,
    pending_transfers: HashMap<request_response::OutboundRequestId, PendingTransfer>,
    pending_handshakes: Handshakes,
    handshake_retries: HashMap<PeerId, u8>,
    outbox: HashMap<PeerId, VecDeque<(ChatEvent, u8)>>,
    /// Impronta della coda come è salvata su disco (vedi `outbox_mark`).
    saved_outbox: (usize, u64),
    recent_events: RecentEvents,
    pending_messages: HashMap<request_response::OutboundRequestId, PendingMessage>,
    delivery_tick: tokio::time::Interval,
    #[cfg(test)]
    withhold_acks: bool,
    #[cfg(test)]
    held_responses: Vec<request_response::ResponseChannel<ProtocolResponse>>,
    auto_accept_extensions: HashSet<String>,
    presence_status: OwnPresence,
    pending_inbound_handshakes:
        HashMap<request_response::InboundRequestId, (PeerId, SessionKey, bool)>,
    sessions: HashMap<PeerId, RatchetSession>,
    decrypt_failures: HashMap<PeerId, u8>,
    shared_emoticons: HashSet<(PeerId, [u8; 32])>,
    waiting_offers: HashMap<PeerId, Vec<PendingOffer>>,
    pending_emoticons: HashMap<[u8; 32], Emoticon>,
    avatar_cache: images::AvatarCache,
    image_jobs: images::ImageJobs,
    wanted_avatars: HashMap<PeerId, [u8; 32]>,
    avatar_requests: HashSet<PeerId>,
    own_avatar: Option<AvatarUpdate>,
    own_avatar_id: Option<[u8; 32]>,
    attachment_receiver: attachments::Receiver,
    prepared_files_tx: mpsc::UnboundedSender<PreparedFile>,
    prepared_files: mpsc::UnboundedReceiver<PreparedFile>,
    vault_jobs_tx: mpsc::UnboundedSender<VaultJobDone>,
    vault_jobs: mpsc::UnboundedReceiver<VaultJobDone>,
    incoming_attachments: HashMap<(PeerId, [u8; 32]), HashSet<Option<String>>>,
    pending_inbound_offers: HashMap<u64, PendingInboundOffer>,
    inbound_offer_counter: u64,
    peer_names: HashMap<PeerId, String>,
    nudge_counter: u64,
    stdin_open: bool,
    commands_open: bool,
    contact_link_requested: bool,
    device_link_requested: bool,
    pending_pairings: HashMap<[u8; 16], PendingPairing>,
    pending_pair_targets: HashMap<PeerId, PairingLink>,
    /// Invito a codice mostrato da questo dispositivo.
    active_invite: Option<invite::ActiveInvite>,
    /// Codice d'invito inserito qui e ancora in corso.
    invite_join: Option<InviteJoin>,
    /// Schede verificate di chi ha usato un nostro codice, in attesa che
    /// l'utente accetti la richiesta.
    pending_invite_cards: HashMap<PeerId, contacts::InviteCard>,
    pending_device_requests: HashMap<request_response::OutboundRequestId, PendingDeviceRequest>,
    online_devices: HashSet<PeerId>,
    known_devices: HashMap<PeerId, DeviceEntry>,
    /// Stato dell'account (profilo, emoticon) già registrato come versione di
    /// partenza in questo avvio.
    account_state_seeded: bool,
    device_sync_tick: tokio::time::Interval,
    revoked_devices: HashSet<PeerId>,
    handshake_tick: tokio::time::Interval,
    mailbox: offline::State,
    pulls: pull::State,
    mailbox_tick: tokio::time::Interval,
    args: ClientConfig,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    events: mpsc::UnboundedSender<ClientEvent>,
}

impl Node {
    /// Salva su disco i messaggi non ancora confermati, se sono cambiati
    /// dall'ultimo salvataggio: chiudere l'app con un contatto offline non
    /// li fa più sparire.
    fn save_outbox(&mut self) {
        let mark = outbox_mark(&self.outbox, &self.pending_messages);
        if mark == self.saved_outbox {
            return;
        }
        // Oltre il limite i messaggi in più non sopravvivono a una chiusura:
        // l'utente lo deve sapere, una volta, quando il limite viene superato.
        if mark.0 > MAX_SAVED_OUTBOX && self.saved_outbox.0 <= MAX_SAVED_OUTBOX {
            let _ = self.events.send(ClientEvent::Error {
                message: format!(
                    "troppi messaggi in attesa di consegna (oltre {MAX_SAVED_OUTBOX}): quelli in più andranno persi se chiudi l'app prima che arrivino"
                ),
            });
        }
        let entries = outbox_entries(&self.outbox, &self.pending_messages);
        match self.history.replace_outbox(&entries) {
            Ok(()) => self.saved_outbox = mark,
            Err(error) => log::warn!("coda dei messaggi non salvata: {error}"),
        }
    }

    fn on_delivery_tick(&mut self) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            local_peer_id,
            swarm,
            contact_devices,
            sent_numbers,
            outbox,
            pending_messages,
            sessions,
            shared_emoticons,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        // La richiesta cifrata ha un timeout di 5 minuti, pensato per le
        // offerte di file che aspettano l'utente. Un messaggio senza
        // conferma entro pochi secondi viene invece reinviato subito; il
        // destinatario scarta i doppioni per id.
        let now = now_ms();
        let expired = pending_messages
            .iter()
            .filter(|(_, (_, _, _, sent_at))| {
                now.saturating_sub(*sent_at) >= MESSAGE_ACK_TIMEOUT.as_millis() as u64
            })
            .map(|(request_id, _)| *request_id)
            .collect::<Vec<_>>();
        for request_id in expired {
            let Some((msg_peer, event, attempts, _)) = pending_messages.remove(&request_id) else {
                continue;
            };
            match next_delivery_attempt(attempts) {
                Some(next) => {
                    log::info!("nessuna conferma da {msg_peer}: reinvio");
                    resend_pending(
                        swarm,
                        sessions,
                        contact_devices,
                        sent_numbers,
                        pending_messages,
                        outbox,
                        local_peer_id,
                        msg_peer,
                        event,
                        next,
                    );
                }
                None => report_undelivered(
                    events,
                    shared_emoticons,
                    msg_peer,
                    &event,
                    "nessuna conferma dal destinatario",
                ),
            }
        }
        Ok(LoopFlow::Continue)
    }

    fn on_handshake_tick(&mut self) -> Result<LoopFlow, Box<dyn Error>> {
        if std::mem::take(&mut self.announce_account) {
            self.announce_presence();
        }
        self.drop_ignored_peers();
        let Node {
            local_peer_id,
            account_proof,
            own_avatar_id,
            swarm,
            display_name,
            peers,
            contact_devices,
            sent_numbers,
            pending_handshakes,
            presence_status,
            sessions,
            wanted_avatars,
            avatar_requests,
            own_avatar,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        // Per ogni contatto connesso senza canale cifrato: se siamo
        // l'iniziatore ritentiamo l'handshake, altrimenti ri-annunciamo
        // la presence per invitare l'altro lato ad avviarlo.
        let stalled = peers
            .iter()
            .copied()
            .filter(|peer| !sessions.contains_key(peer))
            .collect::<Vec<_>>();
        for peer in stalled {
            if should_initiate(local_peer_id, peer) {
                maybe_start_hybrid_handshake(
                    swarm,
                    pending_handshakes,
                    sessions,
                    local_peer_id,
                    peer,
                );
            } else {
                send_event(
                    swarm,
                    sessions,
                    contact_devices,
                    peer,
                    local_peer_id,
                    sent_numbers,
                    ChatEvent::Presence(presence_update(
                        display_name,
                        presence_status,
                        true,
                        account_proof,
                        own_avatar_id,
                    )),
                );
            }
        }
        exchange_avatars(
            swarm,
            sessions,
            contact_devices,
            local_peer_id,
            sent_numbers,
            wanted_avatars,
            avatar_requests,
            own_avatar,
        );
        pending_handshakes.rekey_due_sessions(swarm, sessions, local_peer_id);
        Ok(LoopFlow::Continue)
    }

    fn on_reconnect_due(
        &mut self,
        next_reconnect: Option<(PeerId, Instant)>,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            swarm,
            peers,
            dialing,
            reconnect_at,
            reconnect_attempts,
            known_contacts,
            online_devices,
            known_devices,
            relay_addresses,
            requested_relay_reservations,
            args,
            ..
        } = self;
        let Some((peer, _)) = next_reconnect else {
            return Ok(LoopFlow::Continue);
        };
        reconnect_at.remove(&peer);
        if let Some(address) = relay_addresses.get(&peer) {
            // L'ascolto sul relay si era chiuso: senza prenotazione nessun
            // contatto dietro NAT ci raggiunge più finché l'app non riparte.
            if !request_relay_reservation(swarm, requested_relay_reservations, peer, address) {
                schedule_reconnect(peer, reconnect_at, reconnect_attempts);
            }
            return Ok(LoopFlow::Continue);
        }
        if (known_contacts.contains(&peer) || known_devices.contains_key(&peer))
            && !peers.contains(&peer)
            && !online_devices.contains(&peer)
            && dialing.insert(peer)
        {
            // Kademlia scarta gli indirizzi che falliscono: se il contatto
            // era giù quando abbiamo provato il circuito relay (es. entrambi
            // riavviati dopo un aggiornamento), quella strada spariva e i
            // tentativi successivi non avevano più indirizzi. Il relay si
            // riprova quindi a ogni riconnessione.
            let dial = DialOpts::peer_id(peer)
                .addresses(relay_routes(&args.relays, peer))
                .extend_addresses_through_behaviour()
                .build();
            if let Err(error) = swarm.dial(dial) {
                dialing.remove(&peer);
                log::warn!("riconnessione fallita per {peer}: {error}");
                schedule_reconnect(peer, reconnect_at, reconnect_attempts);
            }
        }
        Ok(LoopFlow::Continue)
    }

    fn on_stdin_line(&mut self, line: Option<String>) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            ml_dsa_identity,
            contact_identity,
            history,
            local_peer_id,
            swarm,
            display_name,
            peers,
            dialing,
            bootstrap_fallbacks,
            known_contacts,
            contact_devices,
            fallback_planner,
            pending_dht,
            triggers,
            nudge_limits,
            sent_numbers,
            sessions,
            prepared_files_tx,
            peer_names,
            nudge_counter,
            stdin_open,
            args,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match line {
            Some(line) if line == "quit" => return Ok(LoopFlow::Stop),
            Some(line) if line == "history" => match history.latest(20) {
                Ok(entries) => {
                    for entry in entries.iter().rev() {
                        log::info!(
                            "{} {} {} {}: {}",
                            entry.timestamp_ms,
                            entry.direction,
                            entry.peer,
                            entry.kind,
                            entry.body
                        );
                    }
                }
                Err(error) => log::warn!("cronologia non disponibile: {error}"),
            },
            Some(line) if line.starts_with("contact export ") => {
                let path = Path::new(line[15..].trim());
                match contacts::export(
                    path,
                    display_name,
                    local_peer_id,
                    contact_identity,
                    ml_dsa_identity,
                    contact_addresses(swarm, &args.relays, local_peer_id).into_iter(),
                ) {
                    Ok(()) => log::info!("scheda contatto salvata in {}", path.display()),
                    Err(error) => log::warn!("esportazione contatto fallita: {error}"),
                }
            }
            Some(line) if line == "contact qr" => {
                let result = contacts::share_links(
                    display_name,
                    local_peer_id,
                    contact_identity,
                    ml_dsa_identity,
                    contact_addresses(swarm, &args.relays, local_peer_id),
                )
                .and_then(|(link, qr_link)| {
                    let qr = contacts::render_qr(&qr_link)?;
                    Ok((link, qr))
                });
                match result {
                    Ok((link, qr)) => log::info!("{qr}\n{link}"),
                    Err(error) => log::warn!("generazione QR fallita: {error}"),
                }
            }
            Some(line) if line.starts_with("contact import-link ") => {
                match contacts::import_link(line[20..].trim()) {
                    Ok((name, peer_id, addresses)) => {
                        peer_names.insert(peer_id, name.clone());
                        known_contacts.insert(peer_id);
                        log::info!("identità contatto verificata: {name} ({peer_id})");
                        connect_contact(
                            swarm,
                            peer_id,
                            addresses,
                            dialing,
                            bootstrap_fallbacks,
                            fallback_planner,
                            pending_dht,
                        );
                    }
                    Err(error) => log::warn!("link contatto rifiutato: {error}"),
                }
            }
            Some(line) if line.starts_with("contact import ") => {
                match contacts::import(Path::new(line[15..].trim())) {
                    Ok((name, peer_id, addresses)) => {
                        peer_names.insert(peer_id, name.clone());
                        known_contacts.insert(peer_id);
                        log::info!("contatto importato: {name} ({peer_id})");
                        connect_contact(
                            swarm,
                            peer_id,
                            addresses,
                            dialing,
                            bootstrap_fallbacks,
                            fallback_planner,
                            pending_dht,
                        );
                    }
                    Err(error) => log::warn!("importazione contatto fallita: {error}"),
                }
            }
            Some(line) if line == "nudge" => {
                *nudge_counter += 1;
                let now = now_ms();
                let mut id = [0; 16];
                id[..8].copy_from_slice(&now.to_be_bytes());
                id[8..].copy_from_slice(&nudge_counter.to_be_bytes());
                if peers.is_empty() {
                    log::warn!("nessun peer collegato");
                }
                for peer in peers.iter() {
                    match nudge_limits.entry(*peer).or_default().try_acquire(now) {
                        Ok(()) => {
                            send_event(
                                swarm,
                                sessions,
                                contact_devices,
                                *peer,
                                local_peer_id,
                                sent_numbers,
                                ChatEvent::Nudge(Nudge {
                                    id,
                                    intensity: 1,
                                    timestamp_ms: now,
                                }),
                            );
                            record(history, peer, "out", "nudge", "trillo");
                        }
                        Err(wait_ms) => log::warn!(
                            "trillo limitato per {peer}: riprova tra {}s",
                            wait_ms.div_ceil(1_000)
                        ),
                    }
                }
            }
            Some(line) if line.starts_with("text ") => {
                let text = line[5..].to_owned();
                let emoticons = resolve_emoticons(&text, triggers)
                    .map_err(|error| format!("trigger emoticon non valido: {error:?}"))?;
                let mut message_id = [0u8; 16];
                OsRng.fill_bytes(&mut message_id);
                let message = TextMessage {
                    text,
                    emoticons,
                    id: message_id,
                    timestamp_ms: now_ms(),
                    reply_to: None,
                    edited_at_ms: 0,
                };
                for peer in peers.iter() {
                    record_text(history, peer, "out", &message);
                }
                let event = ChatEvent::Text(message);
                broadcast(
                    swarm,
                    sessions,
                    contact_devices,
                    peers,
                    local_peer_id,
                    sent_numbers,
                    event,
                );
            }
            Some(line) if line.starts_with("emote ") => {
                match parse_emote_command(&line, &args.emotes, triggers) {
                    Ok(offer) => {
                        log::info!("emoticon salvata: {}", offer.metadata.name);
                        for peer in peers.iter() {
                            record(history, peer, "out", "emote", &offer.metadata.name);
                        }
                        broadcast(
                            swarm,
                            sessions,
                            contact_devices,
                            peers,
                            local_peer_id,
                            sent_numbers,
                            ChatEvent::EmoticonOffer(offer),
                        );
                    }
                    Err(error) => log::warn!("emoticon rifiutata: {error}"),
                }
            }
            Some(line) if line.starts_with("file ") => {
                if peers.is_empty() {
                    log::warn!("nessun peer collegato");
                } else {
                    prepare_file(
                        prepared_files_tx,
                        FileTarget::AllPeers,
                        PathBuf::from(line[5..].trim()),
                    );
                }
            }
            Some(_) => log::warn!("comando non valido"),
            None => *stdin_open = false,
        }
        Ok(LoopFlow::Continue)
    }

    fn on_command(&mut self, command: Option<ClientCommand>) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            local_peer_id,
            account_proof,
            own_avatar_id,
            own_avatar,
            args,
            swarm,
            display_name,
            peers,
            contact_devices,
            notification_mutes,
            sent_numbers,
            #[cfg(test)]
            withhold_acks,
            auto_accept_extensions,
            presence_status,
            sessions,
            commands_open,
            events,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        match command {
            Some(
                command @ (ClientCommand::CreateInvite
                | ClientCommand::CancelInvite
                | ClientCommand::JoinInvite { .. }),
            ) => return self.on_invite_command(command),
            Some(
                command @ (ClientCommand::RequestContactLink
                | ClientCommand::RequestDeviceLink
                | ClientCommand::ImportDeviceLink { .. }
                | ClientCommand::ImportContactLink { .. }),
            ) => return self.on_link_command(command),
            Some(
                command @ (ClientCommand::SendText { .. }
                | ClientCommand::SendNudge { .. }
                | ClientCommand::SendFile { .. }
                | ClientCommand::DeleteMessageForMe { .. }
                | ClientCommand::DeleteMessageForEveryone { .. }
                | ClientCommand::LoadOlderMessages { .. }),
            ) => return self.on_message_command(command),
            Some(
                command @ (ClientCommand::CreateEmoticon { .. }
                | ClientCommand::SaveEmoticon { .. }
                | ClientCommand::UpdateEmoticon { .. }
                | ClientCommand::DeleteEmoticon { .. }),
            ) => return self.on_emoticon_command(command),
            Some(
                command @ (ClientCommand::RenameContact { .. }
                | ClientCommand::ClearConversation { .. }
                | ClientCommand::DeleteContact { .. }
                | ClientCommand::AcceptContactRequest { .. }
                | ClientCommand::RejectContactRequest { .. }
                | ClientCommand::RequestPendingContactRequests),
            ) => return self.on_contact_command(command),
            Some(
                command @ (ClientCommand::CreateChatGroup { .. }
                | ClientCommand::ModerateGroup { .. }
                | ClientCommand::DeleteGroupMessageForEveryone { .. }
                | ClientCommand::SendGroupText { .. }
                | ClientCommand::SendGroupFile { .. }
                | ClientCommand::LoadOlderGroupMessages { .. }
                | ClientCommand::ClearGroupConversation { .. }
                | ClientCommand::DeleteChatGroup { .. }
                | ClientCommand::UpdateGroup { .. }
                | ClientCommand::LeaveGroup { .. }),
            ) => return self.on_group_command(command),
            Some(
                command @ (ClientCommand::ReadAttachment { .. }
                | ClientCommand::ExportAttachment { .. }
                | ClientCommand::CancelFileTransfers { .. }
                | ClientCommand::AcceptAttachment { .. }
                | ClientCommand::RejectAttachment { .. }),
            ) => return self.on_attachment_command(command),
            Some(
                command @ (ClientCommand::EditMessage { .. }
                | ClientCommand::React { .. }
                | ClientCommand::SetTyping { .. }),
            ) => return self.on_extras_command(command),
            Some(ClientCommand::SearchMessages { query }) => {
                let hits = search::search(&self.history, &query)?;
                let _ = self.events.send(ClientEvent::SearchResults { query, hits });
                return Ok(LoopFlow::Continue);
            }
            Some(ClientCommand::SetContactBlocked { peer, blocked }) => {
                return self.on_block_command(peer, blocked)
            }
            Some(ClientCommand::Shutdown) => return Ok(LoopFlow::Stop),
            Some(ClientCommand::RevokeDevice {
                peer,
                recovery_code,
            }) => {
                let code = Zeroizing::new(recovery_code);
                return self.revoke_device(peer, &code);
            }
            Some(ClientCommand::CreateRecoveryCode) => return self.create_recovery_code(),
            Some(ClientCommand::RecoverAccount { code }) => {
                let code = Zeroizing::new(code);
                return self.recover_account(&code);
            }
            Some(ClientCommand::RequestAccountSecurity) => {
                self.send_account_security();
                return Ok(LoopFlow::Continue);
            }
            #[cfg(test)]
            Some(ClientCommand::ForgetSession { peer }) => {
                sessions.remove(&peer);
                let _ = events.send(ClientEvent::ContactStatus {
                    peer_id: peer.to_string(),
                    status: "session-forgotten".into(),
                });
            }
            #[cfg(test)]
            Some(ClientCommand::ScrambleSession { peer }) => {
                sessions.insert(
                    peer,
                    RatchetSession::new(SessionKey::random_for_test(), local_peer_id, peer),
                );
                let _ = events.send(ClientEvent::ContactStatus {
                    peer_id: peer.to_string(),
                    status: "session-scrambled".into(),
                });
            }
            #[cfg(test)]
            Some(ClientCommand::WithholdAcks { enabled }) => {
                // Le risposte trattenute restano aperte: chiuderle farebbe
                // fallire subito la richiesta invece di farla scadere.
                *withhold_acks = enabled;
            }
            Some(ClientCommand::UpdateDisplayName { name }) => {
                let name = name.trim();
                if name.is_empty() || name.len() > 64 {
                    let _ = events.send(ClientEvent::Error {
                        message: "nome non valido".into(),
                    });
                } else {
                    // L'app ripete il nome a ogni salvataggio delle
                    // impostazioni: solo un nome davvero nuovo va agli altri
                    // dispositivi (e scavalca quello che hanno).
                    if name != display_name.as_str() {
                        if let Err(error) = history.set_profile_name(name) {
                            log::warn!("nome del profilo non sincronizzato: {error}");
                        }
                    }
                    *display_name = name.to_owned();
                    broadcast(
                        swarm,
                        sessions,
                        contact_devices,
                        peers,
                        local_peer_id,
                        sent_numbers,
                        ChatEvent::Presence(presence_update(
                            display_name,
                            presence_status,
                            true,
                            account_proof,
                            own_avatar_id,
                        )),
                    );
                }
            }
            Some(ClientCommand::RefreshAvatar) => {
                *own_avatar = load_own_avatar(args.avatar.as_deref());
                *own_avatar_id = own_avatar.as_ref().map(|avatar| avatar.avatar_id);
                // La stessa immagine va sugli altri dispositivi dell'account.
                if args.avatar.is_some() {
                    let image = own_avatar.as_ref().map(|avatar| avatar.bytes.clone());
                    if let Err(error) = history.set_profile_avatar(image) {
                        log::warn!("immagine del profilo non sincronizzata: {error}");
                    }
                }
                broadcast(
                    swarm,
                    sessions,
                    contact_devices,
                    peers,
                    local_peer_id,
                    sent_numbers,
                    ChatEvent::Presence(presence_update(
                        display_name,
                        presence_status,
                        true,
                        account_proof,
                        own_avatar_id,
                    )),
                );
            }
            Some(ClientCommand::SetNotificationMute {
                conversation,
                muted,
                until_ms,
            }) => {
                // Vale per tutto l'account: gli altri dispositivi la ricevono
                // col sync. Uno stato già uguale non scrive nulla.
                if let Err(error) = history.set_notification_mute(&conversation, muted, until_ms) {
                    log::warn!("notifiche silenziate non sincronizzate: {error}");
                }
                if muted {
                    notification_mutes.insert(conversation, until_ms);
                } else {
                    notification_mutes.remove(&conversation);
                }
            }
            Some(ClientCommand::MarkRead { conversation }) => {
                if let Err(error) = history.set_read_mark(&conversation, now_ms()) {
                    log::warn!("lettura non registrata: {error}");
                }
            }
            Some(ClientCommand::SetAutoAcceptExtensions { extensions }) => {
                *auto_accept_extensions = extensions
                    .into_iter()
                    .map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|ext| !ext.is_empty())
                    .collect();
            }
            Some(ClientCommand::SetPresenceStatus { status }) => {
                presence_status.status = match status.as_str() {
                    "busy" | "away" => status,
                    _ => "online".to_string(),
                };
                let update = presence_update(
                    display_name,
                    presence_status,
                    true,
                    account_proof,
                    own_avatar_id,
                );
                for &peer in peers.iter() {
                    send_event(
                        swarm,
                        sessions,
                        contact_devices,
                        peer,
                        local_peer_id,
                        sent_numbers,
                        ChatEvent::Presence(update.clone()),
                    );
                }
            }
            None => *commands_open = false,
        }
        Ok(LoopFlow::Continue)
    }
}

/// Un testo oltre il limite del protocollo verrebbe rifiutato dal destinatario
/// (e prima di questo controllo spegneva il nodo): lo fermiamo subito con un
/// errore leggibile.
fn check_outgoing_text(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("il messaggio è vuoto".into());
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!(
            "messaggio troppo lungo: massimo {} KB",
            MAX_TEXT_BYTES / 1024
        ));
    }
    Ok(())
}

/// Motivi di rifiuto con cui il destinatario segnala che la sessione cifrata
/// del mittente non è più valida. Fanno parte del protocollo: un mittente li
/// riconosce per rifare l'handshake e reinviare invece di perdere il messaggio.
/// Per questo tempo dopo l'handshake una presence in chiaro non fa scartare
/// la sessione: il responder le manda ogni 3 secondi finché non è pronto e
/// l'ultima può arrivare a canale già aperto.
const FRESH_SESSION_GRACE: Duration = Duration::from_secs(10);
const REJECT_NO_SESSION: &str = "sessione sicura non disponibile";
const REJECT_UNDECRYPTABLE: &str = "messaggio cifrato non valido";
/// Errori di decifratura consecutivi dopo cui una sessione si considera rotta.
const MAX_DECRYPT_FAILURES: u8 = 3;
/// Tentativi di consegna di un messaggio di testo, handshake compresi.
const MAX_DELIVERY_ATTEMPTS: u8 = 4;

fn is_session_rejection(reason: &str) -> bool {
    reason == REJECT_NO_SESSION || reason == REJECT_UNDECRYPTABLE
}

/// Rimette in coda un messaggio da reinviare prima di quelli mai partiti ma
/// dopo gli altri già in reinvio: le risposte arrivano nell'ordine di invio,
/// quindi l'ordine originale si conserva.
fn requeue_in_order(queue: &mut VecDeque<(ChatEvent, u8)>, event: ChatEvent, attempts: u8) {
    let position = queue
        .iter()
        .position(|(_, queued_attempts)| *queued_attempts == 0)
        .unwrap_or(queue.len());
    queue.insert(position, (event, attempts));
}

/// Un messaggio non è arrivato: l'utente deve saperlo, e per i testi la UI
/// segna proprio quel messaggio come non consegnato.
fn report_undelivered(
    events: &mpsc::UnboundedSender<ClientEvent>,
    shared_emoticons: &mut HashSet<(PeerId, [u8; 32])>,
    peer: PeerId,
    event: &ChatEvent,
    reason: &str,
) {
    log::warn!("messaggio non consegnato a {peer}: {reason}");
    match event {
        ChatEvent::Text(message) => {
            let _ = events.send(ClientEvent::MessageFailed {
                peer_id: peer.to_string(),
                event_id: hex_group_id(&message.id),
                reason: reason.to_owned(),
            });
        }
        ChatEvent::EmoticonOffer(offer) => {
            // Non più "già condivisa": il prossimo messaggio la riprova.
            shared_emoticons.remove(&(peer, offer.metadata.asset_id));
        }
        other => {
            let what = match other {
                ChatEvent::Nudge(_) => "il trillo",
                ChatEvent::DeleteMessage(_) => "la cancellazione per tutti",
                ChatEvent::GroupText(_) | ChatEvent::GroupRelay(_) => "un messaggio di gruppo",
                _ => "un messaggio",
            };
            let _ = events.send(ClientEvent::Error {
                message: format!("{what} non è stato consegnato: {reason}"),
            });
        }
    }
}

/// Un invio di file finito male: la UI deve chiudere la barra di quel file,
/// altrimenti resta ferma per sempre.
/// L'allegato proposto da un'offerta di file (diretta o di gruppo).
fn offered_attachment_id(event: &ChatEvent) -> Option<[u8; 32]> {
    match event {
        ChatEvent::AttachmentOffer(manifest) => Some(manifest.attachment_id),
        ChatEvent::GroupAttachmentOffer(offer) => Some(offer.manifest.attachment_id),
        _ => None,
    }
}

fn report_file_failed(events: &mpsc::UnboundedSender<ClientEvent>, filename: &str, reason: &str) {
    log::warn!("invio file non riuscito: {reason}");
    let _ = events.send(ClientEvent::AttachmentFailed {
        filename: filename.to_owned(),
        reason: reason.to_owned(),
    });
}

/// Invia l'offerta di un file a un contatto. La prima volta va in cronologia
/// e in chat solo se parte davvero; altrimenti la UI riceve `AttachmentFailed`.
/// Un reinvio (dopo un nuovo handshake) non crea un secondo messaggio.
#[allow(clippy::too_many_arguments)]
fn offer_file(
    swarm: &mut Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_offers: &mut HashMap<request_response::OutboundRequestId, PendingOffer>,
    history: &History,
    events: &mpsc::UnboundedSender<ClientEvent>,
    local_peer_id: PeerId,
    offer: PendingOffer,
) {
    let Some(request_id) = send_event(
        swarm,
        sessions,
        devices,
        offer.peer,
        local_peer_id,
        sent_numbers,
        offer_event(&offer),
    ) else {
        report_file_failed(
            events,
            &offer.manifest.filename,
            "canale cifrato non pronto",
        );
        return;
    };
    if offer.retries > 0 || offer.group_id.is_some() {
        pending_offers.insert(request_id, offer);
        return;
    }
    record(
        history,
        &offer.peer,
        "out",
        "file",
        &encode_attachment(&offer.manifest),
    );
    let _ = events.send(ClientEvent::Message {
        message: ClientMessage {
            peer_id: offer.peer.to_string(),
            direction: "out".into(),
            kind: "file".into(),
            body: offer.manifest.filename.clone(),
            timestamp_ms: now_ms(),
            emoticons: Vec::new(),
            attachment_id: Some(hex_asset_id(&offer.manifest.attachment_id)),
            attachment_mime: Some(offer.manifest.mime.clone()),
            event_id: None,
            relayed: false,
            pending: false,
            extras: ClientExtras::default(),
        },
    });
    pending_offers.insert(request_id, offer);
}

fn offer_event(offer: &PendingOffer) -> ChatEvent {
    match offer.group_id {
        Some(group_id) => ChatEvent::GroupAttachmentOffer(GroupAttachmentOffer {
            group_id,
            manifest: offer.manifest.clone(),
        }),
        None => ChatEvent::AttachmentOffer(offer.manifest.clone()),
    }
}

/// Le offerte in attesa per un peer, cercate anche sul contatto a cui
/// appartiene (le code sono indicizzate sul contatto).
fn take_waiting_offers(
    waiting: &mut HashMap<PeerId, Vec<PendingOffer>>,
    devices: &ContactDevices,
    peer: PeerId,
) -> Vec<PendingOffer> {
    let mut offers = waiting.remove(&peer).unwrap_or_default();
    let contact = devices.canonical(peer);
    if contact != peer {
        offers.extend(waiting.remove(&contact).unwrap_or_default());
    }
    offers
}

/// Destinazione di un file in preparazione (hash in corso).
enum FileTarget {
    Peer(PeerId),
    Group {
        group_id: String,
        parsed_id: [u8; 16],
    },
    /// Comando `file` della CLI: a tutti i peer collegati.
    AllPeers,
}

struct PreparedFile {
    target: FileTarget,
    path: PathBuf,
    manifest: Result<AttachmentManifest, String>,
}

/// Esito della verifica finale di un file ricevuto.
struct VaultJobDone {
    peer: PeerId,
    id: [u8; 32],
    result: Result<CompletedAttachment, String>,
}

/// Calcola il manifest (hash BLAKE3 dell'intero file) in un thread bloccante.
/// Lato massimo delle anteprime in chat: bastano poche decine di KB invece
/// di copiare l'intero file (fino a 50 MB in base64) nella UI.
const THUMBNAIL_SIDE: u32 = 640;

/// Apre un allegato del vault in un thread a parte: decifrare e codificare
/// decine di MB non deve fermare il loop. Con `thumbnail` le immagini
/// arrivano ridotte, per l'anteprima nel messaggio.
fn open_attachment(
    vault: attachments::Vault,
    events: &mpsc::UnboundedSender<ClientEvent>,
    id: String,
    id_bytes: [u8; 32],
    mime: String,
    thumbnail: bool,
) {
    let events = events.clone();
    tokio::task::spawn_blocking(move || {
        // I byte di un file ricevuto non arrivano mai alla WebView così come
        // sono: le immagini vengono ricodificate, il resto va esportato.
        let own = vault.sent_by_us(&id_bytes);
        let result = if !own && !mime.starts_with("image/") {
            Err("per sicurezza questo file si apre solo dopo averlo esportato".to_owned())
        } else {
            vault
                .read(&id_bytes)
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    if thumbnail && mime.starts_with("image/") {
                        thumbnail_data_url(&bytes)
                            .map_err(|error| format!("anteprima non disponibile: {error}"))
                    } else if own {
                        Ok(format!("data:{mime};base64,{}", BASE64.encode(bytes)))
                    } else {
                        images::reencode_view(&bytes)
                            .map(|(mime, bytes)| images::data_url(mime, &bytes))
                            .map_err(|error| format!("immagine non visualizzabile: {error}"))
                    }
                })
        };
        let _ = events.send(match result {
            Ok(data_url) => ClientEvent::AttachmentOpened {
                id,
                data_url,
                thumbnail,
            },
            Err(message) => ClientEvent::Error { message },
        });
    });
}

fn thumbnail_data_url(bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()?;
    // Niente "bombe" di decompressione: dimensioni e memoria limitate.
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let image = images::decode_upright(reader)?.thumbnail(THUMBNAIL_SIDE, THUMBNAIL_SIDE);
    let mut png = std::io::Cursor::new(Vec::new());
    image.write_to(&mut png, image::ImageFormat::Png)?;
    Ok(format!(
        "data:image/png;base64,{}",
        BASE64.encode(png.into_inner())
    ))
}

fn prepare_file(tx: &mpsc::UnboundedSender<PreparedFile>, target: FileTarget, path: PathBuf) {
    let tx = tx.clone();
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        prepare_gate::wait(&path);
        let manifest = build_manifest(&path).map_err(|error| error.to_string());
        let _ = tx.send(PreparedFile {
            target,
            path,
            manifest,
        });
    });
}

/// Nei test trattiene la preparazione di un file finché il test non la
/// libera: così si verifica in modo deterministico che il loop risponde
/// mentre un file è in preparazione, invece di sperare che l'hash di un file
/// enorme sia più lento della rete.
#[cfg(test)]
mod prepare_gate {
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex};

    static HELD: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static RELEASED: Condvar = Condvar::new();

    /// Trattiene `path` finché la guardia resta in vita.
    pub(super) struct Hold(PathBuf);

    pub(super) fn hold(path: &Path) -> Hold {
        HELD.lock().unwrap().push(path.to_path_buf());
        Hold(path.to_path_buf())
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            let mut held = HELD.lock().unwrap_or_else(|error| error.into_inner());
            held.retain(|path| *path != self.0);
            RELEASED.notify_all();
        }
    }

    pub(super) fn wait(path: &Path) {
        let mut held = HELD.lock().unwrap();
        while held.iter().any(|held| held == path) {
            held = RELEASED.wait(held).unwrap();
        }
    }
}

fn spawn_finalize(tx: &mpsc::UnboundedSender<VaultJobDone>, peer: PeerId, job: FinalizeJob) {
    let tx = tx.clone();
    let id = job.attachment_id();
    tokio::task::spawn_blocking(move || {
        let result = job.run().map_err(|error| error.to_string());
        let _ = tx.send(VaultJobDone { peer, id, result });
    });
}

/// Membri del gruppo a cui mandare un file: quelli pronti adesso (sessione
/// attiva) e quelli in rubrica ma non raggiungibili, che lo ricevono appena
/// tornano finché l'app resta aperta.
fn group_file_recipients(
    group: &GroupChatEntry,
    local_peer_id: PeerId,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    known_contacts: &HashSet<PeerId>,
    sessions: &HashMap<PeerId, RatchetSession>,
    timestamp_ms: u64,
) -> Result<(Vec<PeerId>, Vec<PeerId>), &'static str> {
    let Some(me) = group_self(group, local_peer_id, own_devices) else {
        return Err(NOT_IN_GROUP);
    };
    if !group_member_can_send(group, &me, timestamp_ms) {
        return Err("non puoi inviare file: sei silenziato o bannato");
    }
    let recipients = group
        .members
        .iter()
        .filter(|member| {
            !is_own_member(member, local_peer_id, own_devices)
                && !active_group_ban(group, member, timestamp_ms)
        })
        .filter_map(|value| value.parse::<PeerId>().ok())
        .filter(|peer| sessions.contains_key(peer) || known_contacts.contains(peer))
        .collect::<Vec<_>>();
    if recipients.is_empty() {
        return Err("nel gruppo non c'è nessun altro partecipante raggiungibile");
    }
    Ok(recipients
        .into_iter()
        .partition(|peer| sessions.contains_key(peer)))
}

/// Esito della gestione di un singolo evento del loop principale.
enum LoopFlow {
    Continue,
    Stop,
}

/// Un errore durante la gestione di un evento non deve spegnere il nodo:
/// viene mostrato all'utente e il loop prosegue con l'evento successivo.
fn report_loop_error(events: &mpsc::UnboundedSender<ClientEvent>, error: &dyn Error) {
    log::warn!("errore gestito nel loop: {error}");
    let _ = events.send(ClientEvent::Error {
        message: error.to_string(),
    });
}

/// Una pagina di messaggi di un gruppo, dal più vecchio, fino a
/// `HISTORY_PAGE` e prima di `before` (id evento) se indicato.
fn group_conversation_messages(
    history: &History,
    group_id: &str,
    before: Option<&str>,
) -> Result<Vec<ClientGroupMessage>, Box<dyn Error>> {
    let reactions = history.reactions(&group_history_key(group_id))?;
    Ok(history
        .conversation_before(&group_history_key(group_id), before, HISTORY_PAGE)?
        .into_iter()
        .rev()
        .filter_map(|entry| {
            let (kind, sender_peer_id) = entry
                .kind
                .strip_prefix("group-text:")
                .map(|sender| ("text", sender.to_owned()))
                .or_else(|| {
                    entry
                        .kind
                        .strip_prefix("group-file:")
                        .map(|sender| ("file", sender.to_owned()))
                })
                .or_else(|| {
                    entry
                        .kind
                        .strip_prefix("group-notice:")
                        .map(|actor| ("notice", actor.to_owned()))
                })?;
            let attachment = (kind == "file")
                .then(|| decode_attachment(&entry.body))
                .flatten();
            let text = (kind == "text").then(|| decode_text_history(&entry.body));
            Some(ClientGroupMessage {
                group_id: group_id.to_owned(),
                sender_peer_id,
                direction: entry.direction,
                kind: kind.into(),
                body: text.as_ref().map_or_else(
                    || {
                        attachment
                            .as_ref()
                            .map_or(entry.body, |item| item.2.clone())
                    },
                    |message| message.text.clone(),
                ),
                timestamp_ms: entry.timestamp_ms,
                emoticons: text.as_ref().map(client_emoticon_spans).unwrap_or_default(),
                attachment_id: attachment.as_ref().map(|item| item.0.clone()),
                attachment_mime: attachment.map(|item| item.1),
                extras: extras::loaded_extras(text.as_ref(), reactions.get(&entry.event_id)),
                event_id: Some(entry.event_id),
            })
        })
        .collect())
}

/// Messaggi più recenti di una conversazione nel formato atteso dalla UI.
fn conversation_messages(
    history: &History,
    peer: &str,
) -> Result<Vec<ClientMessage>, Box<dyn Error>> {
    conversation_page(history, peer, None)
}

/// Una pagina di messaggi di una conversazione, dal più vecchio, fino a
/// `HISTORY_PAGE` e prima di `before` (id evento) se indicato.
fn conversation_page(
    history: &History,
    peer: &str,
    before: Option<&str>,
) -> Result<Vec<ClientMessage>, Box<dyn Error>> {
    let reactions = history.reactions(peer)?;
    Ok(history
        .conversation_before(peer, before, HISTORY_PAGE)?
        .into_iter()
        .rev()
        .map(|entry| {
            let attachment = (entry.kind == "file")
                .then(|| decode_attachment(&entry.body))
                .flatten();
            let text = (entry.kind == "text").then(|| decode_text_history(&entry.body));
            ClientMessage {
                peer_id: entry.peer,
                direction: entry.direction,
                kind: entry.kind,
                body: text.as_ref().map_or_else(
                    || {
                        attachment
                            .as_ref()
                            .map_or(entry.body, |item| item.2.clone())
                    },
                    |message| message.text.clone(),
                ),
                timestamp_ms: entry.timestamp_ms,
                emoticons: text.as_ref().map(client_emoticon_spans).unwrap_or_default(),
                attachment_id: attachment.as_ref().map(|item| item.0.clone()),
                attachment_mime: attachment.map(|item| item.1),
                extras: extras::loaded_extras(text.as_ref(), reactions.get(&entry.event_id)),
                event_id: Some(entry.event_id),
                relayed: false,
                pending: false,
            }
        })
        .collect())
}

/// Un contatto è una PERSONA (un account), non un singolo dispositivo. Questa
/// mappa lega i dispositivi collegati di un contatto al contatto stesso: le
/// prove di account ricevute nelle presence popolano `alias`, così un
/// dispositivo nuovo di un contatto già approvato non genera né una richiesta
/// di contatto né un duplicato in rubrica.
#[derive(Default)]
struct ContactDevices {
    /// contatto -> account
    accounts: HashMap<PeerId, String>,
    /// account -> contatto
    contacts: HashMap<String, PeerId>,
    /// dispositivo -> contatto
    alias: HashMap<PeerId, PeerId>,
    /// account -> revoche più recenti viste, firmate dalla sua chiave
    /// principale
    revocations: HashMap<String, RevocationList>,
}

impl ContactDevices {
    /// Lega un contatto al suo account. Ritorna `true` se il legame è nuovo o
    /// cambiato (va persistito e sincronizzato).
    fn bind(&mut self, contact: PeerId, account: String) -> bool {
        if self
            .accounts
            .get(&contact)
            .is_some_and(|known| *known == account)
        {
            return false;
        }
        if let Some(previous) = self.accounts.insert(contact, account.clone()) {
            self.contacts.remove(&previous);
            self.alias.retain(|_, owner| *owner != contact);
        }
        self.contacts.insert(account, contact);
        true
    }

    /// Registra `device` come dispositivo del contatto che possiede `account`.
    fn attach(&mut self, device: PeerId, account: &str) -> Option<PeerId> {
        let contact = *self.contacts.get(account)?;
        if device != contact {
            self.alias.insert(device, contact);
        }
        Some(contact)
    }

    /// Contatto a cui appartiene il peer: se stesso se non è un dispositivo.
    fn canonical(&self, peer: PeerId) -> PeerId {
        self.alias.get(&peer).copied().unwrap_or(peer)
    }

    fn is_device(&self, peer: PeerId) -> bool {
        self.alias.contains_key(&peer)
    }

    fn devices(&self, contact: PeerId) -> impl Iterator<Item = PeerId> + '_ {
        self.alias
            .iter()
            .filter(move |(_, owner)| **owner == contact)
            .map(|(device, _)| *device)
    }

    /// Dimentica contatto e dispositivi (contatto cancellato): ritorna i
    /// dispositivi da scollegare.
    fn forget(&mut self, contact: PeerId) -> Vec<PeerId> {
        if let Some(account) = self.accounts.remove(&contact) {
            self.contacts.remove(&account);
        }
        let devices = self.devices(contact).collect::<Vec<_>>();
        self.alias.retain(|_, owner| *owner != contact);
        devices
    }

    /// Dispositivo su cui inviare: il contatto stesso se ha una sessione,
    /// altrimenti un suo dispositivo collegato che ce l'ha.
    // ponytail: con più dispositivi online ne sceglie uno qualsiasi; basta,
    // perché i dispositivi di un contatto si sincronizzano fra loro.
    fn route(&self, contact: PeerId, sessions: &HashMap<PeerId, RatchetSession>) -> PeerId {
        if sessions.contains_key(&contact) {
            return contact;
        }
        self.devices(contact)
            .find(|device| sessions.contains_key(device))
            .unwrap_or(contact)
    }

    fn online(&self, contact: PeerId, peers: &HashSet<PeerId>) -> bool {
        peers.contains(&contact) || self.devices(contact).any(|device| peers.contains(&device))
    }

    fn secure(&self, contact: PeerId, sessions: &HashMap<PeerId, RatchetSession>) -> bool {
        sessions.contains_key(&self.route(contact, sessions))
    }
}

/// La prova con cui i contatti riconoscono questo dispositivo: la sua catena
/// di certificati fino alla chiave principale, più le revoche firmate.
/// Assente finché l'account non ha un codice di recupero o se questo
/// dispositivo è stato revocato.
fn own_account_proof(root: &Option<AccountRoot>, local_peer_id: PeerId) -> Option<AccountProof> {
    root.as_ref()
        .filter(|root| root.trusts(local_peer_id))
        .and_then(|root| root.proof_for(local_peer_id))
}

/// Esito del riconoscimento di una presence in ingresso.
#[derive(Debug, Default, PartialEq, Eq)]
struct PresenceSource {
    /// Dispositivi del contatto che il suo account ha revocato: da bloccare.
    revoked: Vec<PeerId>,
    /// Il peer in rubrica è stato revocato dal suo account e non c'è ancora
    /// un dispositivo valido che lo sostituisca: non lo si ascolta più.
    suspended: Option<PeerId>,
    /// Il peer in rubrica è stato revocato e un dispositivo valido dello
    /// stesso account prende il suo posto: (revocato, nuovo).
    rekey: Option<(PeerId, PeerId)>,
    /// Revoche più recenti di quelle note per un account: da salvare.
    revocations: Option<(String, RevocationList)>,
    /// Il peer non è più un dispositivo del contatto a cui era legato.
    unlinked: bool,
    /// Contatto a cui attribuire la presence, se riconosciuto.
    contact: Option<PeerId>,
    /// Account che ha firmato la prova, se la prova è valida.
    account: Option<String>,
    /// Legame contatto -> account da persistere.
    bind: Option<(PeerId, String)>,
    /// Due contatti in rubrica sono la stessa persona: (da fondere, superstite).
    merge: Option<(PeerId, PeerId)>,
}

/// Riconosce il mittente di una presence PRIMA di decidere se serve
/// l'approvazione dell'utente: un dispositivo che dimostra di appartenere
/// all'account di un contatto già approvato non è uno sconosciuto.
///
/// L'account di un contatto è la sua chiave principale, che non cambia mai:
/// le revoche le firma solo lei, quindi si applicano da sole.
fn recognize_presence(
    devices: &mut ContactDevices,
    known_contacts: &HashSet<PeerId>,
    contacts: &[ContactEntry],
    peer: PeerId,
    presence: &PresenceUpdate,
) -> PresenceSource {
    let mut source = PresenceSource::default();
    let mut account = None;
    let verified = presence
        .account
        .as_ref()
        .and_then(|proof| Some((root::verify_proof(proof, peer)?.account, proof)));
    if let Some((id, proof)) = verified {
        let owner = devices.contacts.get(&id).copied();
        let stored = devices.revocations.get(&id);
        let newer = stored.is_none_or(|known| proof.revocations.version > known.version);
        // Recupero dell'account: tutti i certificati precedenti decadono.
        let reset = newer
            && stored.is_some_and(|known| proof.revocations.not_before_ms > known.not_before_ms);
        let list = match stored {
            Some(known) if !newer => known.clone(),
            _ => proof.revocations.clone(),
        };
        let named = list.revoked.iter().cloned().collect::<HashSet<_>>();
        let valid = !root::chain_revoked(&proof.chain, &named, list.not_before_ms);
        if newer && (owner.is_some() || known_contacts.contains(&peer)) {
            devices.revocations.insert(id.clone(), list.clone());
            source.revocations = Some((id.clone(), list.clone()));
        }
        if let Some(owner) = owner {
            // Si bloccano solo i dispositivi che abbiamo visto appartenere a
            // questo contatto.
            source.revoked = devices
                .alias
                .iter()
                .filter(|(device, contact)| {
                    **contact == owner
                        && **device != peer
                        && (reset || named.contains(&device.to_string()))
                })
                .map(|(device, _)| *device)
                .collect();
            for device in &source.revoked {
                devices.alias.remove(device);
            }
            if !valid {
                if devices.alias.remove(&peer).is_some() {
                    source.revoked.push(peer);
                } else if peer == owner {
                    source.suspended = Some(peer);
                }
                return source;
            }
            if owner != peer && (reset || named.contains(&owner.to_string())) {
                // Il peer in rubrica è stato revocato dalla chiave
                // principale: il contatto continua su questo dispositivo.
                devices.accounts.remove(&owner);
                devices.accounts.insert(peer, id.clone());
                devices.contacts.insert(id.clone(), peer);
                devices.alias.remove(&peer);
                for contact in devices.alias.values_mut() {
                    if *contact == owner {
                        *contact = peer;
                    }
                }
                source.rekey = Some((owner, peer));
                source.contact = Some(peer);
                source.account = Some(id);
                return source;
            }
        }
        if valid {
            account = Some(id);
        }
    }
    if known_contacts.contains(&peer) && !devices.is_device(peer) {
        let bound = devices.accounts.get(&peer);
        let Some(account) = account else {
            // Senza prova resta se stesso, a meno che il suo account non lo
            // abbia già revocato per nome.
            let revoked = bound
                .and_then(|bound| devices.revocations.get(bound))
                .is_some_and(|list| list.revoked.contains(&peer.to_string()));
            if revoked {
                source.suspended = Some(peer);
            } else {
                source.contact = Some(peer);
            }
            return source;
        };
        // La chiave principale di un contatto non cambia: un peer già legato
        // che si presenta con un altro account (per esempio un dispositivo
        // revocato che se ne crea uno) non viene seguito.
        if bound.is_some_and(|bound| *bound != account) {
            source.suspended = Some(peer);
            return source;
        }
        let verified = Some(account.clone());
        // Stesso account di un ALTRO contatto in rubrica: sono la stessa
        // persona vista da due dispositivi, vanno fusi.
        if let Some(other) = devices
            .contacts
            .get(&account)
            .copied()
            .filter(|other| *other != peer)
        {
            let (keep, drop) = merge_target(contacts, other, peer);
            devices.forget(drop);
            let bind = devices
                .bind(keep, account.clone())
                .then_some((keep, account));
            // Il peer del duplicato resta raggiungibile come dispositivo del
            // contatto superstite.
            devices.alias.insert(drop, keep);
            return PresenceSource {
                contact: Some(keep),
                account: verified,
                bind,
                merge: Some((drop, keep)),
                ..source
            };
        }
        let bind = devices
            .bind(peer, account.clone())
            .then_some((peer, account));
        return PresenceSource {
            contact: Some(peer),
            account: verified,
            bind,
            ..source
        };
    }
    if let Some(contact) = devices.alias.get(&peer).copied() {
        // Un dispositivo resta tale solo finché presenta una prova valida
        // dell'account del contatto.
        if account
            .as_ref()
            .is_some_and(|account| devices.accounts.get(&contact) == Some(account))
        {
            return PresenceSource {
                contact: Some(contact),
                account,
                ..source
            };
        }
        devices.alias.remove(&peer);
        source.unlinked = true;
    }
    source.contact = account
        .as_ref()
        .and_then(|account| devices.attach(peer, account));
    source.account = account;
    source
}

/// Stato toccato dall'esito di `recognize_presence`.
struct PresenceBinding<'a> {
    history: &'a History,
    events: &'a mpsc::UnboundedSender<ClientEvent>,
    known_contacts: &'a mut HashSet<PeerId>,
    ignored_contacts: &'a mut HashSet<PeerId>,
    peer_names: &'a mut HashMap<PeerId, String>,
    pending_contact_requests: &'a mut HashMap<PeerId, String>,
}

/// Applica l'esito del riconoscimento: salva il legame con l'account, fonde i
/// contatti duplicati e promuove il peer a dispositivo di un contatto noto.
fn apply_presence_source(
    source: &PresenceSource,
    peer: PeerId,
    context: &mut PresenceBinding<'_>,
) -> Result<(), Box<dyn Error>> {
    if let Some((account, list)) = &source.revocations {
        context.history.save_account_revocations(account, list)?;
    }
    if let Some(suspended) = source.suspended {
        if context.ignored_contacts.insert(suspended) {
            let name = context
                .peer_names
                .get(&suspended)
                .cloned()
                .unwrap_or_else(|| suspended.to_string());
            log::warn!("dispositivo in rubrica revocato dal suo account: {suspended}");
            let _ = context.events.send(ClientEvent::Error {
                message: format!(
                    "Il dispositivo di {name} che avevi in rubrica non è più riconosciuto dal \
                     suo account: i suoi messaggi vengono ignorati finché {name} non si \
                     ripresenta da un dispositivo valido."
                ),
            });
        }
    }
    if let Some((old, new)) = source.rekey {
        let now = now_ms();
        let name = context
            .history
            .contacts()?
            .into_iter()
            .find(|contact| contact.peer == old.to_string())
            .map(|contact| contact.name)
            .or_else(|| context.peer_names.get(&old).cloned())
            .unwrap_or_else(|| new.to_string());
        context
            .history
            .ensure_contact(&new.to_string(), &name, now)?;
        if let Some(account) = &source.account {
            context
                .history
                .bind_contact_account(&new.to_string(), account, now)?;
        }
        let moved = context
            .history
            .merge_contact(&old.to_string(), &new.to_string(), now)?;
        // A differenza di una fusione fra duplicati, il vecchio peer è
        // revocato: resta bloccato.
        context.history.block_contact(&old.to_string(), now + 1)?;
        log::warn!("contatto passato a un dispositivo valido: {old} -> {new} ({moved} messaggi)");
        context.ignored_contacts.insert(old);
        context.known_contacts.remove(&old);
        context.peer_names.remove(&old);
        context.known_contacts.insert(new);
        if context.ignored_contacts.remove(&new) {
            context.history.allow_contact(&new.to_string())?;
        }
        context.peer_names.insert(new, name.clone());
        if context.pending_contact_requests.remove(&new).is_some() {
            let _ = context.events.send(ClientEvent::ContactRemoved {
                peer_id: new.to_string(),
                reason: "withdrawn".into(),
            });
        }
        let _ = context.events.send(ClientEvent::ContactRemoved {
            peer_id: old.to_string(),
            reason: "merged".into(),
        });
        let _ = context.events.send(ClientEvent::ContactUpdated {
            contact: ClientContact {
                peer_id: new.to_string(),
                name,
                online: true,
                secure: false,
                fingerprint: peer_fingerprint(new),
            },
        });
        let _ = context.events.send(ClientEvent::ConversationLoaded {
            peer_id: new.to_string(),
            messages: conversation_messages(context.history, &new.to_string())?,
        });
    }
    if source.unlinked && source.contact.is_none() {
        context.known_contacts.remove(&peer);
        context.peer_names.remove(&peer);
    }
    for revoked in &source.revoked {
        if context.ignored_contacts.insert(*revoked) {
            log::warn!("dispositivo revocato dal suo account: {revoked}");
            context
                .history
                .block_contact(&revoked.to_string(), now_ms())?;
            context.known_contacts.remove(revoked);
            context.peer_names.remove(revoked);
        }
    }
    if let Some((contact, account)) = &source.bind {
        context
            .history
            .bind_contact_account(&contact.to_string(), account, now_ms())?;
    }
    if let Some((duplicate, keep)) = source.merge {
        let moved =
            context
                .history
                .merge_contact(&duplicate.to_string(), &keep.to_string(), now_ms())?;
        log::info!("contatti uniti: {duplicate} -> {keep} ({moved} messaggi)");
        context.peer_names.remove(&duplicate);
        let _ = context.events.send(ClientEvent::ContactRemoved {
            peer_id: duplicate.to_string(),
            reason: "merged".into(),
        });
        let _ = context.events.send(ClientEvent::ConversationLoaded {
            peer_id: keep.to_string(),
            messages: conversation_messages(context.history, &keep.to_string())?,
        });
    }
    let Some(contact) = source.contact.filter(|contact| *contact != peer) else {
        return Ok(());
    };
    // Dispositivo verificato di un contatto già approvato: nessuna richiesta di
    // contatto, nessun duplicato in rubrica. Vale esattamente i permessi del
    // contatto a cui appartiene.
    if context.known_contacts.insert(peer) {
        log::info!("dispositivo di {contact} riconosciuto: {peer}");
    }
    if context.pending_contact_requests.remove(&peer).is_some() {
        // Richiesta già mostrata all'utente ma nel frattempo il peer si è
        // rivelato un dispositivo di un contatto noto: ritira la domanda.
        let _ = context.events.send(ClientEvent::ContactRemoved {
            peer_id: peer.to_string(),
            reason: "withdrawn".into(),
        });
    }
    if context.ignored_contacts.remove(&peer) {
        context.history.allow_contact(&peer.to_string())?;
    }
    if let Some(name) = context.peer_names.get(&contact).cloned() {
        context.peer_names.insert(peer, name);
    }
    Ok(())
}

/// Quale dei due contatti sopravvive alla fusione: quello importato da contact
/// card (link presente) e, a parità, il peer id minore. Deterministico, così
/// tutti i dispositivi fondono nella stessa direzione.
fn merge_target(contacts: &[ContactEntry], first: PeerId, second: PeerId) -> (PeerId, PeerId) {
    let linked = |peer: PeerId| {
        contacts
            .iter()
            .any(|contact| contact.peer == peer.to_string() && !contact.link.is_empty())
    };
    match (linked(first), linked(second)) {
        (true, false) => (first, second),
        (false, true) => (second, first),
        _ if first.to_string() <= second.to_string() => (first, second),
        _ => (second, first),
    }
}

/// Chiede gli avatar annunciati che non abbiamo e risponde a chi ha chiesto
/// il nostro, appena con quel contatto c'è un canale cifrato.
#[allow(clippy::too_many_arguments)]
fn exchange_avatars(
    swarm: &mut Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    contact_devices: &ContactDevices,
    local_peer_id: PeerId,
    sent_numbers: &mut HashMap<PeerId, u64>,
    wanted_avatars: &mut HashMap<PeerId, [u8; 32]>,
    avatar_requests: &mut HashSet<PeerId>,
    own_avatar: &Option<AvatarUpdate>,
) {
    let ready = wanted_avatars
        .iter()
        .filter(|(contact, _)| contact_devices.secure(**contact, sessions))
        .map(|(contact, avatar_id)| (*contact, *avatar_id))
        .collect::<Vec<_>>();
    for (contact, avatar_id) in ready {
        // Se la risposta si perde, la prossima presence lo richiede.
        wanted_avatars.remove(&contact);
        send_event(
            swarm,
            sessions,
            contact_devices,
            contact,
            local_peer_id,
            sent_numbers,
            ChatEvent::AvatarRequest(AvatarRequest { avatar_id }),
        );
    }
    let asked = avatar_requests
        .iter()
        .copied()
        .filter(|contact| contact_devices.secure(*contact, sessions))
        .collect::<Vec<_>>();
    for contact in asked {
        avatar_requests.remove(&contact);
        if let Some(avatar) = own_avatar {
            send_event(
                swarm,
                sessions,
                contact_devices,
                contact,
                local_peer_id,
                sent_numbers,
                ChatEvent::Avatar(avatar.clone()),
            );
        }
    }
}

/// Stato di presenza di questo nodo: quello scelto dall'utente e se è un bot.
struct OwnPresence {
    status: String,
    bot: bool,
    /// Chiave della casella offline, se l'utente la usa.
    mailbox: Option<MailboxKey>,
}

/// Ciò che serve a `presence_update`: lo stato del nodo, o una stringa nei test.
trait PresenceState {
    fn status(&self) -> &str;
    fn bot(&self) -> bool;
    fn mailbox(&self) -> Option<MailboxKey> {
        None
    }
}

impl PresenceState for OwnPresence {
    fn status(&self) -> &str {
        &self.status
    }
    fn bot(&self) -> bool {
        self.bot
    }
    fn mailbox(&self) -> Option<MailboxKey> {
        self.mailbox.clone()
    }
}

impl PresenceState for str {
    fn status(&self) -> &str {
        self
    }
    fn bot(&self) -> bool {
        false
    }
}

fn presence_update<S: PresenceState + ?Sized>(
    display_name: &str,
    status: &S,
    online: bool,
    account: &Option<AccountProof>,
    avatar: &Option<[u8; 32]>,
) -> PresenceUpdate {
    PresenceUpdate {
        display_name: display_name.to_owned(),
        online,
        status: status.status().to_owned(),
        account: account.clone(),
        avatar: *avatar,
        bot: status.bot(),
        mailbox: status.mailbox(),
    }
}

fn emit_contact_status(
    events: &mpsc::UnboundedSender<ClientEvent>,
    peer: PeerId,
    event: &ChatEvent,
) {
    if let ChatEvent::Presence(presence) = event {
        let _ = events.send(ClientEvent::ContactKind {
            peer_id: peer.to_string(),
            bot: presence.bot,
        });
        if !presence.status.is_empty() {
            let _ = events.send(ClientEvent::ContactStatus {
                peer_id: peer.to_string(),
                status: presence.status.clone(),
            });
        }
    }
}

fn client_event_from_chat(
    peer: PeerId,
    event: &ChatEvent,
    direction: &str,
    secure: bool,
    local_name: Option<&str>,
) -> Option<ClientEvent> {
    let peer_id = peer.to_string();
    match event {
        ChatEvent::Presence(presence) => Some(ClientEvent::ContactUpdated {
            contact: ClientContact {
                peer_id,
                name: local_name.unwrap_or(&presence.display_name).to_owned(),
                online: presence.online,
                secure,
                fingerprint: peer_fingerprint(peer),
            },
        }),
        ChatEvent::Text(message) => Some(ClientEvent::Message {
            message: ClientMessage {
                peer_id,
                direction: direction.into(),
                kind: "text".into(),
                body: message.text.clone(),
                timestamp_ms: text_timestamp(message, direction),
                emoticons: message
                    .emoticons
                    .iter()
                    .map(|span| ClientEmoticonSpan {
                        start: span.start,
                        end: span.end,
                        asset_id: hex_asset_id(&span.asset_id),
                    })
                    .collect(),
                attachment_id: None,
                attachment_mime: None,
                event_id: (message.id != [0u8; 16]).then(|| hex_group_id(&message.id)),
                relayed: false,
                pending: false,
                extras: extras::text_extras(message),
            },
        }),
        ChatEvent::Nudge(nudge) => Some(ClientEvent::Message {
            message: ClientMessage {
                peer_id,
                direction: direction.into(),
                kind: "nudge".into(),
                body: "trillo".into(),
                timestamp_ms: nudge.timestamp_ms,
                emoticons: Vec::new(),
                attachment_id: None,
                attachment_mime: None,
                event_id: None,
                relayed: false,
                pending: false,
                extras: ClientExtras::default(),
            },
        }),
        ChatEvent::AttachmentOffer(manifest) => Some(ClientEvent::Message {
            message: ClientMessage {
                peer_id,
                direction: direction.into(),
                kind: "file".into(),
                body: manifest.filename.clone(),
                timestamp_ms: now_ms(),
                emoticons: Vec::new(),
                attachment_id: Some(hex_asset_id(&manifest.attachment_id)),
                attachment_mime: Some(manifest.mime.clone()),
                event_id: None,
                relayed: false,
                pending: false,
                extras: ClientExtras::default(),
            },
        }),
        ChatEvent::EmoticonOffer(_) => None,
        ChatEvent::AvatarRequest(_) | ChatEvent::Avatar(_) => None,
        ChatEvent::AttachmentChunk(_) => None,
        ChatEvent::DeleteMessage(_)
        | ChatEvent::AttachmentCancelled(_)
        | ChatEvent::EditMessage(_)
        | ChatEvent::Reaction(_)
        | ChatEvent::Typing(_) => None,
        ChatEvent::GroupDefinition(_)
        | ChatEvent::GroupText(_)
        | ChatEvent::GroupRelay(_)
        | ChatEvent::GroupLeave(_)
        | ChatEvent::GroupAttachmentOffer(_) => None,
    }
}

fn should_classify_application_peer(
    valid_message: bool,
    infrastructure: bool,
    already_connected: bool,
) -> bool {
    valid_message && !infrastructure && !already_connected
}

/// Chiede al relay di tenerci un posto (`/p2p-circuit`), se non c'è già.
/// Restituisce `false` se la richiesta non è partita.
fn request_relay_reservation(
    swarm: &mut Swarm<Behaviour>,
    reservations: &mut HashMap<PeerId, ListenerId>,
    relay: PeerId,
    address: &Multiaddr,
) -> bool {
    if reservations.contains_key(&relay) {
        return true;
    }
    match swarm.listen_on(address.clone().with(Protocol::P2pCircuit)) {
        Ok(listener) => {
            reservations.insert(relay, listener);
            true
        }
        Err(error) => {
            log::warn!("prenotazione relay fallita: {error}");
            false
        }
    }
}

/// Circuiti relay verso `peer`, uno per relay configurato.
fn relay_routes(relays: &[Multiaddr], peer: PeerId) -> Vec<Multiaddr> {
    relays
        .iter()
        .filter_map(|relay| relay_route(relay, peer).ok())
        .collect()
}

fn should_reconnect_closed_peer(known_contact: bool, num_established: u32) -> bool {
    known_contact && num_established == 0
}

fn reconnect_delay(attempt: u8) -> Duration {
    Duration::from_secs((1_u64 << attempt.min(5)).min(30))
}

fn schedule_reconnect(
    peer: PeerId,
    reconnect_at: &mut HashMap<PeerId, Instant>,
    reconnect_attempts: &mut HashMap<PeerId, u8>,
) {
    let attempt = reconnect_attempts.entry(peer).or_default();
    reconnect_at.insert(peer, Instant::now() + reconnect_delay(*attempt));
    *attempt = attempt.saturating_add(1);
}

async fn wait_for_reconnect(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

fn event_authorizes_handshake(event: &ChatEvent) -> bool {
    matches!(
        event,
        ChatEvent::Presence(PresenceUpdate { online: true, .. })
    )
}

fn handshake_peer_authorized(
    known_contact: bool,
    active_peer: bool,
    _trusted_connection: bool,
) -> bool {
    // La sola connessione non basta: uno sconosciuto in attesa di approvazione
    // non deve poter stabilire un canale cifrato (che lo aggiungerebbe come
    // contatto). Solo contatti già noti o peer applicativi attivi.
    known_contact || active_peer
}

/// Tentativi di un messaggio: rifiuti per sessione scaduta, errori di rete e
/// timeout di conferma consumano lo stesso budget.
fn next_delivery_attempt(attempts: u8) -> Option<u8> {
    (attempts < MAX_DELIVERY_ATTEMPTS).then_some(attempts + 1)
}

fn next_request_retry(attempts: u8) -> Option<u8> {
    (attempts < MAX_REQUEST_RETRIES).then_some(attempts + 1)
}

fn maybe_start_hybrid_handshake(
    swarm: &mut Swarm<Behaviour>,
    handshakes: &mut Handshakes,
    established: &HashMap<PeerId, RatchetSession>,
    local_peer: PeerId,
    remote_peer: PeerId,
) {
    if !needs_outbound_handshake(
        local_peer,
        remote_peer,
        established.contains_key(&remote_peer),
        handshakes.pending_for(remote_peer),
    ) {
        return;
    }
    handshakes.start(swarm, local_peer, remote_peer, false);
}

/// Ogni quanto si rinnova una sessione cifrata con un nuovo handshake ibrido
/// (ML-KEM + X25519, chiavi effimere fresche). Il ratchet è solo simmetrico:
/// chi ruba lo stato di una sessione legge tutto ciò che segue, ma solo fino
/// al rinnovo successivo (post-compromise security).
const SESSION_REKEY_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Rinnovo anticipato dopo questo numero di messaggi nella stessa sessione.
const SESSION_REKEY_MESSAGES: u64 = 1_000;
/// Per quanto la sessione sostituita decifra ancora i messaggi in volo.
const RETIRED_SESSION_GRACE: Duration = Duration::from_secs(120);

#[cfg(test)]
static SESSION_REKEYS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Handshake in corso e rinnovo periodico delle sessioni.
struct Handshakes {
    pending: HashMap<request_response::OutboundRequestId, (PeerId, HybridInitiator)>,
    /// Chiave ML-DSA del dispositivo: firma ogni handshake.
    identity: crypto::MlDsaIdentity,
    rekey_interval: Duration,
    /// Quando è nata ogni sessione attiva.
    started: HashMap<PeerId, Instant>,
    /// Sessione nuova del responder, in attesa del primo messaggio che la usa.
    staged: HashMap<PeerId, RatchetSession>,
    /// Sessione sostituita, ancora valida per i messaggi in volo.
    retired: HashMap<PeerId, (RatchetSession, Instant)>,
}

impl Handshakes {
    fn new(identity: crypto::MlDsaIdentity, rekey_interval: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            identity,
            rekey_interval,
            started: HashMap::new(),
            staged: HashMap::new(),
            retired: HashMap::new(),
        }
    }

    fn pending_for(&self, peer: PeerId) -> bool {
        self.pending.values().any(|(pending, _)| *pending == peer)
    }

    fn start(&mut self, swarm: &mut Swarm<Behaviour>, local: PeerId, remote: PeerId, rekey: bool) {
        match HybridInitiator::start(local, remote, &self.identity, rekey) {
            Ok((initiator, hello)) => {
                let request_id = swarm.behaviour_mut().handshake.send_request(&remote, hello);
                self.pending.insert(request_id, (remote, initiator));
            }
            Err(error) => log::warn!("avvio handshake ibrido fallito: {error}"),
        }
    }

    /// Installa la sessione nata da un handshake. Se è un rinnovo, la vecchia
    /// resta per poco a decifrare i messaggi partiti prima.
    fn install(
        &mut self,
        sessions: &mut HashMap<PeerId, RatchetSession>,
        peer: PeerId,
        session: RatchetSession,
        rekey: bool,
    ) {
        self.staged.remove(&peer);
        match sessions.insert(peer, session) {
            Some(old) if rekey => {
                #[cfg(test)]
                SESSION_REKEYS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.retired.insert(peer, (old, Instant::now()));
            }
            _ => {
                self.retired.remove(&peer);
            }
        }
        self.started.insert(peer, Instant::now());
    }

    /// La sessione con `peer` è appena nata: una sua presence in chiaro
    /// ancora in volo (partita prima che l'handshake finisse) non dice che
    /// l'ha persa.
    fn just_installed(&self, peer: PeerId) -> bool {
        self.started
            .get(&peer)
            .is_some_and(|started| started.elapsed() < FRESH_SESSION_GRACE)
    }

    fn stage(&mut self, peer: PeerId, session: RatchetSession) {
        self.staged.insert(peer, session);
    }

    fn forget(&mut self, peer: PeerId) {
        self.pending.retain(|_, (pending, _)| *pending != peer);
        self.started.remove(&peer);
        self.staged.remove(&peer);
        self.retired.remove(&peer);
    }

    /// L'iniziatore rinnova le sessioni troppo vecchie o troppo usate.
    fn rekey_due_sessions(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        sessions: &HashMap<PeerId, RatchetSession>,
        local: PeerId,
    ) {
        self.retired
            .retain(|_, (_, retired_at)| retired_at.elapsed() < RETIRED_SESSION_GRACE);
        self.started.retain(|peer, _| sessions.contains_key(peer));
        self.staged.retain(|peer, _| sessions.contains_key(peer));
        for (peer, session) in sessions {
            let started = *self.started.entry(*peer).or_insert_with(Instant::now);
            let due = started.elapsed() >= self.rekey_interval
                || session.messages() >= SESSION_REKEY_MESSAGES;
            if due && should_initiate(local, *peer) && !self.pending_for(*peer) {
                log::info!("rinnovo della sessione con {peer}");
                self.start(swarm, local, *peer, true);
            }
        }
    }

    /// Decifra con la sessione attiva; durante un rinnovo prova anche quella
    /// nuova (che diventa attiva al primo messaggio) e quella appena ritirata.
    fn decrypt(
        &mut self,
        sessions: &mut HashMap<PeerId, RatchetSession>,
        peer: PeerId,
        local: PeerId,
        message: &RatchetMessage,
    ) -> Result<Envelope, &'static str> {
        let Some(current) = sessions.get_mut(&peer) else {
            return Err(REJECT_NO_SESSION);
        };
        if let Ok(envelope) = decrypt_envelope(current, peer, local, message) {
            return Ok(envelope);
        }
        if let Some(mut staged) = self.staged.remove(&peer) {
            if let Ok(envelope) = decrypt_envelope(&mut staged, peer, local, message) {
                self.install(sessions, peer, staged, true);
                return Ok(envelope);
            }
            self.staged.insert(peer, staged);
        }
        if let Some((retired, _)) = self.retired.get_mut(&peer) {
            if let Ok(envelope) = decrypt_envelope(retired, peer, local, message) {
                return Ok(envelope);
            }
        }
        Err(REJECT_UNDECRYPTABLE)
    }
}

/// Fissa la chiave ML-DSA di un peer al primo handshake e poi la esige: un
/// peer che cambia chiave viene rifiutato. La firma è obbligatoria, quindi
/// un handshake senza chiave verificata non viene mai accettato.
fn pin_pq_identity(history: &History, peer: PeerId, key: Option<&[u8]>) -> Result<(), String> {
    let peer = peer.to_string();
    let pinned = history
        .pq_identity(&peer)
        .map_err(|error| error.to_string())?;
    match (pinned, key) {
        (Some(pinned), Some(key)) if pinned == key => Ok(()),
        (Some(_), Some(_)) => Err("la chiave ML-DSA del contatto è cambiata".into()),
        (Some(_), None) => Err("handshake senza firma ML-DSA da un contatto che la usava".into()),
        (None, Some(key)) => history
            .pin_pq_identity(&peer, key)
            .map_err(|error| error.to_string()),
        (None, None) => Err("handshake senza firma ML-DSA".into()),
    }
}

fn contact_addresses(
    swarm: &Swarm<Behaviour>,
    relays: &[Multiaddr],
    local_peer: PeerId,
) -> Vec<Multiaddr> {
    let mut addresses = relays
        .iter()
        .filter_map(|relay| relay_route(relay, local_peer).ok())
        .chain(swarm.external_addresses().cloned())
        .chain(swarm.listeners().cloned())
        .map(|address| {
            split_peer_address(&address)
                .map(|(_, base)| base)
                .unwrap_or(address)
        })
        .collect::<Vec<_>>();
    addresses.dedup();
    // Chi riceve il link o la scheda non deve leggerci la rete di casa: gli
    // indirizzi privati restano solo se non c'è altro (rete locale isolata).
    // Sulla stessa LAN ci si trova comunque con mDNS.
    if addresses.iter().any(|address| !is_private_address(address)) {
        addresses.retain(|address| !is_private_address(address));
    }
    addresses
}

/// Indirizzo IP diretto su rete privata, loopback o link-local. Un percorso
/// via relay non lo è, anche se il relay ha un indirizzo privato.
fn is_private_address(address: &Multiaddr) -> bool {
    use libp2p::multiaddr::Protocol;
    if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
    {
        return false;
    }
    match address.iter().next() {
        Some(Protocol::Ip4(ip)) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        }
        Some(Protocol::Ip6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        _ => false,
    }
}

/// Fissa la chiave ML-DSA di una scheda d'invito verificata e salva il
/// contatto con il suo link, così si ricollega anche dopo un riavvio.
fn store_invite_card(
    history: &History,
    swarm: &mut Swarm<Behaviour>,
    card: &contacts::InviteCard,
) -> Result<(), Box<dyn Error>> {
    let key = card.peer_id.to_string();
    match history.pq_identity(&key)? {
        Some(pinned) if pinned != card.ml_dsa_public_key => {
            return Err("la chiave ML-DSA del contatto è cambiata".into())
        }
        Some(_) => {}
        None => history.pin_pq_identity(&key, &card.ml_dsa_public_key)?,
    }
    history.save_contact(&key, &card.name, &card.link, now_ms())?;
    for address in &card.addresses {
        swarm.add_peer_address(card.peer_id, address.clone());
    }
    Ok(())
}

fn connect_contact(
    swarm: &mut Swarm<Behaviour>,
    peer: PeerId,
    addresses: Vec<Multiaddr>,
    dialing: &mut HashSet<PeerId>,
    direct_fallbacks: &mut HashMap<PeerId, VecDeque<Multiaddr>>,
    planner: &mut FallbackPlanner,
    pending_dht: &mut HashMap<kad::QueryId, PeerId>,
) {
    let mut valid = VecDeque::new();
    for mut address in addresses {
        // I descrittori dei dispositivi portano gli indirizzi senza il Peer
        // ID finale: senza aggiungerlo venivano scartati tutti e il pairing
        // dipendeva da DHT e mDNS.
        if !matches!(address.iter().last(), Some(Protocol::P2p(_))) {
            address.push(Protocol::P2p(peer));
        }
        // Il loopback di un peer remoto non è mai raggiungibile: scartarlo evita
        // di sprecare lo slot di dial (cicli "Rifiuto persistente" su 127.0.0.1).
        // Nei test end-to-end i due nodi girano davvero sullo stesso host.
        if !cfg!(test) && is_loopback_multiaddr(&address) {
            continue;
        }
        match split_peer_address(&address) {
            Ok((address_peer, base)) if address_peer == peer => {
                swarm.behaviour_mut().kad.add_address(&peer, base);
                valid.push_back(address);
            }
            Ok(_) => log::warn!("indirizzo ignorato: Peer ID diverso dal contatto"),
            Err(error) => log::warn!("indirizzo contatto ignorato: {error}"),
        }
    }

    if let Some(address) = valid.pop_front() {
        dialing.insert(peer);
        direct_fallbacks.insert(peer, valid);
        if let Err(error) = swarm.dial(address) {
            log::warn!("indirizzo non raggiungibile: {error}");
            let recovery = planner.after_failure(peer);
            execute_recovery(swarm, pending_dht, planner, peer, recovery);
        }
    } else {
        let recovery = planner.after_failure(peer);
        execute_recovery(swarm, pending_dht, planner, peer, recovery);
    }
}

fn is_loopback_multiaddr(address: &Multiaddr) -> bool {
    address.iter().any(|proto| match proto {
        Protocol::Ip4(ip) => ip.is_loopback(),
        Protocol::Ip6(ip) => ip.is_loopback(),
        _ => false,
    })
}

fn execute_recovery(
    swarm: &mut Swarm<Behaviour>,
    pending_dht: &mut HashMap<kad::QueryId, PeerId>,
    planner: &mut FallbackPlanner,
    peer: PeerId,
    mut recovery: Recovery,
) {
    // Se un dial fallisce subito (es. "already dialing" mentre un indirizzo
    // diretto irraggiungibile è ancora in timeout), avanza al percorso
    // successivo invece di fermarsi: così il relay viene comunque provato.
    loop {
        match recovery {
            Recovery::SearchDht(target) => {
                log::info!("cerco {target} nella DHT");
                let query = swarm.behaviour_mut().kad.get_closest_peers(target);
                pending_dht.insert(query, target);
                return;
            }
            Recovery::DialPeer(target) => {
                log::info!("provo indirizzi DHT per {target}");
                match swarm.dial(DialOpts::peer_id(target).build()) {
                    Ok(()) => return,
                    Err(error) => {
                        log::warn!("dial DHT fallito: {error}");
                        recovery = planner.after_failure(peer);
                    }
                }
            }
            Recovery::ViaRelay(address) => {
                log::info!("provo il relay: {address}");
                match swarm.dial(address) {
                    Ok(()) => return,
                    Err(error) => {
                        log::warn!("dial relay fallito: {error}");
                        recovery = planner.after_failure(peer);
                    }
                }
            }
            Recovery::Exhausted => {
                log::warn!("nessun altro percorso disponibile");
                log::warn!("nessun altro percorso disponibile per {peer}");
                return;
            }
        }
    }
}

fn encrypt_envelope(
    session: &mut RatchetSession,
    sender: PeerId,
    recipient: PeerId,
    envelope: &Envelope,
) -> Result<RatchetMessage, Box<dyn Error>> {
    let encoded = cbor4ii::serde::to_vec(Vec::new(), envelope)?;
    Ok(session.encrypt(&encoded, &chat_associated_data(sender, recipient))?)
}

fn decrypt_envelope(
    session: &mut RatchetSession,
    sender: PeerId,
    recipient: PeerId,
    message: &RatchetMessage,
) -> Result<Envelope, Box<dyn Error>> {
    let encoded = session.decrypt(message, &chat_associated_data(sender, recipient))?;
    Ok(cbor4ii::serde::from_slice(&encoded)?)
}

fn chat_associated_data(sender: PeerId, recipient: PeerId) -> Vec<u8> {
    let mut associated_data = b"/msnnext/chat/2".to_vec();
    associated_data.extend_from_slice(&sender.to_bytes());
    associated_data.extend_from_slice(&recipient.to_bytes());
    associated_data
}

fn broadcast(
    swarm: &mut libp2p::Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    peers: &HashSet<PeerId>,
    local_peer_id: PeerId,
    sent_numbers: &mut HashMap<PeerId, u64>,
    event: ChatEvent,
) {
    if peers.is_empty() {
        log::warn!("nessun peer collegato");
    }
    for peer in peers {
        send_event(
            swarm,
            sessions,
            devices,
            *peer,
            local_peer_id,
            sent_numbers,
            event.clone(),
        );
    }
}

// Svuota la coda dei messaggi accodati per `peer` ora che la sessione è pronta.
#[allow(clippy::too_many_arguments)]
fn flush_outbox(
    swarm: &mut libp2p::Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_messages: &mut HashMap<request_response::OutboundRequestId, PendingMessage>,
    outbox: &mut HashMap<PeerId, VecDeque<(ChatEvent, u8)>>,
    local_peer_id: PeerId,
    peer: PeerId,
) {
    // La coda è indicizzata sul contatto: se la sessione è nata su un suo
    // dispositivo collegato, svuota comunque la coda del contatto.
    let contact = devices.canonical(peer);
    let mut targets = vec![peer];
    if contact != peer {
        targets.push(contact);
    }
    for target in targets {
        let Some(queue) = outbox.remove(&target) else {
            continue;
        };
        for (event, attempts) in queue {
            match send_event(
                swarm,
                sessions,
                devices,
                target,
                local_peer_id,
                sent_numbers,
                event.clone(),
            ) {
                Some(request_id) => {
                    pending_messages.insert(request_id, (target, event, attempts, now_ms()));
                }
                None => {
                    outbox
                        .entry(target)
                        .or_default()
                        .push_back((event, attempts));
                }
            }
        }
    }
}

/// Reinvia un evento senza conferma: subito se la sessione c'è, altrimenti
/// torna in coda nella sua posizione.
#[allow(clippy::too_many_arguments)]
fn resend_pending(
    swarm: &mut libp2p::Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_messages: &mut HashMap<request_response::OutboundRequestId, PendingMessage>,
    outbox: &mut HashMap<PeerId, VecDeque<(ChatEvent, u8)>>,
    local_peer_id: PeerId,
    peer: PeerId,
    event: ChatEvent,
    attempts: u8,
) {
    match send_event(
        swarm,
        sessions,
        devices,
        peer,
        local_peer_id,
        sent_numbers,
        event.clone(),
    ) {
        Some(request_id) => {
            pending_messages.insert(request_id, (peer, event, attempts, now_ms()));
        }
        None => requeue_in_order(outbox.entry(peer).or_default(), event, attempts),
    }
}

/// Consegna affidabile di un evento cifrato a un contatto: con la sessione
/// pronta e la coda vuota parte subito ed è tracciato per retry e rifiuti;
/// altrimenti va in fondo alla coda (l'ordine resta quello di invio) e, senza
/// sessione, si avvia l'handshake. Non c'è un esito "perso in silenzio": o
/// arriva un Ack o `report_undelivered` avvisa l'utente.
#[allow(clippy::too_many_arguments)]
fn deliver_event(
    swarm: &mut libp2p::Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_messages: &mut HashMap<request_response::OutboundRequestId, PendingMessage>,
    outbox: &mut HashMap<PeerId, VecDeque<(ChatEvent, u8)>>,
    pending_handshakes: &mut Handshakes,
    local_peer_id: PeerId,
    peer: PeerId,
    event: ChatEvent,
) {
    let queue_empty = outbox.get(&peer).is_none_or(VecDeque::is_empty);
    if devices.secure(peer, sessions) && queue_empty {
        match send_event(
            swarm,
            sessions,
            devices,
            peer,
            local_peer_id,
            sent_numbers,
            event.clone(),
        ) {
            Some(request_id) => {
                pending_messages.insert(request_id, (peer, event, 0, now_ms()));
            }
            None => outbox.entry(peer).or_default().push_back((event, 0)),
        }
    } else if devices.secure(peer, sessions) {
        outbox.entry(peer).or_default().push_back((event, 0));
        flush_outbox(
            swarm,
            sessions,
            devices,
            sent_numbers,
            pending_messages,
            outbox,
            local_peer_id,
            peer,
        );
    } else {
        outbox.entry(peer).or_default().push_back((event, 0));
        maybe_start_hybrid_handshake(swarm, pending_handshakes, sessions, local_peer_id, peer);
    }
}

/// Le emoticon personalizzate di un messaggio che `peer` non ha ancora
/// ricevuto. Vengono segnate come condivise subito, così non partono due
/// volte; se la consegna fallisce `report_undelivered` toglie il segno e il
/// messaggio successivo le riprova.
fn new_emoticon_offers(
    spans: &[EmoticonSpan],
    peer: PeerId,
    shared: &mut HashSet<(PeerId, [u8; 32])>,
    triggers: &[Trigger],
    store: &Path,
    events: &mpsc::UnboundedSender<ClientEvent>,
) -> Vec<EmoticonOffer> {
    let mut offers = Vec::new();
    for span in spans {
        let asset_id = span.asset_id;
        if !shared.insert((peer, asset_id)) {
            continue;
        }
        let Some(trigger) = triggers.iter().find(|trigger| trigger.asset_id == asset_id) else {
            shared.remove(&(peer, asset_id));
            continue;
        };
        match load_emoticon_offer(store, trigger) {
            Ok(offer) => offers.push(offer),
            Err(error) => {
                shared.remove(&(peer, asset_id));
                let _ = events.send(ClientEvent::Error {
                    message: format!("emoticon {} non disponibile: {error}", trigger.text),
                });
            }
        }
    }
    offers
}

fn send_event(
    swarm: &mut libp2p::Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    peer: PeerId,
    local_peer_id: PeerId,
    sent_numbers: &mut HashMap<PeerId, u64>,
    event: ChatEvent,
) -> Option<request_response::OutboundRequestId> {
    // Un contatto è una persona, non un peer: se non ha una sessione diretta
    // consegna al suo dispositivo collegato che ce l'ha (il messaggio si
    // propaga agli altri suoi dispositivi via device-sync).
    let peer = devices.route(peer, sessions);
    let secure = sessions.contains_key(&peer);
    if !secure && !matches!(event, ChatEvent::Presence(_)) {
        log::warn!("sessione sicura non pronta per {peer}");
        return None;
    }
    let previous = sent_numbers.get(&peer).copied().unwrap_or_default();
    let number = match previous.checked_add(1) {
        Some(number) => number,
        None => {
            log::warn!("contatore messaggi esaurito per {peer}");
            return None;
        }
    };
    let envelope = Envelope {
        protocol_version: PROTOCOL_VERSION,
        conversation_id: conversation_id(local_peer_id, peer),
        sender_device_id: device_id(local_peer_id),
        message_number: number,
        previous_message_number: previous,
        event,
    };
    let request_id = if let Some(session) = sessions.get_mut(&peer) {
        let encrypted = match encrypt_envelope(session, local_peer_id, peer, &envelope) {
            Ok(encrypted) => encrypted,
            Err(error) => {
                log::warn!("cifratura messaggio fallita per {peer}: {error}");
                return None;
            }
        };
        swarm
            .behaviour_mut()
            .secure_chat
            .send_request(&peer, encrypted)
    } else {
        swarm.behaviour_mut().chat.send_request(&peer, envelope)
    };
    sent_numbers.insert(peer, number);
    Some(request_id)
}

#[allow(clippy::too_many_arguments)]
fn send_next_transfer_chunk(
    swarm: &mut Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_transfers: &mut HashMap<request_response::OutboundRequestId, PendingTransfer>,
    local_peer_id: PeerId,
    events: &mpsc::UnboundedSender<ClientEvent>,
    mut transfer: PendingTransfer,
) {
    let Some(index) = transfer.remaining.pop_front() else {
        log::info!("invio file completato");
        let _ = events.send(ClientEvent::AttachmentSent {
            peer_id: transfer.peer.to_string(),
            filename: transfer.manifest.filename,
        });
        return;
    };
    transfer.current = index;
    transfer.retries = 0;
    send_current_transfer_chunk(
        swarm,
        sessions,
        devices,
        sent_numbers,
        pending_transfers,
        local_peer_id,
        events,
        transfer,
    );
}

fn validate_missing_chunks(
    indices: Vec<u32>,
    chunk_count: usize,
) -> Result<VecDeque<u32>, &'static str> {
    if indices.len() > chunk_count {
        return Err("troppi indici");
    }
    let mut unique = HashSet::with_capacity(indices.len());
    if indices
        .iter()
        .any(|&index| index as usize >= chunk_count || !unique.insert(index))
    {
        return Err("indice duplicato o fuori limite");
    }
    Ok(indices.into())
}

#[allow(clippy::too_many_arguments)]
fn send_current_transfer_chunk(
    swarm: &mut Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    pending_transfers: &mut HashMap<request_response::OutboundRequestId, PendingTransfer>,
    local_peer_id: PeerId,
    events: &mpsc::UnboundedSender<ClientEvent>,
    transfer: PendingTransfer,
) {
    let chunk = match read_chunk(&transfer.path, &transfer.manifest, transfer.current) {
        Ok(chunk) => chunk,
        Err(error) => {
            log::warn!("invio interrotto: {error}");
            report_file_failed(events, &transfer.manifest.filename, &error.to_string());
            return;
        }
    };
    match send_event(
        swarm,
        sessions,
        devices,
        transfer.peer,
        local_peer_id,
        sent_numbers,
        ChatEvent::AttachmentChunk(chunk),
    ) {
        Some(request_id) => {
            pending_transfers.insert(request_id, transfer);
        }
        // La sessione è caduta a metà invio: prima il chunk successivo non
        // partiva e la barra restava ferma senza nessun avviso. Le parti già
        // ricevute restano dal destinatario, quindi un nuovo invio riprende.
        None => report_file_failed(
            events,
            &transfer.manifest.filename,
            "sessione cifrata persa durante l'invio",
        ),
    }
}

fn validate_envelope(
    peer: PeerId,
    local_peer_id: PeerId,
    envelope: &Envelope,
) -> Result<(), &'static str> {
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err("versione protocollo non supportata");
    }
    if envelope.sender_device_id != device_id(peer) {
        return Err("identità mittente non valida");
    }
    if envelope.conversation_id != conversation_id(local_peer_id, peer) {
        return Err("conversazione non valida");
    }
    if envelope.message_number == 0
        || envelope.previous_message_number.checked_add(1) != Some(envelope.message_number)
    {
        return Err("sequenza messaggi non valida");
    }
    validate_event(&envelope.event)
}

/// Controlli sul contenuto di un evento, da qualunque canale arrivi.
fn validate_event(event: &ChatEvent) -> Result<(), &'static str> {
    match event {
        ChatEvent::Text(message) => {
            validate_text_message(message).map_err(|_| "messaggio di testo non valido")
        }
        ChatEvent::GroupDefinition(group) => validate_group_definition(group),
        ChatEvent::GroupText(message) => {
            validate_text_message(&message.message).map_err(|_| "messaggio di gruppo non valido")
        }
        ChatEvent::GroupRelay(relay) => {
            if relay.origin.parse::<PeerId>().is_err() {
                return Err("messaggio di gruppo non valido");
            }
            validate_text_message(&relay.message.message)
                .map_err(|_| "messaggio di gruppo non valido")
        }
        ChatEvent::Nudge(nudge) if nudge.intensity != 1 => Err("intensità trillo non valida"),
        ChatEvent::Presence(presence)
            if presence.display_name.trim().is_empty() || presence.display_name.len() > 64 =>
        {
            Err("presenza non valida")
        }
        _ => Ok(()),
    }
}

fn incoming_offer_details(
    peer: PeerId,
    local_peer_id: PeerId,
    event: &ChatEvent,
    history: &History,
) -> Result<Option<(AttachmentManifest, Option<String>)>, String> {
    let (manifest, group_id) = match event {
        ChatEvent::AttachmentOffer(manifest) => (manifest, None),
        ChatEvent::GroupAttachmentOffer(offer) => {
            let id = hex_group_id(&offer.group_id);
            let group = history
                .group_chat(&id)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "chat di gruppo sconosciuta".to_owned())?;
            if !group.members.contains(&peer.to_string())
                || !group.members.contains(&local_peer_id.to_string())
            {
                return Err("mittente non appartenente al gruppo".into());
            }
            let received_at = now_ms();
            if !group_member_can_send(&group, &peer.to_string(), received_at)
                || active_group_ban(&group, &local_peer_id.to_string(), received_at)
            {
                return Err("file bloccato dalla moderazione".into());
            }
            (&offer.manifest, Some(id))
        }
        _ => return Ok(None),
    };
    validate_manifest(manifest).map_err(|error| error.to_string())?;
    Ok(Some((manifest.clone(), group_id)))
}

fn device_id(peer: PeerId) -> [u8; 16] {
    blake3::hash(&peer.to_bytes()).as_bytes()[..16]
        .try_into()
        .expect("16 bytes")
}

fn peer_fingerprint(peer: PeerId) -> String {
    let hex = blake3::hash(&peer.to_bytes())
        .to_hex()
        .to_string()
        .to_uppercase();
    hex.as_bytes()[..32]
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

fn conversation_id(first: PeerId, second: PeerId) -> [u8; 32] {
    let mut peers = [first.to_bytes(), second.to_bytes()];
    peers.sort();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"msnnext/conversation/1");
    hasher.update(&peers[0]);
    hasher.update(&peers[1]);
    *hasher.finalize().as_bytes()
}

/// Un testo con questo id è già in cronologia (arrivato con un invio
/// precedente).
fn already_received(
    history: &History,
    recent: &RecentEvents,
    peer: PeerId,
    event: &ChatEvent,
) -> bool {
    if recent.contains(peer, event) {
        return true;
    }
    let id = match event {
        ChatEvent::Text(message) => message.id,
        ChatEvent::GroupText(group) => group.message.id,
        ChatEvent::GroupRelay(relay) => relay.message.message.id,
        _ => return false,
    };
    id != [0u8; 16]
        && history
            .event_meta(&hex_group_id(&id))
            .ok()
            .flatten()
            .is_some()
}

/// `text` nomina `name` con `@nome` (senza distinguere maiuscole).
fn mentions(text: &str, name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && text
            .to_lowercase()
            .contains(&format!("@{}", name.to_lowercase()))
}

/// Un messaggio di gruppo scritto da `sender` (arrivato da lui o inoltrato
/// dal proprietario).
fn receive_group_text(
    sender: &str,
    group_message: &GroupTextMessage,
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let id = hex_group_id(&group_message.group_id);
    let group = match context.history.group_chat(&id) {
        Ok(Some(group)) => group,
        Ok(None) => return ProtocolResponse::Rejected("chat di gruppo sconosciuta".into()),
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let received_at = now_ms();
    let Some(me) = group_self(&group, context.local_peer_id, context.own_devices) else {
        return ProtocolResponse::Rejected(NOT_IN_GROUP.into());
    };
    if !group_member_can_send(&group, sender, received_at)
        || active_group_ban(&group, &me, received_at)
    {
        return ProtocolResponse::Rejected("messaggio bloccato dalla moderazione".into());
    }
    let encoded = match encode_text_history(&group_message.message) {
        Ok(encoded) => encoded,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let timestamp_ms = remote_timestamp(group_message.timestamp_ms, received_at);
    let event_id = hex_group_id(&group_message.message.id);
    if let Err(error) = context.history.record_with_id(
        &event_id,
        &group_history_key(&id),
        "in",
        &format!("group-text:{sender}"),
        &encoded,
        timestamp_ms,
    ) {
        return ProtocolResponse::Rejected(error.to_string());
    }
    let _ = context.events.send(ClientEvent::GroupMessage {
        message: ClientGroupMessage {
            group_id: id.clone(),
            sender_peer_id: sender.to_owned(),
            direction: "in".into(),
            kind: "text".into(),
            body: group_message.message.text.clone(),
            timestamp_ms,
            emoticons: group_message
                .message
                .emoticons
                .iter()
                .map(|span| ClientEmoticonSpan {
                    start: span.start,
                    end: span.end,
                    asset_id: hex_asset_id(&span.asset_id),
                })
                .collect(),
            attachment_id: None,
            attachment_mime: None,
            event_id: Some(event_id),
            extras: extras::text_extras(&group_message.message),
        },
    });
    // Una menzione passa anche se il gruppo è silenziato.
    let mentioned = mentions(&group_message.message.text, context.own_name);
    notify(
        notification_allowed(context, &format!("group:{id}"))
            || (context.notifications && mentioned),
        &group.name,
        &group_message.message.text,
    );
    ProtocolResponse::Ack
}

fn receive_event(peer: PeerId, event: &ChatEvent, context: &mut Incoming<'_>) -> ProtocolResponse {
    match event {
        ChatEvent::Text(message) => {
            // Il testo non va mai nel log: il file di log è in chiaro.
            log::info!("{peer}: messaggio ricevuto");
            record_text(context.history, &peer, "in", message);
            notify(
                notification_allowed(context, &format!("peer:{peer}")),
                "Nuovo messaggio",
                &message.text,
            );
            ProtocolResponse::Ack
        }
        ChatEvent::AttachmentCancelled(cancel) => {
            // Solo chi ha offerto il file può annullarlo: le parti ricevute
            // vengono eliminate e la UI avvisata.
            if context
                .incoming_attachments
                .remove(&(peer, cancel.attachment_id))
                .is_some()
            {
                context.attachments.cancel(&cancel.attachment_id);
                let _ = context
                    .events
                    .send(ClientEvent::IncomingAttachmentCancelled {
                        peer_id: peer.to_string(),
                        attachment_id: hex_asset_id(&cancel.attachment_id),
                        offer_id: None,
                    });
            }
            ProtocolResponse::Ack
        }
        ChatEvent::EditMessage(request) => extras::receive_edit(peer, request, context),
        ChatEvent::Reaction(reaction) => extras::receive_reaction(peer, reaction, context),
        ChatEvent::Typing(typing) => {
            extras::receive_typing(peer, typing, context);
            ProtocolResponse::Ack
        }
        ChatEvent::DeleteMessage(request) => {
            // Cancellazione "per tutti" in ingresso. Arriva solo sul canale
            // cifrato (il chat in chiaro accetta solo Presence), quindi è
            // autenticata come proveniente da `peer`.
            if let Some(group_id) = request.group_id {
                return receive_group_delete(peer, request, &group_id, context);
            }
            let event_id = hex_group_id(&request.id);
            match context.history.event_meta(&event_id) {
                Ok(Some((stored_peer, direction, timestamp_ms))) => {
                    // Solo il mittente originale può cancellare il proprio
                    // messaggio: dev'essere uno ricevuto DA questo peer.
                    if stored_peer != peer.to_string() || direction != "in" {
                        return ProtocolResponse::Rejected("cancellazione non autorizzata".into());
                    }
                    if now_ms().saturating_sub(timestamp_ms) > DELETE_WINDOW_MS + DELETE_GRACE_MS {
                        return ProtocolResponse::Rejected(
                            "finestra di cancellazione scaduta".into(),
                        );
                    }
                    if let Err(error) = context.history.tombstone_event(&event_id, now_ms()) {
                        return ProtocolResponse::Rejected(error.to_string());
                    }
                    let _ = context.events.send(ClientEvent::MessageDeleted {
                        peer_id: peer.to_string(),
                        event_id,
                    });
                    ProtocolResponse::Ack
                }
                Ok(None) => ProtocolResponse::Ack,
                Err(error) => ProtocolResponse::Rejected(error.to_string()),
            }
        }
        ChatEvent::GroupDefinition(definition) => {
            // Il proprietario scrive i peer id come li conosce lui, e un
            // account con più dispositivi crea il gruppo con l'id di quello
            // in uso: qui conta il contatto che abbiamo in rubrica.
            let definition = &canonical_group_definition(definition, context.contact_aliases);
            let sender = peer.to_string();
            let included = definition
                .members
                .iter()
                .any(|member| is_own_member(member, context.local_peer_id, context.own_devices));
            let id = hex_group_id(&definition.group_id);
            let existing = match context.history.group_chat(&id) {
                Ok(existing) => existing,
                Err(error) => return ProtocolResponse::Rejected(error.to_string()),
            };
            match &existing {
                None if !included || definition.owner_peer != sender => {
                    return ProtocolResponse::Rejected("invito al gruppo non autorizzato".into());
                }
                Some(group) if group.revision > definition.revision => {
                    return ProtocolResponse::Rejected("definizione del gruppo non valida".into());
                }
                // Solo il proprietario può cedere il gruppo o toglierci.
                Some(group)
                    if sender != group.owner_peer
                        && (group.owner_peer != definition.owner_peer || !included) =>
                {
                    return ProtocolResponse::Rejected("definizione del gruppo non valida".into());
                }
                Some(group) if sender != group.owner_peer && !group.admins.contains(&sender) => {
                    return ProtocolResponse::Rejected(
                        "aggiornamento gruppo non autorizzato".into(),
                    );
                }
                Some(group) if group.revision == definition.revision => {
                    return ProtocolResponse::Ack;
                }
                Some(group)
                    if sender != group.owner_peer
                        && !admin_group_update_allowed(group, definition, &sender) =>
                {
                    return ProtocolResponse::Rejected(
                        "aggiornamento gruppo non autorizzato".into(),
                    );
                }
                _ => {}
            }
            let group = GroupChatEntry {
                id: id.clone(),
                name: definition.name.trim().to_owned(),
                owner_peer: definition.owner_peer.clone(),
                members: definition.members.clone(),
                admins: definition.admins.clone(),
                silenced: definition.silenced.clone(),
                bans: definition.bans.clone(),
                revision: definition.revision,
                member_names: definition.member_names.clone(),
                departed: definition.departed.clone(),
            };
            if let Err(error) = context.history.save_group_chat(&group) {
                return ProtocolResponse::Rejected(error.to_string());
            }
            if let Ok(groups) = context.history.group_chats() {
                send_group_chats(&groups, context.events);
            }
            record_group_notices(
                context.history,
                context.events,
                existing.as_ref(),
                &group,
                &sender,
            );
            if existing.is_none() {
                let messages =
                    group_conversation_messages(context.history, &id, None).unwrap_or_default();
                let _ = context.events.send(ClientEvent::GroupConversationLoaded {
                    group_id: id.clone(),
                    messages,
                });
            }
            ProtocolResponse::Ack
        }
        ChatEvent::GroupText(group_message) => {
            receive_group_text(&peer.to_string(), group_message, context)
        }
        ChatEvent::GroupRelay(relay) => {
            let id = hex_group_id(&relay.message.group_id);
            match context.history.group_chat(&id) {
                Ok(Some(group)) if group.owner_peer == peer.to_string() => {}
                Ok(_) => return ProtocolResponse::Rejected("inoltro non autorizzato".into()),
                Err(error) => return ProtocolResponse::Rejected(error.to_string()),
            }
            let origin = canonical_member(&relay.origin, context.contact_aliases);
            if is_own_member(&origin, context.local_peer_id, context.own_devices) {
                return ProtocolResponse::Ack;
            }
            receive_group_text(&origin, &relay.message, context)
        }
        // Lo gestisce il loop, che può pubblicare la nuova definizione.
        ChatEvent::GroupLeave(_) => ProtocolResponse::Ack,
        ChatEvent::GroupAttachmentOffer(offer) => {
            let id = hex_group_id(&offer.group_id);
            let group = match context.history.group_chat(&id) {
                Ok(Some(group)) => group,
                Ok(None) => return ProtocolResponse::Rejected("chat di gruppo sconosciuta".into()),
                Err(error) => return ProtocolResponse::Rejected(error.to_string()),
            };
            let received_at = now_ms();
            if !group_member_can_send(&group, &peer.to_string(), received_at)
                || active_group_ban(&group, &context.local_peer_id.to_string(), received_at)
            {
                return ProtocolResponse::Rejected("file bloccato dalla moderazione".into());
            }
            match context.attachments.accept_offer(offer.manifest.clone()) {
                Ok((missing, completed)) => {
                    if let Err(error) = context.history.record(
                        &group_history_key(&id),
                        "in",
                        &format!("group-file:{peer}"),
                        &encode_attachment(&offer.manifest),
                        now_ms(),
                    ) {
                        return ProtocolResponse::Rejected(error.to_string());
                    }
                    let _ = context.events.send(ClientEvent::GroupMessage {
                        message: ClientGroupMessage {
                            group_id: id.clone(),
                            sender_peer_id: peer.to_string(),
                            direction: "in".into(),
                            kind: "file".into(),
                            body: offer.manifest.filename.clone(),
                            timestamp_ms: now_ms(),
                            emoticons: Vec::new(),
                            attachment_id: Some(hex_asset_id(&offer.manifest.attachment_id)),
                            attachment_mime: Some(offer.manifest.mime.clone()),
                            event_id: None,
                            extras: ClientExtras::default(),
                        },
                    });
                    match completed {
                        Some(Completion::Ready(completed)) => {
                            emit_attachment_received(context.events, peer, Some(id), &completed);
                        }
                        pending => {
                            context
                                .incoming_attachments
                                .entry((peer, offer.manifest.attachment_id))
                                .or_default()
                                .insert(Some(id));
                            if let Some(Completion::Finalize(job)) = pending {
                                spawn_finalize(context.vault_jobs, peer, job);
                            }
                        }
                    }
                    ProtocolResponse::MissingChunks(missing)
                }
                Err(error) => ProtocolResponse::Rejected(error.to_string()),
            }
        }
        ChatEvent::Nudge(_) => match context
            .nudge_limits
            .entry(peer)
            .or_default()
            .try_acquire(now_ms())
        {
            Ok(()) => {
                log::info!("{peer}: *** TRILLO ***");
                record(context.history, &peer, "in", "nudge", "trillo");
                notify(
                    notification_allowed(context, &format!("peer:{peer}")),
                    "Trillo",
                    "Hai ricevuto un trillo",
                );
                ProtocolResponse::Ack
            }
            Err(_) => {
                log::warn!("{peer}: trillo ricevuto ignorato per rate limit");
                ProtocolResponse::Ack
            }
        },
        ChatEvent::EmoticonOffer(offer) => receive_emoticon_offer(peer, offer, context),
        ChatEvent::AttachmentOffer(manifest) => {
            match context.attachments.accept_offer(manifest.clone()) {
                Ok((missing, completed)) => {
                    record(
                        context.history,
                        &peer,
                        "in",
                        "file",
                        &encode_attachment(manifest),
                    );
                    match completed {
                        Some(Completion::Ready(completed)) => {
                            log::info!("{peer}: file già presente nell'archivio cifrato");
                            notify(
                                notification_allowed(context, &format!("peer:{peer}")),
                                "File ricevuto",
                                &manifest.filename,
                            );
                            emit_attachment_received(context.events, peer, None, &completed);
                        }
                        pending => {
                            context
                                .incoming_attachments
                                .entry((peer, manifest.attachment_id))
                                .or_default()
                                .insert(None);
                            if let Some(Completion::Finalize(job)) = pending {
                                spawn_finalize(context.vault_jobs, peer, job);
                            }
                        }
                    }
                    ProtocolResponse::MissingChunks(missing)
                }
                Err(error) => ProtocolResponse::Rejected(error.to_string()),
            }
        }
        ChatEvent::AttachmentChunk(chunk) => match context.attachments.accept_chunk(chunk) {
            Ok(Some(job)) => {
                // Ultimo chunk: la verifica dell'intero file gira fuori dal
                // loop; notifica ed eventi UI partono quando ha finito.
                spawn_finalize(context.vault_jobs, peer, job);
                ProtocolResponse::Ack
            }
            Ok(None) => ProtocolResponse::Ack,
            Err(error) => ProtocolResponse::Rejected(error.to_string()),
        },
        ChatEvent::AvatarRequest(_) => {
            // Risposta al prossimo giro del loop, che ha accesso alla rete.
            context.avatar_requests.insert(peer);
            ProtocolResponse::Ack
        }
        ChatEvent::Avatar(update) => receive_avatar(peer, update, context),
        ChatEvent::Presence(presence) => {
            context
                .peer_names
                .entry(peer)
                .or_insert_with(|| presence.display_name.clone());
            note_announced_avatar(peer, presence.avatar, context);
            // Mai nomi o contenuti nei log: finiscono su disco in chiaro.
            log::info!(
                "{peer} è {}",
                if presence.online { "online" } else { "offline" }
            );
            ProtocolResponse::Ack
        }
    }
}

/// Confronta l'avatar annunciato da un contatto con quello in cache: se è
/// diverso lo si chiede, se il contatto l'ha tolto lo si toglie.
/// Finestra entro cui un messaggio si può cancellare per tutti, e margine
/// concesso a chi riceve la richiesta (code, orologi).
const DELETE_WINDOW_MS: u64 = 15 * 60 * 1000;
const DELETE_GRACE_MS: u64 = 5 * 60 * 1000;

/// Cancellazione per tutti in un gruppo: vale solo per un messaggio scritto
/// da chi la chiede. Arriva dall'autore, oppure dal proprietario che la
/// inoltra (`origin`) a chi non è contatto dell'autore.
fn receive_group_delete(
    peer: PeerId,
    request: &DeleteRequest,
    group_id: &[u8; 16],
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let id = hex_group_id(group_id);
    let group = match context.history.group_chat(&id) {
        Ok(Some(group)) => group,
        Ok(None) => return ProtocolResponse::Ack,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let sender = peer.to_string();
    let author = match &request.origin {
        Some(origin) if group.owner_peer == sender => {
            canonical_member(origin, context.contact_aliases)
        }
        Some(_) => return ProtocolResponse::Rejected("inoltro non autorizzato".into()),
        None => sender,
    };
    let event_id = hex_group_id(&request.id);
    let (stored_peer, direction, timestamp_ms) = match context.history.event_meta(&event_id) {
        Ok(Some(meta)) => meta,
        Ok(None) => return ProtocolResponse::Ack,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let kind = match context.history.event_kind(&event_id) {
        Ok(kind) => kind.unwrap_or_default(),
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    if kind == "deleted" {
        return ProtocolResponse::Ack;
    }
    if stored_peer != group_history_key(&id)
        || direction != "in"
        || kind != format!("group-text:{author}")
    {
        return ProtocolResponse::Rejected("cancellazione non autorizzata".into());
    }
    if now_ms().saturating_sub(timestamp_ms) > DELETE_WINDOW_MS + DELETE_GRACE_MS {
        return ProtocolResponse::Rejected("finestra di cancellazione scaduta".into());
    }
    if let Err(error) = context.history.tombstone_event(&event_id, now_ms()) {
        return ProtocolResponse::Rejected(error.to_string());
    }
    let _ = context.events.send(ClientEvent::MessageDeleted {
        peer_id: group_history_key(&id),
        event_id,
    });
    ProtocolResponse::Ack
}

/// Il proprietario inoltra la cancellazione agli altri partecipanti, come fa
/// con i messaggi: non tutti sono contatti dell'autore.
fn relay_group_delete(
    courier: &mut Courier<'_>,
    history: &History,
    known_contacts: &HashSet<PeerId>,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    origin: PeerId,
    request: &DeleteRequest,
) {
    let (Some(group_id), None) = (request.group_id, &request.origin) else {
        return;
    };
    let local_peer_id = courier.local_peer_id;
    let Ok(Some(group)) = history.group_chat(&hex_group_id(&group_id)) else {
        return;
    };
    if group_self(&group, local_peer_id, own_devices).as_deref() != Some(group.owner_peer.as_str())
    {
        return;
    }
    let origin_id = origin.to_string();
    for peer in group_recipients(&group, local_peer_id, own_devices, known_contacts)
        .into_iter()
        .filter(|peer| *peer != origin)
    {
        courier.deliver(
            peer,
            ChatEvent::DeleteMessage(DeleteRequest {
                id: request.id,
                group_id: Some(group_id),
                origin: Some(origin_id.clone()),
            }),
        );
    }
}

/// I partecipanti di un gruppo a cui questo dispositivo può scrivere
/// direttamente: tutti tranne i propri dispositivi e chi non è in rubrica.
fn group_recipients(
    group: &GroupChatEntry,
    local_peer_id: PeerId,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    known_contacts: &HashSet<PeerId>,
) -> Vec<PeerId> {
    group
        .members
        .iter()
        .filter(|member| !is_own_member(member, local_peer_id, own_devices))
        .filter_map(|member| member.parse::<PeerId>().ok())
        .filter(|peer| known_contacts.contains(peer))
        .collect()
}

fn note_announced_avatar(peer: PeerId, announced: Option<[u8; 32]>, context: &mut Incoming<'_>) {
    let key = peer.to_string();
    match announced {
        Some(avatar_id) if context.avatars.cached_id(&key) != Some(avatar_id) => {
            if context.wanted_avatars.len() < MAX_WANTED_AVATARS
                || context.wanted_avatars.contains_key(&peer)
            {
                context.wanted_avatars.insert(peer, avatar_id);
            }
        }
        Some(_) => {
            context.wanted_avatars.remove(&peer);
        }
        None => {
            context.wanted_avatars.remove(&peer);
            if context.avatars.remove(&key) {
                let _ = context.events.send(ClientEvent::ContactAvatar {
                    peer_id: key,
                    data_url: None,
                });
            }
        }
    }
}

/// Avatar ricevuto: i byte del mittente non si usano mai direttamente. Si
/// decodificano e ricodificano fuori dal loop, e in cache (e alla UI) va
/// solo il PNG rifatto in locale.
fn receive_avatar(
    peer: PeerId,
    update: &AvatarUpdate,
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let key = peer.to_string();
    if update.bytes.is_empty() || update.bytes.len() > images::MAX_AVATAR_BYTES {
        return ProtocolResponse::Rejected("avatar di dimensione non valida".into());
    }
    if *blake3::hash(&update.bytes).as_bytes() != update.avatar_id {
        return ProtocolResponse::Rejected("hash avatar non valido".into());
    }
    if context.avatars.cached_id(&key) == Some(update.avatar_id) {
        // Già ricodificato alla prima ricezione.
        context.wanted_avatars.remove(&peer);
        return ProtocolResponse::Ack;
    }
    let Some(job) = context.image_jobs.try_start() else {
        // Lo si richiede al prossimo giro.
        context.wanted_avatars.insert(peer, update.avatar_id);
        return ProtocolResponse::Rejected("immagini in elaborazione, riprova".into());
    };
    context.wanted_avatars.remove(&peer);
    let cache = context.avatars.clone();
    let events = context.events.clone();
    let update = update.clone();
    spawn_image_job(move || {
        let _job = job;
        match images::reencode_avatar(&update.bytes)
            .and_then(|png| cache.store(&key, &update.avatar_id, &png).map(|_| png))
        {
            Ok(png) => {
                log::info!("{key}: avatar aggiornato");
                let _ = events.send(ClientEvent::ContactAvatar {
                    peer_id: key,
                    data_url: Some(images::data_url("image/png", &png)),
                });
            }
            Err(error) => log::warn!("{key}: avatar scartato: {error}"),
        }
    });
    ProtocolResponse::Ack
}

/// Emoticon ricevuta: dopo i controlli sull'originale (hash, MIME,
/// dimensioni) viene ricodificata una volta sola; la UI e il salvataggio
/// usano soltanto la versione ricodificata in cache.
fn receive_emoticon_offer(
    peer: PeerId,
    offer: &EmoticonOffer,
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let asset_id = offer.metadata.asset_id;
    if saved_emoticon_for_origin(context.emotes, &asset_id).is_some() {
        // Già nella propria raccolta (ricodificata quando è stata salvata).
        return ProtocolResponse::Ack;
    }
    if !context.pending_emoticons.contains_key(&asset_id)
        && context.pending_emoticons.len() >= MAX_PENDING_EMOTICONS
    {
        // Piena: esce un'altra offerta mai salvata, invece di rifiutare per
        // sempre le nuove. L'immagine resta comunque nella cache ricodificata.
        if let Some(evicted) = context.pending_emoticons.keys().next().copied() {
            context.pending_emoticons.remove(&evicted);
        }
    }
    if let Err(error) = validate_offer(offer) {
        return ProtocolResponse::Rejected(error.to_string());
    }
    let trigger = offer
        .metadata
        .suggested_triggers
        .first()
        .cloned()
        .unwrap_or_else(|| format!(":e{}:", &hex_asset_id(&asset_id)[..6]));
    let peer_id = peer.to_string();
    if let Some(reencoded) =
        images::load_received_emoticon(context.emotes, context.avatars.key(), &asset_id)
    {
        let _ = context.events.send(ClientEvent::EmoticonOffered {
            peer_id,
            emoticon: received_client_emoticon(&offer.metadata, &reencoded, &trigger),
        });
    } else {
        let Some(job) = context.image_jobs.try_start() else {
            // Il mittente la considera non consegnata e la riprova col
            // prossimo messaggio.
            return ProtocolResponse::Rejected("immagini in elaborazione, riprova".into());
        };
        let store = context.emotes.to_path_buf();
        let cache_key = context.avatars.key().clone();
        let events = context.events.clone();
        let offer = offer.clone();
        spawn_image_job(move || {
            let _job = job;
            let metadata = &offer.metadata;
            match images::reencode_emoticon(
                &offer.bytes,
                metadata.mime,
                metadata.animated,
                MAX_EMOTICON_SIDE as u32,
            )
            .and_then(|reencoded| {
                images::store_received_emoticon(&store, &cache_key, &metadata.asset_id, &reencoded)
                    .map(|_| reencoded)
            }) {
                Ok(reencoded) => {
                    let _ = events.send(ClientEvent::EmoticonOffered {
                        peer_id,
                        emoticon: received_client_emoticon(metadata, &reencoded, &trigger),
                    });
                }
                Err(error) => log::warn!("{peer_id}: emoticon scartata: {error}"),
            }
        });
    }
    context
        .pending_emoticons
        .insert(asset_id, offer.metadata.clone());
    log::info!("{peer}: emoticon ricevuta, in attesa di salvataggio");
    record(context.history, &peer, "in", "emote", &offer.metadata.name);
    ProtocolResponse::Ack
}

/// Le ricodifiche girano su un thread bloccante di tokio, se c'è un runtime
/// (sempre, nel client); altrimenti su un thread a parte.
fn spawn_image_job(job: impl FnOnce() + Send + 'static) {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn_blocking(job);
        }
        Err(_) => {
            std::thread::spawn(job);
        }
    }
}

fn received_client_emoticon(
    metadata: &Emoticon,
    reencoded: &images::Reencoded,
    trigger: &str,
) -> ClientEmoticon {
    ClientEmoticon {
        // L'id resta quello dell'originale: è quello usato nei messaggi.
        asset_id: hex_asset_id(&metadata.asset_id),
        name: metadata.name.clone(),
        trigger: trigger.to_owned(),
        mime: mime_name(reencoded.mime).into(),
        data_url: images::data_url(mime_name(reencoded.mime), &reencoded.bytes),
        animated: reencoded.animated,
        saved: false,
        aliases: Vec::new(),
    }
}

/// L'avatar da offrire ai contatti, ricompresso dall'immagine del profilo.
/// Nome con cui l'app parte quando l'utente non ne ha ancora scelto uno
/// (per esempio un dispositivo appena collegato a un account esistente).
const PLACEHOLDER_NAME: &str = "Amico";

/// Il nome con cui partire. Se l'account ne ha già uno sincronizzato e l'app
/// chiede il nome provvisorio, vale quello dell'account; un nome diverso e
/// vero è stato cambiato mentre il nodo era fermo e va agli altri dispositivi.
fn reconcile_profile_name(history: &History, requested: &str) -> String {
    let stored = history.profile_name().unwrap_or_else(|error| {
        log::warn!("nome del profilo non leggibile: {error}");
        None
    });
    match stored {
        Some(stored) if stored == requested || requested == PLACEHOLDER_NAME => stored,
        Some(_) => {
            if let Err(error) = history.set_profile_name(requested) {
                log::warn!("nome del profilo non sincronizzato: {error}");
            }
            requested.to_owned()
        }
        None => requested.to_owned(),
    }
}

/// Immagine del profilo cambiata (o tolta) mentre il nodo era fermo: l'app
/// la salva su file senza avvisare il nodo, che la confronta qui con quella
/// registrata nell'account.
fn reconcile_profile_avatar(history: &History, path: Option<&Path>, own: &Option<AvatarUpdate>) {
    if path.is_none() {
        return;
    }
    let current = own.as_ref().map(|avatar| avatar.avatar_id);
    match history.profile_avatar_id() {
        Ok(Some(stored)) if stored != current => {
            let image = own.as_ref().map(|avatar| avatar.bytes.clone());
            if let Err(error) = history.set_profile_avatar(image) {
                log::warn!("immagine del profilo non sincronizzata: {error}");
            }
        }
        Ok(_) => {}
        Err(error) => log::warn!("immagine del profilo non leggibile: {error}"),
    }
}

/// Registra nome, immagine ed emoticon di questo dispositivo come versione di
/// partenza per ciò che l'account non ha ancora mai sincronizzato. Serve per
/// gli account nati prima che questi dati entrassero nel sync, e per il primo
/// collegamento di un dispositivo nuovo. Il nome provvisorio non conta: un
/// dispositivo collegato da poco non deve imporre "Amico" agli altri.
fn seed_account_state(
    history: &History,
    display_name: &str,
    own_avatar: &Option<AvatarUpdate>,
    emotes: &Path,
    triggers: &[Trigger],
) {
    let result = (|| -> Result<(), Box<dyn Error>> {
        if display_name != PLACEHOLDER_NAME {
            history.seed_account_state(SyncOperation::SetProfileName {
                name: display_name.to_owned(),
                changed_at_ms: 0,
            })?;
        }
        if let Some(avatar) = own_avatar {
            let seeded = history.seed_account_state(SyncOperation::SetProfileAvatar {
                image: Some(avatar.bytes.clone()),
                changed_at_ms: 0,
            })?;
            if seeded {
                history.note_profile_avatar(Some(avatar.avatar_id))?;
            }
        }
        for trigger in triggers {
            let Ok(offer) = load_emoticon_offer(emotes, trigger) else {
                continue;
            };
            let key = emoticon_sync_key(emotes, &trigger.asset_id);
            if history.has_version(&format!("emoticon:{key}"))? {
                continue;
            }
            history.seed_account_state(SyncOperation::UpsertEmoticon {
                key,
                trigger: trigger.text.clone(),
                name: offer.metadata.name,
                image: offer.bytes,
                changed_at_ms: 0,
            })?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        log::warn!("stato dell'account non registrato per il sync: {error}");
    }
}

/// Id con cui un'emoticon della raccolta viaggia fra i dispositivi
/// dell'account: quello del dispositivo che l'ha creata, se la ricodifica
/// locale ha prodotto byte diversi, altrimenti l'id locale.
fn emoticon_sync_key(store: &Path, asset_id: &[u8; 32]) -> String {
    let local = hex_asset_id(asset_id);
    fs::read_to_string(store.join(format!("{local}.synckey")))
        .ok()
        .and_then(|key| parse_asset_id(key.trim()).ok())
        .map(|key| hex_asset_id(&key))
        .unwrap_or(local)
}

fn find_emoticon_by_key(store: &Path, triggers: &[Trigger], key: &str) -> Option<Trigger> {
    triggers
        .iter()
        .find(|trigger| emoticon_sync_key(store, &trigger.asset_id) == key)
        .cloned()
}

/// Manda agli altri dispositivi un'emoticon creata, salvata o rinominata qui.
fn sync_emoticon(history: &History, store: &Path, offer: &EmoticonOffer, trigger: &str) {
    let key = emoticon_sync_key(store, &offer.metadata.asset_id);
    if let Err(error) =
        history.upsert_emoticon(&key, trigger, &offer.metadata.name, offer.bytes.clone())
    {
        log::warn!("emoticon non sincronizzata: {error}");
    }
}

/// Applica un'emoticon arrivata da un altro dispositivo dell'account. Come
/// per quelle dei contatti, i byte ricevuti si ricodificano da zero. `None`
/// se non è cambiato nulla.
fn apply_synced_emoticon(
    store: &Path,
    triggers: &mut Vec<Trigger>,
    key: &str,
    trigger: &str,
    name: &str,
    image: &[u8],
) -> Result<Option<EmoticonOffer>, Box<dyn Error>> {
    let key = hex_asset_id(&parse_asset_id(key)?);
    let trigger = trigger.trim();
    if trigger.is_empty() {
        return Err("trigger mancante".into());
    }
    let name = match name.trim() {
        name if name.is_empty() || name.chars().count() > 64 => "emoticon",
        name => name,
    };
    if let Some(existing) = find_emoticon_by_key(store, triggers, &key) {
        let mut offer = load_emoticon_offer(store, &existing)?;
        if existing.text == trigger && offer.metadata.name == name {
            return Ok(None);
        }
        offer.metadata.suggested_triggers = vec![trigger.to_owned()];
        offer.metadata.name = name.to_owned();
        save_offer(store, &offer, triggers)?;
        return Ok(Some(offer));
    }
    if image.is_empty() || image.len() > MAX_EMOTICON_BYTES {
        return Err("emoticon di dimensione non valida".into());
    }
    let mime = detect_mime(image).ok_or("formato emoticon non supportato")?;
    let size = imagesize::blob_size(image)?;
    if size.width == 0
        || size.height == 0
        || size.width > MAX_EMOTICON_SIDE
        || size.height > MAX_EMOTICON_SIDE
    {
        return Err("dimensioni emoticon non valide".into());
    }
    let animated =
        mime == Mime::Gif || mime == Mime::Webp && image.windows(4).any(|part| part == b"ANIM");
    let reencoded = images::reencode_emoticon(image, mime, animated, MAX_EMOTICON_SIDE as u32)?;
    if reencoded.bytes.len() > MAX_EMOTICON_BYTES {
        return Err("emoticon troppo grande dopo la ricodifica".into());
    }
    let offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&reencoded.bytes).as_bytes(),
            mime: reencoded.mime,
            width: reencoded.width,
            height: reencoded.height,
            animated: reencoded.animated,
            suggested_triggers: vec![trigger.to_owned()],
            name: name.to_owned(),
        },
        bytes: reencoded.bytes,
    };
    save_offer(store, &offer, triggers)?;
    let local = hex_asset_id(&offer.metadata.asset_id);
    if local != key {
        fs::write(store.join(format!("{local}.synckey")), &key)?;
    }
    Ok(Some(offer))
}

fn load_own_avatar(path: Option<&Path>) -> Option<AvatarUpdate> {
    let path = path?;
    let source = fs::read(path).ok()?;
    match images::outgoing_avatar(&source) {
        Ok(bytes) => Some(AvatarUpdate {
            avatar_id: *blake3::hash(&bytes).as_bytes(),
            bytes,
        }),
        Err(error) => {
            log::warn!("avatar del profilo non utilizzabile: {error}");
            None
        }
    }
}

fn notification_allowed(context: &Incoming<'_>, conversation: &str) -> bool {
    context.notifications
        && notification_mute_allows(context.notification_mutes, conversation, now_ms())
}

fn notification_mute_allows(
    mutes: &HashMap<String, Option<u64>>,
    conversation: &str,
    timestamp_ms: u64,
) -> bool {
    match mutes.get(conversation) {
        None => true,
        Some(None) => false,
        Some(Some(until_ms)) => timestamp_ms >= *until_ms,
    }
}

fn emit_attachment_received(
    events: &mpsc::UnboundedSender<ClientEvent>,
    peer: PeerId,
    group_id: Option<String>,
    completed: &CompletedAttachment,
) {
    let id = hex_asset_id(&completed.id);
    let event = match group_id {
        Some(group_id) => ClientEvent::GroupAttachmentReceived {
            group_id,
            id,
            filename: completed.filename.clone(),
            mime: completed.mime.clone(),
        },
        None => ClientEvent::AttachmentReceived {
            peer_id: peer.to_string(),
            id,
            filename: completed.filename.clone(),
            mime: completed.mime.clone(),
        },
    };
    let _ = events.send(event);
}

fn record(history: &History, peer: &PeerId, direction: &str, kind: &str, body: &str) {
    if let Err(error) = history.record(&peer.to_string(), direction, kind, body, now_ms()) {
        log::warn!("cronologia non aggiornata: {error}");
    }
}

/// Margine concesso all'orologio di chi scrive rispetto al nostro.
const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// Un messaggio può arrivare in ritardo (coda, dispositivo offline), ma non
/// più di così.
const MAX_REMOTE_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// L'istante dichiarato dal mittente, ricondotto a una finestra plausibile
/// attorno alla ricezione: non può spostare un messaggio nel futuro né in
/// fondo alla cronologia.
fn remote_timestamp(claimed_ms: u64, received_at_ms: u64) -> u64 {
    if claimed_ms > received_at_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || claimed_ms < received_at_ms.saturating_sub(MAX_REMOTE_AGE_MS)
    {
        received_at_ms
    } else {
        claimed_ms
    }
}

/// L'ora da mostrare per un testo: per quelli ricevuti è quella dichiarata dal
/// mittente (se plausibile), così un messaggio rimasto in coda non prende
/// l'ora di consegna.
fn text_timestamp(message: &TextMessage, direction: &str) -> u64 {
    let now = now_ms();
    if direction == "in" && message.timestamp_ms != 0 {
        remote_timestamp(message.timestamp_ms, now)
    } else {
        now
    }
}

fn record_text(history: &History, peer: &PeerId, direction: &str, message: &TextMessage) {
    match encode_text_history(message) {
        Ok(body) => {
            // Usa l'id condiviso come event_id così mittente e destinatario
            // referenziano lo stesso messaggio per la cancellazione. I messaggi
            // legacy (id azzerato) mantengono un id casuale locale.
            let timestamp_ms = text_timestamp(message, direction);
            let result = if message.id == [0u8; 16] {
                history.record(&peer.to_string(), direction, "text", &body, timestamp_ms)
            } else {
                history.record_with_id(
                    &hex_group_id(&message.id),
                    &peer.to_string(),
                    direction,
                    "text",
                    &body,
                    timestamp_ms,
                )
            };
            if let Err(error) = result {
                log::warn!("cronologia non aggiornata: {error}");
            }
        }
        Err(error) => log::warn!("cronologia non aggiornata: {error}"),
    }
}

fn encode_text_history(message: &TextMessage) -> Result<String, Box<dyn Error>> {
    let bytes = cbor4ii::serde::to_vec(Vec::new(), message)?;
    Ok(format!("{TEXT_HISTORY_PREFIX}{}", BASE64.encode(bytes)))
}

fn decode_text_history(body: &str) -> TextMessage {
    body.strip_prefix(TEXT_HISTORY_PREFIX)
        .and_then(|encoded| BASE64.decode(encoded).ok())
        .and_then(|bytes| cbor4ii::serde::from_slice::<TextMessage>(&bytes).ok())
        .filter(|message| validate_text_message(message).is_ok())
        .unwrap_or_else(|| TextMessage {
            text: body.to_owned(),
            emoticons: Vec::new(),
            id: [0; 16],
            timestamp_ms: 0,
            reply_to: None,
            edited_at_ms: 0,
        })
}

fn client_emoticon_spans(message: &TextMessage) -> Vec<ClientEmoticonSpan> {
    message
        .emoticons
        .iter()
        .map(|span| ClientEmoticonSpan {
            start: span.start,
            end: span.end,
            asset_id: hex_asset_id(&span.asset_id),
        })
        .collect()
}

/// Gli allegati citati nella cronologia di una conversazione.
fn conversation_attachments(history: &History, conversation: &str) -> HashSet<[u8; 32]> {
    attachment_ids(history.attachment_bodies(Some(conversation)))
}

fn attachment_ids(bodies: Result<Vec<String>, Box<dyn Error>>) -> HashSet<[u8; 32]> {
    bodies
        .unwrap_or_default()
        .iter()
        .filter_map(|body| decode_attachment(body))
        .filter_map(|(id, _, _)| parse_asset_id(&id).ok())
        .collect()
}

/// Dopo aver svuotato o eliminato una conversazione: toglie dall'archivio
/// cifrato gli allegati che nessun'altra conversazione cita più.
fn purge_attachments(history: &History, vault: &attachments::Vault, removed: HashSet<[u8; 32]>) {
    if removed.is_empty() {
        return;
    }
    let Ok(bodies) = history.attachment_bodies(None) else {
        // Senza l'elenco di ciò che resta non si cancella nulla.
        return;
    };
    let kept = attachment_ids(Ok(bodies));
    for id in removed.difference(&kept) {
        vault.remove(id);
    }
}

fn encode_attachment(manifest: &AttachmentManifest) -> String {
    format!(
        "{}\t{}\t{}",
        hex_asset_id(&manifest.attachment_id),
        manifest.mime,
        manifest.filename
    )
}

fn decode_attachment(value: &str) -> Option<(String, String, String)> {
    let mut parts = value.splitn(3, '\t');
    let id = parts.next()?.to_owned();
    let mime = parts.next()?.to_owned();
    let filename = parts.next()?.to_owned();
    parse_asset_id(&id).ok()?;
    Some((id, mime, filename))
}

fn validate_group_definition(group: &GroupDefinition) -> Result<(), &'static str> {
    if group.group_id == [0; 16]
        || group.name.trim().is_empty()
        || group.name.len() > 64
        || group.revision == 0
        || group.members.len() > 32
        || group.member_names.len() > group.members.len()
        || group.member_names.iter().any(|(peer, name)| {
            !group.members.contains(peer) || name.trim().is_empty() || name.len() > 64
        })
        || group.departed.len() > 32
        || group
            .departed
            .iter()
            .any(|peer| group.members.contains(peer))
        || !group.members.contains(&group.owner_peer)
    {
        return Err("definizione del gruppo non valida");
    }
    let unique = group.members.iter().collect::<HashSet<_>>();
    if unique.len() != group.members.len()
        || group
            .members
            .iter()
            .any(|member| member.parse::<PeerId>().is_err())
    {
        return Err("partecipanti del gruppo non validi");
    }
    let admins = group.admins.iter().collect::<HashSet<_>>();
    let silenced = group.silenced.iter().collect::<HashSet<_>>();
    let banned = group
        .bans
        .iter()
        .map(|ban| &ban.peer_id)
        .collect::<HashSet<_>>();
    if admins.len() != group.admins.len()
        || silenced.len() != group.silenced.len()
        || banned.len() != group.bans.len()
        || group
            .admins
            .iter()
            .any(|peer| peer == &group.owner_peer || !group.members.contains(peer))
        || group.silenced.iter().any(|peer| {
            peer == &group.owner_peer
                || group.admins.contains(peer)
                || !group.members.contains(peer)
        })
        || group.bans.iter().any(|ban| {
            ban.peer_id == group.owner_peer
                || group.admins.contains(&ban.peer_id)
                || !group.members.contains(&ban.peer_id)
                || ban.expires_at_ms == Some(0)
        })
    {
        return Err("ruoli o sanzioni del gruppo non validi");
    }
    Ok(())
}

fn active_group_ban(group: &GroupChatEntry, peer: &str, timestamp_ms: u64) -> bool {
    group.bans.iter().any(|ban| {
        ban.peer_id == peer
            && match ban.expires_at_ms {
                None => true,
                Some(expires) => expires > timestamp_ms,
            }
    })
}

fn group_member_can_send(group: &GroupChatEntry, peer: &str, timestamp_ms: u64) -> bool {
    group.members.iter().any(|member| member == peer)
        && !group.silenced.iter().any(|member| member == peer)
        && !active_group_ban(group, peer, timestamp_ms)
}

fn apply_group_moderation(
    group: &mut GroupChatEntry,
    actor: &str,
    target: PeerId,
    action: GroupModeration,
    timestamp_ms: u64,
) -> Result<(), &'static str> {
    let actor = actor.to_owned();
    let target = target.to_string();
    let owner = actor == group.owner_peer;
    let admin = group.admins.contains(&actor);
    if !owner && !admin {
        return Err("non hai diritti di moderazione");
    }
    if !group.members.contains(&target) || target == group.owner_peer {
        return Err("partecipante non moderabile");
    }
    if !owner && group.admins.contains(&target) {
        return Err("un amministratore non può moderare un altro amministratore");
    }

    let previous = (
        group.admins.clone(),
        group.silenced.clone(),
        group.bans.clone(),
    );
    match action {
        GroupModeration::SetAdmin(enabled) => {
            if !owner {
                return Err("solo il proprietario può assegnare diritti");
            }
            if enabled {
                if !group.admins.contains(&target) {
                    group.admins.push(target.clone());
                    group.admins.sort();
                }
                group.silenced.retain(|peer| peer != &target);
                group.bans.retain(|ban| ban.peer_id != target);
            } else {
                group.admins.retain(|peer| peer != &target);
            }
        }
        GroupModeration::SetSilenced(enabled) => {
            if group.admins.contains(&target) {
                return Err("rimuovi prima i diritti di amministratore");
            }
            if enabled && !group.silenced.contains(&target) {
                group.silenced.push(target.clone());
                group.silenced.sort();
            } else if !enabled {
                group.silenced.retain(|peer| peer != &target);
            }
        }
        GroupModeration::Ban(duration_ms) => {
            if group.admins.contains(&target) {
                return Err("rimuovi prima i diritti di amministratore");
            }
            let expires_at_ms = duration_ms
                .map(|duration| {
                    if !(60_000..=30 * 24 * 60 * 60 * 1_000).contains(&duration) {
                        return Err("durata ban non valida");
                    }
                    timestamp_ms
                        .checked_add(duration)
                        .ok_or("durata ban non valida")
                })
                .transpose()?;
            group.silenced.retain(|peer| peer != &target);
            group.bans.retain(|ban| ban.peer_id != target);
            group.bans.push(GroupBan {
                peer_id: target,
                expires_at_ms,
            });
            group
                .bans
                .sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
        }
        GroupModeration::Unban => group.bans.retain(|ban| ban.peer_id != target),
    }
    if previous
        == (
            group.admins.clone(),
            group.silenced.clone(),
            group.bans.clone(),
        )
    {
        return Err("nessuna modifica da applicare");
    }
    group.departed.clear();
    group.revision = group.revision.checked_add(1).ok_or("revisioni esaurite")?;
    Ok(())
}

/// Consegna eventi ai contatti: subito se c'è una sessione, altrimenti in
/// coda finché il contatto torna raggiungibile.
struct Courier<'a> {
    swarm: &'a mut Swarm<Behaviour>,
    sessions: &'a mut HashMap<PeerId, RatchetSession>,
    devices: &'a ContactDevices,
    sent_numbers: &'a mut HashMap<PeerId, u64>,
    pending_messages: &'a mut HashMap<request_response::OutboundRequestId, PendingMessage>,
    outbox: &'a mut Outbox,
    pending_handshakes: &'a mut Handshakes,
    local_peer_id: PeerId,
}

impl Courier<'_> {
    fn deliver(&mut self, peer: PeerId, event: ChatEvent) {
        deliver_event(
            self.swarm,
            self.sessions,
            self.devices,
            self.sent_numbers,
            self.pending_messages,
            self.outbox,
            self.pending_handshakes,
            self.local_peer_id,
            peer,
            event,
        );
    }
}

/// Il contatto in rubrica per un partecipante che è un dispositivo collegato
/// di quel contatto; altrimenti il partecipante così com'è.
fn canonical_member(member: &str, aliases: &HashMap<PeerId, PeerId>) -> String {
    member
        .parse::<PeerId>()
        .ok()
        .and_then(|peer| aliases.get(&peer))
        .map_or_else(|| member.to_owned(), PeerId::to_string)
}

fn canonical_members(members: &[String], aliases: &HashMap<PeerId, PeerId>) -> Vec<String> {
    let mut seen = HashSet::new();
    members
        .iter()
        .map(|member| canonical_member(member, aliases))
        .filter(|member| seen.insert(member.clone()))
        .collect()
}

/// La definizione di un gruppo con i peer id dei dispositivi collegati dei
/// nostri contatti riportati al contatto che conosciamo.
fn canonical_group_definition(
    definition: &GroupDefinition,
    aliases: &HashMap<PeerId, PeerId>,
) -> GroupDefinition {
    let mut seen = HashSet::new();
    let mut bans = Vec::new();
    for ban in &definition.bans {
        let peer_id = canonical_member(&ban.peer_id, aliases);
        if seen.insert(peer_id.clone()) {
            bans.push(GroupBan {
                peer_id,
                expires_at_ms: ban.expires_at_ms,
            });
        }
    }
    let mut seen = HashSet::new();
    let member_names = definition
        .member_names
        .iter()
        .map(|(member, name)| (canonical_member(member, aliases), name.clone()))
        .filter(|(member, _)| seen.insert(member.clone()))
        .collect();
    GroupDefinition {
        group_id: definition.group_id,
        name: definition.name.clone(),
        owner_peer: canonical_member(&definition.owner_peer, aliases),
        members: canonical_members(&definition.members, aliases),
        admins: canonical_members(&definition.admins, aliases),
        silenced: canonical_members(&definition.silenced, aliases),
        bans,
        revision: definition.revision,
        member_names,
        departed: canonical_members(&definition.departed, aliases),
    }
}

/// `member` è questo account: il nostro peer id o quello di un nostro
/// dispositivo collegato. I gruppi sono sincronizzati tra i dispositivi, ma i
/// contatti ci conoscono con un solo id.
fn is_own_member(
    member: &str,
    local_peer_id: PeerId,
    own_devices: &HashMap<PeerId, DeviceEntry>,
) -> bool {
    member
        .parse::<PeerId>()
        .is_ok_and(|peer| peer == local_peer_id || own_devices.contains_key(&peer))
}

/// Il partecipante che rappresenta questo account, se ne facciamo parte.
fn group_self(
    group: &GroupChatEntry,
    local_peer_id: PeerId,
    own_devices: &HashMap<PeerId, DeviceEntry>,
) -> Option<String> {
    group
        .members
        .iter()
        .find(|member| is_own_member(member, local_peer_id, own_devices))
        .cloned()
}

/// Toglie un partecipante dal gruppo con ruoli e sanzioni.
fn strip_group_member(group: &mut GroupChatEntry, member: &str) {
    group.members.retain(|value| value != member);
    group.admins.retain(|value| value != member);
    group.silenced.retain(|value| value != member);
    group.bans.retain(|ban| ban.peer_id != member);
    group.member_names.retain(|(peer, _)| peer != member);
}

fn clip_name(name: &str) -> String {
    let name = name.trim();
    let mut end = name.len().min(64);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

/// Nomi dei partecipanti come li conosce chi pubblica la definizione: il
/// nostro, quelli in rubrica, altrimenti quelli già noti.
fn group_member_names(
    group: &GroupChatEntry,
    me: &str,
    display_name: &str,
    peer_names: &HashMap<PeerId, String>,
) -> Vec<(String, String)> {
    group
        .members
        .iter()
        .filter_map(|member| {
            let name = if member == me {
                Some(display_name.to_owned())
            } else {
                member
                    .parse::<PeerId>()
                    .ok()
                    .and_then(|peer| peer_names.get(&peer).cloned())
                    .or_else(|| {
                        group
                            .member_names
                            .iter()
                            .find(|(peer, _)| peer == member)
                            .map(|(_, name)| name.clone())
                    })
            }?;
            let name = clip_name(&name);
            (!name.is_empty()).then(|| (member.clone(), name))
        })
        .collect()
}

/// Avvisi da mostrare in cronologia per il passaggio da `old` a `new`,
/// nel formato `tipo:valore` (la UI li traduce).
fn group_change_notices(old: Option<&GroupChatEntry>, new: &GroupChatEntry) -> Vec<String> {
    let Some(old) = old else {
        return vec![format!("created:{}", new.name)];
    };
    // `tipo:peer:nome`: il nome serve a chi non ha quel partecipante in
    // rubrica, anche dopo che è uscito dalla lista.
    let about = |kind: &str, member: &str| {
        let name = new
            .member_names
            .iter()
            .chain(&old.member_names)
            .find(|(peer, _)| peer == member)
            .map(|(_, name)| name.as_str())
            .unwrap_or_default();
        format!("{kind}:{member}:{name}")
    };
    let mut notices = Vec::new();
    if old.name != new.name {
        notices.push(format!("renamed:{}", new.name));
    }
    for member in new
        .members
        .iter()
        .filter(|member| !old.members.contains(member))
    {
        notices.push(about("added", member));
    }
    for member in old
        .members
        .iter()
        .filter(|member| !new.members.contains(member))
    {
        if new.departed.contains(member) {
            notices.push(about("left", member));
        } else if *member != new.owner_peer {
            notices.push(about("removed", member));
        }
    }
    if old.owner_peer != new.owner_peer {
        notices.push(about("owner", &new.owner_peer));
    }
    for member in new
        .admins
        .iter()
        .filter(|member| !old.admins.contains(member))
    {
        notices.push(about("admin", member));
    }
    notices
}

/// Salva in cronologia gli avvisi di un cambio del gruppo. L'id dipende da
/// gruppo, revisione e testo: i nostri dispositivi che ricevono la stessa
/// definizione non duplicano l'avviso.
fn record_group_notices(
    history: &History,
    events: &mpsc::UnboundedSender<ClientEvent>,
    old: Option<&GroupChatEntry>,
    new: &GroupChatEntry,
    actor: &str,
) {
    let timestamp_ms = now_ms();
    for notice in group_change_notices(old, new) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(new.id.as_bytes());
        hasher.update(&new.revision.to_be_bytes());
        hasher.update(notice.as_bytes());
        let event_id: String = hasher.finalize().as_bytes()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if history.event_meta(&event_id).ok().flatten().is_some() {
            continue;
        }
        if history
            .record_with_id(
                &event_id,
                &group_history_key(&new.id),
                "in",
                &format!("group-notice:{actor}"),
                &notice,
                timestamp_ms,
            )
            .is_err()
        {
            continue;
        }
        let _ = events.send(ClientEvent::GroupMessage {
            message: ClientGroupMessage {
                group_id: new.id.clone(),
                sender_peer_id: actor.to_owned(),
                direction: "in".into(),
                kind: "notice".into(),
                body: notice,
                timestamp_ms,
                emoticons: Vec::new(),
                attachment_id: None,
                attachment_mime: None,
                event_id: Some(event_id),
                extras: ClientExtras::default(),
            },
        });
    }
}

/// Salva una nuova revisione del gruppo che abbiamo cambiato noi e la manda
/// a tutti i partecipanti (in coda per chi è offline) e a `extra` (chi è
/// appena stato tolto, perché lo sappia).
#[allow(clippy::too_many_arguments)]
fn publish_group(
    courier: &mut Courier<'_>,
    history: &History,
    events: &mpsc::UnboundedSender<ClientEvent>,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    old: &GroupChatEntry,
    group: &GroupChatEntry,
    me: &str,
    extra: &[PeerId],
) -> Result<(), Box<dyn Error>> {
    let definition = group_definition(group)?;
    history.save_group_chat(group)?;
    send_group_chats(&history.group_chats()?, events);
    record_group_notices(history, events, Some(old), group, me);
    let local_peer_id = courier.local_peer_id;
    let recipients = group
        .members
        .iter()
        .filter(|member| !is_own_member(member, local_peer_id, own_devices))
        .filter_map(|member| member.parse::<PeerId>().ok())
        .chain(extra.iter().copied())
        .collect::<HashSet<_>>();
    for peer in recipients {
        courier.deliver(peer, ChatEvent::GroupDefinition(definition.clone()));
    }
    Ok(())
}

/// Il proprietario inoltra un messaggio di gruppo appena ricevuto ai
/// partecipanti che il mittente potrebbe non raggiungere (non suoi
/// contatti). Chi lo riceve due volte lo scarta per id.
#[allow(clippy::too_many_arguments)]
fn relay_group_text(
    courier: &mut Courier<'_>,
    history: &History,
    known_contacts: &HashSet<PeerId>,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    origin: PeerId,
    message: &GroupTextMessage,
) {
    let local_peer_id = courier.local_peer_id;
    let Ok(Some(group)) = history.group_chat(&hex_group_id(&message.group_id)) else {
        return;
    };
    if group_self(&group, local_peer_id, own_devices).as_deref() != Some(group.owner_peer.as_str())
    {
        return;
    }
    let now = now_ms();
    let origin_id = origin.to_string();
    for peer in group
        .members
        .iter()
        .filter(|member| {
            **member != origin_id
                && !is_own_member(member, local_peer_id, own_devices)
                && !active_group_ban(&group, member, now)
        })
        .filter_map(|member| member.parse::<PeerId>().ok())
        .filter(|peer| known_contacts.contains(peer))
        .collect::<Vec<_>>()
    {
        courier.deliver(
            peer,
            ChatEvent::GroupRelay(GroupRelayMessage {
                origin: origin_id.clone(),
                message: message.clone(),
            }),
        );
    }
}

/// Il proprietario toglie dal gruppo chi ha chiesto di uscire e pubblica la
/// nuova revisione.
#[allow(clippy::too_many_arguments)]
fn on_group_leave(
    courier: &mut Courier<'_>,
    history: &History,
    events: &mpsc::UnboundedSender<ClientEvent>,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    display_name: &str,
    peer_names: &HashMap<PeerId, String>,
    peer: PeerId,
    leave: &GroupLeave,
) -> Result<(), Box<dyn Error>> {
    let Some(mut group) = history.group_chat(&hex_group_id(&leave.group_id))? else {
        return Ok(());
    };
    let local_peer_id = courier.local_peer_id;
    let Some(me) = group_self(&group, local_peer_id, own_devices) else {
        return Ok(());
    };
    let member = peer.to_string();
    if me != group.owner_peer || member == group.owner_peer || !group.members.contains(&member) {
        return Ok(());
    }
    let old = group.clone();
    strip_group_member(&mut group, &member);
    group.departed = vec![member];
    group.member_names = group_member_names(&group, &me, display_name, peer_names);
    group.revision = group.revision.checked_add(1).ok_or("revisioni esaurite")?;
    publish_group(
        courier,
        history,
        events,
        own_devices,
        &old,
        &group,
        &me,
        &[peer],
    )
}

fn admin_group_update_allowed(
    existing: &GroupChatEntry,
    definition: &GroupDefinition,
    actor: &str,
) -> bool {
    // ponytail: revisioni lineari; passare a un log firmato se servono moderatori concorrenti offline.
    existing.admins.iter().any(|admin| admin == actor)
        && definition.revision == existing.revision.checked_add(1).unwrap_or_default()
        && definition.owner_peer == existing.owner_peer
        && definition.member_names == existing.member_names
        && definition.departed.is_empty()
        && definition.members == existing.members
        && definition.admins == existing.admins
}

/// Oltre questa dimensione un file va sempre confermato, anche con
/// l'auto-accept attivo: un contatto non deve poter riempire il disco.
const AUTO_ACCEPT_MAX_BYTES: u64 = 100 * 1024 * 1024;

fn offer_auto_accepted(manifest: &AttachmentManifest, allowed: &HashSet<String>) -> bool {
    manifest.size <= AUTO_ACCEPT_MAX_BYTES && extension_auto_accepted(&manifest.filename, allowed)
}

fn extension_auto_accepted(filename: &str, allowed: &HashSet<String>) -> bool {
    if allowed.is_empty() {
        return false;
    }
    if allowed.contains("*") {
        return true;
    }
    filename
        .rsplit_once('.')
        .map(|(_, ext)| !ext.is_empty() && allowed.contains(&ext.to_ascii_lowercase()))
        .unwrap_or(false)
}

fn parse_message_id(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex_group_id(id: &[u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_group_id(value: &str) -> Result<[u8; 16], String> {
    if value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("id chat di gruppo non valido".into());
    }
    Ok(u128::from_str_radix(value, 16)
        .map_err(|_| "id chat di gruppo non valido")?
        .to_be_bytes())
}

fn group_history_key(id: &str) -> String {
    format!("group:{id}")
}

fn group_definition(group: &GroupChatEntry) -> Result<GroupDefinition, String> {
    let definition = GroupDefinition {
        group_id: parse_group_id(&group.id)?,
        name: group.name.clone(),
        owner_peer: group.owner_peer.clone(),
        members: group.members.clone(),
        admins: group.admins.clone(),
        silenced: group.silenced.clone(),
        bans: group.bans.clone(),
        revision: group.revision,
        member_names: group.member_names.clone(),
        departed: group.departed.clone(),
    };
    validate_group_definition(&definition).map_err(str::to_owned)?;
    Ok(definition)
}

fn local_device_descriptor(
    peer_id: PeerId,
    name: &str,
    addresses: Vec<Multiaddr>,
) -> DeviceDescriptor {
    // Il nome del profilo è lo stesso su tutti i dispositivi dell'account:
    // nella lista dei dispositivi si distinguono per sistema.
    DeviceDescriptor {
        peer_id: peer_id.to_string(),
        name: format!("{name} ({})", device_platform()),
        addresses: addresses
            .into_iter()
            .map(|address| address.to_string())
            .collect(),
    }
}

fn device_platform() -> &'static str {
    match std::env::consts::OS {
        "android" => "Android",
        "ios" => "iOS",
        "macos" => "Mac",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    }
}

fn device_entry(device: &DeviceDescriptor, last_seen_ms: u64) -> DeviceEntry {
    DeviceEntry {
        peer: device.peer_id.clone(),
        name: device.name.clone(),
        addresses: device.addresses.clone(),
        last_seen_ms,
    }
}

fn device_descriptor(device: &DeviceEntry) -> DeviceDescriptor {
    DeviceDescriptor {
        peer_id: device.peer.clone(),
        name: device.name.clone(),
        addresses: device.addresses.clone(),
    }
}

fn revoked_list(history: &History) -> Result<Vec<RevokedDevice>, Box<dyn Error>> {
    Ok(history
        .revoked_devices()?
        .into_iter()
        .map(|(peer_id, name)| RevokedDevice { peer_id, name })
        .collect())
}

fn send_devices(
    devices: &HashMap<PeerId, DeviceEntry>,
    online: &HashSet<PeerId>,
    events: &mpsc::UnboundedSender<ClientEvent>,
) {
    let mut devices = devices
        .iter()
        .map(|(peer, device)| ClientDevice {
            peer_id: peer.to_string(),
            name: device.name.clone(),
            online: online.contains(peer),
            last_seen_ms: device.last_seen_ms,
        })
        .collect::<Vec<_>>();
    devices.sort_by_key(|device| device.name.to_lowercase());
    let _ = events.send(ClientEvent::DevicesUpdated { devices });
}

fn send_relay_text(
    swarm: &mut Swarm<Behaviour>,
    account_key: &[u8; 32],
    pending: &mut HashMap<request_response::OutboundRequestId, PendingDeviceRequest>,
    device: PeerId,
    target: PeerId,
    message: TextMessage,
    offers: Vec<EmoticonOffer>,
) -> Result<(), Box<dyn Error>> {
    let request = DeviceRequest::RelayText {
        target: target.to_string(),
        id: message.id,
        text: message.text.clone(),
        emoticons: message.emoticons.clone(),
        offers,
    };
    let sealed = devices::seal(account_key, &request)?;
    let request_id = swarm.behaviour_mut().devices.send_request(&device, sealed);
    pending.insert(
        request_id,
        PendingDeviceRequest::Relay {
            peer: device,
            target,
            message,
        },
    );
    Ok(())
}

/// Le immagini delle emoticon personalizzate viaggiano col relay: il
/// dispositivo che consegna potrebbe non averle. Restano sotto il limite di
/// una richiesta libp2p (1 MiB, e i byte in CBOR occupano fino al doppio):
/// quelle oltre il budget arrivano come testo.
const RELAY_EMOTICON_BUDGET: usize = 192 * 1024;

fn relay_emoticon_offers(
    spans: &[EmoticonSpan],
    triggers: &[Trigger],
    store: &Path,
) -> Vec<EmoticonOffer> {
    let mut offers: Vec<EmoticonOffer> = Vec::new();
    let mut used = 0;
    for span in spans {
        if offers
            .iter()
            .any(|offer| offer.metadata.asset_id == span.asset_id)
        {
            continue;
        }
        let Some(trigger) = triggers
            .iter()
            .find(|trigger| trigger.asset_id == span.asset_id)
        else {
            continue;
        };
        match load_emoticon_offer(store, trigger) {
            Ok(offer) if used + offer.bytes.len() <= RELAY_EMOTICON_BUDGET => {
                used += offer.bytes.len();
                offers.push(offer);
            }
            Ok(_) => log::warn!(
                "relay: emoticon {} oltre il budget, inviata come testo",
                trigger.text
            ),
            Err(error) => log::warn!("relay: emoticon {} non disponibile: {error}", trigger.text),
        }
    }
    offers
}

/// Dopo una risposta di sync: serve un altro giro? Solo se l'altro
/// dispositivo ha mandato record e ne ha ancora, o se noi abbiamo record che
/// non ha confermato. Confrontare i cursori con `latest_sync_seq` non basta:
/// il contatore conta anche le righe compattate, e quando in fondo al log
/// ci sono solo buchi i cursori non lo raggiungono mai. I due dispositivi
/// si rimandavano il sync a vuoto all'infinito.
fn sync_unfinished(
    history: &History,
    peer: PeerId,
    received: &[history::SyncRecord],
    remote_latest_seq: u64,
) -> Result<bool, Box<dyn Error>> {
    let more_to_receive = received
        .last()
        .is_some_and(|record| record.seq < remote_latest_seq);
    let (_, sent_seq) = history.sync_cursors(&peer.to_string())?;
    let more_to_send = !history.sync_records_since(sent_seq, 1)?.is_empty();
    Ok(more_to_receive || more_to_send)
}

fn send_device_sync(
    swarm: &mut Swarm<Behaviour>,
    history: &History,
    account_key: &[u8; 32],
    pending: &mut HashMap<request_response::OutboundRequestId, PendingDeviceRequest>,
    peer: PeerId,
    device: DeviceDescriptor,
) -> Result<(), Box<dyn Error>> {
    let (remote_seq, sent_seq) = history.sync_cursors(&peer.to_string())?;
    let records = history.sync_records_since(sent_seq, devices::MAX_SYNC_RECORDS)?;
    let request = DeviceRequest::Sync {
        device,
        after_seq: remote_seq,
        records,
        root_stamp: history
            .account_root()?
            .map(|root| root.stamp())
            .unwrap_or_default(),
    };
    let sealed = devices::seal(account_key, &request)?;
    let request_id = swarm.behaviour_mut().devices.send_request(&peer, sealed);
    pending.insert(request_id, PendingDeviceRequest::Sync { peer });
    Ok(())
}

fn connect_synced_peers(
    history: &History,
    devices: &HashMap<PeerId, DeviceEntry>,
    local_peer_id: PeerId,
    connections: &mut SyncConnections<'_>,
) -> Result<(), Box<dyn Error>> {
    for contact in history.contacts()? {
        if contact.link.is_empty() {
            continue;
        }
        let Ok((_, peer, addresses)) = contacts::import_link(&contact.link) else {
            continue;
        };
        if peer != local_peer_id && !connections.online_contacts.contains(&peer) {
            connect_contact(
                connections.swarm,
                peer,
                addresses,
                connections.dialing,
                connections.bootstrap_fallbacks,
                connections.fallback_planner,
                connections.pending_dht,
            );
        }
    }
    for (peer, device) in devices {
        if *peer == local_peer_id || connections.online_devices.contains(peer) {
            continue;
        }
        let addresses = device
            .addresses
            .iter()
            .filter_map(|address| address.parse::<Multiaddr>().ok())
            .collect();
        connect_contact(
            connections.swarm,
            *peer,
            addresses,
            connections.dialing,
            connections.bootstrap_fallbacks,
            connections.fallback_planner,
            connections.pending_dht,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn refresh_synced_state(
    history: &History,
    known_contacts: &mut HashSet<PeerId>,
    ignored_contacts: &mut HashSet<PeerId>,
    peer_names: &mut HashMap<PeerId, String>,
    devices: &mut ContactDevices,
    online_contacts: &HashSet<PeerId>,
    sessions: &HashMap<PeerId, RatchetSession>,
    events: &mpsc::UnboundedSender<ClientEvent>,
) -> Result<(), Box<dyn Error>> {
    *ignored_contacts = history
        .ignored_contacts()?
        .into_iter()
        .filter_map(|peer| peer.parse().ok())
        .collect();
    let contacts = history.contacts()?;
    let persisted = contacts
        .iter()
        .filter_map(|contact| contact.peer.parse::<PeerId>().ok())
        .collect::<HashSet<_>>();
    // I dispositivi di un contatto restano validi: non sono voci di rubrica ma
    // non vanno nemmeno rimossi dai peer noti.
    let removed = known_contacts
        .difference(&persisted)
        .copied()
        .filter(|peer| !persisted.contains(&devices.canonical(*peer)))
        .collect::<Vec<_>>();
    for peer in removed {
        known_contacts.remove(&peer);
        peer_names.remove(&peer);
        devices.forget(peer);
        let _ = events.send(ClientEvent::ContactRemoved {
            peer_id: peer.to_string(),
            reason: "deleted".into(),
        });
    }
    // Un dispositivo riconosciuto di un contatto attivo non resta bloccato: la
    // fusione dei duplicati arriva agli altri dispositivi come cancellazione.
    for peer in known_contacts.iter().copied().collect::<Vec<_>>() {
        if devices.is_device(peer) && ignored_contacts.remove(&peer) {
            history.allow_contact(&peer.to_string())?;
        }
    }
    for contact in contacts {
        let Ok(peer) = contact.peer.parse::<PeerId>() else {
            continue;
        };
        // Bloccato da un altro nostro dispositivo: resta in rubrica, ma
        // non è più un peer con cui parlare.
        if ignored_contacts.contains(&peer) {
            known_contacts.remove(&peer);
        } else {
            known_contacts.insert(peer);
        }
        peer_names.insert(peer, contact.name.clone());
        if !contact.account_id.is_empty() {
            devices.bind(peer, contact.account_id.clone());
        }
        let _ = events.send(ClientEvent::ContactUpdated {
            contact: ClientContact {
                peer_id: contact.peer.clone(),
                name: contact.name,
                online: devices.online(peer, online_contacts),
                secure: devices.secure(peer, sessions),
                fingerprint: peer_fingerprint(peer),
            },
        });
        let messages = conversation_messages(history, &contact.peer)?;
        let _ = events.send(ClientEvent::ConversationLoaded {
            peer_id: contact.peer,
            messages,
        });
    }
    for group in history.group_chats()? {
        let messages = group_conversation_messages(history, &group.id, None)?;
        let _ = events.send(ClientEvent::GroupConversationLoaded {
            group_id: group.id,
            messages,
        });
    }
    let _ = events.send(ClientEvent::UnreadCounts {
        counts: history.unread_counts()?,
    });
    blocking::announce(history, events);
    Ok(())
}

fn send_group_chats(groups: &[GroupChatEntry], events: &mpsc::UnboundedSender<ClientEvent>) {
    let groups = groups
        .iter()
        .map(|group| ClientGroupChat {
            id: group.id.clone(),
            name: group.name.clone(),
            owner_peer_id: group.owner_peer.clone(),
            members: group.members.clone(),
            admins: group.admins.clone(),
            silenced: group.silenced.clone(),
            bans: group
                .bans
                .iter()
                .map(|ban| ClientGroupBan {
                    peer_id: ban.peer_id.clone(),
                    expires_at_ms: ban.expires_at_ms,
                })
                .collect(),
            member_names: group.member_names.iter().cloned().collect(),
        })
        .collect();
    let _ = events.send(ClientEvent::GroupChatsUpdated { groups });
}

fn send_group_definitions_for_peer(
    history: &History,
    swarm: &mut Swarm<Behaviour>,
    sessions: &mut HashMap<PeerId, RatchetSession>,
    devices: &ContactDevices,
    sent_numbers: &mut HashMap<PeerId, u64>,
    local_peer_id: PeerId,
    peer: PeerId,
) {
    let Ok(groups) = history.group_chats() else {
        return;
    };
    for group in groups.iter().filter(|group| {
        (group.owner_peer == local_peer_id.to_string()
            || group.admins.contains(&local_peer_id.to_string()))
            && group.members.contains(&peer.to_string())
    }) {
        if let Ok(definition) = group_definition(group) {
            send_event(
                swarm,
                sessions,
                devices,
                peer,
                local_peer_id,
                sent_numbers,
                ChatEvent::GroupDefinition(definition),
            );
        }
    }
}

fn notify(enabled: bool, summary: &str, body: &str) {
    if enabled {
        let summary = summary.to_owned();
        let body = body.to_owned();
        thread::spawn(move || {
            notify_rust::Notification::new()
                .summary(&summary)
                .body(&body)
                .appname("msnnext")
                .show()
                .ok();
        });
    }
}

fn default_triggers() -> Vec<Trigger> {
    vec![
        Trigger {
            text: ":)".into(),
            asset_id: [1; 32],
            case_sensitive: true,
        },
        Trigger {
            text: ":-)".into(),
            asset_id: [2; 32],
            case_sensitive: true,
        },
    ]
}

fn parse_emote_command(
    line: &str,
    store: &Path,
    triggers: &mut Vec<Trigger>,
) -> Result<EmoticonOffer, Box<dyn Error>> {
    let mut parts = line.splitn(3, ' ');
    parts.next();
    let trigger = parts.next().ok_or("manca il trigger")?;
    let path = parts.next().ok_or("manca il file")?;
    create_emoticon(Path::new(path), trigger, store, triggers)
}

fn create_emoticon(
    path: &Path,
    trigger: &str,
    store: &Path,
    triggers: &mut Vec<Trigger>,
) -> Result<EmoticonOffer, Box<dyn Error>> {
    let trigger = trigger.trim();
    if trigger.is_empty() {
        return Err("manca il trigger".into());
    }
    let source = fs::read(path)?;
    if source.len() > MAX_EMOTICON_BYTES {
        return Err(format!("massimo {MAX_EMOTICON_BYTES} byte").into());
    }
    let mime = detect_mime(&source).ok_or("formato non supportato")?;
    let size = imagesize::blob_size(&source)?;
    if size.width > MAX_EMOTICON_SIDE || size.height > MAX_EMOTICON_SIDE {
        return Err(format!("dimensioni massime {MAX_EMOTICON_SIDE}x{MAX_EMOTICON_SIDE}").into());
    }
    // Ai contatti non va il file scelto così com'è: si ricodifica, così
    // metadati (EXIF, commenti, dati accodati) e nome del file restano qui.
    let animated =
        mime == Mime::Gif || mime == Mime::Webp && source.windows(4).any(|part| part == b"ANIM");
    let mut side = MAX_EMOTICON_SIDE as u32;
    let reencoded = loop {
        let reencoded = images::reencode_emoticon(&source, mime, animated, side)
            .map_err(|error| format!("immagine non utilizzabile: {error}"))?;
        if reencoded.bytes.len() <= MAX_EMOTICON_BYTES {
            break reencoded;
        }
        // Un PNG può pesare più del JPEG di partenza: si rimpicciolisce.
        if reencoded.animated || side <= 32 {
            return Err(format!("massimo {MAX_EMOTICON_BYTES} byte").into());
        }
        side = side * 3 / 4;
    };
    let offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&reencoded.bytes).as_bytes(),
            mime: reencoded.mime,
            width: reencoded.width,
            height: reencoded.height,
            animated: reencoded.animated,
            suggested_triggers: vec![trigger.to_owned()],
            name: "emoticon".into(),
        },
        bytes: reencoded.bytes,
    };
    save_offer(store, &offer, triggers)?;
    Ok(offer)
}

fn save_offer(
    store: &Path,
    offer: &EmoticonOffer,
    triggers: &mut Vec<Trigger>,
) -> Result<PathBuf, Box<dyn Error>> {
    validate_offer(offer)?;
    let hash = blake3::Hash::from_bytes(offer.metadata.asset_id)
        .to_hex()
        .to_string();
    let trigger = offer
        .metadata
        .suggested_triggers
        .first()
        .map(|text| Trigger {
            text: text.trim().to_owned(),
            asset_id: offer.metadata.asset_id,
            case_sensitive: true,
        });
    if let Some(trigger) = &trigger {
        let mut candidates = triggers
            .iter()
            .filter(|item| item.asset_id != trigger.asset_id)
            .cloned()
            .collect::<Vec<_>>();
        candidates.push(trigger.clone());
        validate_triggers(&candidates).map_err(|error| format!("trigger non valido: {error:?}"))?;
    }

    fs::create_dir_all(store)?;
    let asset_path = store.join(format!("{hash}.{}", extension(offer.metadata.mime)));
    if !asset_path.exists() {
        fs::write(&asset_path, &offer.bytes)?;
    }

    fs::write(store.join(format!("{hash}.name")), &offer.metadata.name)?;
    if let Some(trigger) = trigger {
        fs::write(store.join(format!("{hash}.trigger")), &trigger.text)?;
        triggers.retain(|item| item.asset_id != trigger.asset_id);
        triggers.push(trigger);
    }
    Ok(asset_path)
}

fn validate_offer(offer: &EmoticonOffer) -> Result<(), Box<dyn Error>> {
    if offer.bytes.len() > MAX_EMOTICON_BYTES {
        return Err("emoticon troppo grande".into());
    }
    if *blake3::hash(&offer.bytes).as_bytes() != offer.metadata.asset_id {
        return Err("hash BLAKE3 non valido".into());
    }
    if detect_mime(&offer.bytes) != Some(offer.metadata.mime) {
        return Err("MIME non corrispondente ai byte".into());
    }
    let size = imagesize::blob_size(&offer.bytes)?;
    if size.width > MAX_EMOTICON_SIDE
        || size.height > MAX_EMOTICON_SIDE
        || size.width != offer.metadata.width as usize
        || size.height != offer.metadata.height as usize
    {
        return Err("dimensioni non valide".into());
    }
    Ok(())
}

fn detect_mime(bytes: &[u8]) -> Option<Mime> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Mime::Png)
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some(Mime::Jpeg)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(Mime::Gif)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(Mime::Webp)
    } else {
        None
    }
}

fn extension(mime: Mime) -> &'static str {
    match mime {
        Mime::Png => "png",
        Mime::Jpeg => "jpg",
        Mime::Gif => "gif",
        Mime::Webp => "webp",
    }
}

fn mime_name(mime: Mime) -> &'static str {
    match mime {
        Mime::Png => "image/png",
        Mime::Jpeg => "image/jpeg",
        Mime::Gif => "image/gif",
        Mime::Webp => "image/webp",
    }
}

fn hex_asset_id(asset_id: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*asset_id).to_hex().to_string()
}

fn parse_asset_id(value: &str) -> Result<[u8; 32], String> {
    blake3::Hash::from_hex(value)
        .map(|hash| *hash.as_bytes())
        .map_err(|error| format!("id emoticon non valido: {error}"))
}

fn delete_emoticon(
    store: &Path,
    asset_id: [u8; 32],
    triggers: &mut Vec<Trigger>,
) -> Result<(), Box<dyn Error>> {
    if !triggers.iter().any(|item| item.asset_id == asset_id) {
        return Err("emoticon non trovata".into());
    }
    let hash = hex_asset_id(&asset_id);
    for extension in [
        "png", "jpg", "gif", "webp", "trigger", "name", "origin", "synckey",
    ] {
        let path = store.join(format!("{hash}.{extension}"));
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    triggers.retain(|item| item.asset_id != asset_id);
    Ok(())
}

/// Un'emoticon della propria raccolta.
fn client_emoticon(store: &Path, offer: &EmoticonOffer, trigger: &str) -> ClientEmoticon {
    let hash = hex_asset_id(&offer.metadata.asset_id);
    let aliases = fs::read_to_string(store.join(format!("{hash}.origin")))
        .ok()
        .and_then(|origin| parse_asset_id(origin.trim()).ok())
        .map(|origin| vec![hex_asset_id(&origin)])
        .unwrap_or_default();
    ClientEmoticon {
        asset_id: hex_asset_id(&offer.metadata.asset_id),
        name: offer.metadata.name.clone(),
        trigger: trigger.to_owned(),
        mime: mime_name(offer.metadata.mime).into(),
        data_url: format!(
            "data:{};base64,{}",
            mime_name(offer.metadata.mime),
            BASE64.encode(&offer.bytes)
        ),
        animated: offer.metadata.animated,
        saved: true,
        aliases,
    }
}

/// L'emoticon della raccolta salvata a partire da quella ricevuta con questo
/// id originale, se c'è.
fn saved_emoticon_for_origin(store: &Path, origin: &[u8; 32]) -> Option<[u8; 32]> {
    let wanted = hex_asset_id(origin);
    fs::read_dir(store).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("origin") {
            return None;
        }
        let saved = parse_asset_id(path.file_stem()?.to_str()?).ok()?;
        (fs::read_to_string(&path).ok()?.trim() == wanted).then_some(saved)
    })
}

/// Trasforma un'emoticon ricevuta (già ricodificata) in una della propria
/// raccolta. L'id nuovo è l'hash dei byte ricodificati: così chi la riceve
/// da noi può verificarla; quello originale resta come alias.
fn save_received_emoticon(
    store: &Path,
    cache_key: &images::CacheKey,
    origin: [u8; 32],
    metadata: &Emoticon,
    trigger: &str,
    triggers: &mut Vec<Trigger>,
) -> Result<EmoticonOffer, Box<dyn Error>> {
    let reencoded = images::load_received_emoticon(store, cache_key, &origin)
        .ok_or("emoticon ricevuta ancora in elaborazione")?;
    let offer = EmoticonOffer {
        metadata: Emoticon {
            asset_id: *blake3::hash(&reencoded.bytes).as_bytes(),
            mime: reencoded.mime,
            width: reencoded.width,
            height: reencoded.height,
            animated: reencoded.animated,
            suggested_triggers: vec![trigger.trim().to_owned()],
            name: metadata.name.clone(),
        },
        bytes: reencoded.bytes,
    };
    save_offer(store, &offer, triggers)?;
    fs::write(
        store.join(format!("{}.origin", hex_asset_id(&offer.metadata.asset_id))),
        hex_asset_id(&origin),
    )?;
    Ok(offer)
}

fn load_emoticon_offer(store: &Path, trigger: &Trigger) -> Result<EmoticonOffer, Box<dyn Error>> {
    let hash = hex_asset_id(&trigger.asset_id);
    let path = ["png", "jpg", "gif", "webp"]
        .into_iter()
        .map(|extension| store.join(format!("{hash}.{extension}")))
        .find(|path| path.is_file())
        .ok_or("asset emoticon non trovato")?;
    let bytes = fs::read(&path)?;
    let mime = detect_mime(&bytes).ok_or("formato emoticon non supportato")?;
    let size = imagesize::blob_size(&bytes)?;
    Ok(EmoticonOffer {
        metadata: Emoticon {
            asset_id: trigger.asset_id,
            mime,
            width: size.width as u16,
            height: size.height as u16,
            animated: mime == Mime::Gif
                || mime == Mime::Webp && bytes.windows(4).any(|part| part == b"ANIM"),
            suggested_triggers: vec![trigger.text.clone()],
            name: fs::read_to_string(store.join(format!("{hash}.name")))
                .unwrap_or_else(|_| "Emoticon".into()),
        },
        bytes,
    })
}

/// Segna che la raccolta è già stata ripassata da `reencode_saved_emoticons`.
const EMOTICONS_REENCODED_MARKER: &str = ".reencoded-v1";

/// Le emoticon salvate dalle versioni precedenti possono essere i byte
/// originali di chi le ha inviate (prima della 0.8.14) o di un file locale con
/// i suoi metadati (prima della 0.8.16). Una volta sola si ricodificano tutte:
/// cambia l'id (hash dei byte nuovi) e quello vecchio resta come alias.
fn reencode_saved_emoticons(store: &Path) {
    if !store.is_dir() || store.join(EMOTICONS_REENCODED_MARKER).exists() {
        return;
    }
    let files = fs::read_dir(store)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for path in files {
        let (Some(stem), Some(old_extension)) = (
            path.file_stem().and_then(|stem| stem.to_str()),
            path.extension().and_then(|ext| ext.to_str()),
        ) else {
            continue;
        };
        if !["png", "jpg", "gif", "webp"].contains(&old_extension) || parse_asset_id(stem).is_err()
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else { continue };
        let Some(mime) = detect_mime(&bytes) else {
            continue;
        };
        let animated =
            mime == Mime::Gif || mime == Mime::Webp && bytes.windows(4).any(|part| part == b"ANIM");
        let Ok(reencoded) =
            images::reencode_emoticon(&bytes, mime, animated, MAX_EMOTICON_SIDE as u32)
        else {
            log::warn!("emoticon salvata non ricodificabile: {stem}");
            continue;
        };
        if reencoded.bytes == bytes || reencoded.bytes.len() > MAX_EMOTICON_BYTES {
            continue;
        }
        let new = hex_asset_id(blake3::hash(&reencoded.bytes).as_bytes());
        let written = fs::write(
            store.join(format!("{new}.{}", extension(reencoded.mime))),
            &reencoded.bytes,
        );
        if written.is_err() {
            continue;
        }
        for sidecar in ["trigger", "name"] {
            let _ = fs::rename(
                store.join(format!("{stem}.{sidecar}")),
                store.join(format!("{new}.{sidecar}")),
            );
        }
        // L'alias resta l'id con cui l'emoticon è arrivata, se c'era;
        // altrimenti quello che aveva finora.
        let old_origin = store.join(format!("{stem}.origin"));
        if fs::rename(&old_origin, store.join(format!("{new}.origin"))).is_err() {
            let _ = fs::write(store.join(format!("{new}.origin")), stem);
        }
        let _ = fs::remove_file(&path);
    }
    let _ = fs::write(store.join(EMOTICONS_REENCODED_MARKER), b"");
}

fn load_triggers(store: &Path) -> Result<Vec<Trigger>, Box<dyn Error>> {
    let mut triggers = default_triggers();
    if !store.exists() {
        return Ok(triggers);
    }
    for entry in fs::read_dir(store)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("trigger") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let Ok(hash) = blake3::Hash::from_hex(stem) else {
            continue;
        };
        // Un file illeggibile o un trigger non valido (scritto a mano, o da
        // una versione con regole diverse) si salta: prima bastava uno solo
        // per impedire l'avvio del nodo.
        let Ok(text) = fs::read_to_string(&path) else {
            log::warn!("trigger illeggibile ignorato: {stem}");
            continue;
        };
        let trigger = Trigger {
            text: text.trim().to_owned(),
            asset_id: *hash.as_bytes(),
            case_sensitive: true,
        };
        let mut candidates = triggers.clone();
        candidates.push(trigger);
        if validate_triggers(&candidates).is_ok() {
            triggers = candidates;
        } else {
            log::warn!("trigger non valido ignorato: {stem}");
        }
    }
    Ok(triggers)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn load_or_create_identity(path: &Path) -> Result<Keypair, Box<dyn Error>> {
    if path.exists() {
        let bytes = fs::read(path)?;
        return Ok(Keypair::from_protobuf_encoding(&bytes)?);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let identity = Keypair::generate_ed25519();
    fs::write(path, identity.to_protobuf_encoding()?)?;
    Ok(identity)
}

fn load_or_create_secret(path: &Path) -> Result<[u8; 32], Box<dyn Error>> {
    if path.exists() {
        return Ok(fs::read(path)?
            .try_into()
            .map_err(|_| "chiave ML-DSA locale non valida")?);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let secret = generate_secret();
    fs::write(path, secret)?;
    Ok(secret)
}

pub struct ClientConfig {
    listen: Multiaddr,
    listen_tcp: Multiaddr,
    connect: Option<Multiaddr>,
    bootstrap: Vec<Multiaddr>,
    relays: Vec<Multiaddr>,
    relay_server: bool,
    /// Scoperta dei peer sulla LAN via mDNS. I test la spengono: sulla stessa
    /// macchina ogni nodo vedrebbe quelli degli altri test in parallelo e la
    /// DHT si riempirebbe di peer estranei (e poi spenti).
    lan_discovery: bool,
    /// "Nascondi il mio IP": con i contatti si parla solo attraverso il
    /// relay, mai con una connessione diretta.
    hide_ip: bool,
    /// Casella offline sul relay: i contatti possono lasciarvi messaggi
    /// cifrati quando non siamo raggiungibili, e noi a loro.
    mailbox: bool,
    identity: PathBuf,
    identity_bytes: Option<Vec<u8>>,
    ml_dsa_seed: Option<[u8; 32]>,
    account_key: Option<[u8; 32]>,
    account_key_store: Option<AccountKeyStore>,
    emotes: PathBuf,
    /// Cache degli avatar (ricodificati) dei contatti.
    avatars: PathBuf,
    /// Immagine del proprio profilo, se esiste: viene ricompressa e offerta
    /// ai contatti che la chiedono.
    avatar: Option<PathBuf>,
    downloads: PathBuf,
    history: PathBuf,
    notifications: bool,
    /// Legge comandi da stdin (solo CLI). L'app desktop e i test non lo usano:
    /// una lettura bloccata su stdin impedisce lo spegnimento del runtime.
    read_stdin: bool,
    /// Ogni quanto si rinnovano le sessioni cifrate (configurabile nei test).
    session_rekey_interval: Duration,
    name: String,
    /// Annuncia ai contatti che il nodo è un bot (`msnnext bot`).
    bot: bool,
}

impl ClientConfig {
    /// Attiva "nascondi il mio IP": niente connessioni dirette con i
    /// contatti, tutto passa dal relay (più lento, soprattutto per i file).
    pub fn with_hide_ip(mut self, hide_ip: bool) -> Self {
        self.hide_ip = hide_ip;
        self
    }

    /// Spegne o accende la casella offline (accesa se non si dice altro).
    pub fn with_mailbox(mut self, mailbox: bool) -> Self {
        self.mailbox = mailbox;
        self
    }

    /// La modalità vale solo per un client con almeno un relay: senza, non
    /// potrebbe parlare con nessuno.
    fn hides_ip(&self) -> bool {
        self.hide_ip && !self.relay_server && !self.relays.is_empty()
    }

    pub fn with_identity_bytes(
        mut self,
        bytes: Vec<u8>,
        ml_dsa_seed: [u8; 32],
    ) -> Result<Self, Box<dyn Error>> {
        Keypair::from_protobuf_encoding(&bytes)?;
        self.identity_bytes = Some(bytes);
        self.ml_dsa_seed = Some(ml_dsa_seed);
        Ok(self)
    }

    #[cfg(test)]
    fn with_session_rekey_interval(mut self, interval: Duration) -> Self {
        self.session_rekey_interval = interval;
        self
    }

    pub fn with_account_key<F>(mut self, account_key: [u8; 32], store: F) -> Self
    where
        F: Fn([u8; 32]) -> Result<(), String> + Send + Sync + 'static,
    {
        self.account_key = Some(account_key);
        self.account_key_store = Some(Arc::new(store));
        self
    }

    pub fn desktop(
        name: String,
        data_dir: PathBuf,
        connect: Option<String>,
        relay: Option<String>,
    ) -> Result<Self, Box<dyn Error>> {
        if name.trim().is_empty() || name.len() > 64 {
            return Err("nome non valido".into());
        }
        // Più relay separati da virgola o spazi: se uno cade restano gli altri.
        let relay = relay
            .filter(|address| !address.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RELAY_ADDRESS.to_owned());
        let mut relays = Vec::<Multiaddr>::new();
        for address in relay.split(|c: char| c == ',' || c.is_whitespace()) {
            if address.is_empty() {
                continue;
            }
            let address = address.parse::<Multiaddr>()?;
            split_peer_address(&address)?;
            if !relays.contains(&address) {
                relays.push(address);
            }
        }
        Ok(Self {
            listen: "/ip4/0.0.0.0/udp/0/quic-v1".parse()?,
            listen_tcp: "/ip4/0.0.0.0/tcp/0".parse()?,
            connect: connect
                .filter(|address| !address.trim().is_empty())
                .map(|address| address.parse())
                .transpose()?,
            bootstrap: relays.clone(),
            relays,
            relay_server: false,
            lan_discovery: true,
            hide_ip: false,
            mailbox: true,
            identity: data_dir.join("identity.key"),
            identity_bytes: None,
            ml_dsa_seed: None,
            account_key: None,
            account_key_store: None,
            emotes: data_dir.join("emoticons"),
            avatars: data_dir.join("avatars"),
            // Scritta dall'app desktop quando si sceglie l'immagine del profilo.
            avatar: Some(data_dir.join("profile-avatar.png")),
            downloads: data_dir.join("downloads"),
            history: data_dir.join("history.db"),
            // Le notifiche le mostra la UI, che rispetta le preferenze di
            // privacy (niente mittente né testo di default).
            notifications: false,
            read_stdin: false,
            session_rekey_interval: SESSION_REKEY_INTERVAL,
            name,
            bot: false,
        })
    }

    fn parse() -> Result<Self, Box<dyn Error>> {
        Self::parse_from(std::env::args().skip(1))
    }

    fn parse_from<I, S>(args: I) -> Result<Self, Box<dyn Error>>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut listen = "/ip4/0.0.0.0/udp/4040/quic-v1".parse()?;
        let mut listen_tcp = "/ip4/0.0.0.0/tcp/0".parse()?;
        let mut connect = None;
        let mut bootstrap = Vec::new();
        let mut relays = Vec::new();
        let mut relay_server = false;
        let mut identity = PathBuf::from(".msnnext/identity.key");
        let mut emotes = PathBuf::from(".msnnext/emoticons");
        let mut avatars = None;
        let mut avatar = None;
        let mut downloads = PathBuf::from(".msnnext/downloads");
        let mut history = PathBuf::from(".msnnext/history.db");
        let mut notifications = false;
        let mut mailbox = true;
        let mut name = std::env::var("USERNAME").unwrap_or_else(|_| "Amico".into());
        let mut args = args.into_iter().map(Into::into);
        while let Some(flag) = args.next() {
            if flag == "--relay-server" {
                relay_server = true;
                continue;
            }
            let value = args
                .next()
                .ok_or_else(|| format!("manca il valore per {flag}"))?;
            match flag.as_str() {
                "--listen" => listen = value.parse()?,
                "--listen-tcp" => listen_tcp = value.parse()?,
                "--connect" => connect = Some(value.parse()?),
                "--bootstrap" => bootstrap.push(value.parse()?),
                "--relay" => relays.push(value.parse()?),
                "--identity" => identity = value.into(),
                "--emotes" => emotes = value.into(),
                "--avatars" => avatars = Some(value.into()),
                "--avatar" => avatar = Some(value.into()),
                "--downloads" => downloads = value.into(),
                "--history" => history = value.into(),
                "--notify" => notifications = value.parse()?,
                "--mailbox" => mailbox = value.parse()?,
                "--name" => name = value,
                _ => return Err(format!("opzione sconosciuta: {flag}").into()),
            }
        }
        if name.trim().is_empty() || name.len() > 64 {
            return Err("nome non valido".into());
        }
        Ok(Self {
            listen,
            listen_tcp,
            connect,
            bootstrap,
            relays,
            relay_server,
            lan_discovery: true,
            hide_ip: false,
            mailbox,
            identity,
            identity_bytes: None,
            ml_dsa_seed: None,
            account_key: None,
            account_key_store: None,
            avatars: avatars.unwrap_or_else(|| emotes.with_file_name("avatars")),
            emotes,
            avatar,
            downloads,
            history,
            notifications,
            read_stdin: true,
            session_rekey_interval: SESSION_REKEY_INTERVAL,
            name,
            bot: false,
        })
    }
}

#[cfg(test)]
mod tests;
