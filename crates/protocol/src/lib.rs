//! Wire-level domain model. Serialization and cryptography deliberately live outside this crate.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_TEXT_BYTES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub protocol_version: u16,
    pub conversation_id: [u8; 32],
    pub sender_device_id: [u8; 16],
    pub message_number: u64,
    pub previous_message_number: u64,
    pub event: ChatEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatEvent {
    Text(TextMessage),
    GroupDefinition(GroupDefinition),
    GroupText(GroupTextMessage),
    Nudge(Nudge),
    EmoticonOffer(EmoticonOffer),
    AttachmentOffer(AttachmentManifest),
    GroupAttachmentOffer(GroupAttachmentOffer),
    AttachmentChunk(AttachmentChunk),
    Presence(PresenceUpdate),
    /// Cancellazione "per tutti": elimina il messaggio con questo id anche dal
    /// destinatario. Solo il mittente originale può inviarla (verificato dal
    /// destinatario) ed entro una finestra temporale.
    DeleteMessage(DeleteRequest),
    /// Il mittente ha annullato l'invio di un file: il destinatario chiude
    /// l'offerta o libera le parti già ricevute. Un client precedente non la
    /// riconosce e la rifiuta, senza altri effetti.
    AttachmentCancelled(AttachmentCancel),
    /// Chiede l'immagine del profilo annunciata nella presence. Parte solo
    /// verso chi ha annunciato un avatar, quindi mai verso client vecchi.
    AvatarRequest(AvatarRequest),
    /// Immagine del profilo, inviata solo a chi l'ha chiesta. Chi la riceve
    /// non usa mai questi byte così come sono: li decodifica e li ricodifica.
    Avatar(AvatarUpdate),
    /// Messaggio di gruppo inoltrato dal proprietario a chi non è contatto
    /// diretto del mittente. Accettato solo se arriva dal proprietario.
    GroupRelay(GroupRelayMessage),
    /// Un partecipante lascia il gruppo: va al proprietario, che pubblica la
    /// nuova definizione.
    GroupLeave(GroupLeave),
    EditMessage(EditRequest),
    Reaction(Reaction),
    Typing(Typing),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRelayMessage {
    /// Peer id del partecipante che ha scritto il messaggio.
    pub origin: String,
    pub message: GroupTextMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLeave {
    pub group_id: [u8; 16],
    /// Id casuale: rende l'evento persistente nella coda di uscita.
    pub id: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarRequest {
    pub avatar_id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarUpdate {
    /// BLAKE3 dei byte inviati: lo stesso valore annunciato nella presence.
    pub avatar_id: [u8; 32],
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentCancel {
    pub attachment_id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRequest {
    pub id: [u8; 16],
    /// `Some` se il messaggio appartiene a una chat di gruppo.
    #[serde(default)]
    pub group_id: Option<[u8; 16]>,
    /// Solo nei gruppi, quando è il proprietario a inoltrare la richiesta a
    /// chi non è contatto dell'autore: il peer id di chi ha scritto (e
    /// cancellato) il messaggio. Accettato solo dal proprietario.
    #[serde(default)]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDefinition {
    pub group_id: [u8; 16],
    pub name: String,
    pub owner_peer: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub admins: Vec<String>,
    #[serde(default)]
    pub silenced: Vec<String>,
    #[serde(default)]
    pub bans: Vec<GroupBan>,
    pub revision: u64,
    /// Nomi visualizzati dei partecipanti (peer id, nome) scelti dal
    /// proprietario: servono per chi non ha quei partecipanti in rubrica.
    #[serde(default)]
    pub member_names: Vec<(String, String)>,
    /// Partecipanti usciti di loro volontà con questa revisione (gli altri
    /// tolti dalla lista sono stati rimossi dal proprietario).
    #[serde(default)]
    pub departed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupBan {
    pub peer_id: String,
    /// `None` indica un ban permanente.
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTextMessage {
    pub group_id: [u8; 16],
    pub message: TextMessage,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAttachmentOffer {
    pub group_id: [u8; 16],
    pub manifest: AttachmentManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceUpdate {
    pub display_name: String,
    pub online: bool,
    /// Stato mostrato ai contatti: "online" | "busy" | "away". `default` per
    /// compatibilità con i client più vecchi (che non lo inviano).
    #[serde(default)]
    pub status: String,
    /// Prova che questo dispositivo appartiene a un account: permette al
    /// destinatario di riconoscere i dispositivi collegati di un contatto già
    /// noto senza chiedere una nuova approvazione. `default` per i client
    /// più vecchi.
    #[serde(default)]
    pub account: Option<AccountProof>,
    /// BLAKE3 dell'avatar corrente (`None` = nessun avatar). Chi ha già in
    /// cache quella versione non la richiede. `default` per i client vecchi.
    #[serde(default)]
    pub avatar: Option<[u8; 32]>,
    /// Il dispositivo è guidato da un programma (`msnnext bot`), non da una
    /// persona. Dichiarato dal mittente: serve solo a mostrare il badge.
    #[serde(default)]
    pub bot: bool,
    /// Chiave pubblica della casella offline di questo dispositivo: chi la
    /// conosce può lasciargli un messaggio cifrato sul relay quando non è
    /// raggiungibile. `None` se il dispositivo non usa la casella.
    #[serde(default)]
    pub mailbox: Option<MailboxKey>,
}

/// Chiave pubblica ibrida (X25519 + ML-KEM-768) a cui cifrare i messaggi
/// lasciati nella casella offline. Arriva dentro il canale cifrato, quindi è
/// autenticata dal dispositivo che la annuncia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxKey {
    pub x25519: [u8; 32],
    pub ml_kem: Vec<u8>,
}

/// Prova di appartenenza a un account, presentata ai contatti: la chiave
/// principale dell'account (nata dal codice di recupero dell'utente, non sta
/// su nessun dispositivo), la catena di certificati fino al dispositivo che
/// si presenta e le revoche firmate dalla chiave principale. L'id
/// dell'account è l'hash delle due chiavi pubbliche principali.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProof {
    pub classic_public_key: Vec<u8>,
    pub ml_dsa_public_key: Vec<u8>,
    pub chain: Vec<DeviceCert>,
    pub revocations: RevocationList,
}

/// Certificato di un dispositivo. Il primo di una catena è firmato dalla
/// chiave principale dell'account, i successivi dal dispositivo che precede
/// (quello che ha collegato il nuovo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    pub device: String,
    pub ml_dsa_public_key: Vec<u8>,
    pub issued_at_ms: u64,
    pub classic_signature: Vec<u8>,
    pub ml_dsa_signature: Vec<u8>,
}

/// Revoche firmate dalla chiave principale. Vale la lista con `version` più
/// alta. Un certificato emesso prima di `not_before_ms` non vale più: serve a
/// escludere in blocco i dispositivi precedenti quando si recupera l'account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    pub version: u64,
    pub revoked: Vec<String>,
    pub not_before_ms: u64,
    pub classic_signature: Vec<u8>,
    pub ml_dsa_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentManifest {
    pub attachment_id: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub size: u64,
    pub chunk_size: u32,
    pub chunks: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentChunk {
    pub attachment_id: [u8; 32],
    pub index: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolResponse {
    Ack,
    MissingChunks(Vec<u32>),
    Rejected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmoticonOffer {
    pub metadata: Emoticon,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextMessage {
    pub text: String,
    pub emoticons: Vec<EmoticonSpan>,
    /// Identificatore condiviso del messaggio (uguale su mittente e destinatario),
    /// usato per la cancellazione. `default` per compatibilità con i vecchi client.
    #[serde(default)]
    pub id: [u8; 16],
    /// Istante di invio secondo il mittente (0 = non dichiarato). Chi riceve
    /// lo riconduce a una finestra plausibile: un messaggio rimasto in coda
    /// mostra l'ora in cui è stato scritto, non quella di consegna.
    #[serde(default)]
    pub timestamp_ms: u64,
    /// Il messaggio a cui questo risponde, con un estratto per chi non lo
    /// ha più in cronologia.
    #[serde(default)]
    pub reply_to: Option<ReplyRef>,
    /// Istante dell'ultima modifica (0 = mai modificato).
    #[serde(default)]
    pub edited_at_ms: u64,
}

/// Massimo di un estratto citato, in byte.
pub const MAX_REPLY_EXCERPT_BYTES: usize = 320;
/// Massimo di una reazione, in byte (un'emoji, anche composta).
pub const MAX_REACTION_BYTES: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyRef {
    pub id: [u8; 16],
    pub excerpt: String,
}

/// Modifica di un messaggio già inviato: solo l'autore, entro una finestra
/// di tempo, come per la cancellazione "per tutti".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRequest {
    /// Id di questa modifica (un messaggio può essere modificato più volte).
    pub op: [u8; 16],
    /// Id del messaggio modificato.
    pub id: [u8; 16],
    pub text: String,
    pub emoticons: Vec<EmoticonSpan>,
    #[serde(default)]
    pub group_id: Option<[u8; 16]>,
    /// Nei gruppi, quando è il proprietario a inoltrare: l'autore.
    #[serde(default)]
    pub origin: Option<String>,
    pub edited_at_ms: u64,
}

/// Reazione a un messaggio. `emoji` vuota la toglie. Ognuno ne ha una sola
/// per messaggio: la nuova sostituisce la precedente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    pub op: [u8; 16],
    pub message_id: [u8; 16],
    pub emoji: String,
    #[serde(default)]
    pub group_id: Option<[u8; 16]>,
    /// Nei gruppi, quando è il proprietario a inoltrare: chi ha reagito.
    #[serde(default)]
    pub origin: Option<String>,
    pub timestamp_ms: u64,
}

/// "Sta scrivendo": effimero, mai in coda né in cronologia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Typing {
    pub active: bool,
}

/// Una reazione (anche vuota, per toglierla) è breve e senza caratteri di
/// controllo o spazi.
pub fn validate_reaction(emoji: &str) -> bool {
    emoji.len() <= MAX_REACTION_BYTES && !emoji.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmoticonSpan {
    /// UTF-8 byte offsets into `TextMessage::text`.
    pub start: u32,
    pub end: u32,
    pub asset_id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Emoticon {
    /// BLAKE3 digest of the original asset bytes, calculated by the attachments crate.
    pub asset_id: [u8; 32],
    pub mime: Mime,
    pub width: u16,
    pub height: u16,
    pub animated: bool,
    pub suggested_triggers: Vec<String>,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mime {
    Png,
    Jpeg,
    Gif,
    Webp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nudge {
    pub id: [u8; 16],
    pub intensity: u8,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    pub text: String,
    pub asset_id: [u8; 32],
    pub case_sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerError {
    TextTooLong,
    Empty,
    TooLong,
    NonAscii,
    ContainsWhitespace,
    Duplicate(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextError {
    TooLong,
    InvalidSpan,
    InvalidReply,
}

pub fn validate_text_message(message: &TextMessage) -> Result<(), TextError> {
    if message.text.len() > MAX_TEXT_BYTES {
        return Err(TextError::TooLong);
    }
    let mut previous_end = 0;
    for span in &message.emoticons {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < previous_end
            || start >= end
            || end > message.text.len()
            || !message.text.is_char_boundary(start)
            || !message.text.is_char_boundary(end)
        {
            return Err(TextError::InvalidSpan);
        }
        previous_end = end;
    }
    if message
        .reply_to
        .as_ref()
        .is_some_and(|reply| reply.excerpt.len() > MAX_REPLY_EXCERPT_BYTES)
    {
        return Err(TextError::InvalidReply);
    }
    Ok(())
}

/// Resolves local shortcuts into stable asset references before a message is encrypted.
pub fn resolve_emoticons(
    text: &str,
    triggers: &[Trigger],
) -> Result<Vec<EmoticonSpan>, TriggerError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(TriggerError::TextTooLong);
    }
    validate_triggers(triggers)?;
    let mut ordered: Vec<&Trigger> = triggers.iter().collect();
    ordered.sort_by_key(|trigger| std::cmp::Reverse(trigger.text.len()));

    let mut spans = Vec::new();
    let mut cursor = 0;
    let mut in_code = false;
    while cursor < text.len() {
        let rest = &text[cursor..];
        let current = rest.chars().next().expect("cursor is inside text");
        if current == '`' {
            in_code = !in_code;
            cursor += current.len_utf8();
            continue;
        }
        if current == '\\' {
            cursor += current.len_utf8();
            if cursor < text.len() {
                cursor += text[cursor..]
                    .chars()
                    .next()
                    .expect("character after escape")
                    .len_utf8();
            }
            continue;
        }
        if !in_code && !inside_url(text, cursor) {
            if let Some(trigger) = ordered
                .iter()
                .find(|trigger| matches_trigger(rest, trigger))
            {
                let end = cursor + trigger.text.len();
                spans.push(EmoticonSpan {
                    start: cursor as u32,
                    end: end as u32,
                    asset_id: trigger.asset_id,
                });
                cursor = end;
                continue;
            }
        }
        cursor += current.len_utf8();
    }
    Ok(spans)
}

pub fn validate_triggers(triggers: &[Trigger]) -> Result<(), TriggerError> {
    for (index, trigger) in triggers.iter().enumerate() {
        if trigger.text.is_empty() {
            return Err(TriggerError::Empty);
        }
        if trigger.text.len() > 32 {
            return Err(TriggerError::TooLong);
        }
        if !trigger.text.is_ascii() {
            return Err(TriggerError::NonAscii);
        }
        if trigger.text.chars().any(char::is_whitespace) {
            return Err(TriggerError::ContainsWhitespace);
        }
        if triggers[..index].iter().any(|other| {
            if trigger.case_sensitive || other.case_sensitive {
                other.text == trigger.text
            } else {
                other.text.eq_ignore_ascii_case(&trigger.text)
            }
        }) {
            return Err(TriggerError::Duplicate(trigger.text.clone()));
        }
    }
    Ok(())
}

fn matches_trigger(input: &str, trigger: &Trigger) -> bool {
    input.get(..trigger.text.len()).is_some_and(|candidate| {
        if trigger.case_sensitive {
            candidate == trigger.text
        } else {
            candidate.eq_ignore_ascii_case(&trigger.text)
        }
    })
}

fn inside_url(text: &str, cursor: usize) -> bool {
    let token_start = text[..cursor]
        .rfind(char::is_whitespace)
        .map_or(0, |index| index + 1);
    let token = &text[token_start..cursor];
    token.starts_with("http://") || token.starts_with("https://")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NudgeRateLimit {
    accepted_ms: VecDeque<u64>,
}

impl Default for NudgeRateLimit {
    fn default() -> Self {
        Self {
            accepted_ms: VecDeque::with_capacity(5),
        }
    }
}

impl NudgeRateLimit {
    /// At most one nudge every 5 seconds and five per rolling minute, per contact.
    pub fn try_acquire(&mut self, now_ms: u64) -> Result<(), u64> {
        while self
            .accepted_ms
            .front()
            .is_some_and(|time| now_ms.saturating_sub(*time) >= 60_000)
        {
            self.accepted_ms.pop_front();
        }
        if let Some(last) = self.accepted_ms.back() {
            let elapsed = now_ms.saturating_sub(*last);
            if elapsed < 5_000 {
                return Err(5_000 - elapsed);
            }
        }
        if self.accepted_ms.len() == 5 {
            return Err(
                60_000 - now_ms.saturating_sub(*self.accepted_ms.front().expect("five entries"))
            );
        }
        self.accepted_ms.push_back(now_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trigger(text: &str, id: u8) -> Trigger {
        Trigger {
            text: text.into(),
            asset_id: [id; 32],
            case_sensitive: true,
        }
    }

    #[test]
    fn emoticons_resolve_expected_spans() {
        let text = "ciao :-) :) \\:) `:)` https://x.test/:)";
        let spans = resolve_emoticons(
            text,
            &[trigger(":)", 1), trigger(":-)", 2), trigger(":-)", 2)],
        );
        assert!(
            spans.is_err(),
            "duplicate triggers must be rejected explicitly"
        );

        let spans = resolve_emoticons(text, &[trigger(":)", 1), trigger(":-)", 2)]).unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(&text[spans[0].start as usize..spans[0].end as usize], ":-)");
        assert_eq!(&text[spans[1].start as usize..spans[1].end as usize], ":)");
        assert_eq!(spans[0].asset_id, [2; 32]);
        assert_eq!(
            validate_text_message(&TextMessage {
                text: text.into(),
                emoticons: spans,
                id: [0; 16],
                timestamp_ms: 0,
                reply_to: None,
                edited_at_ms: 0,
            }),
            Ok(())
        );
    }

    #[test]
    fn rejects_invalid_emoticon_spans() {
        let message = TextMessage {
            text: "è".into(),
            emoticons: vec![EmoticonSpan {
                start: 1,
                end: 2,
                asset_id: [1; 32],
            }],
            id: [0; 16],
            timestamp_ms: 0,
            reply_to: None,
            edited_at_ms: 0,
        };
        assert_eq!(validate_text_message(&message), Err(TextError::InvalidSpan));
    }

    #[test]
    fn nudges_are_rate_limited() {
        let mut limit = NudgeRateLimit::default();
        for second in [0, 5, 10, 15, 20] {
            assert_eq!(limit.try_acquire(second * 1_000), Ok(()));
        }
        assert_eq!(limit.try_acquire(25_000), Err(35_000));
        assert_eq!(limit.try_acquire(60_000), Ok(()));
        assert_eq!(limit.try_acquire(61_000), Err(4_000));
    }
}
