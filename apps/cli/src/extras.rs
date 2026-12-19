//! Ciò che sta attorno a un messaggio di testo: la risposta a un altro
//! messaggio, le reazioni, la modifica da parte dell'autore e l'avviso "sta
//! scrivendo". Vale per le chat a due e, tranne l'avviso, per i gruppi.

use super::*;
use msnnext_protocol::{
    validate_reaction, EditRequest, Reaction, ReplyRef, Typing, MAX_REPLY_EXCERPT_BYTES,
};

/// Chi reagisce da questo account, su qualunque suo dispositivo.
pub(crate) const SELF: &str = "self";
/// Caratteri di un messaggio citato che viaggiano con la risposta.
const EXCERPT_CHARS: usize = 140;

/// Parti di un messaggio che la UI riceve accanto al testo.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientExtras {
    /// Il messaggio a cui questo risponde.
    pub reply: Option<ClientReply>,
    pub reactions: Vec<ClientReaction>,
    /// L'autore ha modificato il testo dopo l'invio.
    pub edited: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientReply {
    pub event_id: String,
    /// Estratto scelto da chi ha risposto: la UI preferisce il messaggio
    /// vero, se lo ha ancora.
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientReaction {
    /// `self` oppure il peer id di chi ha reagito.
    pub sender: String,
    pub emoji: String,
}

/// Una chat a due o un gruppo, per i comandi che valgono in entrambe.
#[derive(Debug, Clone)]
pub enum Conversation {
    Peer(PeerId),
    Group(String),
}

pub(crate) fn text_extras(message: &TextMessage) -> ClientExtras {
    ClientExtras {
        reply: message.reply_to.as_ref().map(|reply| ClientReply {
            event_id: hex_group_id(&reply.id),
            excerpt: reply.excerpt.clone(),
        }),
        reactions: Vec::new(),
        edited: message.edited_at_ms != 0,
    }
}

pub(crate) fn client_reactions(reactions: &[(String, String)]) -> Vec<ClientReaction> {
    reactions
        .iter()
        .map(|(sender, emoji)| ClientReaction {
            sender: sender.clone(),
            emoji: emoji.clone(),
        })
        .collect()
}

/// Le parti in più di un messaggio letto dalla cronologia.
pub(crate) fn loaded_extras(
    text: Option<&TextMessage>,
    reactions: Option<&Vec<(String, String)>>,
) -> ClientExtras {
    ClientExtras {
        reactions: reactions
            .map(|list| client_reactions(list))
            .unwrap_or_default(),
        ..text.map(text_extras).unwrap_or_default()
    }
}

fn truncated(text: &str) -> String {
    let mut excerpt = text.chars().take(EXCERPT_CHARS).collect::<String>();
    while excerpt.len() > MAX_REPLY_EXCERPT_BYTES {
        excerpt.pop();
    }
    excerpt
}

/// Il riferimento da mettere in una risposta al messaggio `event_id` della
/// conversazione `conversation`. `None` se quel messaggio non c'è (più).
pub(crate) fn reply_ref(
    history: &History,
    conversation: &str,
    event_id: Option<&str>,
) -> Option<ReplyRef> {
    let event_id = event_id?;
    let id = parse_message_id(event_id)?;
    let entry = history.event(event_id).ok()??;
    if entry.peer != conversation {
        return None;
    }
    let excerpt = if entry.kind == "text" || entry.kind.starts_with("group-text:") {
        truncated(&decode_text_history(&entry.body).text)
    } else if entry.kind == "file" || entry.kind.starts_with("group-file:") {
        decode_attachment(&entry.body)
            .map(|(_, _, name)| truncated(&name))
            .unwrap_or_default()
    } else {
        return None;
    };
    Some(ReplyRef { id, excerpt })
}

/// L'autore per cui vale una richiesta arrivata da `peer` in un gruppo: lui
/// stesso, o chi il proprietario dice di inoltrare.
fn group_author(
    group: &GroupChatEntry,
    peer: PeerId,
    origin: Option<&str>,
    context: &Incoming<'_>,
) -> Result<String, ProtocolResponse> {
    let sender = peer.to_string();
    match origin {
        Some(origin) if group.owner_peer == sender => {
            Ok(canonical_member(origin, context.contact_aliases))
        }
        Some(_) => Err(ProtocolResponse::Rejected("inoltro non autorizzato".into())),
        None => Ok(sender),
    }
}

/// Modifica in arrivo: solo l'autore, solo un suo testo, entro la finestra.
pub(crate) fn receive_edit(
    peer: PeerId,
    request: &EditRequest,
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let rejected = |reason: &str| ProtocolResponse::Rejected(reason.into());
    let event_id = hex_group_id(&request.id);
    let entry = match context.history.event(&event_id) {
        Ok(Some(entry)) => entry,
        Ok(None) => return ProtocolResponse::Ack,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let (conversation, kind) = match request.group_id {
        Some(group_id) => {
            let id = hex_group_id(&group_id);
            let group = match context.history.group_chat(&id) {
                Ok(Some(group)) => group,
                Ok(None) => return ProtocolResponse::Ack,
                Err(error) => return ProtocolResponse::Rejected(error.to_string()),
            };
            match group_author(&group, peer, request.origin.as_deref(), context) {
                Ok(author) => (group_history_key(&id), format!("group-text:{author}")),
                Err(response) => return response,
            }
        }
        None => (peer.to_string(), "text".to_owned()),
    };
    if entry.kind == "deleted" {
        return ProtocolResponse::Ack;
    }
    if entry.peer != conversation || entry.direction != "in" || entry.kind != kind {
        return rejected("modifica non autorizzata");
    }
    let now = now_ms();
    if now.saturating_sub(entry.timestamp_ms) > DELETE_WINDOW_MS + DELETE_GRACE_MS {
        return rejected("tempo scaduto per la modifica");
    }
    let mut message = decode_text_history(&entry.body);
    if request.edited_at_ms <= message.edited_at_ms {
        // Una modifica più vecchia di quella già applicata.
        return ProtocolResponse::Ack;
    }
    message.text = request.text.clone();
    message.emoticons = request.emoticons.clone();
    message.edited_at_ms = request.edited_at_ms.clamp(1, now + DELETE_GRACE_MS);
    if message.text.trim().is_empty() || validate_text_message(&message).is_err() {
        return rejected("messaggio modificato non valido");
    }
    let body = match encode_text_history(&message) {
        Ok(body) => body,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    if let Err(error) = context.history.edit_event(&event_id, &body, now) {
        return ProtocolResponse::Rejected(error.to_string());
    }
    let _ = context.events.send(ClientEvent::MessageEdited {
        peer_id: conversation,
        event_id,
        body: message.text.clone(),
        emoticons: client_emoticon_spans(&message),
    });
    ProtocolResponse::Ack
}

/// Reazione in arrivo: chiunque faccia parte della conversazione, su un
/// messaggio che esiste ancora.
pub(crate) fn receive_reaction(
    peer: PeerId,
    reaction: &Reaction,
    context: &mut Incoming<'_>,
) -> ProtocolResponse {
    let rejected = |reason: &str| ProtocolResponse::Rejected(reason.into());
    if !validate_reaction(&reaction.emoji) {
        return rejected("reazione non valida");
    }
    let event_id = hex_group_id(&reaction.message_id);
    let entry = match context.history.event(&event_id) {
        Ok(Some(entry)) => entry,
        Ok(None) => return ProtocolResponse::Ack,
        Err(error) => return ProtocolResponse::Rejected(error.to_string()),
    };
    let (conversation, sender) = match reaction.group_id {
        Some(group_id) => {
            let id = hex_group_id(&group_id);
            let group = match context.history.group_chat(&id) {
                Ok(Some(group)) => group,
                Ok(None) => return ProtocolResponse::Ack,
                Err(error) => return ProtocolResponse::Rejected(error.to_string()),
            };
            let author = match group_author(&group, peer, reaction.origin.as_deref(), context) {
                Ok(author) => author,
                Err(response) => return response,
            };
            let members = canonical_members(&group.members, context.contact_aliases);
            if !members.contains(&author) {
                return rejected("reazione non autorizzata");
            }
            (group_history_key(&id), author)
        }
        None => (peer.to_string(), peer.to_string()),
    };
    if entry.kind == "deleted" {
        return ProtocolResponse::Ack;
    }
    if entry.peer != conversation {
        return rejected("reazione non autorizzata");
    }
    if let Err(error) =
        context
            .history
            .set_reaction(&event_id, &conversation, &sender, &reaction.emoji, now_ms())
    {
        return ProtocolResponse::Rejected(error.to_string());
    }
    send_reactions(context.history, context.events, conversation, event_id);
    ProtocolResponse::Ack
}

pub(crate) fn receive_typing(peer: PeerId, typing: &Typing, context: &mut Incoming<'_>) {
    let _ = context.events.send(ClientEvent::ContactTyping {
        peer_id: peer.to_string(),
        active: typing.active,
    });
}

fn send_reactions(
    history: &History,
    events: &mpsc::UnboundedSender<ClientEvent>,
    conversation: String,
    event_id: String,
) {
    let reactions = history.event_reactions(&event_id).unwrap_or_default();
    let _ = events.send(ClientEvent::MessageReactions {
        peer_id: conversation,
        event_id,
        reactions: client_reactions(&reactions),
    });
}

/// Il proprietario inoltra modifiche e reazioni agli altri partecipanti,
/// come fa con i messaggi: non tutti sono contatti di chi le ha fatte.
pub(crate) fn relay_group_extra(
    courier: &mut Courier<'_>,
    history: &History,
    known_contacts: &HashSet<PeerId>,
    own_devices: &HashMap<PeerId, DeviceEntry>,
    origin: PeerId,
    event: &ChatEvent,
) {
    let forwarded_by = Some(origin.to_string());
    let (group_id, forwarded) = match event {
        ChatEvent::EditMessage(request) if request.origin.is_none() => (
            request.group_id,
            ChatEvent::EditMessage(EditRequest {
                origin: forwarded_by,
                ..request.clone()
            }),
        ),
        ChatEvent::Reaction(reaction) if reaction.origin.is_none() => (
            reaction.group_id,
            ChatEvent::Reaction(Reaction {
                origin: forwarded_by,
                ..reaction.clone()
            }),
        ),
        _ => return,
    };
    let Some(group_id) = group_id else {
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
    for peer in group_recipients(&group, local_peer_id, own_devices, known_contacts)
        .into_iter()
        .filter(|peer| *peer != origin)
    {
        courier.deliver(peer, forwarded.clone());
    }
}

fn random_op() -> [u8; 16] {
    let mut op = [0u8; 16];
    OsRng.fill_bytes(&mut op);
    op
}

impl Node {
    pub(crate) fn on_extras_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            local_peer_id,
            swarm,
            known_contacts,
            contact_devices,
            triggers,
            sent_numbers,
            pending_handshakes,
            outbox,
            pending_messages,
            sessions,
            shared_emoticons,
            args,
            events,
            known_devices,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
        let fail = |message: &str| {
            let _ = events.send(ClientEvent::Error {
                message: message.into(),
            });
            Ok(LoopFlow::Continue)
        };
        if let ClientCommand::SetTyping { peer, active } = command {
            // Solo a chi è collegato adesso: un avviso in coda non serve.
            if contact_devices.secure(peer, sessions) {
                send_event(
                    swarm,
                    sessions,
                    contact_devices,
                    peer,
                    local_peer_id,
                    sent_numbers,
                    ChatEvent::Typing(Typing { active }),
                );
            }
            return Ok(LoopFlow::Continue);
        }
        let (target, event_id) = match &command {
            ClientCommand::EditMessage {
                target, event_id, ..
            }
            | ClientCommand::React {
                target, event_id, ..
            } => (target.clone(), event_id.clone()),
            _ => return Ok(LoopFlow::Continue),
        };
        let Some(id) = parse_message_id(&event_id) else {
            return fail("id messaggio non valido");
        };
        let Some(entry) = history.event(&event_id)? else {
            return fail("messaggio non trovato");
        };
        // Conversazione, destinatari e id del gruppo (se è un gruppo).
        let (conversation, recipients, group_id) = match &target {
            Conversation::Peer(peer) => (peer.to_string(), vec![*peer], None),
            Conversation::Group(group_id) => {
                let parsed = match parse_group_id(group_id) {
                    Ok(parsed) => parsed,
                    Err(message) => return fail(&message),
                };
                let Some(group) = history.group_chat(group_id)? else {
                    return fail("chat di gruppo non trovata");
                };
                if group_self(&group, local_peer_id, known_devices).is_none() {
                    return fail(NOT_IN_GROUP);
                }
                (
                    group_history_key(group_id),
                    group_recipients(&group, local_peer_id, known_devices, known_contacts),
                    Some(parsed),
                )
            }
        };
        if entry.peer != conversation || entry.kind == "deleted" {
            return fail("messaggio non trovato");
        }
        let now = now_ms();
        let mut courier = Courier {
            swarm,
            sessions,
            devices: contact_devices,
            sent_numbers,
            pending_messages,
            outbox,
            pending_handshakes,
            local_peer_id,
        };
        match command {
            ClientCommand::EditMessage { text, .. } => {
                if let Err(message) = check_outgoing_text(&text) {
                    return fail(&message);
                }
                let own_text = entry.direction == "out"
                    && (entry.kind == "text" || entry.kind.starts_with("group-text:"));
                if !own_text {
                    return fail("puoi modificare solo i tuoi messaggi di testo");
                }
                if now.saturating_sub(entry.timestamp_ms) > DELETE_WINDOW_MS {
                    return fail("tempo scaduto per la modifica");
                }
                let emoticons = match resolve_emoticons(&text, triggers) {
                    Ok(emoticons) => emoticons,
                    Err(error) => return fail(&format!("trigger emoticon non valido: {error:?}")),
                };
                let mut message = decode_text_history(&entry.body);
                if message.text == text {
                    return Ok(LoopFlow::Continue);
                }
                message.text = text;
                message.emoticons = emoticons;
                message.edited_at_ms = now.max(message.edited_at_ms + 1);
                let request = EditRequest {
                    op: random_op(),
                    id,
                    text: message.text.clone(),
                    emoticons: message.emoticons.clone(),
                    group_id,
                    origin: None,
                    edited_at_ms: message.edited_at_ms,
                };
                for recipient in recipients {
                    for offer in new_emoticon_offers(
                        &message.emoticons,
                        recipient,
                        shared_emoticons,
                        triggers,
                        &args.emotes,
                        events,
                    ) {
                        courier.deliver(recipient, ChatEvent::EmoticonOffer(offer));
                    }
                    courier.deliver(recipient, ChatEvent::EditMessage(request.clone()));
                }
                history.edit_event(&event_id, &encode_text_history(&message)?, now)?;
                let _ = events.send(ClientEvent::MessageEdited {
                    peer_id: conversation,
                    event_id,
                    body: message.text.clone(),
                    emoticons: client_emoticon_spans(&message),
                });
            }
            ClientCommand::React { emoji, .. } => {
                if !validate_reaction(&emoji) {
                    return fail("reazione non valida");
                }
                let reaction = Reaction {
                    op: random_op(),
                    message_id: id,
                    emoji: emoji.clone(),
                    group_id,
                    origin: None,
                    timestamp_ms: now,
                };
                for recipient in recipients {
                    courier.deliver(recipient, ChatEvent::Reaction(reaction.clone()));
                }
                history.set_reaction(&event_id, &conversation, SELF, &emoji, now)?;
                send_reactions(history, events, conversation, event_id);
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }
}
