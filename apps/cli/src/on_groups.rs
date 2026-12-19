//! Comandi sulle chat di gruppo.

use super::*;

impl Node {
    pub(super) fn on_group_command(
        &mut self,
        command: ClientCommand,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let Node {
            history,
            attachment_receiver,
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
            prepared_files_tx,
            args,
            events,
            known_devices,
            display_name,
            peer_names,
            ..
        } = self;
        let local_peer_id = *local_peer_id;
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
            ClientCommand::CreateChatGroup { name, members } => {
                let name = name.trim();
                let mut members = members
                    .into_iter()
                    .filter(|peer| *peer != local_peer_id)
                    .collect::<HashSet<_>>();
                if name.is_empty() || name.len() > 64 {
                    let _ = events.send(ClientEvent::Error {
                        message: "nome della chat non valido".into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                if members.len() < 2
                    || members.len() > 31
                    || members.iter().any(|peer| !known_contacts.contains(peer))
                {
                    let _ = events.send(ClientEvent::Error {
                        message: "scegli da 2 a 31 contatti validi".into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                let mut group_id = [0_u8; 16];
                OsRng.fill_bytes(&mut group_id);
                let mut member_ids = members
                    .drain()
                    .map(|peer| peer.to_string())
                    .collect::<Vec<_>>();
                member_ids.push(local_peer_id.to_string());
                member_ids.sort();
                let me = local_peer_id.to_string();
                let mut group = GroupChatEntry {
                    id: hex_group_id(&group_id),
                    name: name.to_owned(),
                    owner_peer: me.clone(),
                    members: member_ids,
                    revision: 1,
                    ..GroupChatEntry::default()
                };
                group.member_names = group_member_names(&group, &me, display_name, peer_names);
                let definition = group_definition(&group)?;
                history.save_group_chat(&group)?;
                for member in group
                    .members
                    .iter()
                    .filter_map(|value| value.parse::<PeerId>().ok())
                    .filter(|peer| *peer != local_peer_id)
                {
                    courier.deliver(member, ChatEvent::GroupDefinition(definition.clone()));
                }
                send_group_chats(&history.group_chats()?, events);
                record_group_notices(history, events, None, &group, &me);
                let messages = group_conversation_messages(history, &group.id, None)?;
                let _ = events.send(ClientEvent::GroupConversationLoaded {
                    group_id: group.id,
                    messages,
                });
            }
            ClientCommand::ModerateGroup {
                group_id,
                peer,
                action,
            } => {
                if let Err(message) = parse_group_id(&group_id) {
                    let _ = events.send(ClientEvent::Error { message });
                    return Ok(LoopFlow::Continue);
                }
                let Some(mut group) = history.group_chat(&group_id)? else {
                    let _ = events.send(ClientEvent::Error {
                        message: "chat di gruppo non trovata".into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                let Some(me) = group_self(&group, local_peer_id, known_devices) else {
                    let _ = events.send(ClientEvent::Error {
                        message: NOT_IN_GROUP.into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                let old = group.clone();
                if let Err(message) =
                    apply_group_moderation(&mut group, &me, peer, action, now_ms())
                {
                    let _ = events.send(ClientEvent::Error {
                        message: message.into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                publish_group(
                    &mut courier,
                    history,
                    events,
                    known_devices,
                    &old,
                    &group,
                    &me,
                    &[],
                )?;
            }
            ClientCommand::DeleteGroupMessageForEveryone { group_id, event_id } => {
                let fail = |message: &str| {
                    let _ = events.send(ClientEvent::Error {
                        message: message.into(),
                    });
                };
                let (Ok(parsed_id), Some(id)) =
                    (parse_group_id(&group_id), parse_message_id(&event_id))
                else {
                    fail("id messaggio non valido");
                    return Ok(LoopFlow::Continue);
                };
                let Some(group) = history.group_chat(&group_id)? else {
                    fail("chat di gruppo non trovata");
                    return Ok(LoopFlow::Continue);
                };
                match history.event_meta(&event_id)? {
                    Some((stored_peer, direction, _))
                        if stored_peer != group_history_key(&group_id) || direction != "out" =>
                    {
                        fail("puoi cancellare per tutti solo i tuoi messaggi");
                    }
                    Some((_, _, timestamp_ms))
                        if now_ms().saturating_sub(timestamp_ms) > DELETE_WINDOW_MS =>
                    {
                        fail("tempo scaduto per la cancellazione per tutti");
                    }
                    Some(_) => {
                        // Come i messaggi: in coda per chi è offline; chi non
                        // è nostro contatto la riceve dal proprietario.
                        for recipient in
                            group_recipients(&group, local_peer_id, known_devices, known_contacts)
                        {
                            courier.deliver(
                                recipient,
                                ChatEvent::DeleteMessage(DeleteRequest {
                                    id,
                                    group_id: Some(parsed_id),
                                    origin: None,
                                }),
                            );
                        }
                        history.tombstone_event(&event_id, now_ms())?;
                        let _ = events.send(ClientEvent::MessageDeleted {
                            peer_id: group_history_key(&group_id),
                            event_id,
                        });
                    }
                    None => fail("messaggio non trovato"),
                }
            }
            ClientCommand::SendGroupText {
                group_id,
                text,
                reply_to,
            } => {
                if let Err(message) = check_outgoing_text(&text) {
                    let _ = events.send(ClientEvent::Error { message });
                    return Ok(LoopFlow::Continue);
                }
                let parsed_id = match parse_group_id(&group_id) {
                    Ok(id) => id,
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                        return Ok(LoopFlow::Continue);
                    }
                };
                let Some(group) = history.group_chat(&group_id)? else {
                    let _ = events.send(ClientEvent::Error {
                        message: "chat di gruppo non trovata".into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                let timestamp_ms = now_ms();
                let Some(me) = group_self(&group, local_peer_id, known_devices) else {
                    let _ = events.send(ClientEvent::Error {
                        message: NOT_IN_GROUP.into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                if !group_member_can_send(&group, &me, timestamp_ms) {
                    let _ = events.send(ClientEvent::Error {
                        message: "non puoi scrivere: sei silenziato o bannato".into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                let emoticons = match resolve_emoticons(&text, triggers) {
                    Ok(emoticons) => emoticons,
                    Err(error) => {
                        let _ = events.send(ClientEvent::Error {
                            message: format!("trigger emoticon non valido: {error:?}"),
                        });
                        return Ok(LoopFlow::Continue);
                    }
                };
                let mut group_message_id = [0u8; 16];
                OsRng.fill_bytes(&mut group_message_id);
                let message = TextMessage {
                    text: text.clone(),
                    emoticons: emoticons.clone(),
                    id: group_message_id,
                    timestamp_ms: now_ms(),
                    reply_to: extras::reply_ref(
                        history,
                        &group_history_key(&group_id),
                        reply_to.as_deref(),
                    ),
                    edited_at_ms: 0,
                };
                let group_event = ChatEvent::GroupText(GroupTextMessage {
                    group_id: parsed_id,
                    message: message.clone(),
                    timestamp_ms,
                });
                // Anche a chi è offline: la coda di uscita lo consegna quando
                // torna. Chi non è nostro contatto lo riceve dal proprietario.
                let recipients = group
                    .members
                    .iter()
                    .filter(|member| {
                        !is_own_member(member, local_peer_id, known_devices)
                            && !active_group_ban(&group, member, timestamp_ms)
                    })
                    .filter_map(|value| value.parse::<PeerId>().ok())
                    .filter(|peer| known_contacts.contains(peer))
                    .collect::<Vec<_>>();
                if recipients.is_empty() {
                    let _ = events.send(ClientEvent::Error {
                        message: "nel gruppo non c'è nessun altro partecipante raggiungibile"
                            .into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                for recipient in recipients {
                    for offer in new_emoticon_offers(
                        &emoticons,
                        recipient,
                        shared_emoticons,
                        triggers,
                        &args.emotes,
                        events,
                    ) {
                        courier.deliver(recipient, ChatEvent::EmoticonOffer(offer));
                    }
                    courier.deliver(recipient, group_event.clone());
                }
                let event_id = hex_group_id(&group_message_id);
                history.record_with_id(
                    &event_id,
                    &group_history_key(&group_id),
                    "out",
                    &format!("group-text:{me}"),
                    &encode_text_history(&message)?,
                    timestamp_ms,
                )?;
                let _ = events.send(ClientEvent::GroupMessage {
                    message: ClientGroupMessage {
                        group_id,
                        sender_peer_id: me,
                        direction: "out".into(),
                        kind: "text".into(),
                        body: text,
                        timestamp_ms,
                        emoticons: emoticons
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
                        extras: extras::text_extras(&message),
                    },
                });
            }
            ClientCommand::SendGroupFile { group_id, path } => {
                let parsed_id = match parse_group_id(&group_id) {
                    Ok(id) => id,
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                        return Ok(LoopFlow::Continue);
                    }
                };
                let Some(group) = history.group_chat(&group_id)? else {
                    let _ = events.send(ClientEvent::Error {
                        message: "chat di gruppo non trovata".into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                if let Err(message) = group_file_recipients(
                    &group,
                    local_peer_id,
                    known_devices,
                    known_contacts,
                    courier.sessions,
                    now_ms(),
                ) {
                    let _ = events.send(ClientEvent::Error {
                        message: message.into(),
                    });
                    return Ok(LoopFlow::Continue);
                }
                prepare_file(
                    prepared_files_tx,
                    FileTarget::Group {
                        group_id,
                        parsed_id,
                    },
                    path,
                );
            }
            ClientCommand::LoadOlderGroupMessages {
                group_id,
                before_event_id,
            } => {
                let messages =
                    group_conversation_messages(history, &group_id, Some(&before_event_id))?;
                let _ = events.send(ClientEvent::OlderGroupMessagesLoaded {
                    group_id,
                    has_more: messages.len() == HISTORY_PAGE,
                    messages,
                });
            }
            ClientCommand::ClearGroupConversation { group_id } => {
                let attachments = conversation_attachments(history, &group_history_key(&group_id));
                match parse_group_id(&group_id).and_then(|_| {
                    history
                        .clear_conversation(&group_history_key(&group_id))
                        .map_err(|error| error.to_string())
                }) {
                    Ok(()) => {
                        purge_attachments(history, &attachment_receiver.vault(), attachments);
                        let _ = events.send(ClientEvent::GroupConversationCleared { group_id });
                    }
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            ClientCommand::DeleteChatGroup { group_id } => {
                match parse_group_id(&group_id).and_then(|_| {
                    history
                        .delete_group_chat(&group_id)
                        .map_err(|error| error.to_string())
                }) {
                    Ok(()) => send_group_chats(&history.group_chats()?, events),
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                    }
                }
            }
            ClientCommand::UpdateGroup {
                group_id,
                name,
                add,
                remove,
            } => {
                let fail = |message: &str| {
                    let _ = events.send(ClientEvent::Error {
                        message: message.into(),
                    });
                    Ok(LoopFlow::Continue)
                };
                let Some(mut group) = history.group_chat(&group_id)? else {
                    return fail("chat di gruppo non trovata");
                };
                let Some(me) = group_self(&group, local_peer_id, known_devices) else {
                    return fail(NOT_IN_GROUP);
                };
                let owner = me == group.owner_peer;
                let old = group.clone();
                if let Some(name) = name {
                    let name = name.trim();
                    if name.is_empty() || name.len() > 64 {
                        return fail("nome della chat non valido");
                    }
                    if !owner && !group.admins.contains(&me) {
                        return fail("solo proprietario e amministratori possono rinominare");
                    }
                    name.clone_into(&mut group.name);
                }
                if !owner && (!add.is_empty() || !remove.is_empty()) {
                    return fail("solo il proprietario può cambiare i partecipanti");
                }
                for peer in &add {
                    if !known_contacts.contains(peer) {
                        return fail("puoi aggiungere solo i tuoi contatti");
                    }
                    let id = peer.to_string();
                    if !group.members.contains(&id) {
                        group.members.push(id);
                    }
                }
                let mut removed = Vec::new();
                for peer in &remove {
                    let id = peer.to_string();
                    if id == group.owner_peer {
                        return fail("il proprietario non può essere rimosso");
                    }
                    if group.members.contains(&id) {
                        strip_group_member(&mut group, &id);
                        removed.push(*peer);
                    }
                }
                group.members.sort();
                if group.members.len() > 32 {
                    return fail("un gruppo ha al massimo 32 partecipanti");
                }
                if group.name == old.name && group.members == old.members {
                    return fail("nessuna modifica da applicare");
                }
                // Un amministratore non può cambiare i nomi dei partecipanti.
                if owner {
                    group.member_names = group_member_names(&group, &me, display_name, peer_names);
                }
                group.departed.clear();
                group.revision = group.revision.checked_add(1).ok_or("revisioni esaurite")?;
                publish_group(
                    &mut courier,
                    history,
                    events,
                    known_devices,
                    &old,
                    &group,
                    &me,
                    &removed,
                )?;
            }
            ClientCommand::LeaveGroup { group_id } => {
                let parsed_id = match parse_group_id(&group_id) {
                    Ok(id) => id,
                    Err(message) => {
                        let _ = events.send(ClientEvent::Error { message });
                        return Ok(LoopFlow::Continue);
                    }
                };
                let Some(mut group) = history.group_chat(&group_id)? else {
                    return Ok(LoopFlow::Continue);
                };
                let Some(me) = group_self(&group, local_peer_id, known_devices) else {
                    let _ = events.send(ClientEvent::Error {
                        message: NOT_IN_GROUP.into(),
                    });
                    return Ok(LoopFlow::Continue);
                };
                let old = group.clone();
                strip_group_member(&mut group, &me);
                group.departed = vec![me.clone()];
                if me == old.owner_peer {
                    // Il gruppo passa al primo amministratore, altrimenti al
                    // primo partecipante; se non resta nessuno si chiude.
                    let Some(next) = group
                        .admins
                        .first()
                        .or_else(|| group.members.first())
                        .cloned()
                    else {
                        history.delete_group_chat(&group_id)?;
                        send_group_chats(&history.group_chats()?, events);
                        return Ok(LoopFlow::Continue);
                    };
                    group.admins.retain(|admin| *admin != next);
                    group.silenced.retain(|peer| *peer != next);
                    group.bans.retain(|ban| ban.peer_id != next);
                    group.owner_peer = next;
                    group.revision = group.revision.checked_add(1).ok_or("revisioni esaurite")?;
                    publish_group(
                        &mut courier,
                        history,
                        events,
                        known_devices,
                        &old,
                        &group,
                        &me,
                        &[],
                    )?;
                } else {
                    if let Ok(owner) = group.owner_peer.parse::<PeerId>() {
                        let mut id = [0_u8; 16];
                        OsRng.fill_bytes(&mut id);
                        courier.deliver(
                            owner,
                            ChatEvent::GroupLeave(GroupLeave {
                                group_id: parsed_id,
                                id,
                            }),
                        );
                    }
                    // Resta la cronologia; la revisione la porta il
                    // proprietario quando riceve l'uscita.
                    history.save_group_chat(&group)?;
                    send_group_chats(&history.group_chats()?, events);
                    record_group_notices(history, events, Some(&old), &group, &me);
                }
            }
            _ => {}
        }
        Ok(LoopFlow::Continue)
    }
}
