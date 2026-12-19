//! Blocco reversibile di un contatto: resta in rubrica con la cronologia,
//! ma per la rete è come un peer rimosso finché non lo si sblocca.

use super::*;

/// Dice alla UI chi è bloccato adesso.
pub(crate) fn announce(history: &History, events: &mpsc::UnboundedSender<ClientEvent>) {
    match history.blocked_contacts() {
        Ok(peers) => {
            let _ = events.send(ClientEvent::BlockedContacts { peers });
        }
        Err(error) => log::warn!("contatti bloccati non leggibili: {error}"),
    }
}

impl Node {
    /// Chiude i collegamenti con chi nel frattempo è stato bloccato o
    /// rimosso da un altro nostro dispositivo.
    pub(crate) fn drop_ignored_peers(&mut self) {
        let dropped = self
            .peers
            .iter()
            .copied()
            .filter(|peer| {
                self.ignored_contacts.contains(peer)
                    || self
                        .ignored_contacts
                        .contains(&self.contact_devices.canonical(*peer))
            })
            .collect::<Vec<_>>();
        for peer in dropped {
            self.peers.remove(&peer);
            self.sessions.remove(&peer);
            self.known_contacts.remove(&peer);
            self.reconnect_at.remove(&peer);
            let _ = self.swarm.disconnect_peer_id(peer);
        }
    }

    pub(crate) fn on_block_command(
        &mut self,
        peer: PeerId,
        blocked: bool,
    ) -> Result<LoopFlow, Box<dyn Error>> {
        let contact = self.contact_devices.canonical(peer);
        let known = self
            .history
            .contacts()?
            .iter()
            .any(|entry| entry.peer == contact.to_string());
        if !known {
            let _ = self.events.send(ClientEvent::Error {
                message: "contatto sconosciuto".into(),
            });
            return Ok(LoopFlow::Continue);
        }
        self.history
            .set_contact_blocked(&contact.to_string(), blocked)?;
        if blocked {
            // Bloccare una persona blocca tutti i suoi dispositivi.
            let devices = std::iter::once(contact)
                .chain(self.contact_devices.devices(contact))
                .collect::<Vec<_>>();
            for device in devices {
                self.ignored_contacts.insert(device);
                self.known_contacts.remove(&device);
                self.peers.remove(&device);
                self.sessions.remove(&device);
                self.outbox.remove(&device);
                self.reconnect_at.remove(&device);
                self.reconnect_attempts.remove(&device);
                let _ = self.swarm.disconnect_peer_id(device);
            }
            let _ = self.events.send(ClientEvent::ContactUpdated {
                contact: ClientContact {
                    peer_id: contact.to_string(),
                    name: self
                        .peer_names
                        .get(&contact)
                        .cloned()
                        .unwrap_or_else(|| "Contatto".into()),
                    online: false,
                    secure: false,
                    fingerprint: peer_fingerprint(contact),
                },
            });
        } else {
            self.ignored_contacts.remove(&contact);
            for device in self.contact_devices.devices(contact) {
                self.ignored_contacts.remove(&device);
            }
            self.known_contacts.insert(contact);
            // Il giro di riconnessione lo richiama subito.
            self.reconnect_attempts.remove(&contact);
            self.reconnect_at.insert(contact, Instant::now());
        }
        announce(&self.history, &self.events);
        Ok(LoopFlow::Continue)
    }
}
