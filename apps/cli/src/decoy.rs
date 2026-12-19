//! Chat di copertura per il PIN di emergenza.
//!
//! Quando l'utente sblocca l'app con il PIN di emergenza, l'interfaccia
//! cancella l'account vero e ne crea uno nuovo: questa parte riempie la sua
//! cronologia con qualche contatto e conversazione banale, così l'app sembra
//! usata normalmente. I contatti sono identità casuali che non esistono in
//! rete: appaiono sempre offline.

use crate::{encode_text_history, hex_group_id, history::History, ClientConfig};
use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use libp2p::identity::Keypair;
use msnnext_protocol::TextMessage;
use std::{
    error::Error,
    time::{SystemTime, UNIX_EPOCH},
};

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;

/// Una battuta: `true` se l'ho scritta io.
type Line = (bool, &'static str);

const NAMES_IT: &[&str] = &[
    "Luca",
    "Giulia",
    "Marco",
    "Sara",
    "Davide",
    "Chiara",
    "Andrea",
    "Elena",
    "Fede",
    "Paolo",
    "Martina",
    "Simone",
    "Ale",
    "Francesca",
    "Matteo",
    "Valentina",
];

const NAMES_EN: &[&str] = &[
    "Alex", "Sam", "Jamie", "Chris", "Emma", "Olivia", "Ben", "Lucy", "Tom", "Kate", "Daniel",
    "Sophie", "Ryan", "Grace", "Jack", "Hannah",
];

const CHATS_IT: &[&[Line]] = &[
    &[
        (false, "ciao! stasera ci sei per la pizza?"),
        (true, "sì dai, a che ora?"),
        (false, "verso le 20:30, prenoto per 6"),
        (true, "perfetto, porto anche Fra se va bene"),
        (false, "certo 👍"),
    ],
    &[
        (true, "hai visto la partita ieri?"),
        (false, "sì, secondo tempo da dimenticare"),
        (true, "ahah già, quel rigore non c'era"),
        (false, "vabbè la prossima settimana si rifanno"),
    ],
    &[
        (false, "mi ricordi a che ora è il dentista domani?"),
        (true, "alle 10, poi passo a prenderti"),
        (false, "grazie mille"),
    ],
    &[
        (true, "ti ho lasciato le chiavi dal vicino"),
        (false, "ok grazie, le prendo stasera"),
        (true, "il gatto ha già mangiato"),
        (false, "😂 ok"),
    ],
    &[
        (false, "ci vediamo in palestra alle 7?"),
        (true, "oggi non riesco, domani sicuro"),
        (false, "va bene, a domani"),
    ],
    &[
        (true, "buon compleanno!! 🎉"),
        (false, "grazieee ❤️"),
        (true, "sabato festeggiamo?"),
        (false, "certo, poi ti scrivo dove"),
    ],
    &[
        (false, "mi passi la ricetta del tiramisù?"),
        (
            true,
            "mascarpone, uova, zucchero, savoiardi e caffè. Te la mando per bene stasera",
        ),
        (false, "sei un mito"),
    ],
    &[
        (true, "sei arrivato?"),
        (false, "sì tutto ok, un po' di traffico"),
        (true, "bene, buon weekend!"),
    ],
];

const CHATS_EN: &[&[Line]] = &[
    &[
        (false, "hey! pizza tonight?"),
        (true, "sure, what time?"),
        (false, "around 8:30, booking for 6"),
        (true, "great, I'll bring Sam too if that's ok"),
        (false, "of course 👍"),
    ],
    &[
        (true, "did you watch the game yesterday?"),
        (false, "yeah, second half was rough"),
        (true, "haha that penalty was a joke"),
        (false, "they'll do better next week"),
    ],
    &[
        (false, "what time is the dentist tomorrow?"),
        (true, "10am, I'll pick you up after"),
        (false, "thanks a lot"),
    ],
    &[
        (true, "left the keys with the neighbour"),
        (false, "ok thanks, I'll grab them tonight"),
        (true, "the cat already ate"),
        (false, "😂 ok"),
    ],
    &[
        (false, "gym at 7?"),
        (true, "can't today, tomorrow for sure"),
        (false, "ok, see you tomorrow"),
    ],
    &[
        (true, "happy birthday!! 🎉"),
        (false, "thank youuu ❤️"),
        (true, "celebrating on saturday?"),
        (false, "sure, I'll text you where"),
    ],
    &[
        (false, "can you send me the pancake recipe?"),
        (
            true,
            "flour, milk, eggs, a bit of sugar. I'll send it properly tonight",
        ),
        (false, "you're the best"),
    ],
    &[
        (true, "did you get there?"),
        (false, "yes all good, a bit of traffic"),
        (true, "nice, have a good weekend!"),
    ],
];

/// Scrive nella cronologia (nuova) dell'account di `config` alcuni contatti
/// con le loro conversazioni. Va chiamata prima di avviare il nodo. Ritorna
/// il numero di conversazioni create.
pub fn seed_decoy_history(config: &ClientConfig, locale: &str) -> Result<usize, Box<dyn Error>> {
    let identity_bytes = config
        .identity_bytes
        .as_ref()
        .ok_or("identità non disponibile")?;
    let history = History::open(&config.history, crate::history_key(identity_bytes))?;
    let (names, chats) = if locale.starts_with("it") {
        (NAMES_IT, CHATS_IT)
    } else {
        (NAMES_EN, CHATS_EN)
    };
    let count = 3 + random_below(3) as usize;
    let picked_names = pick_distinct(names.len(), count)
        .into_iter()
        .map(|index| names[index]);
    let picked_chats = pick_distinct(chats.len(), count)
        .into_iter()
        .map(|index| chats[index]);
    let now = now_ms();
    for (name, lines) in picked_names.zip(picked_chats) {
        let peer = Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();
        // L'ultima battuta tra qualche ora e qualche giorno fa; le precedenti
        // a pochi minuti l'una dall'altra.
        let end = now.saturating_sub(
            2 * 60 * MINUTE_MS
                + u64::from(random_below((5 * DAY_MS / MINUTE_MS) as u32)) * MINUTE_MS,
        );
        let gaps: Vec<u64> = lines
            .iter()
            .map(|_| MINUTE_MS + u64::from(random_below(9)) * MINUTE_MS)
            .collect();
        let mut timestamp = end.saturating_sub(gaps.iter().sum());
        history.save_contact(&peer, name, "", timestamp.saturating_sub(30 * DAY_MS))?;
        for ((mine, text), gap) in lines.iter().zip(gaps) {
            timestamp += gap;
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let message = TextMessage {
                text: (*text).to_owned(),
                emoticons: Vec::new(),
                id,
                timestamp_ms: 0,
                reply_to: None,
                edited_at_ms: 0,
            };
            history.record_with_id(
                &hex_group_id(&id),
                &peer,
                if *mine { "out" } else { "in" },
                "text",
                &encode_text_history(&message)?,
                timestamp,
            )?;
        }
    }
    Ok(count)
}

fn random_below(limit: u32) -> u32 {
    if limit == 0 {
        0
    } else {
        OsRng.next_u32() % limit
    }
}

/// `count` indici distinti in `0..len`, in ordine casuale.
fn pick_distinct(len: usize, count: usize) -> Vec<usize> {
    let mut indexes: Vec<usize> = (0..len).collect();
    for index in (1..indexes.len()).rev() {
        indexes.swap(index, random_below(index as u32 + 1) as usize);
    }
    indexes.truncate(count.min(len));
    indexes
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_history_has_contacts_and_conversations() {
        let data_dir =
            std::env::temp_dir().join(format!("msnnext-decoy-{}-{}", std::process::id(), now_ms()));
        let identity = Keypair::generate_ed25519().to_protobuf_encoding().unwrap();
        let config = ClientConfig::desktop("Test".into(), data_dir.clone(), None, None)
            .unwrap()
            .with_identity_bytes(identity.clone(), [3; 32])
            .unwrap();

        let created = seed_decoy_history(&config, "it").unwrap();

        let history = History::open(&config.history, crate::history_key(&identity)).unwrap();
        let contacts = history.contacts().unwrap();
        assert_eq!(contacts.len(), created);
        assert!((3..=5).contains(&created));
        for contact in &contacts {
            assert!(NAMES_IT.contains(&contact.name.as_str()));
            let messages = history.conversation(&contact.peer, 50).unwrap();
            assert!(messages.len() >= 3);
            assert!(messages.iter().all(|entry| entry.timestamp_ms < now_ms()));
            for entry in &messages {
                assert!(entry.body.starts_with(crate::TEXT_HISTORY_PREFIX));
                let text = crate::decode_text_history(&entry.body).text;
                assert!(CHATS_IT
                    .iter()
                    .any(|chat| chat.iter().any(|(_, line)| *line == text)));
            }
        }
        std::fs::remove_dir_all(data_dir).ok();
    }
}
