//! Ricerca nel testo dei messaggi salvati. La cronologia è cifrata riga per
//! riga, quindi si scorre dal più recente e ci si ferma ai primi risultati.

use super::*;

/// Risultati restituiti per una ricerca.
const MAX_HITS: usize = 60;
/// Messaggi guardati al massimo: oltre, la ricerca si ferma comunque.
const MAX_SCANNED: usize = 200_000;
const MIN_QUERY_CHARS: usize = 2;
const MAX_QUERY_CHARS: usize = 80;
/// Caratteri di contesto mostrati prima e dopo la parola trovata.
const CONTEXT_CHARS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSearchHit {
    /// Id del contatto oppure `group:<id>`.
    pub conversation: String,
    pub event_id: String,
    pub timestamp_ms: u64,
    pub mine: bool,
    /// Nei gruppi: chi ha scritto il messaggio.
    pub sender_peer_id: Option<String>,
    pub snippet: String,
}

/// Il pezzo di `text` attorno alla prima occorrenza di `query` (già in
/// minuscolo), senza distinguere maiuscole e minuscole.
pub(crate) fn snippet(text: &str, query: &[char]) -> Option<String> {
    let chars = text.chars().collect::<Vec<_>>();
    let folded = chars
        .iter()
        .map(|character| character.to_lowercase().next().unwrap_or(*character))
        .collect::<Vec<_>>();
    if query.is_empty() || folded.len() < query.len() {
        return None;
    }
    let found = folded
        .windows(query.len())
        .position(|window| window == query)?;
    let start = found.saturating_sub(CONTEXT_CHARS);
    let end = (found + query.len() + CONTEXT_CHARS).min(chars.len());
    let mut snippet = String::new();
    if start > 0 {
        snippet.push('…');
    }
    snippet.extend(chars[start..end].iter().map(|character| {
        if character.is_whitespace() {
            ' '
        } else {
            *character
        }
    }));
    if end < chars.len() {
        snippet.push('…');
    }
    Some(snippet)
}

pub(crate) fn fold_query(query: &str) -> Option<Vec<char>> {
    let folded = query
        .trim()
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect::<Vec<_>>();
    (MIN_QUERY_CHARS..=MAX_QUERY_CHARS)
        .contains(&folded.len())
        .then_some(folded)
}

pub(crate) fn search(
    history: &History,
    query: &str,
) -> Result<Vec<ClientSearchHit>, Box<dyn Error>> {
    let Some(folded) = fold_query(query) else {
        return Ok(Vec::new());
    };
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    history.visit_text_events(|entry| {
        scanned += 1;
        let sender = entry.kind.strip_prefix("group-text:").map(str::to_owned);
        let message = decode_text_history(&entry.body);
        if let Some(snippet) = snippet(&message.text, &folded) {
            hits.push(ClientSearchHit {
                conversation: entry.peer,
                event_id: entry.event_id,
                timestamp_ms: entry.timestamp_ms,
                mine: entry.direction == "out",
                sender_peer_id: sender,
                snippet,
            });
        }
        hits.len() < MAX_HITS && scanned < MAX_SCANNED
    })?;
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_ignores_case_and_keeps_context_short() {
        let query = fold_query("  PIZZA ").unwrap();
        assert_eq!(snippet("Stasera pizza?", &query).unwrap(), "Stasera pizza?");
        assert!(snippet("Stasera pasta", &query).is_none());
        let long = format!("{} Pizza {}", "a".repeat(100), "b".repeat(100));
        let cut = snippet(&long, &query).unwrap();
        assert!(cut.starts_with('…') && cut.ends_with('…'));
        assert!(cut.chars().count() <= 2 + 5 + 2 * CONTEXT_CHARS);
        // Caratteri non ASCII: niente tagli a metà.
        assert_eq!(
            snippet("Però è così", &fold_query("È C").unwrap()).unwrap(),
            "Però è così"
        );
    }

    #[test]
    fn search_finds_direct_and_group_texts_newest_first() {
        let path = std::env::temp_dir().join(format!("msnnext-search-{}.db", std::process::id()));
        fs::remove_file(&path).ok();
        let history = History::open(&path, [43; 32]).unwrap();
        history
            .record("alice", "in", "text", "Pizza domani?", 10)
            .unwrap();
        history
            .record("alice", "out", "file", "pizza.pdf", 20)
            .unwrap();
        history
            .record("group:abc", "in", "group-text:bob", "porto la PIZZA", 30)
            .unwrap();
        history
            .record("alice", "out", "text", "niente da fare", 40)
            .unwrap();
        let hits = search(&history, "pizza").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].conversation, "group:abc");
        assert_eq!(hits[0].sender_peer_id.as_deref(), Some("bob"));
        assert_eq!(hits[1].conversation, "alice");
        assert!(!hits[1].mine);
        assert!(search(&history, "p").unwrap().is_empty());
        drop(history);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn query_must_have_a_sensible_length() {
        assert!(fold_query("a").is_none());
        assert!(fold_query(&"x".repeat(81)).is_none());
        assert!(fold_query("ok").is_some());
    }
}
