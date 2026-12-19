# msnnext mininode

Il mininodo offre bootstrap, Circuit Relay v2 e la casella offline. Non conserva
allegati o cronologia degli utenti: inoltra stream già cifrati mentre i client
sono collegati.

La casella offline tiene in `/data/history.db` i messaggi di testo per chi non è
raggiungibile, cifrati per il destinatario: il mininodo non può leggerli, ma sa
per chi sono, quanto pesano e da quale peer arrivano. Vengono cancellati quando
il destinatario li ritira, o dopo 14 giorni. Limiti: 500 messaggi e 8 MB per
destinatario, 2 GB in tutto, 96 KB per messaggio, 120 richieste al minuto per
peer. Un client può spegnerla dalle impostazioni di rete.

## Avvio sulla VPS

Apri nel firewall della VPS le porte `4001/TCP` e `4001/UDP`, poi dalla radice
del repository esegui:

```bash
docker compose -f services/mininode/compose.yml up -d --build
docker compose -f services/mininode/compose.yml logs mininode
```

Nei log copia il valore mostrato dopo `peer:`. L'indirizzo da inserire nelle
impostazioni di msnnext è uno dei seguenti:

```text
/dns4/relay.example.com/tcp/4001/p2p/PEER_ID
/ip4/203.0.113.10/udp/4001/quic-v1/p2p/PEER_ID
```

Il volume `mininode-data` mantiene stabile l'identità e quindi il Peer ID dopo
aggiornamenti e riavvii. Non cancellarlo finché i client usano quell'indirizzo.

Il traffico inoltrato, inclusi gli allegati, passa dalla VPS e ne consuma la
banda. Restano attivi i limiti libp2p su circuiti concorrenti e richieste.
