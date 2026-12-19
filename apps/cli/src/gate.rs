//! Modalità "nascondi il mio IP": il dispositivo apre connessioni dirette
//! solo verso l'infrastruttura (relay e bootstrap) e parla con i contatti
//! attraverso il relay. Il filtro sta nel trasporto, sotto tutto il resto:
//! qualunque parte del nodo provi a chiamare un altro indirizzo, la chiamata
//! non parte.

use libp2p::{
    core::transport::{DialOpts, ListenerId, TransportError, TransportEvent},
    multiaddr::Protocol,
    Multiaddr, Transport,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// Host e porta di un indirizzo (`/ip4/1.2.3.4/tcp/4001`), senza il resto.
fn endpoint(address: &Multiaddr) -> Option<(Protocol<'_>, Protocol<'_>)> {
    let mut parts = address.iter();
    let host = parts.next()?;
    let port = parts.next()?;
    matches!(
        host,
        Protocol::Ip4(_)
            | Protocol::Ip6(_)
            | Protocol::Dns(_)
            | Protocol::Dns4(_)
            | Protocol::Dns6(_)
    )
    .then_some((host, port))
}

/// Se `address` porta a uno degli indirizzi di infrastruttura consentiti.
pub(crate) fn dial_allowed(allowed: &[Multiaddr], address: &Multiaddr) -> bool {
    endpoint(address).is_some_and(|target| {
        allowed
            .iter()
            .any(|allowed| endpoint(allowed).is_some_and(|allowed| allowed == target))
    })
}

/// Trasporto che rifiuta di chiamare indirizzi fuori dalla lista consentita.
pub(crate) struct Gated<T> {
    inner: T,
    allowed: Vec<Multiaddr>,
}

impl<T> Gated<T> {
    pub(crate) fn new(inner: T, allowed: Vec<Multiaddr>) -> Self {
        Self { inner, allowed }
    }
}

impl<T: Transport + Unpin> Transport for Gated<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, address)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        address: Multiaddr,
        options: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !dial_allowed(&self.allowed, &address) {
            return Err(TransportError::MultiaddrNotSupported(address));
        }
        self.inner.dial(address, options)
    }

    fn poll(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_infrastructure_addresses_can_be_dialed() {
        let relay: Multiaddr =
            "/ip4/203.0.113.10/tcp/4001/p2p/12D3KooWCQBCLXYhjkhay3hXTrhrNF8ZjRLd8qHL2nD2iufais4k"
                .parse()
                .unwrap();
        let allowed = vec![relay];
        // Il relay, con o senza peer id in coda.
        assert!(dial_allowed(
            &allowed,
            &"/ip4/203.0.113.10/tcp/4001".parse().unwrap()
        ));
        // Stesso host ma altra porta o altro trasporto: no.
        assert!(!dial_allowed(
            &allowed,
            &"/ip4/203.0.113.10/tcp/4002".parse().unwrap()
        ));
        assert!(!dial_allowed(
            &allowed,
            &"/ip4/203.0.113.10/udp/4001/quic-v1".parse().unwrap()
        ));
        // Un contatto: mai.
        assert!(!dial_allowed(
            &allowed,
            &"/ip4/198.51.100.7/tcp/4001".parse().unwrap()
        ));
        assert!(!dial_allowed(
            &allowed,
            &"/ip4/192.168.1.20/udp/50000/quic-v1".parse().unwrap()
        ));
    }
}
