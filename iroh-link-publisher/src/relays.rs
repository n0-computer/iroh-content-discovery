//! Pkarr relays: HTTP servers that get each signed record too.
//!
//! A gateway that asks a relay has the record in one round trip, before it has
//! joined the DHT. A relay cannot forge a record, but its operator sees which
//! keys are asked for.

use iroh::{Endpoint, address_lookup::PkarrRelayClient};
use iroh_dns::pkarr::SignedPacket;
use iroh_mainline_endpoint_discovery::PkarrPublisher;
use n0_error::Result;
use n0_future::join_all;
use n0_mainline::MutableItem;
use tokio::sync::broadcast::error::RecvError;
use tracing::{debug, warn};
use url::Url;

/// Puts every record that `names` signs to each of `relays`, until dropped.
pub(crate) async fn mirror(
    names: PkarrPublisher,
    relays: Vec<Url>,
    endpoint: Endpoint,
) -> Result<()> {
    let resolver = endpoint.dns_resolver()?.clone();
    let tls = endpoint.tls_config().clone();
    let relays: Vec<_> = relays
        .into_iter()
        .map(|url| PkarrRelayClient::new(url, tls.clone(), resolver.clone()))
        .collect();
    let mut signed = names.signed();
    loop {
        let item = match signed.recv().await {
            Ok(item) => item,
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return Ok(()),
        };
        let packet = match packet(&item) {
            Ok(packet) => packet,
            Err(err) => {
                warn!(%err, "a signed record is no pkarr packet");
                continue;
            }
        };
        let puts = relays.iter().map(|relay| relay.publish(&packet));
        for result in join_all(puts).await {
            match result {
                Ok(()) => debug!("a relay took the record"),
                Err(err) => warn!(%err, "a relay did not take the record"),
            }
        }
    }
}

/// Returns `item` as a pkarr packet: key, signature, time and DNS packet.
fn packet(item: &MutableItem) -> Result<SignedPacket> {
    let time = item.seq().to_be_bytes();
    let parts: [&[u8]; 4] = [item.key(), item.signature(), &time, item.value()];
    Ok(SignedPacket::from_bytes(&parts.concat())?)
}

#[cfg(test)]
mod tests {
    use n0_mainline::SigningKey;

    use super::*;

    #[test]
    fn a_signed_item_is_a_valid_packet() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let dns = simple_packet();
        let item = MutableItem::new(&key, &dns, 1_700_000_000_000_000, None);
        let packet = packet(&item).unwrap();
        assert_eq!(
            packet.public_key().as_bytes(),
            &key.verifying_key().to_bytes()
        );
    }

    fn simple_packet() -> Vec<u8> {
        let record = iroh_link_proxy::ProxyRecord::new(
            [9; 32],
            iroh::SecretKey::from_bytes(&[1; 32]).public(),
        );
        record
            .to_packet()
            .unwrap()
            .build_bytes_vec_compressed()
            .unwrap()
    }
}
