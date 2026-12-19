//! Publishes signed Pkarr names and keeps them alive on Mainline.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use n0_error::{Result, StdResultExt};
use n0_future::task::{self, AbortOnDropHandle};
use n0_mainline::{Dht, MutableItem, SigningKey};
use simple_dns::{
    CLASS, Name, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};
use tokio::sync::{Notify, watch};

use crate::{AppName, RETRY, names::record_name};
use tracing::{debug, warn};

/// How often each packet is republished.
///
/// Mainline drops records that are not refreshed, so the publisher has to stay
/// alive for its names to stay resolvable.
pub const PKARR_REFRESH: Duration = Duration::from_secs(10 * 60);

/// Domain under which a BLAKE3 hash names content, as served by the gateway.
pub const BLAKE3_DOMAIN: &str = "blake3.net";

/// Domain under which a Pkarr public key names content.
pub const PKARR_DOMAIN: &str = "pkarr.net";

/// Time to live of published records, in seconds.
const TTL: u32 = 300;

/// Returns the name a public key is published under, in z-base-32.
pub fn pkarr_name(public_key: &[u8; 32]) -> String {
    z32::encode(public_key)
}

/// Encodes an item as a Pkarr signed packet.
///
/// The layout is `key (32) ‖ signature (64) ‖ seq (u64 big endian) ‖ value`,
/// as used by Pkarr relays. Returns `None` for items Pkarr cannot express: a
/// salted item or a negative sequence.
pub fn encode_signed_packet(item: &MutableItem) -> Option<Vec<u8>> {
    if item.salt().is_some() {
        return None;
    }
    let seq = u64::try_from(item.seq()).ok()?;
    let mut bytes = Vec::with_capacity(104 + item.value().len());
    bytes.extend_from_slice(item.key());
    bytes.extend_from_slice(item.signature());
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.extend_from_slice(item.value());
    Some(bytes)
}

/// Decodes a Pkarr signed packet, returning `None` unless its signature verifies.
pub fn decode_signed_packet(bytes: &[u8]) -> Option<MutableItem> {
    let (key, rest) = bytes.split_first_chunk::<32>()?;
    let (signature, rest) = rest.split_first_chunk::<64>()?;
    let (seq, value) = rest.split_first_chunk::<8>()?;
    let seq = i64::try_from(u64::from_be_bytes(*seq)).ok()?;
    // BEP 44 signs the bencoded sequence and value, and Pkarr never salts.
    let mut signable = format!("3:seqi{seq}e1:v{}:", value.len()).into_bytes();
    signable.extend_from_slice(value);
    iroh_base::PublicKey::from_bytes(key)
        .ok()?
        .verify(&signable, &iroh_base::Signature::from_bytes(signature))
        .ok()?;
    Some(MutableItem::new_signed_unchecked(
        *key, *signature, value, seq, None,
    ))
}

/// Publishes signed Pkarr packets and republishes them until dropped.
///
/// One packet is held per key, so a publisher can serve several keys at once.
/// [`Self::set_raw`] replaces a key's packet, and [`Self::set_https`] replaces
/// the record of one name in it. A change is published immediately, and every
/// packet is republished every [`PKARR_REFRESH`].
///
/// Publishing runs in a background task owned by this handle. Dropping the
/// handle stops it, and the names expire from the DHT soon after.
///
/// # Examples
///
/// ```no_run
/// # use iroh_mainline_endpoint_discovery::PkarrPublisher;
/// # use n0_mainline::{Dht, SigningKey};
/// # fn main() -> n0_error::Result<()> {
/// let publisher = PkarrPublisher::new(Dht::client()?);
/// let key = SigningKey::from_bytes(&[7; 32]);
/// publisher.set_https(&key, None, "example.com")?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PkarrPublisher {
    state: Arc<State>,
    _task: Arc<AbortOnDropHandle<()>>,
}

#[derive(Debug)]
struct State {
    dht: Dht,
    packets: Mutex<HashMap<[u8; 32], Entry>>,
    changed: Notify,
    /// Counts edits, so a waiter can tell whether its own change is published.
    generation: Mutex<u64>,
    /// The newest generation that has been published successfully.
    published: watch::Sender<u64>,
    /// Held while publishing, so two rounds cannot race for a key.
    ///
    /// Mainline rejects a write whose sequence is not the newest it has seen.
    publishing: tokio::sync::Mutex<i64>,
}

#[derive(Debug)]
struct Entry {
    key: SigningKey,
    packet: Vec<u8>,
}

impl PkarrPublisher {
    /// Starts a publisher on `dht`, with no names yet.
    pub fn new(dht: Dht) -> Self {
        let state = Arc::new(State {
            dht,
            packets: Mutex::new(HashMap::new()),
            changed: Notify::new(),
            generation: Mutex::new(0),
            published: watch::channel(0).0,
            publishing: tokio::sync::Mutex::new(0),
        });
        let task = task::spawn({
            let state = state.clone();
            async move { state.run().await }
        });
        Self {
            state,
            _task: Arc::new(AbortOnDropHandle::new(task)),
        }
    }

    /// Publishes an `HTTPS` record under `key`, pointing at `target`.
    ///
    /// The record belongs to the app `app`, or with `None`, to the key's apex.
    /// Resolvers look up the apex for the bare key. `target` is a hostname
    /// without a scheme, port or path. The records of other names of the key
    /// stay. One packet holds the apex and about nine apps that point at
    /// content.
    ///
    /// # Errors
    ///
    /// Fails if `target` is not a hostname or the packet exceeds the BEP44
    /// size limit. Nothing changes then.
    pub fn set_https(&self, key: &SigningKey, app: Option<&AppName>, target: &str) -> Result<()> {
        n0_error::ensure_any!(
            is_hostname(target),
            "target must be a hostname, without a scheme, port, or path"
        );
        let public_key = key.verifying_key().to_bytes();
        let record = record_name(&public_key, app);
        let mut packets = self.state.packets.lock().expect("poisoned");
        let mut packet = match packets.get(&public_key) {
            Some(entry) => Packet::parse(&entry.packet).anyerr()?,
            None => Packet::new_reply(0),
        };
        packet
            .answers
            .retain(|answer| !is_https_named(answer, &record));
        packet.answers.push(ResourceRecord::new(
            Name::new(&record).anyerr()?,
            CLASS::IN,
            TTL,
            RData::HTTPS(HTTPS(SVCB::new(0, Name::new(target).anyerr()?))),
        ));
        let entry = Entry {
            key: key.clone(),
            packet: encode(&packet)?,
        };
        packets.insert(public_key, entry);
        drop(packets);
        self.state.edited();
        Ok(())
    }

    /// Publishes `hash` under `key`, as an apex `HTTPS` record on [`BLAKE3_DOMAIN`].
    ///
    /// The key then names content that a gateway serves directly, and the
    /// name survives the content changing.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::set_https`].
    pub fn set_blake3(&self, key: &SigningKey, hash: &[u8; 32]) -> Result<()> {
        self.set_https(key, None, &blake3_target(hash))
    }

    /// Publishes `hash` as the app `app` of `key`, served at `<app>-<key>.pkarr.net`.
    ///
    /// The apex and the other apps of the key stay. See [`AppName`].
    ///
    /// # Errors
    ///
    /// Fails like [`Self::set_https`].
    pub fn set_app(&self, key: &SigningKey, app: &AppName, hash: &[u8; 32]) -> Result<()> {
        self.set_https(key, Some(app), &blake3_target(hash))
    }

    /// Publishes `packet` under `key`, replacing anything set for it.
    ///
    /// Record names are not checked; resolvers only read records named for
    /// the key's own zone.
    ///
    /// # Errors
    ///
    /// Fails if the packet cannot be encoded or exceeds the BEP44 size limit.
    pub fn set_raw(&self, key: &SigningKey, packet: &Packet<'_>) -> Result<()> {
        let entry = Entry {
            key: key.clone(),
            packet: encode(packet)?,
        };
        self.state
            .packets
            .lock()
            .expect("poisoned")
            .insert(key.verifying_key().to_bytes(), entry);
        self.state.edited();
        Ok(())
    }

    /// Removes the `HTTPS` record of the app `app` of `public_key`, or with `None`, of its apex.
    ///
    /// The key's packet goes on without the record, so resolvers see it
    /// gone at the next round. The other names of the key stay. Returns
    /// whether the packet had the record.
    ///
    /// # Errors
    ///
    /// Fails if the stored packet cannot be read or encoded. Nothing changes then.
    pub fn remove_https(&self, public_key: &[u8; 32], app: Option<&AppName>) -> Result<bool> {
        let record = record_name(public_key, app);
        let mut packets = self.state.packets.lock().expect("poisoned");
        let Some(entry) = packets.get_mut(public_key) else {
            return Ok(false);
        };
        let mut packet = Packet::parse(&entry.packet).anyerr()?;
        let before = packet.answers.len();
        packet
            .answers
            .retain(|answer| !is_https_named(answer, &record));
        if packet.answers.len() == before {
            return Ok(false);
        }
        entry.packet = encode(&packet)?;
        drop(packets);
        self.state.edited();
        Ok(true)
    }

    /// Stops publishing the name of `public_key`.
    ///
    /// The DHT keeps serving it until the record expires.
    pub fn remove(&self, public_key: &[u8; 32]) -> bool {
        let removed = self
            .state
            .packets
            .lock()
            .expect("poisoned")
            .remove(public_key)
            .is_some();
        if removed {
            self.state.edited();
        }
        removed
    }

    /// Waits until everything set so far has been published at least once.
    ///
    /// Names set after this call may still be unpublished when it returns.
    pub async fn wait_published(&self) {
        let generation = *self.state.generation.lock().expect("poisoned");
        let mut published = self.state.published.subscribe();
        while *published.borrow() < generation {
            if published.changed().await.is_err() {
                return;
            }
        }
    }

    /// Publishes every name now, instead of waiting for the background task.
    ///
    /// # Errors
    ///
    /// Returns the first failure; the remaining names are still attempted by
    /// the background task.
    pub async fn publish_all(&self) -> Result<()> {
        self.state.publish_round().await
    }
}

impl State {
    /// Publishes every name, then waits for a change or the refresh interval.
    async fn run(&self) {
        loop {
            let delay = match self.publish_round().await {
                Ok(()) => PKARR_REFRESH,
                Err(err) => {
                    warn!(%err, "Pkarr publish failed");
                    RETRY
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = self.changed.notified() => {}
            }
        }
    }

    /// Records an edit and wakes the publishing task.
    fn edited(&self) {
        *self.generation.lock().expect("poisoned") += 1;
        self.changed.notify_one();
    }

    /// Signs and publishes every packet once.
    ///
    /// Returns the first failure, after attempting all of them.
    async fn publish_round(&self) -> Result<()> {
        let mut previous = self.publishing.lock().await;
        // Read the generation before publishing, so an edit made while this
        // round runs is not reported as published.
        let generation = *self.generation.lock().expect("poisoned");
        let mut result = Ok(());
        for item in self.sign_all(&mut previous)? {
            match self.dht.put_mutable(item.clone(), None).await {
                Ok(_) => debug!(
                    name = %pkarr_name(item.key()),
                    sequence = item.seq(),
                    "published Pkarr name"
                ),
                Err(err) if result.is_ok() => result = Err(err.into()),
                Err(_) => {}
            }
        }
        if result.is_ok() {
            self.published.send_replace(generation);
        }
        result
    }

    /// Signs the current packets, with a sequence number that always grows.
    fn sign_all(&self, previous: &mut i64) -> Result<Vec<MutableItem>> {
        // Mainline keeps the highest sequence it has seen, so a round that
        // lands in the same microsecond as the last one still has to count up.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .anyerr()?
            .as_micros() as i64;
        *previous = now.max(*previous + 1);
        let sequence = *previous;
        Ok(self
            .packets
            .lock()
            .expect("poisoned")
            .values()
            .map(|entry| MutableItem::new(&entry.key, &entry.packet, sequence, None))
            .collect())
    }
}

/// Returns the target host naming the content `hash`.
fn blake3_target(hash: &[u8; 32]) -> String {
    format!("{}.{BLAKE3_DOMAIN}", z32::encode(hash))
}

/// Returns whether `answer` is an `HTTPS` record named `name`.
fn is_https_named(answer: &ResourceRecord<'_>, name: &str) -> bool {
    matches!(answer.rdata, RData::HTTPS(_)) && answer.name.to_string().eq_ignore_ascii_case(name)
}

/// Encodes `packet`, and fails if it exceeds the BEP44 size limit.
fn encode(packet: &Packet<'_>) -> Result<Vec<u8>> {
    let bytes = packet.build_bytes_vec_compressed().anyerr()?;
    n0_error::ensure_any!(
        bytes.len() <= 1000,
        "DNS packet exceeds the BEP44 size limit"
    );
    Ok(bytes)
}

/// Returns whether `value` is a plain DNS hostname.
///
/// Publisher and gateway must agree on this, or a name a publisher accepts is
/// one the gateway will not serve.
pub fn is_hostname(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0_future::StreamExt;

    fn publisher() -> PkarrPublisher {
        PkarrPublisher::new(Dht::builder().no_bootstrap().port(0).build().unwrap())
    }

    #[test]
    fn signed_packets_roundtrip_and_reject_tampering() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let item = MutableItem::new(&key, b"packet", 1_700_000_000_000_000, None);
        let bytes = encode_signed_packet(&item).unwrap();
        assert_eq!(decode_signed_packet(&bytes), Some(item));
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decode_signed_packet(&tampered).is_none());
        let mut changed_seq = bytes.clone();
        changed_seq[96 + 7] ^= 1;
        assert!(decode_signed_packet(&changed_seq).is_none());
        assert!(decode_signed_packet(&bytes[..103]).is_none());
        // Pkarr has no salt and no negative sequences.
        assert!(
            encode_signed_packet(&MutableItem::new(&key, b"packet", 1, Some(b"salt"))).is_none()
        );
        assert!(encode_signed_packet(&MutableItem::new(&key, b"packet", -1, None)).is_none());
    }

    #[tokio::test]
    async fn rejects_targets_that_are_not_hostnames() {
        let publisher = publisher();
        let key = SigningKey::from_bytes(&[17; 32]);
        for target in ["https://example.com", "example.com/path", "localhost", "."] {
            assert!(publisher.set_https(&key, None, target).is_err(), "{target}");
        }
        let www: AppName = "www".parse().unwrap();
        assert!(publisher.set_https(&key, None, "example.com").is_ok());
        assert!(
            publisher
                .set_https(&key, Some(&www), "sub.example.com.")
                .is_ok()
        );
        assert!(publisher.set_blake3(&key, &[3; 32]).is_ok());
    }

    #[tokio::test]
    async fn set_https_keeps_the_other_records_of_a_raw_packet() {
        use simple_dns::rdata::TXT;

        let publisher = publisher();
        let key = SigningKey::from_bytes(&[32; 32]);
        let public = key.verifying_key().to_bytes();
        let zone = pkarr_name(&public);
        let upper = zone.to_uppercase();
        let mut packet = Packet::new_reply(0);
        packet.answers.push(ResourceRecord::new(
            Name::new(&zone).unwrap(),
            CLASS::IN,
            TTL,
            RData::TXT(TXT::new().with_string("note").unwrap()),
        ));
        packet.answers.push(ResourceRecord::new(
            Name::new(&upper).unwrap(),
            CLASS::IN,
            TTL,
            RData::HTTPS(HTTPS(SVCB::new(0, Name::new("old.example").unwrap()))),
        ));
        publisher.set_raw(&key, &packet).unwrap();
        publisher.set_blake3(&key, &[1; 32]).unwrap();

        let packets = publisher.state.packets.lock().unwrap();
        let packet = Packet::parse(&packets[&public].packet).unwrap();
        let kinds: Vec<_> = packet
            .answers
            .iter()
            .map(|answer| match &answer.rdata {
                RData::TXT(_) => "TXT".to_owned(),
                RData::HTTPS(https) => https.0.target.to_string(),
                _ => "other".to_owned(),
            })
            .collect();
        assert_eq!(kinds, ["TXT".to_owned(), blake3_target(&[1; 32])]);
    }

    #[tokio::test]
    async fn apps_keep_the_other_names_of_a_key() {
        let publisher = publisher();
        let key = SigningKey::from_bytes(&[31; 32]);
        let public = key.verifying_key().to_bytes();
        let zone = pkarr_name(&public);
        let records = || {
            let packets = publisher.state.packets.lock().unwrap();
            let packet = Packet::parse(&packets[&public].packet).unwrap();
            let mut records: Vec<(String, String)> = packet
                .answers
                .iter()
                .map(|record| {
                    let RData::HTTPS(https) = &record.rdata else {
                        panic!("expected an HTTPS record")
                    };
                    (record.name.to_string(), https.0.target.to_string())
                })
                .collect();
            records.sort();
            records
        };
        let chat: AppName = "chat".parse().unwrap();
        publisher.set_blake3(&key, &[1; 32]).unwrap();
        publisher.set_app(&key, &chat, &[2; 32]).unwrap();
        publisher.set_app(&key, &chat, &[3; 32]).unwrap();
        let mut expected = vec![
            (zone.clone(), blake3_target(&[1; 32])),
            (format!("chat.{zone}"), blake3_target(&[3; 32])),
        ];
        expected.sort();
        assert_eq!(records(), expected);

        assert!(publisher.remove_https(&public, Some(&chat)).unwrap());
        assert!(!publisher.remove_https(&public, Some(&chat)).unwrap());
        assert_eq!(records(), [(zone.clone(), blake3_target(&[1; 32]))]);
        publisher.set_app(&key, &chat, &[3; 32]).unwrap();
        assert_eq!(records(), expected);

        // The packet holds the apex and about nine apps. The app over the
        // size limit fails and leaves the packet as it was.
        let app = |index: u8| format!("app{index}").parse::<AppName>().unwrap();
        let mut added = 0;
        while publisher
            .set_app(&key, &app(added), &[added + 10; 32])
            .is_ok()
        {
            added += 1;
        }
        let apps = usize::from(added) + 1;
        assert!((8..=10).contains(&apps), "{apps}");
        let full = records();
        assert!(
            !full
                .iter()
                .any(|(name, _)| name.starts_with(&format!("app{added}.")))
        );
        assert_eq!(full.len(), apps + 1);
    }

    #[tokio::test]
    async fn publishes_several_names_and_updates_them() {
        let network = n0_mainline::Testnet::new(3).await.unwrap();
        let node = || {
            Dht::builder()
                .bootstrap(&network.bootstrap)
                .port(0)
                .build()
                .unwrap()
        };
        let publisher = PkarrPublisher::new(node());
        let site = SigningKey::from_bytes(&[23; 32]);
        let content = SigningKey::from_bytes(&[24; 32]);
        publisher.set_https(&site, None, "example.com").unwrap();
        publisher.set_blake3(&content, &[5; 32]).unwrap();
        publisher.publish_all().await.unwrap();

        let reader = node();
        assert_eq!(target_of(&reader, &site).await, "example.com");
        assert_eq!(
            target_of(&reader, &content).await,
            format!("{}.{BLAKE3_DOMAIN}", z32::encode(&[5; 32]))
        );

        // A new target replaces the old one under the same name.
        publisher.set_blake3(&content, &[6; 32]).unwrap();
        publisher.publish_all().await.unwrap();
        assert_eq!(
            target_of(&reader, &content).await,
            format!("{}.{BLAKE3_DOMAIN}", z32::encode(&[6; 32]))
        );

        assert!(publisher.remove(&content.verifying_key().to_bytes()));
        assert!(!publisher.remove(&content.verifying_key().to_bytes()));

        // The background task publishes edits on its own.
        let late = SigningKey::from_bytes(&[25; 32]);
        publisher.set_https(&late, None, "late.example").unwrap();
        tokio::time::timeout(Duration::from_secs(10), publisher.wait_published())
            .await
            .expect("publishing a new name timed out");
        assert_eq!(target_of(&reader, &late).await, "late.example");
    }

    /// Resolves the newest packet for `key` and returns its HTTPS target.
    async fn target_of(dht: &Dht, key: &SigningKey) -> String {
        let public = key.verifying_key().to_bytes();
        let mut items = dht.get_mutable(&public, None, None).await.unwrap();
        let mut newest: Option<MutableItem> = None;
        while let Some(item) = items.next().await {
            if newest.as_ref().is_none_or(|old| item.seq() > old.seq()) {
                newest = Some(item);
            }
        }
        let newest = newest.expect("record not found");
        let packet = Packet::parse(newest.value()).unwrap();
        assert_eq!(packet.answers[0].name.to_string(), pkarr_name(&public));
        let RData::HTTPS(https) = &packet.answers[0].rdata else {
            panic!("expected an HTTPS record")
        };
        https.0.target.to_string()
    }
}
