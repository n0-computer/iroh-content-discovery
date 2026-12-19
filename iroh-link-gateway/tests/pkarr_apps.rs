//! A Pkarr key publishes its apex and apps, and each app is a site of its own.

mod common;

#[cfg(feature = "cache")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "cache")]
use common::store::{close, temp_cache, until_offline};
use common::{Network, Provider, client, get, serve, within};
use iroh_blobs::Hash;
use iroh_link_gateway::{AppName, Gateway, PkarrName};
#[cfg(feature = "cache")]
use iroh_link_gateway::{Offline, Site};
#[cfg(feature = "cache")]
use iroh_mainline_endpoint_discovery::BLAKE3_DOMAIN;
use iroh_mainline_endpoint_discovery::PkarrPublisher;
#[cfg(feature = "cache")]
use n0_mainline::MutableItem;
use n0_mainline::SigningKey;
use reqwest::StatusCode;
#[cfg(feature = "cache")]
use simple_dns::{
    CLASS, Packet, ResourceRecord,
    rdata::{HTTPS, RData, SVCB},
};

/// An apex and its app `chat`, published by one publisher in the key's one packet.
#[cfg_attr(not(feature = "cache"), expect(dead_code))]
struct Apps {
    network: Network,
    provider: Provider,
    key: SigningKey,
    app: AppName,
    apex: Hash,
    chat: Hash,
    _publisher: PkarrPublisher,
}

impl Apps {
    async fn new() -> Self {
        let network = Network::new().await;
        let provider = Provider::new().await;
        let apex_page = provider.add(&b"<p>apex</p>"[..]).await;
        let apex = provider.collection(&[("index.html", apex_page)]).await;
        let chat_page = provider.add(&b"<p>chat</p>"[..]).await;
        let chat = provider.collection(&[("index.html", chat_page)]).await;
        network.announce(&provider, &[apex, chat]).await;
        let key = SigningKey::from_bytes(&[9; 32]);
        let app: AppName = "chat".parse().unwrap();
        let publisher = PkarrPublisher::new(network.node());
        publisher.set_blake3(&key, apex.as_bytes()).unwrap();
        publisher.set_app(&key, &app, chat.as_bytes()).unwrap();
        publisher.publish_all().await.unwrap();
        Self {
            network,
            provider,
            key,
            app,
            apex,
            chat,
            _publisher: publisher,
        }
    }

    fn name(&self, app: Option<AppName>) -> PkarrName {
        PkarrName {
            key: iroh::PublicKey::from_bytes(self.key.verifying_key().as_bytes()).unwrap(),
            app,
        }
    }

    /// Checks that the gateway at `base` serves the apex and the app by path and by origin.
    async fn assert_gateway_serves(&self, base: &str) {
        let apex = self.name(None);
        assert_eq!(
            get(&format!("{base}/pkarr/{apex}/")).await.as_ref(),
            b"<p>apex</p>"
        );
        let app = self.name(Some(self.app));
        assert_eq!(
            get(&format!("{base}/pkarr/{app}/")).await.as_ref(),
            b"<p>chat</p>"
        );

        let addr: std::net::SocketAddr = base.trim_start_matches("http://").parse().unwrap();
        let host = format!("{app}.pkarr.localhost");
        let origin = reqwest::Client::builder()
            .no_proxy()
            .resolve(&host, addr)
            .build()
            .unwrap();
        let res = origin
            .get(format!("http://{host}:{}/", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.bytes().await.unwrap().as_ref(), b"<p>chat</p>");

        let res = client()
            .get(format!("{base}/pkarr/other-{apex}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn apps_of_a_key_are_served_by_path_and_by_origin() {
    within(90, async {
        let apps = Apps::new().await;
        let endpoint = apps.provider.client().await;
        let gateway = Gateway::new(endpoint, apps.network.resolver().await);
        apps.assert_gateway_serves(&serve(gateway).await).await;
    })
    .await;
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn apps_of_a_key_are_cached_and_kept_offline_on_their_own() {
    within(90, async {
        let apps = Apps::new().await;
        let (_dir, cache) = temp_cache().await;
        let endpoint = apps.provider.client().await;
        let resolver = Some(apps.network.resolver().await);
        let gateway = Gateway::with_cache(endpoint, resolver, cache.clone());
        apps.assert_gateway_serves(&serve(gateway.clone()).await)
            .await;

        // The key's record stays while another of its names has cached content.
        let encoded = apps.name(None).to_string();
        let site = Site::Name(apps.name(Some(apps.app)));
        assert_eq!(site.to_string(), format!("chat-{encoded}.pkarr"));
        let apex_site = Site::Name(apps.name(None));
        let tags = cache.store().tags();
        let record = format!("pkarr/{encoded}");
        gateway.forget(&site).await.unwrap();
        assert!(gateway.site(&apex_site).await.unwrap().last_used.is_some());
        assert!(tags.get(&record).await.unwrap().is_some());

        // The app goes offline on its own, under a record tag of its own.
        gateway.set_offline(&site, true).await.unwrap();
        assert_eq!(
            until_offline(&gateway, &site).await.version,
            Some(apps.chat)
        );
        let tag = format!("offline-record/chat-{encoded}");
        assert!(tags.get(tag).await.unwrap().is_some());
        let apex_info = gateway.site(&apex_site).await.unwrap();
        assert_eq!(apex_info.offline, Offline::Off);
        assert_eq!(apex_info.version, Some(apps.apex));

        // The key's record stays while one of its names is offline.
        gateway.forget(&apex_site).await.unwrap();
        assert!(tags.get(&record).await.unwrap().is_some());
        gateway.forget(&site).await.unwrap();
        assert!(tags.get(&record).await.unwrap().is_none());
        close(&cache).await;
    })
    .await;
}

/// Publishes a packet of `key` with its apex at `apex` and its app `app` at `content`.
///
/// The records have a TTL of 0, so the gateway looks the key up on each request.
#[cfg(feature = "cache")]
async fn publish(
    network: &Network,
    key: &SigningKey,
    apex: Hash,
    (app, content): (AppName, Hash),
    sequence: i64,
) {
    let zone = z32::encode(key.verifying_key().as_bytes());
    let target = |root: Hash| format!("{}.{BLAKE3_DOMAIN}", z32::encode(root.as_bytes()));
    let records = [
        (zone.clone(), target(apex)),
        (format!("{app}.{zone}"), target(content)),
    ];
    let mut packet = Packet::new_reply(0);
    for (name, target) in &records {
        packet.answers.push(ResourceRecord::new(
            name.as_str().try_into().unwrap(),
            CLASS::IN,
            0,
            RData::HTTPS(HTTPS(SVCB::new(0, target.as_str().try_into().unwrap()))),
        ));
    }
    let bytes = packet.build_bytes_vec_compressed().unwrap();
    let item = MutableItem::new(key, &bytes, sequence, None);
    network.node().put_mutable(item, None).await.unwrap();
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn a_lookup_for_the_apex_updates_an_offline_app() {
    within(90, apex_lookup_updates_app()).await;
}

#[cfg(feature = "cache")]
async fn apex_lookup_updates_app() {
    let network = Network::new().await;
    let provider = Provider::new().await;
    let apex_page = provider.add(&b"<p>apex</p>"[..]).await;
    let apex = provider.collection(&[("index.html", apex_page)]).await;
    let one_page = provider.add(&b"<p>one</p>"[..]).await;
    let one = provider.collection(&[("index.html", one_page)]).await;
    let two_page = provider.add(&b"<p>two</p>"[..]).await;
    let two = provider.collection(&[("index.html", two_page)]).await;
    network.announce(&provider, &[apex, one, two]).await;

    let key = SigningKey::from_bytes(&[11; 32]);
    let app: AppName = "chat".parse().unwrap();
    let sequence = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    publish(&network, &key, apex, (app, one), sequence).await;
    let (_dir, cache) = temp_cache().await;
    let endpoint = provider.client().await;
    let resolver = Some(network.resolver().await);
    let gateway = Gateway::with_cache(endpoint, resolver, cache.clone());
    let site = Site::Name(PkarrName {
        key: iroh::PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap(),
        app: Some(app),
    });
    gateway.set_offline(&site, true).await.unwrap();
    assert_eq!(until_offline(&gateway, &site).await.version, Some(one));

    // The app moves, and only the apex is visited.
    publish(&network, &key, apex, (app, two), sequence + 1).await;
    let base = serve(gateway.clone()).await;
    let encoded = z32::encode(key.verifying_key().as_bytes());
    assert_eq!(
        get(&format!("{base}/pkarr/{encoded}/")).await.as_ref(),
        b"<p>apex</p>"
    );
    let tags = cache.store().tags();
    let tag = format!("offline/{site}");
    tokio::time::timeout(Duration::from_secs(30), async {
        while tags.get(&tag).await.unwrap().map(|tag| tag.hash) != Some(two) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the offline app was not updated");
    close(&cache).await;
}
