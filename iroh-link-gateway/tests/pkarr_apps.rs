//! A Pkarr key publishes its apex and apps, and each app is a site of its own.

mod common;

use std::net::SocketAddr;

use common::{Network, Provider, client, close, get, serve, temp_cache, until_offline, within};
use iroh_link_gateway::{AppName, Gateway, Offline, PkarrName, Site};
use iroh_mainline_endpoint_discovery::PkarrPublisher;
use n0_mainline::SigningKey;
use reqwest::StatusCode;

#[tokio::test]
async fn apps_of_a_key_are_sites_of_their_own() {
    within(90, apps_of_a_key()).await;
}

async fn apps_of_a_key() {
    let network = Network::new().await;
    let provider = Provider::new().await;
    let apex_page = provider.add(&b"<p>apex</p>"[..]).await;
    let apex = provider.collection(&[("index.html", apex_page)]).await;
    let chat_page = provider.add(&b"<p>chat</p>"[..]).await;
    let chat = provider.collection(&[("index.html", chat_page)]).await;
    network.announce(&provider, &[apex, chat]).await;

    // One publisher holds the apex and the app in the key's one packet.
    let key = SigningKey::from_bytes(&[9; 32]);
    let app: AppName = "chat".parse().unwrap();
    let publisher = PkarrPublisher::new(network.node());
    publisher.set_blake3(&key, apex.as_bytes()).unwrap();
    publisher.set_app(&key, &app, chat.as_bytes()).unwrap();
    publisher.publish_all().await.unwrap();

    let (_dir, cache) = temp_cache().await;
    let endpoint = provider.client().await;
    let resolver = Some(network.resolver().await);
    let gateway = Gateway::with_cache(endpoint, resolver, cache.clone());
    let base = serve(gateway.clone()).await;
    let encoded = z32::encode(key.verifying_key().as_bytes());
    assert_eq!(
        get(&format!("{base}/pkarr/{encoded}/")).await.as_ref(),
        b"<p>apex</p>"
    );
    assert_eq!(
        get(&format!("{base}/pkarr/chat-{encoded}/")).await.as_ref(),
        b"<p>chat</p>"
    );

    // The app has its own origin.
    let addr: SocketAddr = base.trim_start_matches("http://").parse().unwrap();
    let host = format!("chat-{encoded}.pkarr.localhost");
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

    // An app that the packet does not name has no target.
    let res = client()
        .get(format!("{base}/pkarr/other-{encoded}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // The app goes offline on its own, under a record tag of its own.
    let name = PkarrName {
        key: iroh::PublicKey::from_bytes(key.verifying_key().as_bytes()).unwrap(),
        app: Some(app),
    };
    let site = Site::Name(name);
    assert_eq!(site.to_string(), format!("chat-{encoded}.pkarr"));
    gateway.set_offline(&site, true).await.unwrap();
    assert_eq!(until_offline(&gateway, &site).await.version, Some(chat));
    let tags = cache.store().tags();
    let tag = format!("offline-record/chat-{encoded}");
    assert!(tags.get(tag).await.unwrap().is_some());
    let apex_site = Site::Name(PkarrName { app: None, ..name });
    let apex_info = gateway.site(&apex_site).await.unwrap();
    assert_eq!(apex_info.offline, Offline::Off);
    assert_eq!(apex_info.version, Some(apex));

    // The key's record stays while one of its names is offline.
    let record = format!("pkarr/{encoded}");
    assert!(tags.get(&record).await.unwrap().is_some());
    gateway.forget(&apex_site).await.unwrap();
    assert!(tags.get(&record).await.unwrap().is_some());
    gateway.forget(&site).await.unwrap();
    assert!(tags.get(&record).await.unwrap().is_none());
    close(&cache).await;
}
