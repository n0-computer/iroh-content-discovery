//! HTTP -> Mainline -> signed index server -> real iroh-blobs integration tests.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use iroh::{Endpoint, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router};
use iroh_blobs::{BlobsProtocol, Hash, format::collection::Collection, store::mem::MemStore};
use iroh_link_gateway::Gateway;
use iroh_mainline_endpoint_discovery::{AddrIndex, Resolver, infohash_from_blake3};
use n0_mainline::Dht;
use reqwest::{Client, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use udp_addr_index::{Limits, Server};

mod common;

use common::assert_error_page_csp;

/// reqwest 0.13 builds rustls without a crypto provider here, so install one
/// before building a client.
fn client_builder() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
}

/// Path separator in listing headings.
const SEP: &str = "&nbsp;/&nbsp;<wbr>";

#[tokio::test]
async fn streams_video_and_ranges_through_discovery() {
    tokio::time::timeout(Duration::from_secs(60), run())
        .await
        .expect("gateway integration timed out");
}

async fn run() {
    let network = n0_mainline::Testnet::new(3).await.unwrap();
    let node = || {
        Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap()
    };
    let server = Server::new(Limits::for_tests());
    let server_handle = server.attach(node()).await.unwrap();
    let server_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, server_handle.local_addr().port());

    // A blob larger than the Bao block size, with an MP4 ftyp header.
    let mut video: Vec<u8> = (0..512 * 1024 + 123).map(|n| (n % 251) as u8).collect();
    video[..24].copy_from_slice(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom");
    let text = b"hello from a discovered peer\n".to_vec();
    let store = MemStore::new();
    let video_tag = store.blobs().add_bytes(video.clone()).await.unwrap();
    let text_tag = store.blobs().add_bytes(text.clone()).await.unwrap();
    let empty_tag = store.blobs().add_bytes(Vec::new()).await.unwrap();
    let aligned_raw = [b'x'; 32];
    let aligned_tag = store.blobs().add_bytes(aligned_raw.to_vec()).await.unwrap();
    let unannounced_tag = store
        .blobs()
        .add_bytes(b"only in collection".to_vec())
        .await
        .unwrap();
    let markdown = "# Uebersicht\n\nnaive cafe, gru\u{00df}e, \u{2713}\n"
        .as_bytes()
        .to_vec();
    let markdown_tag = store.blobs().add_bytes(markdown.clone()).await.unwrap();
    let collection = Collection::from_iter([
        ("notes/readme.md", markdown_tag.hash),
        ("notes/hello world.txt", text_tag.hash),
        ("notes/deep/more.txt", text_tag.hash),
        // Both a file and a index prefix.
        ("dual", text_tag.hash),
        ("dual/inner.txt", markdown_tag.hash),
        ("video.mp4", video_tag.hash),
        ("site/index.html", text_tag.hash),
        ("site/style.css", text_tag.hash),
        ("media/video.mp4", video_tag.hash),
        ("site/<unsafe>.txt", unannounced_tag.hash),
    ]);
    let collection_tag = collection.store(&store).await.unwrap();
    // A website: `index.html` at the top level, served instead of a listing.
    let website =
        Collection::from_iter([("index.html", text_tag.hash), ("style.css", text_tag.hash)]);
    let website_tag = website.store(&store).await.unwrap();
    let provider = Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let provider_router = Router::builder(provider.clone())
        .accept(iroh_blobs::ALPN, BlobsProtocol::new(&store, None))
        .spawn();
    let publisher_dht = node();
    let index = AddrIndex::udp(publisher_dht.clone(), server_addr)
        .await
        .unwrap();
    index.publish(provider.secret_key()).await.unwrap();
    for hash in [
        video_tag.hash,
        text_tag.hash,
        empty_tag.hash,
        aligned_tag.hash,
        collection_tag.hash(),
        website_tag.hash(),
    ] {
        let infohash = infohash_from_blake3(&blake3::Hash::from_bytes(*hash.as_bytes()));
        publisher_dht
            .announce_peer(infohash.into(), None)
            .await
            .unwrap();
    }
    let client_endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(MemoryLookup::from_endpoint_info([provider.addr()]))
        .bind()
        .await
        .unwrap();
    let gateway_dht = node();
    let index = AddrIndex::udp(gateway_dht.clone(), server_addr)
        .await
        .unwrap();
    let resolver = Resolver::new(gateway_dht, index);
    let gateway = Gateway::new(client_endpoint.clone(), resolver);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let base = format!("http://{listen_addr}");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        gateway
            .serve(listener, async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    let client = client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let no_redirect = client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let url = |hash: Hash| format!("{base}/blake3/{}", z32::encode(hash.as_bytes()));
    let video_url = url(video_tag.hash);
    let collection_hash = z32::encode(collection_tag.hash().as_bytes());
    let collection_url = format!("{base}/blake3/{collection_hash}");

    let res = client.get(&collection_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let index = res.text().await.unwrap();
    // Listings follow the system's light or dark setting from the first paint.
    assert!(index.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
    assert!(index.contains(&format!("href=\"/blake3/{collection_hash}/site/\"")));
    assert!(index.contains(&format!("href=\"/blake3/{collection_hash}/media/\"")));
    // A directory with an `index.html` serves it instead of a listing.
    let res = client
        .get(format!("{collection_url}/site/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    // Without its slash, relative links in the page would resolve against the
    // parent, so the directory URL redirects first and keeps the query.
    let res = no_redirect
        .get(format!("{collection_url}/site?x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        res.headers()["location"],
        format!("/blake3/{collection_hash}/site/?x=1")
    );
    // `?download` saves the page under its own name.
    let res = client
        .get(format!("{collection_url}/site/?download"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.headers()["content-disposition"],
        "attachment; filename=\"index.html\"; filename*=UTF-8''index.html"
    );
    // `?listing` lists the directory anyway, and its links keep the flag.
    for suffix in ["/site?listing", "/site/?listing"] {
        let res = no_redirect
            .get(format!("{collection_url}{suffix}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{suffix}");
        let index = res.text().await.unwrap();
        assert!(index.contains(&format!("/blake3/{collection_hash}/site/index.html")));
        assert!(index.contains("&lt;unsafe&gt;.txt"));
        assert!(index.contains("site/%3Cunsafe%3E.txt"));
        assert!(index.contains(&format!("href=\"/blake3/{collection_hash}/?listing\">../")));
        assert!(index.contains("<a href=\"?sizes&amp;listing\">Fetch sizes</a>"));
    }
    // An `index.html` at the top level makes the root URL a page too.
    let website_hash = z32::encode(website_tag.hash().as_bytes());
    let website_url = format!("{base}/blake3/{website_hash}");
    let res = no_redirect.get(&website_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        res.headers()["location"],
        format!("/blake3/{website_hash}/")
    );
    assert_eq!(
        res.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    let res = client.get(&website_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.url().path(), format!("/blake3/{website_hash}/"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = no_redirect
        .get(format!("{website_url}?listing"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!("href=\"/blake3/{website_hash}/index.html\"")));
    assert!(html.contains(&format!("href=\"/blake3/{website_hash}/style.css\"")));
    let res = client.head(&collection_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
    let res = client.get(url(aligned_tag.hash)).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), aligned_raw);
    let res = client
        .get(format!("{base}/blake3/{collection_hash}/site/index.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // All paths share one origin, so pages served there are sandboxed.
    assert_eq!(
        res.headers()["content-security-policy"],
        "sandbox allow-downloads"
    );
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client
        .get(format!("{collection_url}/notes/readme.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.headers()["content-type"],
        "text/markdown; charset=utf-8"
    );
    assert_eq!(res.bytes().await.unwrap().as_ref(), markdown);
    // `?download` saves the file under its collection name.
    let res = client
        .get(format!("{collection_url}/notes/hello%20world.txt?download"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()["content-disposition"],
        "attachment; filename=\"hello world.txt\"; filename*=UTF-8''hello%20world.txt"
    );
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    // On a collection root, `?download` saves the hash sequence itself.
    let res = client
        .get(format!("{collection_url}?download"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains(&collection_hash)
    );
    assert!(!res.text().await.unwrap().contains("<h1>"));
    let res = client
        .get(format!("{}?download", url(video_tag.hash)))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.headers()["content-disposition"],
        format!(
            "attachment; filename=\"{0}\"; filename*=UTF-8''{0}",
            z32::encode(video_tag.hash.as_bytes())
        )
    );
    // A name that is also a index prefix lists, with or without a slash.
    for suffix in ["/dual", "/dual/"] {
        let res = client
            .get(format!("{collection_url}{suffix}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{suffix}");
        let html = res.text().await.unwrap();
        assert!(
            html.contains(&format!(
                "href=\"/blake3/{collection_hash}/dual/inner.txt\""
            )),
            "{suffix}"
        );
    }
    let res = client
        .get(format!("{collection_url}/dual/inner.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), markdown);
    // `?tree` states that the root is a collection, without detecting it.
    let res = client
        .get(format!("{collection_url}?tree"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!("href=\"/blake3/{collection_hash}/site/\"")));
    let res = client
        .get(format!(
            "{base}/blake3/{}?tree",
            z32::encode(text_tag.hash.as_bytes())
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let res = client
        .get(format!("{collection_url}/site/style.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "text/css; charset=utf-8");
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client
        .get(format!("{collection_url}/site/%3Cunsafe%3E.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"only in collection");
    let res = client
        .get(format!("{collection_url}/media/video.mp4"))
        .header("range", "bytes=1023-1030")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(res.bytes().await.unwrap().as_ref(), &video[1023..1031]);
    let res = client
        .head(format!("{collection_url}/media/video.mp4"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-length"], video.len().to_string());
    let res = client
        .get(format!("{collection_url}/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let res = client.get(&video_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // A hash URL names the bytes, so the response never changes.
    assert_eq!(
        res.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(res.headers()["content-type"], "video/mp4");
    assert_eq!(res.headers()["accept-ranges"], "bytes");
    assert_eq!(res.content_length(), Some(video.len() as u64));
    let etag = res.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(res.bytes().await.unwrap().as_ref(), video);

    for (range, start, end) in [
        ("bytes=0-0", 0, 1),
        ("bytes=1023-32770", 1023, 32771),
        ("bytes=520000-", 520000, video.len()),
        ("bytes=-123", video.len() - 123, video.len()),
        ("bytes=524400-999999", 524400, video.len()),
    ] {
        let res = client
            .get(&video_url)
            .header("range", range)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(res.headers()["content-type"], "video/mp4");
        assert_eq!(
            res.headers()["content-range"],
            format!("bytes {start}-{}/{}", end - 1, video.len())
        );
        assert_eq!(res.content_length(), Some((end - start) as u64));
        assert_eq!(res.bytes().await.unwrap().as_ref(), &video[start..end]);
    }
    for range in ["bytes=999999-", "bytes=-0"] {
        let res = client
            .get(&video_url)
            .header("range", range)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            res.headers()["content-range"],
            format!("bytes */{}", video.len())
        );
    }
    // HEAD ignores Range and returns full metadata with no body.
    let res = client
        .head(&video_url)
        .header("range", "bytes=0-0")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-length"], video.len().to_string());
    assert!(res.bytes().await.unwrap().is_empty());
    for range in ["nonsense"] {
        let res = client
            .get(&video_url)
            .header("range", range)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.bytes().await.unwrap().as_ref(), video);
    }
    let res = client
        .get(&video_url)
        .header("range", "bytes=0-0,1023-1025,-2,999999-")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert!(res.headers().get("content-range").is_none());
    let content_type = res.headers()["content-type"].to_str().unwrap();
    let boundary = content_type
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap()
        .to_owned();
    let length = res.content_length().unwrap();
    let body = res.bytes().await.unwrap();
    let mut expected = Vec::new();
    for range in [0..1, 1023..1026, video.len() - 2..video.len()] {
        expected.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: video/mp4\r\nContent-Range: bytes {}-{}/{}\r\n\r\n",
                range.start,
                range.end - 1,
                video.len()
            )
            .as_bytes(),
        );
        expected.extend_from_slice(&video[range]);
        expected.extend_from_slice(b"\r\n");
    }
    expected.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    assert_eq!(body.as_ref(), expected);
    assert_eq!(body.len() as u64, length);
    let res = client
        .get(&video_url)
        .header("range", "bytes=0-0")
        .header("if-range", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(res.bytes().await.unwrap().len(), 1);
    let res = client
        .get(&video_url)
        .header("range", "bytes=0-0")
        .header("if-range", "\"other\"")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), video);
    let res = client
        .get(&video_url)
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert!(res.bytes().await.unwrap().is_empty());
    let res = client.get(url(text_tag.hash)).send().await.unwrap();
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client.get(url(empty_tag.hash)).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.content_length(), Some(0));
    assert!(res.bytes().await.unwrap().is_empty());
    let res = client
        .get(url(empty_tag.hash))
        .header("range", "bytes=0-0")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    let res = client
        .get(format!("{base}/blake3/not-a-hash"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let not_announced = Hash::new(b"not announced");
    let res = client.get(url(not_announced)).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.headers()["retry-after"], "10");
    assert_eq!(res.headers()["content-type"], "text/plain; charset=utf-8");
    assert!(
        res.text()
            .await
            .unwrap()
            .contains(&z32::encode(not_announced.as_bytes()))
    );
    // The remembered miss answers without a lookup.
    let started = std::time::Instant::now();
    let res = client
        .get(url(not_announced))
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.headers()["retry-after"], "10");
    assert_error_page_csp(&res);
    let html = res.text().await.unwrap();
    assert!(html.contains("This content isn't available right now"));
    assert!(html.contains("location.reload()"));
    let res = client.head(url(not_announced)).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.headers()["retry-after"], "10");
    let res = client
        .get(format!("{}?download", url(not_announced)))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.headers()["retry-after"], "10");
    let res = client
        .request(reqwest::Method::OPTIONS, &video_url)
        .header("origin", "http://example.com")
        .header("access-control-request-method", "GET")
        .header("access-control-request-headers", "range")
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert_eq!(res.headers()["access-control-allow-origin"], "*");

    let tree = format!("/blake3/{collection_hash}");
    let collection_url = format!("{base}{tree}");
    for top in [collection_url.clone(), format!("{collection_url}/")] {
        let res = client.get(&top).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
        let html = res.text().await.unwrap();
        assert!(html.contains(&format!("href=\"{tree}/notes/\"")));
        assert!(html.contains(&format!("href=\"{tree}/video.mp4\"")));
        assert!(!html.contains("hello"));
        assert!(html.contains("<a href=\"?sizes\">Fetch sizes</a>"));
        assert!(html.contains(&format!("<h1>{}{SEP}</h1>", collection_hash)));
    }
    let res = client
        .get(format!("{collection_url}?sizes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = res.text().await.unwrap();
    assert!(!html.contains("Fetch sizes"));
    assert!(html.contains(&format!("href=\"{tree}/notes/?sizes\"")));
    assert!(html.contains(&format!(
        "<td class=\"size\">{:.1} KiB</td>",
        video.len() as f64 / 1024.0
    )));
    let res = client
        .get(format!("{collection_url}/notes/?sizes"))
        .send()
        .await
        .unwrap();
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!("href=\"{tree}/?sizes\">../")));
    assert!(html.contains(&format!(
        "<h1><a href=\"{tree}/?sizes\">{}</a>{SEP}notes{SEP}</h1>",
        collection_hash
    )));
    assert!(html.contains(&format!("<td class=\"size\">{} B</td>", text.len())));
    let res = client
        .get(format!("{collection_url}/notes/deep/"))
        .send()
        .await
        .unwrap();
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!(
        "<h1><a href=\"{tree}/\">{}</a>{SEP}<a href=\"{tree}/notes/\">notes</a>{SEP}deep{SEP}</h1>",
        collection_hash
    )));
    assert!(html.contains("more.txt"));
    let res = client
        .get(format!("{collection_url}/notes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!("href=\"{tree}/\">../")));
    assert!(html.contains(&format!("href=\"{tree}/notes/hello%20world.txt\"")));
    assert!(html.contains(&format!(
        "href=\"{tree}/notes/hello%20world.txt?download\">Download</a>"
    )));
    assert!(!html.contains("video.mp4"));
    let res = client
        .get(format!("{collection_url}/notes/hello%20world.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client
        .get(format!("{collection_url}/video.mp4"))
        .header("range", "bytes=1023-32770")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(res.headers()["content-type"], "video/mp4");
    assert_eq!(res.bytes().await.unwrap().as_ref(), &video[1023..32771]);
    let res = client
        .get(format!("{collection_url}/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = client
        .get(format!(
            "{base}/blake3/{}/",
            z32::encode(text_tag.hash.as_bytes())
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let page_load = |url: String| {
        no_redirect
            .get(url)
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
    };
    let notes = format!(
        "http://blake3-{collection_hash}.localhost:{}/notes/?sizes",
        listen_addr.port()
    );
    let res = page_load(format!("{collection_url}/notes/?sizes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers()["location"], notes);
    let res = no_redirect
        .head(format!("{collection_url}/notes/?sizes"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers()["location"], notes);
    for host in ["[::1]", "localhost.", "LOCALHOST"] {
        let res = page_load(format!("{collection_url}/notes/?sizes"))
            .header("host", format!("{host}:{}", listen_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT, "{host}");
        assert_eq!(res.headers()["location"], notes, "{host}");
    }
    let first = collection_hash.as_bytes()[0];
    let encoded = format!("%{first:02X}{}", &collection_hash[1..]);
    let res = page_load(format!("{base}/blake3/{encoded}/notes/?sizes"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers()["location"], notes);
    let res = page_load(format!("{collection_url}/notes/?sizes"))
        .header("host", format!("127.0.0.2:{}", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()["content-security-policy"],
        "sandbox allow-downloads"
    );
    let res = no_redirect
        .post(format!("{collection_url}/notes/"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

    let res = page_load(format!("{collection_url}/notes/hello%20world.txt?download"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()["content-security-policy"],
        "sandbox allow-downloads"
    );

    // `blake3-{z32}.localhost` serves the same content with its own origin.
    let video_hash = z32::encode(video_tag.hash.as_bytes());
    let subdomain = |hash: &str| format!("blake3-{hash}.localhost");
    let dotted = format!("{video_hash}.blake3.localhost");
    let client = client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .resolve(&dotted, listen_addr)
        .resolve(&subdomain(&collection_hash), listen_addr)
        .resolve(&subdomain(&video_hash), listen_addr)
        .resolve(&subdomain(&website_hash), listen_addr)
        .resolve("other.localhost", listen_addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let origin = |hash: &str| format!("http://{}:{}", subdomain(hash), listen_addr.port());
    let site = origin(&collection_hash);
    let res = client.get(format!("{site}/")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // A subdomain is its own origin, so its pages are not sandboxed.
    assert!(res.headers().get("content-security-policy").is_none());
    let html = res.text().await.unwrap();
    assert!(html.contains("href=\"/site/\""));
    assert!(html.contains("href=\"/video.mp4\""));
    assert!(!html.contains("/blake3/"));
    let res = client
        .get(format!("{site}/missing.txt"))
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_error_page_csp(&res);
    assert!(!res.text().await.unwrap().contains("location.reload()"));
    let res = client
        .get(format!("{site}/notes/?sizes"))
        .send()
        .await
        .unwrap();
    let html = res.text().await.unwrap();
    assert!(html.contains(&format!(
        "<h1><a href=\"/?sizes\">{collection_hash}</a>{SEP}notes{SEP}</h1>"
    )));
    assert!(html.contains("href=\"/notes/hello%20world.txt\""));
    assert!(html.contains(&format!("<td class=\"size\">{} B</td>", text.len())));
    // A subdomain's root is `/`, so its `index.html` is served without a redirect.
    let res = client
        .get(format!("{}/", origin(&website_hash)))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client.get(format!("{site}/site")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(res.headers()["location"], "/site/");
    let res = client.get(format!("{site}/site/")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client
        .get(format!("{site}/site/style.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "text/css; charset=utf-8");
    assert_eq!(res.bytes().await.unwrap().as_ref(), text);
    let res = client
        .get(format!("{site}/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = client
        .get(format!("{}/", origin(&video_hash)))
        .header("range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(res.bytes().await.unwrap().as_ref(), &video[..10]);
    // Host names are case-insensitive.
    let res = client
        .get(format!(
            "http://{}:{}/",
            subdomain(&video_hash),
            listen_addr.port()
        ))
        .header("host", subdomain(&video_hash).to_uppercase())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "video/mp4");
    let res = client
        .get(format!("http://{dotted}:{}/a?b", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        res.headers()["location"],
        format!("{}/a?b", origin(&video_hash))
    );
    let res = client
        .post(format!("http://{dotted}:{}/a?b", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()["allow"], "GET, HEAD");
    let absolute = format!("{}.:{}", subdomain(&video_hash), listen_addr.port());
    let res = client
        .get(format!("{base}/a?b"))
        .header("host", &absolute)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        res.headers()["location"],
        format!("{}/a?b", origin(&video_hash))
    );
    let res = client
        .post(format!("{base}/a?b"))
        .header("host", &absolute)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()["allow"], "GET, HEAD");
    // Other hosts are not rewritten.
    let res = client
        .get(format!("http://other.localhost:{}/", listen_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    for (host, status) in [
        ("my-.localhost", StatusCode::NOT_FOUND),
        ("blake3-.localhost", StatusCode::BAD_REQUEST),
    ] {
        let res = client
            .get(format!("{base}/"))
            .header("host", format!("{host}:{}", listen_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), status, "{host}");
    }
    let raw = |host: String, target: String| async move {
        let mut stream = TcpStream::connect(listen_addr).await.unwrap();
        let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    };
    let target = format!("/blake3/{website_hash}/index.html?x=");
    let target = format!("{target}{}", "a".repeat(65534 - target.len()));
    let text = String::from_utf8(text).unwrap();
    let res = raw(listen_addr.to_string(), target.clone()).await;
    assert!(res.starts_with("HTTP/1.1 200 "));
    assert!(res.ends_with(&text));
    let host = format!("{}:{}", subdomain(&collection_hash), listen_addr.port());
    let res = raw(host, target).await;
    assert!(res.starts_with("HTTP/1.1 414 "));
    assert!(!res.contains(&text));

    shutdown_tx.send(()).unwrap();
    task.await.unwrap();
    client_endpoint.close().await;
    provider_router.shutdown().await.unwrap();
}
