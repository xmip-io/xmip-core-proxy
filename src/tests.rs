use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use configure::{ProxyConfiguration, TrustedProxyConfiguration};
use proxy::far_end::{Rules, http, inspecting};
use proxy::{Kind, Proxy, Source};
use xfirewall::{Crossing, Direction, Place};

use super::*;

const WITHIN: Option<Duration> = Some(Duration::from_secs(5));

const STAND_IN: &str = r#"
[nodes.TX3]
https_proxy = "http://PRX1:3128"
no_proxy = "EXTRX3"

[nodes.WP2]
HTTPS_PROXY = "http://PRX1:3128"

[[forward]]
name = "PRX1"
refuses = ["EXTRX1"]

[[reverse]]
name = "RPX1"
address = "RPX1"
in_front_of = ["RX1", "RX2"]
tells = "proxy-protocol"
"#;

fn crossing(node: &str, direction: Direction, peer: &str) -> Crossing {
    Crossing {
        node: node.to_string(),
        direction,
        protocol: "sftp".to_string(),
        place: Place::Path("out".to_string()),
        peer: peer.to_string(),
        inside: false,
    }
}

fn trusted(name: &str, address: &str) -> TrustedProxyConfiguration {
    TrustedProxyConfiguration {
        name: name.to_string(),
        addresses: vec![address.to_string()],
        tells: "proxy-protocol".to_string(),
        tls: "xmip".to_string(),
    }
}

#[test]
fn the_stand_in_declares_each_nodes_settings_its_proxies_and_whom_each_bars() {
    let proxies = Proxies::read(STAND_IN).expect("read");
    let tx3 = proxies.settings("TX3").expect("TX3's");
    assert_eq!(tx3.tunnel().map(Proxy::host), Some("PRX1"));
    assert!(proxies.settings("WP2").is_some(), "upper case is read too");
    assert!(proxies.settings("RX1").is_none());
    assert_eq!(
        proxies.forward("PRX1").map(|one| one.refuses.len()),
        Some(1)
    );
    assert_eq!(
        proxies.in_front_of("RX2").map(|one| one.name.as_str()),
        Some("RPX1")
    );

    for (text, said) in [
        ("[nodes.TX3]\nftp_proxy = \"http://p:1\"", "sets ftp_proxy"),
        (
            "[nodes.TX3]\nhttps_proxy = \"gopher://p\"",
            "[nodes.TX3] https_proxy",
        ),
        (
            "[[forward]]\nname = \"P\"\n[[forward]]\nname = \"P\"",
            "declared twice",
        ),
        (
            "[[reverse]]\nname = \"R\"\naddress = \"R\"\nin_front_of = []\ntells = \"x-real-ip\"",
            "tells by 'x-real-ip'",
        ),
    ] {
        let refused = Proxies::read(text).expect_err(text);
        assert!(refused.contains(said), "{said}: {refused}");
    }
}

#[test]
fn every_crossing_is_judged_reach_or_accept() {
    let proxies = Proxies::read(STAND_IN).expect("read");
    let wp2 = ProxyConfiguration {
        reach: Some("http://PRX1:3128".to_string()),
        bypass: vec!["EXTRX2".to_string()],
        ..ProxyConfiguration::default()
    };
    let rx1 = ProxyConfiguration {
        trusted: vec![
            trusted("front door", "RPX1"),
            trusted("old balancer", "192.0.2.9"),
        ],
        ..ProxyConfiguration::default()
    };
    let configured = vec![("WP2".to_string(), wp2), ("RX1".to_string(), rx1)];
    let crossings = [
        crossing("TX3", Direction::Outbound, "EXTRX2"),
        crossing("TX3", Direction::Outbound, "EXTRX1"),
        crossing("TX3", Direction::Outbound, "EXTRX3"),
        crossing("WP2", Direction::Outbound, "EXTRX2"),
        crossing("TX1", Direction::Outbound, "EXTRX1"),
        crossing("RX1", Direction::Inbound, "EXTTX1"),
        crossing("RX2", Direction::Inbound, "EXTTX1"),
        crossing("RX3", Direction::Inbound, "EXTTX2"),
        Crossing {
            inside: true,
            ..crossing("TX1", Direction::Outbound, "DS1")
        },
    ];
    let found = judged(&crossings, Some(&proxies), &configured);
    let verdicts: Vec<(&str, Option<&str>, Option<Source>)> = found
        .iter()
        .map(|one| (one.verdict.words(), one.verdict.proxy(), one.said_by))
        .collect();
    assert_eq!(
        verdicts,
        vec![
            ("reached through", Some("PRX1"), Some(Source::StandIn)),
            ("blocked", Some("PRX1"), Some(Source::StandIn)),
            ("bypassing", Some("PRX1"), Some(Source::StandIn)),
            ("not through its proxy", Some("PRX1"), Some(Source::Node)),
            ("reached directly", None, None),
            ("accepted through", Some("RPX1"), Some(Source::Node)),
            (
                "accepted from an untrusted proxy",
                Some("RPX1"),
                Some(Source::StandIn)
            ),
            ("accepted directly", None, Some(Source::StandIn)),
            ("inside the cluster", None, None),
            ("trusted, unused", Some("old balancer"), Some(Source::Node)),
        ]
    );
    let through: Vec<Option<&str>> = found
        .iter()
        .map(|one| one.through.as_ref().map(Proxy::host))
        .collect();
    assert_eq!(&through[..3], &[Some("PRX1"), Some("PRX1"), None]);
    let direct = probed(&found[4], None, WITHIN);
    assert_eq!(direct.words(), "not probed", "never around a proxy");
    assert!(found[2].why.contains("by extrx3"), "{}", found[2].why);
    assert!(
        found[3].why.contains("lets it past by extrx2"),
        "{}",
        found[3].why
    );

    let undeclared = judged(&crossings[..1], None, &[]);
    assert_eq!(undeclared[0].verdict, Verdict::NotDeclared);
}

/// A TLS far end at `localhost` presenting `certificate`.
fn secured(certificate: &(String, String)) -> SocketAddr {
    let config = Arc::new(
        tls::server_config(certificate.0.as_bytes(), certificate.1.as_bytes()).expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            thread::spawn(move || {
                let Ok(mut guarded) = tls::server(stream, config) else {
                    return;
                };
                let mut line = [0u8; 1];
                let _ = guarded.read(&mut line);
                let _ = guarded.write_all(&line);
            });
        }
    });
    address
}

#[test]
fn a_probe_reaches_the_proxy_opens_the_tunnel_and_tells_an_inspecting_proxy() {
    let far_certificate = tls::fixture::signed("localhost");
    let far = secured(&far_certificate);
    let rules = || Rules {
        names: vec![("localhost".to_string(), far)],
        refused: vec!["barred.test".to_string()],
        ..Rules::default()
    };
    let plain = http::start("127.0.0.1:0", rules()).expect("a proxy");
    let at = |running: &proxy::far_end::Running| {
        let address = running.address();
        Proxy::new(Kind::Http, address.ip().to_string(), address.port())
    };
    let anchors = Some(far_certificate.0.as_bytes());
    let own = probe::probe(
        &at(&plain),
        ("localhost", far.port(), "https"),
        anchors,
        WITHIN,
    );
    assert_eq!(own, Probed::Opened(Certificate::Own), "{}", own.why());
    let sftp = probe::probe(&at(&plain), ("localhost", 22, "sftp"), anchors, WITHIN);
    assert_eq!(sftp.words(), "tunnel opened");
    let barred = probe::probe(&at(&plain), ("barred.test", 443, "https"), anchors, WITHIN);
    assert_eq!(barred.words(), "tunnel refused", "{}", barred.why());

    let inspecting_certificate = tls::fixture::signed("localhost");
    let certificates = inspecting::Certificates {
        own: Arc::new(
            tls::server_config(
                inspecting_certificate.0.as_bytes(),
                inspecting_certificate.1.as_bytes(),
            )
            .expect("its own"),
        ),
        trust: Arc::new(tls::trusting(far_certificate.0.as_bytes()).expect("trust")),
    };
    let inspected = inspecting::start("127.0.0.1:0", rules(), certificates).expect("a proxy");
    let another = probe::probe(
        &at(&inspected),
        ("localhost", far.port(), "https"),
        anchors,
        WITHIN,
    );
    assert_eq!(
        another.words(),
        "tunnel opened, certificate another's",
        "{}",
        another.why()
    );

    let unheld = net::fixture::unheld();
    let gone = Proxy::new(Kind::Http, unheld.ip().to_string(), unheld.port());
    let unreachable = probe::probe(&gone, ("localhost", 443, "https"), anchors, WITHIN);
    assert_eq!(unreachable.words(), "proxy unreachable");
}
