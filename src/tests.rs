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

/// The nodes this file's settings are written for, each found in the test
/// cluster by what it declares (`configure::fixture`): two that send
/// alone, one that works, and three that receive alone.
struct Names {
    sending: [String; 2],
    working: String,
    receiving: [String; 3],
}

fn names() -> Names {
    let cluster = configure::fixture::test_cluster();
    let alone = |role: &'static str| {
        cluster
            .nodes
            .iter()
            .filter(move |node| node.roles == [role])
            .map(|node| node.name.clone())
    };
    let mut sending = alone("sending");
    let mut send = || sending.next().expect("two nodes that send alone");
    let sending = [send(), send()];
    let mut receiving = alone("receiving");
    let mut receive = || receiving.next().expect("three nodes that receive alone");
    let receiving = [receive(), receive(), receive()];
    Names {
        sending,
        working: cluster.with_role("work-processing").name.clone(),
        receiving,
    }
}

/// The infrastructure's settings: the first sending node and the working
/// one through PRX1, which bars EXTRX1, the first past it to EXTRX3; RPX1
/// in front of the first two receiving nodes.
fn stand_in(names: &Names) -> String {
    let Names {
        sending: [first, _],
        working,
        receiving: [one, two, _],
    } = names;
    format!(
        r#"
[nodes.{first}]
https_proxy = "http://PRX1:3128"
no_proxy = "EXTRX3"

[nodes.{working}]
HTTPS_PROXY = "http://PRX1:3128"

[[forward]]
name = "PRX1"
refuses = ["EXTRX1"]

[[reverse]]
name = "RPX1"
address = "RPX1"
in_front_of = ["{one}", "{two}"]
tells = "proxy-protocol"
"#
    )
}

fn crossing(node: &str, direction: Direction, peer: &str) -> Crossing {
    Crossing {
        node: node.to_string(),
        direction,
        protocol: "sftp".to_string(),
        destination_port: None,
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
    let names = names();
    let proxies = Proxies::read(&stand_in(&names)).expect("read");
    let [first, _] = &names.sending;
    let reaching = proxies.settings(first).expect("the first sending node's");
    assert_eq!(reaching.tunnel().map(Proxy::host), Some("PRX1"));
    assert!(
        proxies.settings(&names.working).is_some(),
        "upper case is read too"
    );
    assert!(proxies.settings(&names.receiving[0]).is_none());
    assert_eq!(
        proxies.forward("PRX1").map(|one| one.refuses.len()),
        Some(1)
    );
    assert_eq!(
        proxies
            .in_front_of(&names.receiving[1])
            .map(|one| one.name.as_str()),
        Some("RPX1")
    );

    let unknown = format!("[nodes.{first}]\nftp_proxy = \"http://p:1\"");
    let unread = format!("[nodes.{first}]\nhttps_proxy = \"gopher://p\"");
    let where_unread = format!("[nodes.{first}] https_proxy");
    for (text, said) in [
        (unknown.as_str(), "sets ftp_proxy"),
        (unread.as_str(), where_unread.as_str()),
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
fn bypass_uses_the_same_destination_port_as_the_tunnel() {
    let names = names();
    let settings = stand_in(&names).replace("EXTRX3", "EXTRX3:2222");
    let proxies = Proxies::read(&settings).expect("proxy settings");
    let default = crossing(&names.sending[0], Direction::Outbound, "EXTRX3");
    let explicit = Crossing {
        destination_port: Some(2222),
        ..default.clone()
    };
    assert_eq!(port(&default), 22);
    assert_eq!(port(&explicit), 2222);
    let found = judged(&[default, explicit], Some(&proxies), &[]);
    assert_eq!(found[0].verdict.words(), "reached through");
    assert_eq!(found[1].verdict.words(), "bypassing");
}

#[test]
fn every_crossing_is_judged_reach_or_accept() {
    let names = names();
    let proxies = Proxies::read(&stand_in(&names)).expect("read");
    let Names {
        sending: [first, second],
        working,
        receiving: [one, two, three],
    } = &names;
    let own_reach = ProxyConfiguration {
        reach: Some("http://PRX1:3128".to_string()),
        bypass: vec!["EXTRX2".to_string()],
        ..ProxyConfiguration::default()
    };
    let own_trust = ProxyConfiguration {
        trusted: vec![
            trusted("front door", "RPX1"),
            trusted("old balancer", "192.0.2.9"),
        ],
        ..ProxyConfiguration::default()
    };
    let configured = vec![(working.clone(), own_reach), (one.clone(), own_trust)];
    let crossings = [
        crossing(first, Direction::Outbound, "EXTRX2"),
        crossing(first, Direction::Outbound, "EXTRX1"),
        crossing(first, Direction::Outbound, "EXTRX3"),
        crossing(working, Direction::Outbound, "EXTRX2"),
        crossing(second, Direction::Outbound, "EXTRX1"),
        crossing(one, Direction::Inbound, "EXTTX1"),
        crossing(two, Direction::Inbound, "EXTTX1"),
        crossing(three, Direction::Inbound, "EXTTX2"),
        Crossing {
            inside: true,
            ..crossing(second, Direction::Outbound, "a Storage node")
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
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a probe that hung up first is answered already"
                )]
                let _ = guarded.read(&mut line);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a probe that hung up first is answered already"
                )]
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
