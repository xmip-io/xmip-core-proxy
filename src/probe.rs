//! A crossing probed through its proxy from where the Permission, Firewall & Proxy Quest
//! is composed (ADR-0079 clause 5): the proxy reached, the tunnel opened to the
//! far end, and, where the crossing speaks TLS, the certificate the far end
//! shows through it held to the anchors the far end's certificate is to
//! reach, or the operating system's trust store, as a transport holds it.
//! An inspecting proxy, which opens TLS and shows a certificate of its own
//! making, shows one those anchors do not reach, and the probe says so.
//! Never around the proxy: what is probed is what the settings route.

use std::sync::Arc;
use std::time::Duration;

use proxy::Proxy;

use crate::judged::{Judged, port};

/// What the far end showed through the tunnel. Public and open to
/// extension (`#[non_exhaustive]`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Certificate {
    /// A certificate naming the far end that the anchors reach: its own.
    Own,
    /// Another: one the anchors do not reach, or naming someone else, as
    /// an inspecting proxy's is; why, in words.
    Another(String),
    /// None looked at: the crossing speaks no TLS, or no anchors were
    /// handed in; why, in words.
    NotLooked(String),
}

impl Certificate {
    /// Its words, as every answer says it.
    #[must_use]
    pub const fn words(&self) -> &'static str {
        match self {
            Self::Own => "the far end's own",
            Self::Another(_) => "another's",
            Self::NotLooked(_) => "not looked at",
        }
    }
}

/// What a probe met. Public and open to extension (`#[non_exhaustive]`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::enum_variant_names,
    reason = "not probed is the Report's own word for a proxy left unasked"
)]
pub enum Probed {
    /// Not probed: no proxy to probe, or none answering where it is named;
    /// why, in words.
    NotProbed(String),
    /// The proxy did not answer; why, in words.
    Unreachable(String),
    /// The proxy answered and refused the tunnel; why, in its words.
    Refused(String),
    /// The tunnel opened, and what the far end showed through it.
    Opened(Certificate),
}

impl Probed {
    /// Every probe's words, in the order a tally counts them: what IT is to
    /// look at first.
    pub const WORDS: [&'static str; 5] = [
        "tunnel opened, certificate another's",
        "tunnel refused",
        "proxy unreachable",
        "tunnel opened",
        "not probed",
    ];

    /// Its words, as every answer says it.
    #[must_use]
    pub const fn words(&self) -> &'static str {
        Self::WORDS[match self {
            Self::Opened(Certificate::Another(_)) => 0,
            Self::Refused(_) => 1,
            Self::Unreachable(_) => 2,
            Self::Opened(_) => 3,
            Self::NotProbed(_) => 4,
        }]
    }

    /// Why, in a sentence.
    #[must_use]
    pub fn why(&self) -> String {
        match self {
            Self::NotProbed(why)
            | Self::Unreachable(why)
            | Self::Refused(why)
            | Self::Opened(Certificate::Another(why) | Certificate::NotLooked(why)) => why.clone(),
            Self::Opened(Certificate::Own) => {
                "the far end showed its own certificate through the proxy".to_string()
            }
        }
    }
}

/// Whether a crossing over `protocol` speaks TLS from its first byte.
fn speaks_tls(protocol: &str) -> bool {
    matches!(
        protocol,
        "https" | "as2s" | "as4s" | "webdavs" | "msmqs" | "ftps" | "mqtts" | "amqps" | "tls"
    )
}

/// The crossing `judged` probed through the proxy its settings put it
/// through, as [`probe`] does; not probed where they put it through none,
/// since a probe never goes around a proxy.
#[must_use]
pub fn probed(judged: &Judged, anchors: Option<&[u8]>, within: Option<Duration>) -> Probed {
    let Some(proxy) = judged.through.as_ref() else {
        return Probed::NotProbed(format!(
            "{}: no proxy to probe through",
            judged.verdict.words()
        ));
    };
    let crossing = &judged.crossing;
    let target = (
        crossing.peer.as_str(),
        port(crossing),
        crossing.protocol.as_str(),
    );
    probe(proxy, target, anchors, within)
}

/// The crossing to `host` at `port` over `protocol`, probed through
/// `proxy`, each step within `within`: the far end's certificate, where the
/// crossing speaks TLS, held to `anchors`, a PEM of the certificates it is
/// to reach, or, where none are handed in, to the operating system's trust
/// store, as a transport holds it.
#[must_use]
pub fn probe(
    proxy: &Proxy,
    (host, port, protocol): (&str, u16, &str),
    anchors: Option<&[u8]>,
    within: Option<Duration>,
) -> Probed {
    match net::connect(proxy.address(), within) {
        Ok(reached) => drop(reached),
        Err(failed) => {
            return Probed::Unreachable(format!("{proxy} did not answer: {}", failed.message));
        }
    }
    let tunnel = match proxy::tunnel::open(proxy, host, port, within) {
        Ok(tunnel) => tunnel,
        Err(refused) => return Probed::Refused(refused.message),
    };
    if !speaks_tls(protocol) {
        let why = format!("the tunnel to {host} opened; {protocol} shows no certificate");
        return Probed::Opened(Certificate::NotLooked(why));
    }
    if let Err(failed) = tunnel.set_read_timeout(within) {
        return Probed::Opened(Certificate::NotLooked(format!("the tunnel: {failed}")));
    }
    Probed::Opened(shown(host, tunnel, anchors))
}

/// The certificate the far end `host` shows over `tunnel`, held to
/// `anchors`, or the operating system's trust store where none: its own
/// where the handshake finishes against them.
fn shown(host: &str, tunnel: std::net::TcpStream, anchors: Option<&[u8]>) -> Certificate {
    let started = match anchors {
        Some(anchors) => tls::trusting(anchors)
            .and_then(|config| tls::client_with(host, tunnel, Arc::new(config))),
        None => tls::client(host, tunnel),
    };
    let mut session = match started {
        Ok(session) => session,
        Err(failed) => return Certificate::NotLooked(format!("the handshake: {failed}")),
    };
    while session.conn.is_handshaking() {
        match session.conn.complete_io(&mut session.sock) {
            Ok(_) => {}
            // What rustls says of a certificate it refuses.
            Err(failed) if failed.kind() == std::io::ErrorKind::InvalidData => {
                return Certificate::Another(format!(
                    "{host} showed a certificate its anchors do not reach, as an inspecting \
                     proxy's: {failed}"
                ));
            }
            Err(failed) => {
                return Certificate::NotLooked(format!(
                    "the handshake with {host} did not finish: {failed}"
                ));
            }
        }
    }
    Certificate::Own
}
