//! Every crossing a node makes, judged within the proxy settings, reach or
//! accept (the owner, 2026-12-09: *Reach or accept*; ADR-0079 clause 5).
//!
//! **Reach**, an outbound crossing: the node's own `[proxy]` where IT named
//! one there, else the settings the infrastructure sets for its machine
//! (the stand-in, [`crate::Proxies`]), route its far end through a proxy,
//! past it, or directly; a proxy that bars the far end blocks it. Where
//! the node's `[proxy]` lets past a far end the infrastructure puts through
//! its proxy, the crossing does not go through the proxy it should.
//! **Accept**, an inbound crossing: through the reverse proxy in front of
//! the node, trusted where the node's `[[proxy.trusted]]` names its
//! address, or directly. A trusted proxy that nothing stands in front of
//! the node as is judged on its own, unused. A crossing inside the cluster
//! meets no proxy.

use configure::{ProxyConfiguration, TrustedProxyConfiguration};
use proxy::{Proxy, Route, Settings, Source};
use xfirewall::{Crossing, Direction, Place};

use crate::Proxies;

/// What the proxy settings say of a crossing. Public and open to extension
/// (`#[non_exhaustive]`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Put through `proxy`, which bars the far end.
    Blocked { proxy: String },
    /// The infrastructure puts it through `proxy`; the node's `[proxy]`
    /// lets it past by `entry`.
    NotThrough { proxy: String, entry: String },
    /// Accepted from the reverse proxy `proxy`, in front of the node and
    /// trusted by no `[[proxy.trusted]]`: the far end is not known.
    Untrusted { proxy: String },
    /// A trusted proxy no crossing is accepted through.
    Unused { trusted: String },
    /// Let past `proxy` by the bypass `entry`.
    Bypassing { proxy: String, entry: String },
    /// Reached through `proxy`, which lets it through.
    Through { proxy: String },
    /// Accepted through the reverse proxy `proxy`, trusted as `trusted`.
    AcceptedThrough { proxy: String, trusted: String },
    /// No setting names a proxy for it.
    Direct,
    /// Accepted directly: nothing stands in front of the node.
    AcceptedDirectly,
    /// Inside the cluster: no proxy stands between.
    Inside,
    /// Neither the environment nor the node declares proxy settings.
    NotDeclared,
}

impl Verdict {
    /// Every verdict's words, in the order a tally counts them and the rows
    /// are set out: what IT is to look at first.
    pub const WORDS: [&'static str; 11] = [
        "blocked",
        "not through its proxy",
        "accepted from an untrusted proxy",
        "trusted, unused",
        "bypassing",
        "reached through",
        "accepted through",
        "reached directly",
        "accepted directly",
        "inside the cluster",
        "not declared",
    ];

    /// Its words, as every answer says it.
    #[must_use]
    pub const fn words(&self) -> &'static str {
        Self::WORDS[self.rank()]
    }

    /// Its place in [`Verdict::WORDS`].
    #[must_use]
    pub const fn rank(&self) -> usize {
        match self {
            Self::Blocked { .. } => 0,
            Self::NotThrough { .. } => 1,
            Self::Untrusted { .. } => 2,
            Self::Unused { .. } => 3,
            Self::Bypassing { .. } => 4,
            Self::Through { .. } => 5,
            Self::AcceptedThrough { .. } => 6,
            Self::Direct => 7,
            Self::AcceptedDirectly => 8,
            Self::Inside => 9,
            Self::NotDeclared => 10,
        }
    }

    /// The proxy it names, where it names one.
    #[must_use]
    pub fn proxy(&self) -> Option<&str> {
        match self {
            Self::Through { proxy }
            | Self::Blocked { proxy }
            | Self::Bypassing { proxy, .. }
            | Self::NotThrough { proxy, .. }
            | Self::AcceptedThrough { proxy, .. }
            | Self::Untrusted { proxy } => Some(proxy),
            Self::Unused { trusted } => Some(trusted),
            Self::Direct | Self::AcceptedDirectly | Self::Inside | Self::NotDeclared => None,
        }
    }
}

/// One crossing judged: the crossing, the verdict, who said the settings it
/// was judged by, why in a sentence, and the proxy it goes through, which a
/// probe opens a tunnel through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    pub crossing: Crossing,
    pub verdict: Verdict,
    /// Who said the settings: the node's `[proxy]` or the environment's
    /// stand-in; none where nothing did.
    pub said_by: Option<Source>,
    pub why: String,
    /// The forward proxy the settings put it through, blocked or not; none
    /// where they put it through none.
    pub through: Option<Proxy>,
}

impl Judged {
    /// `crossing` judged `verdict`, said by `said_by` for `why`, through no
    /// proxy.
    fn of(crossing: &Crossing, verdict: Verdict, said_by: Option<Source>, why: String) -> Self {
        Self {
            crossing: crossing.clone(),
            verdict,
            said_by,
            why,
            through: None,
        }
    }
}

/// The port `crossing` reaches its far end at: its own where it is a port,
/// then the Send Location port, then the protocol default or zero.
/// Bypass matching and tunnel probes use the same port.
#[must_use]
pub fn port(crossing: &Crossing) -> u16 {
    if let Place::Port(port) = crossing.place {
        return port;
    }
    if let Some(port) = crossing.destination_port {
        return port;
    }
    match crossing.protocol.as_str() {
        "sftp" | "ssh" => 22,
        "http" => 80,
        "https" | "as2s" | "as4s" | "webdavs" => 443,
        _ => 0,
    }
}

/// Every crossing of `crossings` judged within `proxies`, the stand-in the
/// environment declares where it declares one, and `configured`, each
/// node's own `[proxy]`; then each trusted proxy of a node that no crossing
/// is accepted through.
#[must_use]
pub fn judged(
    crossings: &[Crossing],
    proxies: Option<&Proxies>,
    configured: &[(String, ProxyConfiguration)],
) -> Vec<Judged> {
    let own = |node: &str| {
        configured
            .iter()
            .find(|(named, _)| named == node)
            .map(|(_, proxy)| proxy)
    };
    let mut judged: Vec<Judged> = crossings
        .iter()
        .map(|crossing| {
            if crossing.inside {
                let why = "inside the cluster, no proxy between".to_string();
                Judged::of(crossing, Verdict::Inside, None, why)
            } else if proxies.is_none() && own(&crossing.node).is_none() {
                let why = "no proxy settings are declared beside the cluster's file".to_string();
                Judged::of(crossing, Verdict::NotDeclared, None, why)
            } else {
                match crossing.direction {
                    Direction::Outbound => reach(crossing, proxies, own(&crossing.node)),
                    Direction::Inbound => accept(crossing, proxies, own(&crossing.node)),
                }
            }
        })
        .collect();
    for (node, proxy) in configured {
        for trusted in &proxy.trusted {
            if !accepted_through(&judged, node, &trusted.name) {
                judged.push(unused(node, trusted));
            }
        }
    }
    judged
}

/// Whether a crossing into `node` is accepted through the trusted proxy
/// named `trusted`.
fn accepted_through(judged: &[Judged], node: &str, trusted: &str) -> bool {
    judged.iter().any(|one| {
        one.crossing.node == node
            && matches!(&one.verdict, Verdict::AcceptedThrough { trusted: named, .. } if named == trusted)
    })
}

/// The row of a trusted proxy no crossing into `node` is accepted through.
fn unused(node: &str, trusted: &TrustedProxyConfiguration) -> Judged {
    let crossing = Crossing {
        node: node.to_string(),
        direction: Direction::Inbound,
        protocol: trusted.tells.clone(),
        destination_port: None,
        place: Place::Path(trusted.addresses.join(", ")),
        peer: trusted.name.clone(),
        inside: false,
    };
    let why = format!(
        "{node}'s [[proxy.trusted]] '{}' trusts {}, and nothing in front of {node} connects \
         from there",
        trusted.name,
        trusted.addresses.join(", ")
    );
    let verdict = Verdict::Unused {
        trusted: trusted.name.clone(),
    };
    Judged::of(&crossing, verdict, Some(Source::Node), why)
}

/// An outbound crossing, within the node's `[proxy]` where it names a
/// proxy, else the infrastructure's settings for its machine.
fn reach(
    crossing: &Crossing,
    proxies: Option<&Proxies>,
    own: Option<&ProxyConfiguration>,
) -> Judged {
    let (node, peer) = (&crossing.node, &crossing.peer);
    let port = port(crossing);
    let infrastructure = proxies.and_then(|proxies| proxies.settings(node));
    let configured = own.and_then(|own| own.settings().ok().flatten());
    let (settings, source): (&Settings, Source) = match (&configured, infrastructure) {
        (Some(configured), _) => (configured, Source::Node),
        (None, Some(infrastructure)) => (infrastructure, Source::StandIn),
        (None, None) => {
            let why = format!("no setting names a proxy for {node}: it reaches {peer} directly");
            return Judged::of(crossing, Verdict::Direct, None, why);
        }
    };
    let said = source.words();
    let (tunnel, entry) = match settings.route(peer, port) {
        Route::Through(proxy) => return through(crossing, proxies, proxy, source),
        Route::Bypassed(entry) => (settings.tunnel(), entry.to_string()),
        Route::Direct => (None, String::new()),
    };
    let Some(tunnel) = tunnel else {
        let why = format!("{said} name no proxy for {peer}: reached directly");
        return Judged::of(crossing, Verdict::Direct, Some(source), why);
    };
    let should = infrastructure.and_then(|infrastructure| match infrastructure.route(peer, port) {
        Route::Through(proxy) if source == Source::Node => Some(proxy.host().to_string()),
        _ => None,
    });
    if let Some(proxy) = should {
        let why = format!(
            "the infrastructure puts {peer} through {proxy}, and {node}'s [proxy] lets it past \
             by {entry}"
        );
        return Judged::of(
            crossing,
            Verdict::NotThrough { proxy, entry },
            Some(source),
            why,
        );
    }
    let proxy = tunnel.host().to_string();
    let why = format!("{said} let {peer} past {proxy} by {entry}");
    Judged::of(
        crossing,
        Verdict::Bypassing { proxy, entry },
        Some(source),
        why,
    )
}

/// An outbound crossing `source`'s settings put through `proxy`: blocked
/// where the stand-in says the proxy bars its far end.
fn through(
    crossing: &Crossing,
    proxies: Option<&Proxies>,
    proxy: &Proxy,
    source: Source,
) -> Judged {
    let (peer, said) = (&crossing.peer, source.words());
    let name = proxy.host().to_string();
    let bars = proxies
        .and_then(|proxies| proxies.forward(&name))
        .is_some_and(|forward| forward.refuses.iter().any(|far| far == peer));
    let (verdict, why) = if bars {
        let why = format!("{said} put {peer} through {name}, which bars it");
        (Verdict::Blocked { proxy: name }, why)
    } else {
        let why = format!("{said} put {peer} through {proxy}");
        (Verdict::Through { proxy: name }, why)
    };
    Judged {
        through: Some(proxy.clone()),
        ..Judged::of(crossing, verdict, Some(source), why)
    }
}

/// An inbound crossing: through the reverse proxy in front of its node,
/// trusted or not, or directly.
fn accept(
    crossing: &Crossing,
    proxies: Option<&Proxies>,
    own: Option<&ProxyConfiguration>,
) -> Judged {
    let (node, peer) = (&crossing.node, &crossing.peer);
    let Some(reverse) = proxies.and_then(|proxies| proxies.in_front_of(node)) else {
        let why = format!("nothing stands in front of {node}: {peer} is accepted directly");
        return Judged::of(
            crossing,
            Verdict::AcceptedDirectly,
            Some(Source::StandIn),
            why,
        );
    };
    let trusted = own.and_then(|own| {
        own.trusted.iter().find(|trusted| {
            trusted
                .addresses
                .iter()
                .any(|address| address.trim() == reverse.address)
        })
    });
    let Some(trusted) = trusted else {
        let why = format!(
            "{} stands in front of {node}, and no [[proxy.trusted]] of {node} names {}: \
             {node} sees the proxy, not {peer}",
            reverse.name, reverse.address
        );
        let verdict = Verdict::Untrusted {
            proxy: reverse.name.clone(),
        };
        return Judged::of(crossing, verdict, Some(Source::StandIn), why);
    };
    let why = format!(
        "{} stands in front of {node} and tells by {}; {node} trusts it as '{}', which reads {}",
        reverse.name, reverse.tells, trusted.name, trusted.tells
    );
    let verdict = Verdict::AcceptedThrough {
        proxy: reverse.name.clone(),
        trusted: trusted.name.clone(),
    };
    Judged::of(crossing, verdict, Some(Source::Node), why)
}
