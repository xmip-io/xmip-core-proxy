//! The proxy settings an environment declares for a cluster (ADR-0079):
//! read here once, for every reader. The owner, 2026-12-09: *Xmip may
//! reach, but firewall and proxy settings make the rules for reach of
//! Xmip*, and *Reach or accept*.
//!
//! On machines the settings are each machine's own — the environment's
//! `HTTPS_PROXY` and `NO_PROXY`, `WinHTTP`'s — and a node reads them as it
//! starts (`proxy::settings::first`). A cluster's file can name a file
//! that stands in for them, as the firewall's does: `[environment] proxy`,
//! which no node is given, a file of its own beside it ([`beside`]). It
//! declares each node's settings in the environment's own names, the
//! forward proxies they name and the far ends each refuses, and the reverse
//! proxies in front of the nodes and how each tells whom a connection is
//! for. It is a module of its own rather than a part of the proxy library
//! or `xmip-core-configure` (the owner, 2026-12-09: *Prefer repos, modules
//! instead of baking things into an existing module or repo where
//! functionality, enums or objects does not belong*).
//!
//! ```toml
//! [nodes.<node>]
//! https_proxy = "http://PRX1:3128"
//! no_proxy = "EXTRX3"
//!
//! [[forward]]
//! name = "PRX1"                 # the host the settings name it by
//! refuses = ["EXTRX1"]          # the far ends it bars
//!
//! [[reverse]]
//! name = "RPX1"
//! address = "RPX1"              # where it connects from, as [[proxy.trusted]] names it
//! in_front_of = ["<node>"]
//! tells = "proxy-protocol"
//! ```
//!
//! Every crossing each node makes (`xfirewall::crossings`) is judged
//! within them, reach or accept ([`judged`]), and probed through its proxy
//! where the proxy answers ([`probe`]): what the Permission, Firewall & Proxy Report
//! presents.

pub mod judged;
pub mod probe;
#[cfg(test)]
mod tests;

pub use judged::{Judged, Verdict, judged, port};
pub use probe::{Certificate, Probed, probed};

use std::collections::BTreeMap;
use std::path::Path;

use configure::ProxyConfiguration;
use net::Tells;
use proxy::Settings;
use serde::Deserialize;

/// The key of `[environment]` naming the proxy settings' file, a path
/// relative to the cluster's file.
pub const PROXY: &str = "proxy";

/// A forward proxy the settings name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    /// The host the settings name it by.
    pub name: String,
    /// The far ends it bars: a tunnel to one is refused.
    pub refuses: Vec<String>,
}

/// A reverse proxy or load balancer in front of nodes of the cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reverse {
    pub name: String,
    /// Where it connects to the nodes from, as a node's `[[proxy.trusted]]`
    /// `addresses` name it.
    pub address: String,
    /// The nodes it stands in front of.
    pub in_front_of: Vec<String>,
    /// How it tells whom a connection is for.
    pub tells: Tells,
}

/// The proxy settings an environment declares for its cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proxies {
    nodes: Vec<(String, Settings)>,
    forward: Vec<Forward>,
    reverse: Vec<Reverse>,
}

/// The file as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    nodes: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    forward: Vec<ForwardFile>,
    #[serde(default)]
    reverse: Vec<ReverseFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardFile {
    name: String,
    #[serde(default)]
    refuses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReverseFile {
    name: String,
    address: String,
    in_front_of: Vec<String>,
    tells: String,
}

impl Proxies {
    /// The settings the file `text` declares.
    ///
    /// # Errors
    /// REFUSED, naming what is wrong: the text is not TOML of these
    /// tables, a node's setting is none the environment has or names no
    /// proxy's URL, a proxy is declared twice, or a reverse proxy tells by
    /// no word.
    pub fn read(text: &str) -> Result<Self, String> {
        let file: File = toml::from_str(text)
            .map_err(|failure| format!("REFUSED: the proxy settings' file: {failure}"))?;
        let mut nodes = Vec::new();
        for (node, set) in file.nodes {
            if let Some(name) = set.keys().find(|name| {
                !proxy::environment::VARIABLES.contains(&name.to_ascii_lowercase().as_str())
            }) {
                return Err(format!(
                    "REFUSED: [nodes.{node}] sets {name}, which is none of {}",
                    proxy::environment::VARIABLES.join(", ")
                ));
            }
            let settings = proxy::environment::settings(|name| set.get(name).cloned())
                .map_err(|failure| format!("REFUSED: [nodes.{node}] {}", failure.message))?;
            nodes.extend(settings.map(|settings| (node, settings)));
        }
        let mut named: Vec<&str> = Vec::new();
        for name in file
            .forward
            .iter()
            .map(|one| one.name.as_str())
            .chain(file.reverse.iter().map(|one| one.name.as_str()))
        {
            if name.trim().is_empty() || named.contains(&name) {
                return Err(format!(
                    "REFUSED: the proxy '{name}' is declared twice or names nothing"
                ));
            }
            named.push(name);
        }
        let forward = file
            .forward
            .into_iter()
            .map(|one| Forward {
                name: one.name,
                refuses: one.refuses,
            })
            .collect();
        let mut reverse = Vec::new();
        for one in file.reverse {
            let tells = Tells::of(&one.tells).ok_or_else(|| {
                format!(
                    "REFUSED: the reverse proxy '{}' tells by '{}', none of forwarded, \
                     x-forwarded-for, proxy-protocol",
                    one.name, one.tells
                )
            })?;
            reverse.push(Reverse {
                name: one.name,
                address: one.address,
                in_front_of: one.in_front_of,
                tells,
            });
        }
        Ok(Self {
            nodes,
            forward,
            reverse,
        })
    }

    /// The settings the infrastructure sets for `node`; none where it sets
    /// none, and the node reaches directly.
    #[must_use]
    pub fn settings(&self, node: &str) -> Option<&Settings> {
        self.nodes
            .iter()
            .find(|(named, _)| named == node)
            .map(|(_, settings)| settings)
    }

    /// The forward proxy the settings name by `host`.
    #[must_use]
    pub fn forward(&self, host: &str) -> Option<&Forward> {
        self.forward.iter().find(|one| one.name == host)
    }

    /// Every forward proxy, in the file's order.
    #[must_use]
    pub fn forwards(&self) -> &[Forward] {
        &self.forward
    }

    /// The reverse proxy in front of `node`, the first declared deciding.
    #[must_use]
    pub fn in_front_of(&self, node: &str) -> Option<&Reverse> {
        self.reverse
            .iter()
            .find(|one| one.in_front_of.iter().any(|named| named == node))
    }

    /// Every reverse proxy, in the file's order.
    #[must_use]
    pub fn reverses(&self) -> &[Reverse] {
        &self.reverse
    }

    /// Whether every node the settings name is one `cluster`, a cluster's
    /// file, declares.
    ///
    /// # Errors
    /// REFUSED, naming the first node that is none of the cluster's.
    pub fn agrees(&self, cluster: &str) -> Result<(), String> {
        let declared = configure::cluster::nodes(cluster)?;
        let named = self.nodes.iter().map(|(node, _)| node.as_str()).chain(
            self.reverse
                .iter()
                .flat_map(|one| one.in_front_of.iter().map(String::as_str)),
        );
        for node in named {
            if !declared.iter().any(|one| one == node) {
                return Err(format!(
                    "REFUSED: the proxy settings name the node {node}, which the cluster's file \
                     does not declare"
                ));
            }
        }
        Ok(())
    }
}

/// The proxy settings the cluster's file `cluster`, read from `path`,
/// names in `[environment] proxy`, read from beside it; none where it names
/// none.
///
/// # Errors
/// Where the file cannot be read or does not read.
pub fn beside(cluster: &str, path: &Path) -> Result<Option<Proxies>, String> {
    configure::cluster::environment_text(cluster, PROXY, path)?
        .map(|(_, text)| Proxies::read(&text))
        .transpose()
}

/// Each node's own `[proxy]` the cluster's file `cluster` gives it, in the
/// file's order; a node with none is left out.
///
/// # Errors
/// Where a node's slice does not cut or read.
pub fn configured(cluster: &str) -> Result<Vec<(String, ProxyConfiguration)>, String> {
    let mut configured = Vec::new();
    for node in configure::cluster::nodes(cluster)? {
        let document = configure::parse_toml(&configure::slice(cluster, &node)?)?;
        configured.extend(document.proxy.map(|proxy| (node, proxy)));
    }
    Ok(configured)
}
