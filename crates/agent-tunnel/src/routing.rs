//! Shared routing pipeline for agent tunnel.
//!
//! Consumed by the upstream connection paths (forwarding, RDP clean path,
//! generic client) to ensure consistent routing behavior and error messages.

use std::net::IpAddr;
use std::sync::Arc;

use agent_tunnel_proto::DomainName;
use anyhow::{Result, anyhow};
use uuid::{NonNilUuid, Uuid};

use super::listener::AgentTunnelHandle;
use super::registry::{AgentPeer, AgentRegistry};
use super::stream::TunnelStream;

/// A parsed target host used for route matching.
///
/// Routing cares only about the host identity, not the port or scheme used by
/// the eventual connection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    Ip(IpAddr),
    Hostname(DomainName),
}

impl RouteTarget {
    pub fn ip(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }

    pub fn hostname(hostname: impl Into<String>) -> Self {
        Self::Hostname(DomainName::new(hostname))
    }
}

impl std::fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Hostname(hostname) => hostname.fmt(f),
        }
    }
}

/// What a token asks for through its optional `jet_agent_id` claim.
///
/// Leaving the claim out lets the Gateway pick an agent by route matching. The nil UUID
/// asks for a direct connection with no agent at all. Any other value pins one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSelection {
    /// No `jet_agent_id`: route through an agent whose advertised routes cover the target,
    /// or connect directly when none does.
    RouteMatching,
    /// Nil `jet_agent_id`: connect directly, even when an agent advertises the target.
    Direct,
    /// Route through this agent, or fail.
    Explicit(NonNilUuid),
}

impl AgentSelection {
    pub fn from_claim(jet_agent_id: Option<Uuid>) -> Self {
        match jet_agent_id {
            None => Self::RouteMatching,
            Some(agent_id) => match NonNilUuid::new(agent_id) {
                Some(agent_id) => Self::Explicit(agent_id),
                None => Self::Direct,
            },
        }
    }

    pub fn to_claim(self) -> Option<Uuid> {
        match self {
            Self::RouteMatching => None,
            Self::Direct => Some(Uuid::nil()),
            Self::Explicit(agent_id) => Some(agent_id.get()),
        }
    }
}

/// Result of the routing pipeline.
///
/// Each variant carries enough context for the caller to produce an actionable error message.
#[derive(Debug)]
pub enum RoutingDecision {
    /// Route through these agent candidates (try in order, first success wins).
    ViaAgent(Vec<Arc<AgentPeer>>),
    /// Explicit agent_id was specified but not found in registry.
    ExplicitAgentNotFound(Uuid),
    /// The token asked for a direct connection, or no agent matched — caller should attempt direct connection.
    Direct,
}

/// Determines how to route a connection to the given target.
///
/// Pipeline (in order of priority):
/// 1. Direct selection (nil agent ID in JWT) → direct connection, no route matching
/// 2. Explicit agent_id (from JWT) → route to that agent
/// 3. Target match (IP subnet, exact DNS name, or explicit wildcard route) → best match wins
/// 4. No match → direct connection
pub async fn resolve_route(
    registry: &AgentRegistry,
    agent_selection: AgentSelection,
    target: &RouteTarget,
) -> RoutingDecision {
    match agent_selection {
        AgentSelection::Direct => RoutingDecision::Direct,
        AgentSelection::Explicit(agent_id) => match registry.get(&agent_id.get()).await {
            Some(agent) => RoutingDecision::ViaAgent(vec![agent]),
            None => RoutingDecision::ExplicitAgentNotFound(agent_id.get()),
        },
        AgentSelection::RouteMatching => {
            let agents = registry.find_agents_for(target).await;

            if agents.is_empty() {
                RoutingDecision::Direct
            } else {
                RoutingDecision::ViaAgent(agents)
            }
        }
    }
}

/// Attempt to route a connection via the agent tunnel.
///
/// Returns `Ok(Some(stream))` if routed through an agent, `Ok(None)` if the caller
/// should fall through to direct connect, or `Err` if an explicit agent was specified
/// but not found (or all candidates failed).
pub async fn try_route(
    handle: Option<&AgentTunnelHandle>,
    agent_selection: AgentSelection,
    target: &RouteTarget,
    session_id: Uuid,
    target_addr: &str,
) -> Result<Option<(TunnelStream, Arc<AgentPeer>)>> {
    let Some(handle) = handle else {
        // An explicit `jet_agent_id` claim means the token requires routing via that
        // specific agent; silently falling back to a direct connect would bypass the
        // intended network boundary. Reject instead.
        return match agent_selection {
            AgentSelection::Explicit(id) => Err(anyhow!(
                "agent {id} specified in token requires agent tunnel routing, but no tunnel handle is configured"
            )),
            AgentSelection::RouteMatching | AgentSelection::Direct => Ok(None),
        };
    };

    route(handle, agent_selection, target, session_id, target_addr).await
}

/// Route a connection through a configured agent tunnel.
///
/// Returns `Ok(Some(stream))` if routed through an agent, `Ok(None)` if no agent matches
/// and the caller may connect directly, or `Err` if an explicit agent was specified
/// but not found (or all candidates failed).
pub async fn route(
    handle: &AgentTunnelHandle,
    agent_selection: AgentSelection,
    target: &RouteTarget,
    session_id: Uuid,
    target_addr: &str,
) -> Result<Option<(TunnelStream, Arc<AgentPeer>)>> {
    match resolve_route(handle.registry(), agent_selection, target).await {
        RoutingDecision::ExplicitAgentNotFound(id) => {
            Err(anyhow!("agent {id} specified in token not found in registry"))
        }
        RoutingDecision::Direct => Ok(None),
        RoutingDecision::ViaAgent(candidates) => {
            let result = route_and_connect(handle, &candidates, session_id, target_addr).await?;
            Ok(Some(result))
        }
    }
}

/// Try connecting to target through agent candidates (try-fail-retry).
///
/// Returns the connected `TunnelStream` and the agent that succeeded.
///
/// Callers must handle `RoutingDecision::ExplicitAgentNotFound` and
/// `RoutingDecision::Direct` before calling this function.
pub async fn route_and_connect(
    handle: &AgentTunnelHandle,
    candidates: &[Arc<AgentPeer>],
    session_id: Uuid,
    target: &str,
) -> Result<(TunnelStream, Arc<AgentPeer>)> {
    if candidates.is_empty() {
        return Err(anyhow!("route_and_connect called with empty candidates"));
    }

    let mut last_error = None;

    for agent in candidates {
        info!(
            agent_id = %agent.agent_id,
            agent_name = %agent.name,
            %target,
            "Routing via agent tunnel"
        );

        match handle.connect_via_agent(agent.agent_id, session_id, target).await {
            Ok(stream) => {
                info!(
                    agent_id = %agent.agent_id,
                    agent_name = %agent.name,
                    %target,
                    "Agent tunnel connection established"
                );
                return Ok((stream, Arc::clone(agent)));
            }
            Err(error) => {
                warn!(
                    agent_id = %agent.agent_id,
                    agent_name = %agent.name,
                    %target,
                    error = format!("{error:#}"),
                    "Agent tunnel connection failed, trying next candidate"
                );
                last_error = Some(error);
            }
        }
    }

    let agent_names: Vec<&str> = candidates.iter().map(|a| a.name.as_str()).collect();
    let last_err_msg = last_error.as_ref().map(|e| format!("{e:#}")).unwrap_or_default();

    error!(
        agent_count = candidates.len(),
        %target,
        agents = ?agent_names,
        last_error = %last_err_msg,
        "All agent tunnel candidates failed"
    );

    Err(last_error.unwrap_or_else(|| {
        anyhow!(
            "All {} agents matching target '{}' failed to connect. Agents tried: [{}]",
            candidates.len(),
            target,
            agent_names.join(", "),
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_claim_selects_route_matching() {
        let selection = AgentSelection::from_claim(None);

        assert_eq!(selection, AgentSelection::RouteMatching);
        assert_eq!(selection.to_claim(), None);
    }

    #[test]
    fn nil_claim_selects_direct() {
        let selection = AgentSelection::from_claim(Some(Uuid::nil()));

        assert_eq!(selection, AgentSelection::Direct);
        assert_eq!(selection.to_claim(), Some(Uuid::nil()));
    }

    #[test]
    fn agent_id_claim_selects_explicit_agent() {
        let agent_id = Uuid::new_v4();
        let selection = AgentSelection::from_claim(Some(agent_id));

        assert!(matches!(selection, AgentSelection::Explicit(id) if id.get() == agent_id));
        assert_eq!(selection.to_claim(), Some(agent_id));
    }
}
