//! 複数の起点を持つ影響解析。単一の root を持つ既存の応答とは分けて返す。
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    AgentImpact, AgentImpactResponse, AgentNode, AgentPathStep, ImpactProjectionFailure,
    impact_node_index, project_impact_item,
};
use crate::{AgentId, ContractBuildError, Page, RepositoryRelativePath};

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(untagged)]
pub enum AgentImpactOutput {
    Selector(Box<AgentImpactResponse>),
    ChangedSet(AgentChangedSetImpactResponse),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ImpactMode {
    ChangedSet,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentChangedSetImpactResponse {
    mode: ImpactMode,
    changed_paths: u64,
    mapped_nodes: u64,
    unmapped_count: u64,
    impacts: Page<AgentChangedSetImpact>,
}

impl AgentChangedSetImpactResponse {
    pub(crate) fn from_page(
        source: &depgraph_core::ChangedSetImpactResult,
        impacts: Page<AgentChangedSetImpact>,
    ) -> Self {
        Self {
            mode: ImpactMode::ChangedSet,
            changed_paths: source.changed_set.changes.len() as u64,
            mapped_nodes: source.changed_nodes.len() as u64,
            unmapped_count: source.unmapped.len() as u64,
            impacts,
        }
    }
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentChangedSetImpact {
    node: AgentNode,
    depth: u32,
    changed_node_id: AgentId,
    #[schemars(length(max = 1000))]
    dependency_path: Vec<AgentPathStep>,
    #[schemars(length(max = 100000))]
    changed_paths: Vec<RepositoryRelativePath>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangedSetImpactWire {
    node: AgentNode,
    depth: u32,
    changed_node_id: AgentId,
    dependency_path: Vec<AgentPathStep>,
    changed_paths: Vec<RepositoryRelativePath>,
}

impl<'de> Deserialize<'de> for AgentChangedSetImpact {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ChangedSetImpactWire::deserialize(deserializer)?;
        AgentImpact::new(
            wire.node,
            wire.depth,
            wire.changed_node_id,
            wire.dependency_path,
        )
        .and_then(|item| Self::new(item, wire.changed_paths))
        .map_err(serde::de::Error::custom)
    }
}

impl AgentChangedSetImpact {
    fn new(
        impact: AgentImpact,
        changed_paths: Vec<RepositoryRelativePath>,
    ) -> Result<Self, ContractBuildError> {
        if changed_paths.len() > 100_000 || impact.depth as usize != impact.dependency_path.len() {
            return Err(ContractBuildError::ImpactState);
        }
        Ok(Self {
            node: impact.node,
            depth: impact.depth,
            changed_node_id: impact.changed_node_id,
            dependency_path: impact.dependency_path,
            changed_paths,
        })
    }

    pub(crate) fn project_all(
        source: &depgraph_core::ChangedSetImpactResult,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Vec<Self>, ImpactProjectionFailure> {
        let nodes = impact_node_index(
            None,
            &source.changed_nodes,
            source.filters.max_nodes,
            source
                .impacts
                .iter()
                .map(|item| (&item.node, item.dependency_path.as_slice())),
            is_cancelled,
        )?;
        let mut items = Vec::with_capacity(source.impacts.len());
        let mut remaining_bytes = crate::MAX_PAGE_BYTES as usize;
        for item in &source.impacts {
            let impact = project_impact_item(
                &nodes,
                &item.node.id,
                item.depth,
                &item.changed_node_id,
                &item.dependency_path,
                is_cancelled,
            )?;
            let mut paths = Vec::new();
            for path in &item.changed_paths {
                if is_cancelled() {
                    return Err(ImpactProjectionFailure::Cancelled);
                }
                remaining_bytes = remaining_bytes
                    .checked_sub(path.len())
                    .ok_or(ContractBuildError::PageByteLimit)?;
                paths.push(
                    RepositoryRelativePath::parse(path)
                        .map_err(|_| ContractBuildError::AgentDtoValue)?,
                );
            }
            items.push(Self::new(impact, paths)?);
        }
        Ok(items)
    }
}
