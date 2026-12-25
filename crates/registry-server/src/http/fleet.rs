//! `/api/v1/fleet` (E06 story 6.7, rulings F537 and F538): the nodes, the
//! fleet floor, and the operator's raise of it. Installation admins only.

use super::api::{ApiResult, body, json_response};
use super::{State, require};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State as St;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use registry_auth::{Action, Target};
use registry_store::FleetRepo;
use registry_types::{Error, RegistryCode};
use serde::Deserialize;
use serde_json::json;

pub(super) fn router() -> Router<State> {
    Router::new()
        .route("/fleet", get(status))
        .route("/fleet/finalize", post(finalize))
}

async fn status(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    Ok(json_response(StatusCode::OK, state.fleet.status().await?))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Finalize {
    to: Option<i64>,
    all_nodes_upgraded: bool,
}

async fn finalize(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: Finalize = if raw.is_empty() {
        Finalize::default()
    } else {
        body(&raw)?
    };
    let level = state.store.node_level();
    let to = req.to.unwrap_or(level);
    // A floor above every node that can answer this would end them all, and
    // one below the first tracked level says nothing.
    if !(registry_store::level::FLEET..=level).contains(&to) {
        return Err(Error::new(
            RegistryCode::RequestInvalid,
            "`to` is a level between the first that records its nodes and this node's",
        )
        .with_detail(json!({
            "field": "to", "from": registry_store::level::FLEET, "to": level,
        }))
        .into());
    }
    state
        .store
        .finalize_fleet(to, req.all_nodes_upgraded, &c.principal, state.clock.now())
        .await?;
    Ok(json_response(StatusCode::OK, state.fleet.status().await?))
}
