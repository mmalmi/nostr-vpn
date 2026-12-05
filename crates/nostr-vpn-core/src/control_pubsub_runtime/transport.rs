/// Pubsub bounds and advert scope derived from the owning FIPS endpoint.
#[derive(Debug, Clone)]
pub struct ControlPubsubEndpointConfig {
    pub advert_app: String,
    pub max_connected_peers: usize,
}

impl From<&fips_core::config::Config> for ControlPubsubEndpointConfig {
    fn from(config: &fips_core::config::Config) -> Self {
        Self {
            advert_app: config.node.discovery.nostr.app.clone(),
            max_connected_peers: config.node.limits.max_peers,
        }
    }
}

fn fips_pubsub_options(
    config: &NostrPubsubConfig,
    max_connected_peers: usize,
) -> FipsPubsubClientOptions {
    let mut config = config.clone();
    config.normalize();
    let max_event_bytes = config.max_event_bytes.min(CONTROL_PUBSUB_MAX_EVENT_BYTES);
    FipsPubsubClientOptions {
        max_frame_bytes: max_event_bytes
            .saturating_add(4 * 1_024)
            .min(CONTROL_PUBSUB_MAX_WIRE_BYTES),
        max_connected_peers,
        fanout: config.fanout.min(max_connected_peers),
        max_replay_events: FIPS_REPLAY_LIMIT,
        receive_batch_size: 64,
        max_hops: config.max_hops,
        ..FipsPubsubClientOptions::default()
    }
}

#[derive(Debug, Clone)]
pub struct ControlRelayStatus {
    pub url: String,
    pub status: String,
}

// Query retained control events before applying the transport's replay limit.
// A release root may be older than every event in the small live gossip cache.
struct ControlEventReplay {
    events: Arc<Mutex<ControlEventStore>>,
    rating_filters: Vec<Filter>,
}

#[cfg(test)]
fn scoped_fips_replay(mut events: Vec<Event>, peer_ratings: &Filter) -> Vec<Event> {
    // Old caches can contain ratings collected by the former unscoped request.
    // Filter those before either replay path applies its cap.
    let rating_filters = rating_subscription_filters(peer_ratings, FIPS_REPLAY_LIMIT);
    events.retain(|event| {
        event.kind != Kind::Custom(RATING_FACT_KIND)
            || rating_filters
                .iter()
                .any(|filter| filter.match_event(event, MatchEventOptions::new()))
    });
    events
}

#[async_trait::async_trait]
impl EventBus for ControlEventReplay {
    async fn publish(
        &self,
        _event: VerifiedEvent,
        _source: EventSource,
    ) -> nostr_pubsub::Result<nostr_pubsub::PublishReport> {
        Err(nostr_pubsub::PubsubError::Storage(
            "control event replay is read-only".to_string(),
        ))
    }

    async fn query(
        &self,
        filters: Vec<Filter>,
        options: nostr_pubsub::QueryOptions,
    ) -> nostr_pubsub::Result<nostr_pubsub::QueryReport> {
        let limit = options
            .limit
            .unwrap_or(FIPS_REPLAY_LIMIT)
            .min(FIPS_REPLAY_LIMIT);
        if limit == 0 {
            return Ok(nostr_pubsub::QueryReport::default());
        }
        let events = self
            .events
            .lock()
            .await
            .query_replay(&self.rating_filters, &filters, limit)
            .into_iter()
            .map(|event| QueryEvent {
                event,
                source: EventSource::local_index("nvpn-control-events"),
                priority: 0,
            })
            .collect();
        Ok(nostr_pubsub::QueryReport { events })
    }
}

async fn connected_peers(endpoint: &FipsEndpoint, peer_policy: &dyn MeshPeerPolicy) -> Vec<String> {
    let peers = endpoint
        .peers()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|peer| peer.connected)
        .filter_map(|peer| {
            peer_policy
                .select_mesh_peer(&peer.pubkey_hex())
                .ok()
                .flatten()
                .map(|selected| (selected.id, peer.link_id))
        })
        .collect::<Vec<_>>();
    subscription_peer_ids(peers)
}

fn subscription_peer_ids(peers: Vec<(String, u64)>) -> Vec<String> {
    let mut peer_ids = peers
        .into_iter()
        .map(|(peer_id, _link_id)| peer_id)
        .collect::<Vec<_>>();
    peer_ids.sort();
    peer_ids.dedup();
    peer_ids
}

async fn verified_event_is_admitted(
    policy: &Arc<Mutex<FipsPubsubPolicy>>,
    event: &VerifiedEvent,
    source: &EventSource,
) -> bool {
    match policy
        .lock()
        .await
        .check_verified_event(event, source)
        .await
    {
        Ok(PolicyDecision::Drop { reason }) => {
            tracing::debug!(
                event_id = %event.as_event().id,
                author = %event.as_event().pubkey,
                source = %source.id.as_str(),
                %reason,
                "dropped control pubsub event by author reputation"
            );
            false
        }
        Ok(PolicyDecision::Allow { .. } | PolicyDecision::Throttle { .. }) => true,
        Err(error) => {
            tracing::debug!(
                %error,
                event_id = %event.as_event().id,
                source = %source.id.as_str(),
                "ignored control pubsub event rejected by shared policy"
            );
            false
        }
    }
}

async fn relay_notification(relay: &mut Option<RelayProvider>) -> Option<QueryEvent> {
    let Some(relay) = relay.as_mut() else {
        return std::future::pending().await;
    };
    let delivery = relay.notifications.recv().await?;
    relay
        .queued_events
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(&(delivery.event.as_event().id, delivery.source.clone()));
    Some(delivery)
}
