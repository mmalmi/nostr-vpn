async fn publish_policy_maintenance(context: PublishContext<'_>, persist_store: bool) {
    let now = now_ms();
    if persist_store && let Err(error) = prune_control_events(context.events, now / 1_000).await {
        tracing::warn!(%error, "failed to maintain control pubsub cache");
    }
    let policy_events = match context
        .pubsub_policy
        .lock()
        .await
        .maintenance_events(now)
        .await
    {
        Ok(events) => events,
        Err(error) => {
            tracing::warn!(%error, "failed to evaluate pubsub policy maintenance");
            return;
        }
    };
    let had_policy_events = !policy_events.is_empty();
    for event in policy_events {
        let published = match publish_local_with_flush(context, event.clone(), false).await {
            Ok(published) => published,
            Err(error) => {
                tracing::warn!(%error, "failed to publish pubsub policy event");
                false
            }
        };
        if let Err(error) = context
            .pubsub_policy
            .lock()
            .await
            .complete_maintenance_event(&event, published, now)
        {
            tracing::warn!(%error, "failed to complete pubsub policy maintenance");
        }
    }
    if had_policy_events && let Err(error) = flush_control_events(context.events).await {
        tracing::warn!(%error, "failed to flush pubsub policy maintenance cache");
    }
}

async fn wait_outbox_watcher(watcher: &mut Option<OutboxWatcher>, retry_pending: bool) {
    match watcher.as_mut() {
        Some(watcher) => watcher.wait(retry_pending).await,
        None => std::future::pending().await,
    }
}

async fn publish_outbox_batch(context: PublishContext<'_>, outbox_path: &Path) -> bool {
    let paths = control_pubsub_outbox_event_paths(outbox_path);
    let mut deferred = false;
    for path in &paths {
        let event = match fs::read(path)
            .with_context(|| format!("failed to read {}", path.display()))
            .and_then(|bytes| {
                serde_json::from_slice::<Event>(&bytes)
                    .with_context(|| format!("failed to decode {}", path.display()))
            }) {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(%error, "discarding invalid control pubsub outbox entry");
                let _ = fs::remove_file(path);
                continue;
            }
        };
        if let Err(error) = validate_control_pubsub_event(&event) {
            tracing::warn!(%error, path = %path.display(), "discarding rejected control pubsub outbox entry");
            let _ = fs::remove_file(path);
            continue;
        }
        match publish_local(context, event).await {
            Ok(true) => {
                if let Err(error) = fs::remove_file(path) {
                    tracing::warn!(%error, path = %path.display(), "failed to remove published control pubsub outbox entry");
                }
            }
            Ok(false) => {
                deferred = true;
                break;
            }
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "discarding rejected control pubsub outbox entry");
                let _ = fs::remove_file(path);
            }
        }
    }
    deferred || paths.len() >= OUTBOX_BATCH
}

async fn process_fips_delivery(
    endpoint: &FipsEndpoint,
    relay: Option<Arc<RelayEventBus>>,
    events: &Arc<Mutex<ControlEventStore>>,
    pubsub_policy: &Arc<Mutex<FipsPubsubPolicy>>,
    #[cfg(feature = "updater")] update_events: &UpdateEventCache,
    delivery: QueryEvent,
) {
    let verified = delivery.event;
    if !is_control_event(
        verified.as_event(),
        #[cfg(feature = "updater")]
        update_events,
    ) {
        return;
    }
    if !verified_event_is_admitted(pubsub_policy, &verified, &delivery.source).await {
        return;
    }
    let event = verified.as_event().clone();
    observe_policy_event(pubsub_policy, &event).await;
    ingest_into_fips_discovery(endpoint, &event).await;
    match relay {
        Some(relay) => {
            if events.lock().await.insert_verified_memory(verified.clone()) {
                tracing::debug!(event_id = %event.id, "delivered new standard FIPS pubsub event");
                if let Err(error) = relay.publish(verified, delivery.source).await {
                    tracing::debug!(%error, event_id = %event.id, "configured Nostr pubsub relay publication deferred");
                }
            }
        }
        None => {
            if events.lock().await.insert_verified_memory(verified) {
                tracing::debug!(event_id = %event.id, "delivered new standard FIPS pubsub event");
            }
        }
    }
}

async fn process_relay_delivery(
    endpoint: &FipsEndpoint,
    fips_pubsub: &FipsPubsubClient,
    events: &Arc<Mutex<ControlEventStore>>,
    pubsub_policy: &Arc<Mutex<FipsPubsubPolicy>>,
    #[cfg(feature = "updater")] update_events: &UpdateEventCache,
    delivery: QueryEvent,
) {
    let verified = delivery.event;
    if !is_control_event(
        verified.as_event(),
        #[cfg(feature = "updater")]
        update_events,
    ) || !verified_event_is_admitted(pubsub_policy, &verified, &delivery.source).await
    {
        return;
    }
    let event = verified.as_event().clone();
    observe_policy_event(pubsub_policy, &event).await;
    ingest_into_fips_discovery(endpoint, &event).await;
    let inserted = events.lock().await.insert_verified_memory(verified.clone());
    if !inserted {
        return;
    }
    if let Err(error) = fips_pubsub.publish(verified, delivery.source).await {
        tracing::debug!(%error, event_id = %event.id, "decentralized Nostr pubsub publication deferred");
    }
}

async fn observe_policy_event(policy: &Arc<Mutex<FipsPubsubPolicy>>, event: &Event) {
    if let Err(error) = policy.lock().await.observe_event(event) {
        tracing::warn!(%error, event_id = %event.id, "failed to observe pubsub policy event");
    }
}

async fn ingest_into_fips_discovery(endpoint: &FipsEndpoint, event: &Event) {
    if !matches!(
        u16::from(event.kind),
        FIPS_PEER_ADVERT_KIND | RATING_FACT_KIND
    ) {
        return;
    }
    match endpoint.ingest_nostr_discovery_event(event.clone()).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!(event_id = %event.id, "FIPS ignored non-discovery control event");
        }
        Err(error) => {
            tracing::debug!(%error, event_id = %event.id, "failed to ingest pubsub event into FIPS discovery");
        }
    }
}

fn should_create_fips_subscription(subscription_exists: bool, connected_peer_count: usize) -> bool {
    !subscription_exists && connected_peer_count > 0
}
