const MOBILE_PAID_EXIT_REPUTATION_REFRESH_SECS: u64 = 300;

async fn run_mobile_paid_exit_pubsub(
    client: ControlPubsubClient,
    app: AppConfig,
    store_path: PathBuf,
) -> Result<()> {
    use nostr_vpn_core::paid_route_ratings::verified_exit_rating;
    use nostr_vpn_core::paid_route_store::{
        PaidRouteStoreFileStamp, load_paid_route_store, paid_route_store_file_stamp,
        update_paid_route_store,
    };
    use nostr_vpn_core::paid_routes::{PAID_ROUTE_OFFER_KIND, SignedPaidRouteOffer};

    let root = app.nostr_keys()?.public_key();
    let root_hex = root.to_hex();
    let mut accepted = HashSet::new();
    let mut last_store_stamp: Option<Option<PaidRouteStoreFileStamp>> = None;
    let mut has_pending_ratings = true;
    let mut last_events_revision: Option<u64> = None;
    let mut last_reputation_refresh: Option<u64> = None;
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let now = unix_timestamp();
        let current_stamp = paid_route_store_file_stamp(&store_path);
        if has_pending_ratings || last_store_stamp != Some(current_stamp) {
            let store = load_paid_route_store(&store_path)?;
            let pending = store.pending_exit_ratings();
            accepted.retain(|id| pending.iter().any(|event| event.id == *id));
            let to_publish = pending
                .into_iter()
                .filter(|event| {
                    !accepted.contains(&event.id) && verified_exit_rating(event, now).is_ok()
                })
                .collect::<Vec<_>>();
            let mut remaining = to_publish.len();
            for event in to_publish.into_iter().take(8) {
                if client
                    .publish(event.clone())
                    .await
                    .is_ok_and(|accepted| accepted)
                {
                    accepted.insert(event.id);
                    remaining = remaining.saturating_sub(1);
                }
                // The rating remains the persistent outbox and is replayed after restart.
            }
            has_pending_ratings = remaining > 0;
            last_store_stamp = Some(current_stamp);
        }
        // Only rescan paid offers, rebuild the social graph, and rewrite
        // `paid-routes.json` when persistent control events changed or the
        // periodic expiry window elapsed.
        let refresh_due = last_reputation_refresh
            .is_none_or(|at| now.saturating_sub(at) >= MOBILE_PAID_EXIT_REPUTATION_REFRESH_SECS);
        let seen_revision = (!refresh_due).then_some(last_events_revision).flatten();
        let Some((revision, events)) = client.persistent_events_if_changed(seen_revision).await
        else {
            continue;
        };
        update_paid_route_store(&store_path, |store| {
            for event in &events {
                if u16::from(event.kind) != PAID_ROUTE_OFFER_KIND {
                    continue;
                }
                let Ok(signed) = SignedPaidRouteOffer::from_event(event.clone()) else {
                    continue;
                };
                if !signed.is_live_at(now) {
                    continue;
                }
                let offer = signed.offer()?;
                if !app.manual_paid_exit_provider.is_default()
                    && app.manual_paid_exit_provider.accepts(&offer).is_err()
                {
                    continue;
                }
                store.upsert_signed_offer(signed, Vec::new(), now)?;
            }
            let graph = nostr_vpn_core::paid_route_ratings::exit_rating_graph(
                &root_hex,
                &events,
                &app.paid_exit.rating_discovery.trusted_authors,
                now,
            )?;
            store.refresh_exit_reputation(&events, &graph, now);
            Ok(())
        })?;
        last_events_revision = Some(revision);
        last_reputation_refresh = Some(now);
        last_store_stamp = Some(paid_route_store_file_stamp(&store_path));
    }
}
