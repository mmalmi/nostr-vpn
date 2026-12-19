#[cfg(all(test, feature = "updater"))]
mod tests {
    #[cfg(feature = "paid-exit")]
    use crate::paid_routes::{
        PAID_ROUTE_OFFER_TTL_SECS, PaidExitConfig, SignedPaidRouteOffer,
        signed_paid_exit_offer_from_config,
    };
    use nostr_sdk::{EventBuilder, ToBech32};
    use nostr_social_graph::Rating;
    use nostr_social_memory::RatingEventExt;

    use super::*;

    fn async_store_directory() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "nvpn-control-store-async-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).expect("store directory");
        directory
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_async_keeps_runtime_progress_during_durable_work() {
        let directory = async_store_directory();
        let path = directory.join("events.json");
        let keys = Keys::generate();
        let event = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now_ms() / 1_000,
        );
        let expected = event.clone();
        let stored_path = path.clone();
        let (started, ready) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let write = control_store_io(move || {
            let mut store = ControlEventStore::load(Some(stored_path), test_update_events())?;
            let _ = started.send(());
            // Model a slow filesystem operation at the production blocking
            // boundary. The async runtime must run before this work completes.
            released
                .recv_timeout(Duration::from_secs(1))
                .context("async runtime did not progress while storage was busy")?;
            store.insert(event)
        });
        let progress = async {
            ready.await.expect("storage operation started");
            release.send(()).is_ok()
        };
        let (written, progressed) = tokio::join!(write, progress);
        let reloaded = ControlEventStore::load(Some(path), test_update_events());
        fs::remove_dir_all(&directory).expect("remove store directory");
        assert!(progressed, "async runtime must run while storage is busy");
        assert!(written.expect("durable write"));
        assert_eq!(
            reloaded.expect("reload durable store").snapshot(),
            vec![expected]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_async_insert_preserves_durability_and_memory_only_events() {
        let directory = async_store_directory();
        let path = directory.join("events.json");
        let events = Arc::new(Mutex::new(
            ControlEventStore::load(Some(path.clone()), test_update_events()).unwrap(),
        ));
        let keys = Keys::generate();
        let rating = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now_ms() / 1_000,
        );
        assert!(insert_control_event(&events, rating.clone()).await.unwrap());
        let saved = fs::read(&path).expect("write must be complete when insert returns");
        assert!(!insert_control_event(&events, rating.clone()).await.unwrap());
        let advert = EventBuilder::new(nostr_sdk::Kind::Custom(FIPS_PEER_ADVERT_KIND), "")
            .sign_with_keys(&keys)
            .unwrap();
        assert!(insert_control_event(&events, advert).await.unwrap());
        assert_eq!(events.lock().await.snapshot().len(), 2);
        assert_eq!(fs::read(&path).unwrap(), saved);
        let reloaded = ControlEventStore::load(Some(path), test_update_events()).unwrap();
        fs::remove_dir_all(&directory).unwrap();
        assert_eq!(reloaded.snapshot(), vec![rating]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_async_duplicate_local_event_flushes_received_batch() {
        let directory = async_store_directory();
        let path = directory.join("events.json");
        let events = Arc::new(Mutex::new(
            ControlEventStore::load(Some(path.clone()), test_update_events()).unwrap(),
        ));
        let keys = Keys::generate();
        let local = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now_ms() / 1_000,
        );
        assert!(insert_control_event(&events, local.clone()).await.unwrap());
        let received = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            70,
            now_ms() / 1_000,
        );
        assert!(events.lock().await.insert_memory(received.clone()));
        assert!(!insert_control_event(&events, local).await.unwrap());
        let reloaded = ControlEventStore::load(Some(path), test_update_events()).unwrap();
        fs::remove_dir_all(directory).unwrap();
        assert_eq!(reloaded.snapshot().len(), 2);
        assert!(reloaded.snapshot().contains(&received));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_async_reports_durable_write_errors() {
        let directory = async_store_directory();
        let blocked = directory.join("not-a-directory");
        fs::write(&blocked, b"occupied").unwrap();
        let mut store = ControlEventStore::load(None, test_update_events()).unwrap();
        store.path = Some(blocked.join("events.json"));
        let events = Arc::new(Mutex::new(store));
        let keys = Keys::generate();
        let event = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now_ms() / 1_000,
        );
        let result = insert_control_event(&events, event).await;
        fs::remove_dir_all(&directory).unwrap();
        assert!(
            result.is_err(),
            "failed durable write must reach the caller"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_async_cancelled_waiter_cannot_reorder_writes() {
        let directory = async_store_directory();
        let path = directory.join("events.json");
        let events = Arc::new(Mutex::new(
            ControlEventStore::load(Some(path.clone()), test_update_events()).unwrap(),
        ));
        let keys = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        let now = now_ms() / 1_000;
        let older = rating_event(&keys, &subject, "fips.peer", 20, now - 1);
        let newer = rating_event(&keys, &subject, "fips.peer", 80, now);
        let mut guard = Arc::clone(&events).lock_owned().await;
        let (started, ready) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let first = tokio::spawn(control_store_io(move || {
            let _ = started.send(());
            released.recv_timeout(Duration::from_secs(1))?;
            guard.insert(older)
        }));
        ready.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let second = insert_control_event(&events, newer.clone());
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut second)
                .await
                .is_err(),
            "the first write must keep ownership until its durable completion"
        );
        release.send(()).unwrap();
        assert!(second.await.unwrap());
        let reloaded = ControlEventStore::load(Some(path), test_update_events()).unwrap();
        fs::remove_dir_all(&directory).unwrap();
        assert_eq!(reloaded.snapshot(), vec![newer]);
    }

    #[test]
    fn maintenance_flushes_received_events_once_and_retries_failed_writes() {
        let author = Keys::generate();
        let now = now_ms() / 1_000;
        let directory = std::env::temp_dir().join(format!(
            "nvpn-control-event-batch-{}-{}",
            std::process::id(),
            author.public_key()
        ));
        fs::create_dir_all(&directory).expect("event store directory");
        let path = directory.join("control-events.json");
        let mut store =
            ControlEventStore::load(Some(path.clone()), test_update_events()).expect("event store");
        for _ in 0..2 {
            assert!(store.insert_memory(rating_event(
                &author,
                &Keys::generate().public_key().to_hex(),
                "fips.peer",
                50,
                now,
            )));
        }
        assert!(!path.exists(), "received events wait for maintenance");
        store
            .prune_expired_events(now)
            .expect("flush received batch");
        let reloaded = ControlEventStore::load(Some(path.clone()), test_update_events())
            .expect("reload received events");
        assert_eq!(reloaded.snapshot(), store.snapshot());

        fs::rename(&path, directory.join("previous.json")).expect("move saved cache");
        fs::create_dir(&path).expect("block cache writes");
        store
            .prune_expired_events(now)
            .expect("unchanged cache must not be rewritten");
        assert!(store.insert_memory(rating_event(
            &author,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now,
        )));
        assert!(store.prune_expired_events(now).is_err());
        fs::remove_dir(&path).expect("restore writable cache path");
        store
            .prune_expired_events(now)
            .expect("retry received batch");
        let reloaded = ControlEventStore::load(Some(path), test_update_events())
            .expect("reload retried events");
        assert_eq!(reloaded.snapshot(), store.snapshot());
        fs::remove_dir_all(directory).expect("remove event store directory");
    }

    #[test]
    fn cached_event_encoding_preserves_snapshots_and_releases_replaced_records() {
        let author = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        let now = now_ms() / 1_000;
        let directory = std::env::temp_dir().join(format!(
            "nvpn-control-encoding-{}-{}",
            std::process::id(),
            author.public_key()
        ));
        let path = directory.join("control-events.json");
        let mut store =
            ControlEventStore::load(Some(path.clone()), test_update_events()).expect("event store");
        let older = rating_event(&author, &subject, "fips.peer", 20, now.saturating_sub(1));
        let newer = rating_event(&author, &subject, "fips.peer", 80, now);
        assert!(store.insert(older.clone()).expect("save initial rating"));
        assert!(store.insert(newer.clone()).expect("replace rating"));
        assert_eq!(store.encoded_events.len(), 1, "replaced bytes are released");
        assert!(!store.encoded_events.contains_key(&older.id));

        let expected = StoredEventsFile {
            version: STORE_VERSION,
            events: vec![newer],
            paid_offer_watermarks: vec![],
        };
        assert_eq!(
            fs::read(&path).expect("saved bytes"),
            serde_json::to_vec(&expected).expect("canonical event encoding")
        );
        let reloaded = ControlEventStore::load(Some(path.clone()), test_update_events())
            .expect("reload encoded events");
        assert_eq!(reloaded.snapshot(), store.snapshot());

        assert_eq!(
            store
                .prune_expired_events(now + PEER_RATING_MAX_AGE.as_secs() + 1)
                .expect("expire cached rating"),
            1
        );
        assert!(
            store.encoded_events.is_empty(),
            "expired bytes are released"
        );
        let reloaded =
            ControlEventStore::load(Some(path), test_update_events()).expect("reload empty cache");
        assert!(reloaded.snapshot().is_empty());
        fs::remove_dir_all(directory).expect("remove event store directory");
    }

    #[test]
    fn rating_events_are_coalesced_by_author_subject_and_scope() {
        let author = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        let update_events = test_update_events();
        let now = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, update_events).expect("event store");
        let older = rating_event(&author, &subject, "fips.peer", 20, now.saturating_sub(1));
        let newer = rating_event(&author, &subject, "fips.peer", 80, now);

        assert!(store.insert(older).expect("insert older rating"));
        assert!(store.insert(newer.clone()).expect("insert newer rating"));
        assert_eq!(store.snapshot(), vec![newer]);
        assert_eq!(store.rating_events.len(), 1);
    }

    #[test]
    fn stale_or_far_future_ratings_are_not_retained() {
        let author = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        let update_events = test_update_events();
        let now = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, update_events).expect("event store");
        let stale = rating_event(
            &author,
            &subject,
            "fips.peer",
            20,
            now.saturating_sub(PEER_RATING_MAX_AGE.as_secs() + 1),
        );
        let future = rating_event(
            &author,
            &subject,
            "fips.peer",
            80,
            now.saturating_add(PEER_RATING_MAX_FUTURE_SKEW.as_secs() + 60),
        );

        assert!(!store.insert(stale).expect("reject stale rating"));
        assert!(!store.insert(future).expect("reject future rating"));
        assert!(store.snapshot().is_empty());
    }

    #[test]
    fn maintenance_prunes_ratings_that_age_out() {
        let author = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        let update_events = test_update_events();
        let created_at = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, update_events).expect("event store");
        let rating = rating_event(&author, &subject, "fips.peer", 20, created_at);

        assert!(store.insert(rating).expect("insert rating"));
        assert_eq!(
            store
                .prune_expired_events(created_at + PEER_RATING_MAX_AGE.as_secs() + 1)
                .expect("prune ratings"),
            1
        );
        assert!(store.snapshot().is_empty());
    }

    #[test]
    #[cfg(feature = "paid-exit")]
    fn paid_offer_refreshes_replace_the_same_author_and_identifier() {
        let seller = Keys::generate();
        let other_seller = Keys::generate();
        let now = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, test_update_events()).expect("event store");
        let older = paid_offer_event(&seller, "internet-exit", now.saturating_sub(1));
        let newer = paid_offer_event(&seller, "internet-exit", now);
        let other = paid_offer_event(&other_seller, "internet-exit", now);

        assert!(store.insert(older.clone()).expect("insert older offer"));
        assert!(store.insert(other.clone()).expect("insert other seller"));
        assert!(store.insert(newer.clone()).expect("insert refreshed offer"));
        assert!(!store.insert(older).expect("reject stale refresh"));

        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.contains(&newer));
        assert!(snapshot.contains(&other));
    }

    #[test]
    #[cfg(feature = "paid-exit")]
    fn expired_replacement_withdraws_the_previous_paid_offer() {
        let seller = Keys::generate();
        let now = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, test_update_events()).expect("event store");
        let live = paid_offer_event(&seller, "internet-exit", now.saturating_sub(1));
        let offer = SignedPaidRouteOffer::from_event(live.clone())
            .expect("live signed offer")
            .offer()
            .expect("live offer");
        let withdrawal = SignedPaidRouteOffer::sign_expiring_at(offer, &seller, now, now)
            .expect("immediate tombstone")
            .event;

        assert!(store.insert(live).expect("insert live offer"));
        assert!(store.insert(withdrawal).expect("withdraw live offer"));
        assert!(store.snapshot().is_empty());
    }

    #[test]
    #[cfg(feature = "paid-exit")]
    fn paid_offer_tombstone_rejects_out_of_order_live_replay() {
        let seller = Keys::generate();
        let now = now_ms() / 1_000;
        let live = paid_offer_event(&seller, "internet-exit", now.saturating_sub(1));
        let offer = SignedPaidRouteOffer::from_event(live.clone())
            .expect("live signed offer")
            .offer()
            .expect("live offer");
        let tombstone = SignedPaidRouteOffer::sign_expiring_at(offer, &seller, now, now)
            .expect("immediate tombstone")
            .event;
        let mut store = ControlEventStore::load(None, test_update_events()).expect("event store");

        assert!(store.insert(tombstone).expect("insert tombstone first"));
        assert!(!store.insert(live).expect("reject older live replay"));
        assert!(store.snapshot().is_empty());
        assert_eq!(store.paid_offer_watermarks.len(), 1);
        assert_eq!(
            store
                .prune_expired_events(now + PAID_ROUTE_OFFER_TTL_SECS - 1)
                .expect("retain watermark while an older offer could be live"),
            0
        );
        assert_eq!(
            store
                .prune_expired_events(now + PAID_ROUTE_OFFER_TTL_SECS)
                .expect("prune safe watermark"),
            1
        );
    }

    #[test]
    #[cfg(feature = "paid-exit")]
    fn paid_offer_tombstone_survives_restart_without_becoming_visible() {
        let seller = Keys::generate();
        let now = now_ms() / 1_000;
        let live = paid_offer_event(&seller, "internet-exit", now.saturating_sub(1));
        let offer = SignedPaidRouteOffer::from_event(live.clone())
            .expect("live signed offer")
            .offer()
            .expect("live offer");
        let tombstone = SignedPaidRouteOffer::sign_expiring_at(offer, &seller, now, now)
            .expect("immediate tombstone")
            .event;
        let directory = std::env::temp_dir().join(format!(
            "nvpn-paid-offer-watermark-{}-{now}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).expect("event store directory");
        let path = directory.join("control-events.json");
        let mut store =
            ControlEventStore::load(Some(path.clone()), test_update_events()).expect("event store");

        assert!(store.insert(tombstone.clone()).expect("persist tombstone"));
        assert!(store.snapshot().is_empty());
        let saved: StoredEventsFile =
            serde_json::from_slice(&fs::read(&path).expect("persisted store"))
                .expect("decode persisted store");
        assert!(saved.events.is_empty());
        assert_eq!(saved.paid_offer_watermarks, vec![tombstone]);

        let mut reloaded =
            ControlEventStore::load(Some(path), test_update_events()).expect("reload event store");
        assert!(reloaded.snapshot().is_empty());
        assert!(!reloaded.insert(live).expect("reject replay after restart"));
        fs::remove_dir_all(directory).expect("remove event store directory");
    }

    #[test]
    #[cfg(feature = "paid-exit")]
    fn maintenance_prunes_expired_paid_offers() {
        let seller = Keys::generate();
        let signed_at = now_ms() / 1_000;
        let mut store = ControlEventStore::load(None, test_update_events()).expect("event store");
        let offer = paid_offer_event(&seller, "internet-exit", signed_at);

        assert!(store.insert(offer).expect("insert paid offer"));
        assert_eq!(
            store
                .prune_expired_events(signed_at + PAID_ROUTE_OFFER_TTL_SECS)
                .expect("prune expired events"),
            1
        );
        assert!(store.snapshot().is_empty());
    }

    #[test]
    fn peer_adverts_remain_in_memory_but_are_not_persisted() {
        let keys = Keys::generate();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "nvpn-control-event-store-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).expect("event store directory");
        let path = directory.join("control-events.json");
        let update_events = test_update_events();
        let mut store =
            ControlEventStore::load(Some(path.clone()), update_events).expect("event store");
        let advert = EventBuilder::new(Kind::Custom(FIPS_PEER_ADVERT_KIND), "")
            .sign_with_keys(&keys)
            .expect("signed peer advert");

        assert!(store.insert(advert.clone()).expect("insert peer advert"));
        assert_eq!(store.snapshot(), vec![advert.clone()]);
        assert!(!path.exists(), "ephemeral peer advert must not hit disk");

        let rating = rating_event(
            &keys,
            &Keys::generate().public_key().to_hex(),
            "fips.peer",
            50,
            now_ms() / 1_000,
        );
        assert!(store.insert(rating.clone()).expect("insert rating"));
        let saved: StoredEventsFile =
            serde_json::from_slice(&fs::read(&path).expect("persisted store"))
                .expect("decode persisted store");
        assert_eq!(saved.events, vec![rating.clone()]);

        let legacy = StoredEventsFile {
            version: STORE_VERSION,
            events: vec![advert, rating.clone()],
            paid_offer_watermarks: Vec::new(),
        };
        fs::write(
            &path,
            serde_json::to_vec(&legacy).expect("encode legacy store"),
        )
        .expect("write legacy store");
        let reloaded = ControlEventStore::load(Some(path.clone()), test_update_events())
            .expect("reload event store");
        assert_eq!(reloaded.snapshot(), vec![rating.clone()]);
        let cleaned: StoredEventsFile =
            serde_json::from_slice(&fs::read(path).expect("cleaned store"))
                .expect("decode cleaned store");
        assert_eq!(cleaned.events, vec![rating]);
        fs::remove_dir_all(directory).expect("remove event store directory");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_store_graph_revision_tracks_social_graph_and_fast_prune_expires_accurately() {
        let directory = async_store_directory();
        let path = directory.join("events.json");
        let owner = Keys::generate();
        let mut store = ControlEventStore::load_for_owner(
            Some(path),
            test_update_events(),
            Some(owner.public_key()),
        )
        .expect("store");
        let now_secs = now_ms() / 1_000;
        assert_eq!(store.graph_revision, 0);

        let rater = Keys::generate();
        let subject = Keys::generate().public_key().to_hex();
        store
            .insert(rating_event(&rater, &subject, "fips.peer", 50, now_secs))
            .expect("rating");
        assert_eq!(store.graph_revision, 0);

        let contacts = EventBuilder::new(Kind::ContactList, "")
            .sign_with_keys(&owner)
            .expect("contacts");
        store.insert(contacts).expect("insert contacts");
        assert_eq!(store.graph_revision, 1);

        #[cfg(feature = "paid-exit")]
        {
            let seller = Keys::generate();
            store
                .insert(paid_offer_event(&seller, "fast-prune-offer", now_secs))
                .expect("offer");
            assert_eq!(store.graph_revision, 1);
            assert!(!store.has_expired_events(now_secs + 10));
            assert!(store.has_expired_events(now_secs + PAID_ROUTE_OFFER_TTL_SECS));
        }

        let events = Arc::new(Mutex::new(store));
        assert_eq!(
            prune_control_events(&events, now_secs + 10)
                .await
                .expect("idle prune"),
            0
        );
        #[cfg(feature = "paid-exit")]
        assert!(
            prune_control_events(&events, now_secs + PAID_ROUTE_OFFER_TTL_SECS)
                .await
                .expect("expired offer prune")
                >= 1
        );
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn query_replay_preserves_ordering_limits_rating_scope_and_id_fast_path() {
        let now_secs = now_ms() / 1_000;
        let allowed_rater = Keys::generate();
        let foreign_rater = Keys::generate();
        let subject_a = Keys::generate().public_key().to_hex();
        let subject_b = Keys::generate().public_key().to_hex();
        let subject_c = Keys::generate().public_key().to_hex();
        let peer_ratings = nostr_pubsub_social_graph::PeerReputation::new(
            &allowed_rater.public_key().to_hex(),
            Default::default(),
        )
        .expect("reputation")
        .0
        .rating_filter()
        .expect("rating filter");
        let rating_filters = rating_subscription_filters(&peer_ratings, FIPS_REPLAY_LIMIT);

        let mut store = ControlEventStore::load(None, test_update_events()).expect("store");
        let r1 = rating_event(&allowed_rater, &subject_a, "fips.peer", 40, now_secs - 30);
        let r2 = rating_event(&allowed_rater, &subject_b, "fips.peer", 60, now_secs - 10);
        let foreign = rating_event(&foreign_rater, &subject_c, "fips.peer", 80, now_secs - 5);
        let advert_old = EventBuilder::new(Kind::Custom(FIPS_PEER_ADVERT_KIND), "old")
            .custom_created_at(nostr_sdk::Timestamp::from(now_secs - 20))
            .sign_with_keys(&allowed_rater)
            .expect("advert old");
        let advert_new = EventBuilder::new(Kind::Custom(FIPS_PEER_ADVERT_KIND), "new")
            .custom_created_at(nostr_sdk::Timestamp::from(now_secs - 2))
            .sign_with_keys(&foreign_rater)
            .expect("advert new");

        for event in [&r1, &r2, &foreign, &advert_old, &advert_new] {
            assert!(store.insert(event.clone()).expect("insert"));
        }

        // General multi-filter query: per-filter limit + rating scope exclusion + newest-first order.
        let filters = vec![
            Filter::new().kind(Kind::Custom(RATING_FACT_KIND)).limit(1),
            Filter::new()
                .kind(Kind::Custom(FIPS_PEER_ADVERT_KIND))
                .limit(1),
        ];
        let matched = store.query_replay(&rating_filters, &filters, 10);
        let matched_ids = matched
            .iter()
            .map(|e| e.as_event().id)
            .collect::<Vec<_>>();
        assert_eq!(matched_ids, vec![advert_new.id, r2.id]);

        // Overall limit truncates newest-first union.
        let capped = store.query_replay(&rating_filters, &filters, 1);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].as_event().id, advert_new.id);

        // ID-targeted fast path obeys rating scope and returns verified events.
        let hit = store.query_replay(&rating_filters, &[Filter::new().id(r1.id).limit(1)], 1);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].as_event().id, r1.id);
        let scoped_out =
            store.query_replay(&rating_filters, &[Filter::new().id(foreign.id).limit(1)], 1);
        assert!(scoped_out.is_empty());

        // Replacement keeps sorted_ids aligned with events.
        let r1_newer = rating_event(&allowed_rater, &subject_a, "fips.peer", 90, now_secs - 1);
        assert!(store.insert(r1_newer.clone()).expect("replace rating"));
        assert_eq!(store.sorted_ids.len(), store.events.len());
        let top_rating = store.query_replay(
            &rating_filters,
            &[Filter::new().kind(Kind::Custom(RATING_FACT_KIND)).limit(2)],
            2,
        );
        assert_eq!(
            top_rating
                .iter()
                .map(|e| e.as_event().id)
                .collect::<Vec<_>>(),
            vec![r1_newer.id, r2.id]
        );

        // bounded_fips_replay_verified matches bounded_fips_replay exactly.
        let expected_ids = bounded_fips_replay(store.snapshot(), &peer_ratings)
            .into_iter()
            .map(|e| e.id)
            .collect::<Vec<_>>();
        let actual_ids = store
            .bounded_fips_replay_verified(&peer_ratings)
            .into_iter()
            .map(|e| e.as_event().id)
            .collect::<Vec<_>>();
        assert_eq!(actual_ids, expected_ids);
    }

    fn test_update_events() -> UpdateEventCache {
        let keys = Keys::generate();
        let reference = crate::updater::UpdateRef {
            npub: keys.public_key().to_bech32().expect("npub"),
            tree_name: "test-root".to_string(),
            path: Some("latest".to_string()),
        };
        UpdateEventCache::new(&reference).expect("update event cache")
    }

    fn rating_event(
        author: &Keys,
        subject: &str,
        scope: &str,
        value: i64,
        created_at: u64,
    ) -> Event {
        let mut rating = Rating::new(author.public_key().to_hex(), subject, value, 0, 100);
        rating.scope = Some(scope.to_string());
        rating.created_at = created_at;
        let event = rating.to_event(author).expect("signed rating");
        EventBuilder::new(event.kind, event.content)
            .tags(event.tags)
            .custom_created_at(nostr_sdk::Timestamp::from(created_at))
            .sign_with_keys(author)
            .expect("signed rating with created_at")
    }

    #[cfg(feature = "paid-exit")]
    fn paid_offer_event(author: &Keys, offer_id: &str, signed_at: u64) -> Event {
        let config = PaidExitConfig {
            enabled: true,
            ..PaidExitConfig::default()
        };
        signed_paid_exit_offer_from_config(offer_id, author, &config, None, signed_at)
            .expect("signed paid offer")
            .event
    }
}
