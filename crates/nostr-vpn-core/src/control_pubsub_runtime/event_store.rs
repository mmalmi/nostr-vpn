#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(bound(deserialize = "E: Deserialize<'de>"))]
struct StoredEventsFile<E = Event> {
    version: u8,
    events: Vec<E>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    paid_offer_watermarks: Vec<E>,
}

type PaidOfferCoordinate = (u16, String, String);

struct PaidOfferState {
    coordinate: PaidOfferCoordinate,
    window: (u64, u64),
    is_live: bool,
}

#[derive(Debug)]
struct ControlEventStore {
    graph_root: Option<PublicKey>,
    graph_revision: u64,
    persistent_revision: u64,
    path: Option<PathBuf>,
    dirty: bool,
    events: HashMap<EventId, VerifiedEvent>,
    order: VecDeque<EventId>,
    sorted_ids: Vec<(std::cmp::Reverse<nostr_sdk::prelude::Timestamp>, EventId)>,
    encoded_events: HashMap<nostr_sdk::prelude::EventId, Box<serde_json::value::RawValue>>,
    live_paid_offer_windows: HashMap<EventId, (u64, u64)>,
    paid_offer_watermarks: HashMap<PaidOfferCoordinate, Event>,
    rating_events: HashMap<RatingEventStoreKey, RatingEventStoreEntry>,
    #[cfg(feature = "updater")]
    update_events: UpdateEventCache,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RatingEventStoreKey {
    author: String,
    subject: String,
    scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RatingEventStoreEntry {
    event_id: EventId,
    created_at: u64,
}

#[cfg(feature = "updater")]
fn configured_update_events() -> Result<UpdateEventCache> {
    let reference = configured_update_ref()?;
    UpdateEventCache::new(&reference).context("failed to configure update announcement cache")
}

async fn control_store_io<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .context("control pubsub storage task failed")?
}

async fn insert_verified_control_event(
    events: &Arc<Mutex<ControlEventStore>>,
    verified: VerifiedEvent,
) -> Result<bool> {
    // Keep writes serialized even if the awaiting task is cancelled: the
    // blocking operation retains the owned guard until its durable write ends.
    let mut store = Arc::clone(events).lock_owned().await;
    let event = verified.as_event();
    if store.path.is_none()
        || !control_event_is_persistent(event)
        || (!store.dirty && store.events.contains_key(&event.id))
    {
        return store.insert_verified(verified);
    }
    control_store_io(move || store.insert_verified(verified)).await
}

#[cfg(test)]
async fn insert_control_event(
    events: &Arc<Mutex<ControlEventStore>>,
    event: Event,
) -> Result<bool> {
    let Ok(verified) = VerifiedEvent::try_from(event) else {
        return Ok(false);
    };
    insert_verified_control_event(events, verified).await
}

async fn prune_control_events(
    events: &Arc<Mutex<ControlEventStore>>,
    now_secs: u64,
) -> Result<usize> {
    let mut store = Arc::clone(events).lock_owned().await;
    if !store.dirty && !store.has_expired_events(now_secs) {
        return Ok(0);
    }
    if store.path.is_none() {
        return store.prune_expired_events(now_secs);
    }
    control_store_io(move || store.prune_expired_events(now_secs)).await
}

async fn flush_control_events(events: &Arc<Mutex<ControlEventStore>>) -> Result<()> {
    let mut store = Arc::clone(events).lock_owned().await;
    if store.path.is_none() || !store.dirty {
        return store.persist();
    }
    control_store_io(move || store.persist()).await
}

impl ControlEventStore {
    #[cfg(any(feature = "paid-exit", test))]
    fn load(
        path: Option<PathBuf>,
        #[cfg(feature = "updater")] update_events: UpdateEventCache,
    ) -> Result<Self> {
        Self::load_for_owner(
            path,
            #[cfg(feature = "updater")]
            update_events,
            None,
        )
    }

    fn load_for_owner(
        path: Option<PathBuf>,
        #[cfg(feature = "updater")] update_events: UpdateEventCache,
        graph_root: Option<PublicKey>,
    ) -> Result<Self> {
        let mut store = Self {
            graph_root,
            graph_revision: 0,
            persistent_revision: 0,
            path: path.clone(),
            dirty: false,
            events: HashMap::new(),
            order: VecDeque::new(),
            sorted_ids: Vec::new(),
            encoded_events: HashMap::new(),
            live_paid_offer_windows: HashMap::new(),
            paid_offer_watermarks: HashMap::new(),
            rating_events: HashMap::new(),
            #[cfg(feature = "updater")]
            update_events,
        };
        let Some(path) = path else {
            return Ok(store);
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(store),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        let saved: StoredEventsFile = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to decode {}", path.display()))?;
        if saved.version != STORE_VERSION {
            return Err(anyhow!(
                "unsupported control pubsub store version {} in {}",
                saved.version,
                path.display()
            ));
        }
        let saved_count = saved.events.len();
        let saved_watermark_count = saved.paid_offer_watermarks.len();
        for event in saved.events {
            if let Ok(verified) = VerifiedEvent::try_from(event)
                && is_control_event(
                    verified.as_event(),
                    #[cfg(feature = "updater")]
                    &store.update_events,
                )
                && control_event_is_persistent(verified.as_event())
            {
                let _ = store.insert_verified_memory(verified);
            }
        }
        for event in saved.paid_offer_watermarks {
            if let Ok(verified) = VerifiedEvent::try_from(event)
                && is_control_event(
                    verified.as_event(),
                    #[cfg(feature = "updater")]
                    &store.update_events,
                )
                && u16::from(verified.as_event().kind) == PAID_EXIT_OFFER_KIND
            {
                let _ = store.insert_verified_memory(verified);
            }
        }
        store.dirty = store.events.len() != saved_count
            || store.paid_offer_watermarks.len() != saved_watermark_count;
        store.persist()?;
        Ok(store)
    }

    #[cfg(test)]
    fn insert(&mut self, event: Event) -> Result<bool> {
        let Ok(verified) = VerifiedEvent::try_from(event) else {
            return Ok(false);
        };
        self.insert_verified(verified)
    }

    fn insert_verified(&mut self, verified: VerifiedEvent) -> Result<bool> {
        let persistent = control_event_is_persistent(verified.as_event());
        let inserted = self.insert_verified_memory(verified);
        if persistent {
            self.persist()?;
        }
        Ok(inserted)
    }

    #[cfg(test)]
    fn insert_memory(&mut self, event: Event) -> bool {
        let Ok(verified) = VerifiedEvent::try_from(event) else {
            return false;
        };
        self.insert_verified_memory(verified)
    }

    fn insert_verified_memory(&mut self, verified: VerifiedEvent) -> bool {
        let event = verified.as_event();
        if !is_control_event(
            event,
            #[cfg(feature = "updater")]
            &self.update_events,
        ) {
            return false;
        }
        let event_id = event.id;
        if self.events.contains_key(&event_id) {
            return false;
        }
        let now_secs = now_ms() / 1_000;
        if matches!(u16::from(event.kind), 0 | 3 | 10_000) {
            #[cfg(not(feature = "paid-exit"))]
            if self.graph_root.is_some_and(|root| root != event.pubkey) {
                return false;
            }
            if event.created_at.as_secs() > now_secs.saturating_add(300) {
                return false;
            }
            if let Some(previous) = self.events.values().find(|old| {
                old.as_event().kind == event.kind && old.as_event().pubkey == event.pubkey
            }) {
                if !paid_offer_supersedes(event, previous.as_event()) {
                    return false;
                }
                let previous_id = previous.as_event().id;
                self.remove_memory(previous_id);
            }
        }
        let paid_offer_window = if u16::from(event.kind) == PAID_EXIT_OFFER_KIND {
            let created_at = event.created_at.as_secs();
            if created_at > now_secs.saturating_add(300)
                || now_secs >= created_at.saturating_add(PAID_ROUTE_OFFER_TTL_SECS)
            {
                return false;
            }
            let Some(state) = paid_offer_state(event, now_secs) else {
                return false;
            };
            if let Some(stored) = self.paid_offer_watermarks.get(&state.coordinate)
                && !paid_offer_supersedes(event, stored)
            {
                return false;
            }
            if let Some(stored_id) = self.events.iter().find_map(|(&stored_id, stored)| {
                (paid_offer_coordinate(stored.as_event()).as_ref() == Some(&state.coordinate))
                    .then_some(stored_id)
            }) {
                self.remove_memory(stored_id);
            }
            if !self.paid_offer_watermarks.contains_key(&state.coordinate)
                && self.paid_offer_watermarks.len() >= STORE_MAX_EVENTS
                && let Some(oldest) = self
                    .paid_offer_watermarks
                    .iter()
                    .min_by_key(|(_, stored)| (stored.created_at, stored.id))
                    .map(|(coordinate, _)| coordinate.clone())
            {
                self.paid_offer_watermarks.remove(&oldest);
            }
            self.paid_offer_watermarks
                .insert(state.coordinate, event.clone());
            self.dirty = true;
            if !state.is_live {
                return true;
            }
            Some(state.window)
        } else {
            None
        };
        let rating = if u16::from(event.kind) == RATING_FACT_KIND {
            let Some((rating_key, created_at)) = retained_rating_event(event, now_secs) else {
                return false;
            };
            if let Some(stored) = self.rating_events.get(&rating_key).cloned() {
                let stored_event = self
                    .events
                    .get(&stored.event_id)
                    .expect("rating index refers to a stored event")
                    .as_event();
                if (stored.created_at, stored_event.id) >= (created_at, event.id) {
                    return false;
                }
                self.remove_memory(stored.event_id);
            }
            Some((rating_key, created_at))
        } else {
            None
        };
        #[cfg(feature = "updater")]
        let is_update_event = self
            .update_events
            .filter()
            .match_event(event, MatchEventOptions::new());
        #[cfg(feature = "updater")]
        if is_update_event {
            if !self
                .update_events
                .ingest_event(event.clone())
                .unwrap_or(false)
            {
                return false;
            }
            let replaced = self
                .events
                .iter()
                .filter(|(_, stored)| {
                    self.update_events
                        .filter()
                        .match_event(stored.as_event(), MatchEventOptions::new())
                })
                .map(|(&event_id, _)| event_id)
                .collect::<Vec<_>>();
            for stored_id in replaced {
                self.remove_memory(stored_id);
            }
        }
        while self.events.len() >= STORE_MAX_EVENTS {
            let remove_index = self
                .order
                .iter()
                .position(|stored_id| {
                    self.events.get(stored_id).is_some_and(|stored| {
                        let stored = stored.as_event();
                        let evictable = !matches!(u16::from(stored.kind), 3 | 10_000);
                        #[cfg(feature = "updater")]
                        let evictable = evictable
                            && !self
                                .update_events
                                .filter()
                                .match_event(stored, MatchEventOptions::new());
                        evictable
                    })
                })
                .unwrap_or(0);
            let Some(oldest) = self.order.remove(remove_index) else {
                break;
            };
            self.remove_memory(oldest);
        }
        let persistent = control_event_is_persistent(event);
        let is_graph = matches!(event.kind, Kind::ContactList | Kind::MuteList);
        let sort_key = (std::cmp::Reverse(event.created_at), event_id);
        self.order.push_back(event_id);
        let sort_pos = self.sorted_ids.binary_search(&sort_key).unwrap_or_else(|p| p);
        self.sorted_ids.insert(sort_pos, sort_key);
        self.dirty |= persistent;
        if persistent {
            self.persistent_revision = self.persistent_revision.wrapping_add(1);
        }
        if is_graph {
            self.graph_revision = self.graph_revision.wrapping_add(1);
        }
        self.events.insert(event_id, verified);
        if let Some(window) = paid_offer_window {
            self.live_paid_offer_windows.insert(event_id, window);
        }
        if let Some((rating_key, created_at)) = rating {
            self.rating_events.insert(
                rating_key,
                RatingEventStoreEntry {
                    event_id,
                    created_at,
                },
            );
        }
        true
    }

    fn remove_memory(&mut self, event_id: EventId) -> bool {
        let Some(verified) = self.events.remove(&event_id) else {
            return false;
        };
        let event = verified.as_event();
        let persistent = control_event_is_persistent(event);
        self.dirty |= persistent;
        if persistent {
            self.persistent_revision = self.persistent_revision.wrapping_add(1);
        }
        if matches!(event.kind, Kind::ContactList | Kind::MuteList) {
            self.graph_revision = self.graph_revision.wrapping_add(1);
        }
        let sort_key = (std::cmp::Reverse(event.created_at), event_id);
        if let Ok(sort_pos) = self.sorted_ids.binary_search(&sort_key) {
            self.sorted_ids.remove(sort_pos);
        }
        self.live_paid_offer_windows.remove(&event_id);
        self.order.retain(|stored_id| *stored_id != event_id);
        self.rating_events
            .retain(|_, stored| stored.event_id != event_id);
        true
    }

    fn has_expired_events(&self, now_secs: u64) -> bool {
        self.rating_events.values().any(|stored| {
            now_secs.saturating_sub(stored.created_at) > PEER_RATING_MAX_AGE.as_secs()
        }) || self
            .live_paid_offer_windows
            .values()
            .any(|&window| !paid_offer_window_is_live(window, now_secs))
            || self.paid_offer_watermarks.values().any(|event| {
                now_secs
                    >= event
                        .created_at
                        .as_secs()
                        .saturating_add(PAID_ROUTE_OFFER_TTL_SECS)
            })
    }

    fn snapshot(&self) -> Vec<Event> {
        self.order
            .iter()
            .filter_map(|event_id| self.events.get(event_id).map(|e| e.as_event().clone()))
            .collect()
    }

    fn persistent_snapshot(&self) -> Vec<Event> {
        self.order
            .iter()
            .filter_map(|event_id| {
                let event = self.events.get(event_id)?.as_event();
                control_event_is_persistent(event).then(|| event.clone())
            })
            .collect()
    }

    fn query_replay(
        &self,
        rating_filters: &[Filter],
        filters: &[Filter],
        limit: usize,
    ) -> Vec<VerifiedEvent> {
        if limit == 0 || self.events.is_empty() {
            return Vec::new();
        }
        let default_filter = Filter::new();
        let filters = if filters.is_empty() {
            std::slice::from_ref(&default_filter)
        } else {
            filters
        };
        let mut remaining = filters
            .iter()
            .map(|filter| filter.limit.unwrap_or(limit).min(limit))
            .collect::<Vec<_>>();
        if remaining.iter().all(|&count| count == 0) {
            return Vec::new();
        }
        let rating_allowed = |event: &Event| {
            event.kind != Kind::Custom(RATING_FACT_KIND)
                || rating_filters
                    .iter()
                    .any(|filter| filter.match_event(event, MatchEventOptions::new()))
        };
        let mut results = Vec::new();

        // Fast path: when every filter restricts to explicit IDs (such as
        // single-event GET replay), look them up directly in O(1) instead of
        // scanning the full store.
        let all_id_targeted = filters
            .iter()
            .all(|filter| filter.ids.as_ref().is_some_and(|ids| !ids.is_empty()));
        if all_id_targeted {
            let mut candidates: Vec<&VerifiedEvent> = Vec::new();
            for filter in filters {
                if let Some(ids) = filter.ids.as_ref() {
                    for id in ids {
                        if let Some(verified) = self.events.get(id)
                            && !candidates
                                .iter()
                                .any(|existing| existing.as_event().id == *id)
                        {
                            candidates.push(verified);
                        }
                    }
                }
            }
            if candidates.len() > 1 {
                candidates.sort_by(|a, b| {
                    b.as_event()
                        .created_at
                        .cmp(&a.as_event().created_at)
                        .then_with(|| a.as_event().id.cmp(&b.as_event().id))
                });
            }
            for verified in candidates {
                if collect_replay_match(
                    verified,
                    filters,
                    &mut remaining,
                    &rating_allowed,
                    &mut results,
                    limit,
                ) {
                    break;
                }
            }
            return results;
        }

        for &(_, event_id) in &self.sorted_ids {
            let Some(verified) = self.events.get(&event_id) else {
                continue;
            };
            if collect_replay_match(
                verified,
                filters,
                &mut remaining,
                &rating_allowed,
                &mut results,
                limit,
            ) {
                break;
            }
        }
        results
    }

    fn bounded_fips_replay_verified(&self, peer_ratings: &Filter) -> Vec<VerifiedEvent> {
        let rating_filters = rating_subscription_filters(peer_ratings, FIPS_REPLAY_LIMIT);
        let mut results = self
            .order
            .iter()
            .rev()
            .filter_map(|event_id| self.events.get(event_id))
            .filter(|verified| {
                let event = verified.as_event();
                event.kind != Kind::Custom(RATING_FACT_KIND)
                    || rating_filters
                        .iter()
                        .any(|filter| filter.match_event(event, MatchEventOptions::new()))
            })
            .take(FIPS_REPLAY_LIMIT)
            .cloned()
            .collect::<Vec<_>>();
        results.reverse();
        results
    }

    fn prune_expired_events(&mut self, now_secs: u64) -> Result<usize> {
        let mut remove = self
            .rating_events
            .iter()
            .filter(|(_, stored)| {
                now_secs.saturating_sub(stored.created_at) > PEER_RATING_MAX_AGE.as_secs()
            })
            .map(|(_, stored)| stored.event_id)
            .collect::<Vec<_>>();
        remove.extend(
            self.live_paid_offer_windows
                .iter()
                .filter(|(_, window)| !paid_offer_window_is_live(**window, now_secs))
                .map(|(&event_id, _)| event_id),
        );
        remove.sort();
        remove.dedup();
        let removed_event_ids = remove.iter().copied().collect::<HashSet<_>>();
        let expired_watermarks = self
            .paid_offer_watermarks
            .iter()
            .filter(|(_, event)| {
                now_secs
                    >= event
                        .created_at
                        .as_secs()
                        .saturating_add(PAID_ROUTE_OFFER_TTL_SECS)
            })
            .map(|(coordinate, event)| (coordinate.clone(), event.id))
            .collect::<Vec<_>>();
        if remove.is_empty() && expired_watermarks.is_empty() {
            self.persist()?;
            return Ok(0);
        }
        for &event_id in &remove {
            self.remove_memory(event_id);
        }
        let hidden_watermarks_removed = expired_watermarks
            .iter()
            .filter(|(_, event_id)| !removed_event_ids.contains(event_id))
            .count();
        for (coordinate, _) in expired_watermarks {
            self.paid_offer_watermarks.remove(&coordinate);
            self.dirty = true;
        }
        self.persist()?;
        Ok(remove.len() + hidden_watermarks_removed)
    }

    fn persist(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let Some(path) = self.path.as_deref() else {
            self.dirty = false;
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let mut paid_offer_watermarks = self.paid_offer_watermarks.values().collect::<Vec<_>>();
        paid_offer_watermarks.sort_by_key(|event| paid_offer_coordinate(event));
        let events = self
            .order
            .iter()
            .filter_map(|event_id| self.events.get(event_id).map(VerifiedEvent::as_event))
            .filter(|event| control_event_is_persistent(event))
            .collect::<Vec<_>>();
        // Signed events are immutable by ID. Encode new records once instead
        // of converting every signature, key, and tag on each snapshot write.
        // Keep only encodings referenced by this exact snapshot, including
        // hidden paid-offer watermarks retained for replay protection.
        let retained_ids = events
            .iter()
            .chain(&paid_offer_watermarks)
            .map(|event| event.id)
            .collect::<HashSet<_>>();
        self.encoded_events
            .retain(|id, _| retained_ids.contains(id));
        for event in events.iter().chain(&paid_offer_watermarks) {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                self.encoded_events.entry(event.id)
            {
                entry.insert(
                    serde_json::value::to_raw_value(*event)
                        .context("failed to encode control event")?,
                );
            }
        }
        let saved = StoredEventsFile {
            version: STORE_VERSION,
            events: events
                .iter()
                .map(|event| self.encoded_events[&event.id].as_ref())
                .collect(),
            paid_offer_watermarks: paid_offer_watermarks
                .iter()
                .map(|event| self.encoded_events[&event.id].as_ref())
                .collect(),
        };
        let bytes = serde_json::to_vec(&saved).context("failed to encode control pubsub store")?;
        crate::config::write_private_file_preserving_user_owner(path, &bytes)
            .with_context(|| format!("failed to write control pubsub store {}", path.display()))?;
        self.dirty = false;
        Ok(())
    }
}

fn collect_replay_match(
    verified: &VerifiedEvent,
    filters: &[Filter],
    remaining: &mut [usize],
    rating_allowed: &impl Fn(&Event) -> bool,
    results: &mut Vec<VerifiedEvent>,
    limit: usize,
) -> bool {
    let event = verified.as_event();
    let Some(first_idx) = filters.iter().enumerate().position(|(idx, filter)| {
        remaining[idx] > 0 && filter.match_event(event, MatchEventOptions::new())
    }) else {
        return false;
    };
    if !rating_allowed(event) {
        return false;
    }
    remaining[first_idx] -= 1;
    for idx in (first_idx + 1)..filters.len() {
        if remaining[idx] > 0 && filters[idx].match_event(event, MatchEventOptions::new()) {
            remaining[idx] -= 1;
        }
    }
    results.push(verified.clone());
    results.len() >= limit || remaining.iter().all(|&count| count == 0)
}

fn paid_offer_supersedes(candidate: &Event, stored: &Event) -> bool {
    candidate.created_at > stored.created_at
        || (candidate.created_at == stored.created_at && candidate.id < stored.id)
}

fn control_event_is_persistent(event: &Event) -> bool {
    u16::from(event.kind) != FIPS_PEER_ADVERT_KIND
}

fn paid_offer_coordinate(event: &Event) -> Option<PaidOfferCoordinate> {
    if u16::from(event.kind) != PAID_EXIT_OFFER_KIND {
        return None;
    }
    Some((
        u16::from(event.kind),
        event.pubkey.to_hex(),
        event.tags.identifier()?.to_string(),
    ))
}

fn paid_offer_state(event: &Event, now_secs: u64) -> Option<PaidOfferState> {
    let signed = SignedPaidRouteOffer::from_event(event.clone()).ok()?;
    let window = signed.live_window();
    Some(PaidOfferState {
        coordinate: paid_offer_coordinate(&signed.event)?,
        window,
        is_live: paid_offer_window_is_live(window, now_secs),
    })
}

fn retained_rating_event(event: &Event, now_secs: u64) -> Option<(RatingEventStoreKey, u64)> {
    let (key, created_at) = rating_event_store_key(event)?;
    if created_at > now_secs.saturating_add(PEER_RATING_MAX_FUTURE_SKEW.as_secs())
        || now_secs.saturating_sub(created_at) > PEER_RATING_MAX_AGE.as_secs()
    {
        return None;
    }
    Some((key, created_at))
}

fn rating_event_store_key(event: &Event) -> Option<(RatingEventStoreKey, u64)> {
    if u16::from(event.kind) != RATING_FACT_KIND {
        return None;
    }
    let rating = rating_from_event(event).ok()?;
    if rating.scope.as_deref() == Some("vpn.exit")
        && PublicKey::parse(&rating.rater).ok() != Some(event.pubkey)
    {
        return None;
    }
    let subject = PublicKey::parse(&rating.subject).ok()?.to_hex();
    let scope = rating.scope?.trim().to_string();
    if scope.is_empty() {
        return None;
    }
    Some((
        RatingEventStoreKey {
            author: event.pubkey.to_hex(),
            subject,
            scope,
        },
        rating.created_at,
    ))
}

include!("event_store_tests.rs");
