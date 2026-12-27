//! A mint's keysets and fees. A payment needs them fresh, and asking once is enough for looking at it and making it.
use super::*;
use cdk::nuts::Id;
use std::time::{Duration, Instant};

const FRESH: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct MintDetails(std::sync::Mutex<HashMap<MintUrl, Instant>>);

impl MintDetails {
    fn times(&self) -> std::sync::MutexGuard<'_, HashMap<MintUrl, Instant>> {
        self.0.lock().unwrap_or_else(|times| times.into_inner())
    }
    /// Asks the mint, unless it answered within the last minute.
    pub(super) async fn load(&self, wallet: &cdk::Wallet) -> Result<Id> {
        let mint = &wallet.mint_url;
        let asked = self.times().get(mint).copied();
        if asked.is_none_or(|asked| asked.elapsed() > FRESH) {
            let now = Instant::now();
            super::send::refresh_active_keyset_id(wallet).await?;
            self.times().insert(mint.clone(), now);
        }
        let policy = cdk::wallet::types::KeysetLoadPolicy::CacheOnly;
        Ok(wallet.active_keyset_with_policy(policy).await?.id)
    }
    /// The mint refused a payment. Its details may be why.
    pub(super) fn forget(&self, wallet: &cdk::Wallet) {
        self.times().remove(&wallet.mint_url);
    }
}
