//! A mint's keysets and fees. A payment needs them fresh, and asking once is enough for looking at it and making it.
use super::*;
use std::time::{Duration, Instant};

const FRESH: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct MintDetails(std::sync::Mutex<HashMap<MintUrl, Instant>>);

impl MintDetails {
    fn times(&self) -> std::sync::MutexGuard<'_, HashMap<MintUrl, Instant>> {
        self.0.lock().unwrap_or_else(|times| times.into_inner())
    }
    /// The mint refused a payment. Its details may be why.
    pub(super) fn forget(&self, wallet: &cdk::Wallet) {
        self.times().remove(&wallet.mint_url);
    }
}

impl CashuWalletService {
    /// Asks the mint, unless it answered within the last minute.
    pub(super) async fn mint_details(&self, wallet: &cdk::Wallet) -> Result<()> {
        let mint = &wallet.mint_url;
        let asked = self.details.times().get(mint).copied();
        if asked.is_none_or(|asked| asked.elapsed() > FRESH) {
            let now = Instant::now();
            let details = super::send::refresh_active_keyset_id(wallet);
            self.in_time(wallet, details).await?;
            self.patience.heard(wallet);
            self.details.times().insert(mint.clone(), now);
        }
        Ok(())
    }
}
