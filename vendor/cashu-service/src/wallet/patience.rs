//! A mint can take a request and never say anything. Waiting for it would keep the whole wallet busy.
use super::*;
use std::future::Future;
use std::time::{Duration, Instant};

/// A payment at a usual budget of requests is done by then.
const SILENCE: Duration = Duration::from_secs(30);

pub(super) struct Patience {
    silence: std::sync::Mutex<Duration>,
    heard: std::sync::Mutex<HashMap<MintUrl, Instant>>,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            silence: SILENCE.into(),
            heard: Default::default(),
        }
    }
}

fn locked<T>(value: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    value.lock().unwrap_or_else(|value| value.into_inner())
}

impl Patience {
    #[cfg(all(test, feature = "simulation"))]
    pub(super) fn set(&self, silence: Duration) {
        *locked(&self.silence) = silence;
    }
    /// The mint answered, so long work goes on.
    pub(super) fn heard(&self, wallet: &cdk::Wallet) {
        locked(&self.heard).insert(wallet.mint_url.clone(), Instant::now());
    }
}

impl CashuWalletService {
    /// Requests to a mint share one connection and get their answers in order. Behind one that stays unanswered, all
    /// the others would wait too, also after it was given up.
    pub(super) async fn connect_again(&self, wallet: &cdk::Wallet) {
        self.details.forget(wallet);
        let (mint, unit) = (wallet.mint_url.clone(), wallet.unit.clone());
        if let Err(error) = self.repository().create_wallet(mint, unit, None).await {
            tracing::warn!("Could not connect to a Cashu mint again: {error}");
        }
    }
    /// This wallet with the connection that is used now.
    pub(super) async fn connected(&self, wallet: &cdk::Wallet) -> cdk::Wallet {
        let current = self.repository().get_wallet(&wallet.mint_url, &wallet.unit);
        current.await.unwrap_or_else(|_| wallet.clone())
    }
    /// Gives up when the mint stays silent. The work can stop at any request, as it can when the app is closed.
    pub(super) async fn in_time<T, E: From<cdk::Error>>(
        &self,
        wallet: &cdk::Wallet,
        work: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let sagas = wallet.localstore.get_incomplete_sagas().await;
        let mut sagas = sagas.unwrap_or_default();
        sagas.retain(|saga| saga.mint_url == wallet.mint_url);
        let open = u32::try_from(sagas.len()).unwrap_or(u32::MAX);
        let silence = *locked(&self.patience.silence);
        // Requests wait for their turn. Each open payment needs up to three: 12 of the 30 seconds.
        let limit = silence.saturating_add(silence.saturating_mul(open.saturating_mul(2)) / 5);
        let started = Instant::now();
        tokio::pin!(work);
        loop {
            let heard = locked(&self.patience.heard).get(&wallet.mint_url).copied();
            let silent = heard.map_or(started, |heard| heard.max(started)).elapsed();
            if silent >= limit {
                self.connect_again(wallet).await;
                return Err(cdk::Error::Timeout.into());
            }
            if let Ok(done) = tokio::time::timeout(limit - silent, &mut work).await {
                return done;
            }
        }
    }
}
