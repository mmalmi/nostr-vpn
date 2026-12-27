use super::*;
use cdk::wallet::Wallet;
use std::sync::atomic::Ordering;

pub(super) const POLL_INTERVAL_SECS: u64 = 15;
const EXPIRED_QUOTE_INTERVAL_SECS: u64 = 24 * 3600;

#[derive(Clone, Default, Serialize, Deserialize)]
struct MintPoll {
    next_poll_unix: u64,
    failures: u32,
    quote_checks: HashMap<String, u64>,
}

impl CashuWalletService {
    // The operation lock and database belong to the service. Persist admission
    // before I/O so CLI invocations, restarts and cancelled requests share it.
    pub(super) async fn refresh_pending_wallet(
        &self,
        wallet: &Wallet,
    ) -> Result<CashuWalletStartupRecoveryReport> {
        let key = format!("{} {}", wallet.mint_url, wallet.unit);
        let now = wallet_activity_now_unix();
        let mut report = CashuWalletStartupRecoveryReport::default();
        // Saved times keep the default interval, so every client can read them.
        let sooner = POLL_INTERVAL_SECS - self.poll_interval_secs.load(Ordering::Relaxed);
        let (mut poll, mut due) = (MintPoll::default(), now);
        let mut admitted = false;
        self.change_polls(|polls| {
            let saved = polls.entry(key.clone()).or_default();
            due = now.saturating_add(if saved.failures == 0 { sooner } else { 0 });
            admitted = due >= saved.next_poll_unix;
            if admitted {
                saved.next_poll_unix = now.saturating_add(POLL_INTERVAL_SECS + 1);
            }
            poll = saved.clone();
        })
        .await?;
        if !admitted {
            return Ok(report);
        }

        let checks = &mut poll.quote_checks;
        let work = self.finish_open_work(wallet, &mut report, checks, due);
        let result = Box::pin(self.in_time(wallet, work)).await;

        let completed = wallet_activity_now_unix();
        if let Err(error) = result {
            poll.failures = poll.failures.saturating_add(1);
            let mut delay = (60_u64 << poll.failures.saturating_sub(1).min(6)).min(3600);
            if matches!(
                error.downcast_ref::<cdk::Error>(),
                Some(cdk::Error::HttpError(Some(403 | 429), _))
            ) {
                delay = delay.max(15 * 60);
            }
            poll.next_poll_unix = completed.saturating_add(delay + 1);
            report.warnings.push(format!(
                "Failed to refresh Cashu wallet {} ({}): {error:#}",
                wallet.mint_url, wallet.unit
            ));
        } else {
            poll.failures = 0;
            poll.next_poll_unix = completed.saturating_add(POLL_INTERVAL_SECS + 1);
        }
        self.change_polls(|polls| {
            polls.insert(key, poll);
        })
        .await?;
        Ok(report)
    }

    /// All mints at the same time: one that does not answer keeps nobody waiting but itself.
    pub(super) async fn refresh_all(
        &self,
        wallets: &[Wallet],
    ) -> Vec<Result<CashuWalletStartupRecoveryReport>> {
        let refresh = |wallet| Box::pin(self.refresh_pending_wallet(wallet));
        futures::future::join_all(wallets.iter().map(refresh)).await
    }

    async fn change_polls(
        &self,
        change: impl FnOnce(&mut HashMap<String, MintPoll>),
    ) -> Result<()> {
        let _notes = self.notes.lock().await;
        let (primary, secondary, key) = ("nvpn_wallet", "", "mint_polls");
        let store = self.localstore();
        let polls = store.kv_read(primary, secondary, key).await?;
        let polls = polls
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose();
        let mut polls = polls?.unwrap_or_default();
        change(&mut polls);
        let bytes = serde_json::to_vec(&polls)?;
        Ok(store.kv_write(primary, secondary, key, &bytes).await?)
    }

    /// Finishes what is still open at this mint, and collects one paid invoice.
    pub(super) async fn finish_open_work(
        &self,
        wallet: &Wallet,
        report: &mut CashuWalletStartupRecoveryReport,
        quote_checks: &mut HashMap<String, u64>,
        due: u64,
    ) -> Result<()> {
        let now = wallet_activity_now_unix();
        let melts = wallet.finalize_pending_melts().await?;
        report.finalized_melts = melts.len();
        super::reviewed_lightning::finish_paid(self, wallet, &melts).await?;
        let recovery = self.recover_wallet_sagas(wallet).await?;
        if recovery.skipped > 0 {
            let waits_for_mint = self.has_unsettled_requests(wallet).await?;
            report.warnings.push(match waits_for_mint {
                true => CashuPaymentUnsettled.to_string(),
                false => "A reviewed payment is awaiting confirmation; its original reservation was preserved".into(),
            });
        }
        report.recovered_sagas = recovery.recovered;
        report.compensated_sagas = recovery.compensated;
        report.pending_sagas = recovery.skipped;
        report.failed_sagas = recovery.failed;
        anyhow::ensure!(
            recovery.failed == 0,
            "Cashu wallet recovery has pending failures"
        );
        let recovered = super::reservations::recover_orphaned_reservations(wallet).await?;
        if recovered > 0 {
            report
                .recovered_reserved_amounts
                .insert(wallet.unit.to_string(), recovered);
        }

        let quotes = wallet.get_unissued_mint_quotes().await?;
        quote_checks.retain(|id, _| quotes.iter().any(|quote| quote.id == *id));
        // One quote per wallet per pass; a backlog of abandoned invoices must
        // not turn one refresh into a burst. Live invoices take priority.
        let quote = quotes
            .iter()
            .filter(|quote| quote_checks.get(&quote.id).copied().unwrap_or(0) <= due)
            .min_by_key(|quote| {
                (
                    quote.expiry > 0 && quote.expiry <= now,
                    quote_checks.get(&quote.id).copied().unwrap_or(0),
                    &quote.id,
                )
            });
        if let Some(quote) = quote {
            // Unlike mint_unissued_quotes, this propagates a failed status
            // check instead of swallowing it and continuing through all quotes.
            let refreshed = wallet.check_mint_quote_status(&quote.id).await?;
            if refreshed.amount_mintable() > Amount::ZERO {
                let proofs = self.issue(wallet, &quote.id).await?;
                report.minted_amount = proofs.iter().map(|proof| proof.amount.to_u64()).sum();
            }
            let delay = if refreshed.expiry > 0 && refreshed.expiry <= now {
                EXPIRED_QUOTE_INTERVAL_SECS
            } else {
                POLL_INTERVAL_SECS
            };
            quote_checks.insert(quote.id.clone(), now.saturating_add(delay + 1));
        }
        Ok(())
    }
}
