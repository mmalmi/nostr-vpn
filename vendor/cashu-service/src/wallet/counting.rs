//! A mint signs each number of a keyset only once. A restored backup, the recovery words alone or a second copy of
//! the wallet is behind with its count, and what it asks for next was signed before. So the count goes on after the
//! last coin the mint has signed, and unused coins that turn up on the way are added.
use super::seed_coins::{coins, keep_unused, made_from_seed, signatures};
use super::*;
use cdk::amount::SplitTarget;
use cdk::nuts::{nut00::KnownMethod, Id};
use cdk::wallet::types::{IssueSagaState, KeysetLoadPolicy, OperationData, WalletSagaState};

/// So many coins are asked about at once, and nothing more is expected after so many unknown ones in a row.
const AT_ONCE: u32 = 100;
const UNKNOWN: u32 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// What a backup doesn't know yet.
    Here,
    /// All of it: a count that was wrong may have passed over coins.
    Start,
}

/// The mint knows these numbers already. Nothing came of the request.
pub(super) fn signed_before(error: &cdk::Error) -> bool {
    use cdk::Error::{BlindedMessageAlreadySigned, DuplicateOutputs};
    matches!(error, BlindedMessageAlreadySigned | DuplicateOutputs)
}

/// This mint cannot say which coins it has signed.
pub(super) fn cannot_look_up(error: &cdk::Error) -> bool {
    matches!(error, cdk::Error::HttpError(Some(404 | 405 | 501), _))
}

impl CashuWalletService {
    /// Finds the money this wallet's key has at a mint, for a wallet that was made from its recovery words alone.
    /// Returns how much was found. The wallet can be used at that mint afterwards.
    pub async fn recover_from_mint(&self, mint_url: &str) -> Result<u64> {
        let mint_url = MintUrl::from_str(&normalize_mint_url(mint_url)?)?;
        let _guard = self.lock_operation().await;
        let wallet = ensure_sat_wallet(self.repository(), &mint_url).await?;
        // Money that came for a payment is written down as that payment.
        let settling = self.settle_requests(&wallet, super::settling::Look::Due);
        self.in_time(&wallet, settling).await?;
        self.count_on(&wallet, From::Start).await
    }
    /// For a restored wallet. At a mint that cannot look up coins the count stays as it is.
    pub(super) async fn catch_up(&self, wallet: &cdk::Wallet) -> Result<()> {
        match self.count_on(wallet, From::Here).await {
            Err(error) if error.downcast_ref().is_some_and(cannot_look_up) => Ok(()),
            done => done.map(|_| ()),
        }
    }
    /// How far the keyset for new coins has counted.
    pub(super) async fn count(&self, wallet: &cdk::Wallet) -> Result<(Id, u32)> {
        let keyset = wallet.active_keyset().await?.id;
        let count = wallet.localstore.increment_keyset_counter(&keyset, 0);
        Ok((keyset, count.await?))
    }
    /// After the mint refused a request: whether that was because it had signed some of these numbers before.
    pub(super) async fn signed_since(
        &self,
        wallet: &cdk::Wallet,
        (keyset, count): (Id, u32),
    ) -> Result<bool> {
        let now = wallet.localstore.increment_keyset_counter(&keyset, 0);
        let numbers = count..now.await?;
        if numbers.is_empty() {
            return Ok(false);
        }
        let made = made_from_seed(self, keyset, numbers)?;
        match self
            .in_time(wallet, signatures(wallet, made.blinded_messages()))
            .await
        {
            Err(error) if cannot_look_up(&error) => Ok(false),
            answer => Ok(!answer?.signatures.is_empty()),
        }
    }
    pub(super) async fn count_on(&self, wallet: &cdk::Wallet, from: From) -> Result<u64> {
        Box::pin(self.in_time(wallet, self.look_for_coins(wallet, from))).await
    }
    async fn look_for_coins(&self, wallet: &cdk::Wallet, from: From) -> Result<u64> {
        self.mint_details(wallet).await?;
        let mut found = 0;
        for keyset in wallet.keysets(KeysetLoadPolicy::CacheOnly).await? {
            let count = |more| wallet.localstore.increment_keyset_counter(&keyset.id, more);
            let counted = count(0).await?;
            let mut next = match from {
                From::Here => counted,
                From::Start => 0,
            };
            let (mut last, mut unknown) = (counted, 0);
            while unknown < UNKNOWN || next < counted {
                let end = next
                    .checked_add(AT_ONCE)
                    .context("Invalid wallet counter")?;
                let made = made_from_seed(self, keyset.id, next..end)?;
                let answer = signatures(wallet, made.blinded_messages()).await?;
                self.patience.heard(wallet);
                let signed = coins(wallet, &made, answer).await?;
                next = end;
                match signed.iter().filter_map(|coin| coin.derivation_index).max() {
                    Some(number) => (last, unknown) = (last.max(number + 1), 0),
                    None => unknown += AT_ONCE,
                }
                found += keep_unused(wallet, signed).await?;
            }
            // Last, so that a look that was cut off starts over.
            if last > counted {
                count(last - counted).await?;
            }
        }
        Ok(found)
    }
    /// Invoices whose coins got numbers that the mint had signed before. That request can never work, and recovery
    /// would take those old coins for new money. The invoice is still paid, and gets other coins.
    pub(super) async fn free_stuck_invoices(&self, wallet: &cdk::Wallet) -> Result<bool> {
        let (store, mut stuck) = (&wallet.localstore, false);
        for saga in store.get_incomplete_sagas().await? {
            let (WalletSagaState::Issue(IssueSagaState::MintRequested), OperationData::Mint(data)) =
                (&saga.state, &saga.data)
            else {
                continue;
            };
            let here = saga.mint_url == wallet.mint_url && saga.unit == wallet.unit;
            let outputs = data.blinded_messages.clone().unwrap_or_default();
            if !here || outputs.is_empty() {
                continue;
            }
            match signatures(wallet, outputs).await {
                Ok(answer) if !answer.signatures.is_empty() => {}
                // Not there yet, or CDK finds out later.
                _ => continue,
            }
            let mut paid = 0;
            for quote in data.quote_ids() {
                let method = PaymentMethod::Known(KnownMethod::Bolt11);
                let connector = wallet.mint_connector();
                let quote = connector.get_mint_quote_status(method, &quote).await?;
                paid += usize::from(quote.state() == Some(MintQuoteState::Paid));
            }
            if paid == data.quote_ids().len() {
                store.delete_saga(&saga.id).await?;
                store.release_mint_quote(&saga.id).await?;
                stuck = true;
            }
        }
        if stuck {
            self.count_on(wallet, From::Start).await?;
        }
        Ok(stuck)
    }
    /// Issues the coins of a paid invoice.
    pub(super) async fn issue(&self, wallet: &cdk::Wallet, quote_id: &str) -> Result<Vec<Proof>> {
        let issue = || wallet.mint(quote_id, SplitTarget::default(), None);
        match issue().await {
            // CDK mints say that the invoice is paid already when they mean its coins.
            Err(error)
                if signed_before(&error) || matches!(error, cdk::Error::RequestAlreadyPaid) =>
            {
                if !self.free_stuck_invoices(wallet).await? {
                    self.count_on(wallet, From::Start).await?;
                }
                Ok(issue().await?)
            }
            proofs => Ok(proofs?),
        }
    }
}
