//! What became of a request whose answer got lost. The mint may have made the new coins all the same, and what they
//! were paid with looks used by then. So each request is noted, the mint is asked for the coins it was about, and the
//! payment is finished and reported, also when that happens after a restart.
use super::counting::{cannot_look_up, signed_before, From};
use super::seed_coins::{coins, made_from_seed, mint_states, new_here, signatures};
use super::*;
use cdk::nuts::{BlindedMessage, PublicKey, RestoreResponse, SwapRequest};
use cdk::wallet::types::{
    OperationData, ReceiveSagaState, SendSagaState, SwapSagaState, TransactionId,
    TransactionStatus, WalletSaga, WalletSagaState,
};
use std::collections::HashSet;

const PLACE: (&str, &str, &str) = ("iris_wallet", "unsettled_requests", "v1");
const MAX_REQUESTS: usize = 512;
/// A request that never reached the mint can still arrive late. After this time nobody waits for it any more.
const FORGET_SECS: u64 = 30 * 24 * 3600;

/// The mint did not answer, so nobody can say yet what became of a payment. Nothing is lost: the next try or refresh
/// finishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CashuPaymentUnsettled;

impl std::fmt::Display for CashuPaymentUnsettled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("The mint did not answer. This payment is finished when it does")
    }
}

impl std::error::Error for CashuPaymentUnsettled {}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Purpose {
    Receive,
    /// Of this send.
    TakeBack(Uuid),
    Other,
}

#[derive(Clone, Serialize, Deserialize)]
struct Request {
    operation: Uuid,
    mint_url: String,
    purpose: Purpose,
    paid_with: Vec<PublicKey>,
    /// The sends that waited for change, and what each had set aside. One of them asked for this.
    #[serde(default)]
    sends: Vec<(Uuid, Vec<PublicKey>)>,
    numbers: std::ops::Range<u32>,
    outputs: Vec<BlindedMessage>,
    noted_at: u64,
    look_at: u64,
    /// The coins are here, and whoever asked for them was not told yet.
    came: Option<u64>,
}

impl Request {
    fn is_for(&self, coins: &[PublicKey]) -> bool {
        self.purpose == Purpose::Receive
            && self.paid_with.len() == coins.len()
            && self.paid_with.iter().all(|y| coins.contains(y))
    }
}

/// Which requests to ask the mint about now.
#[derive(Clone, Copy)]
pub(super) enum Look<'a> {
    /// The ones that wait, and now and then the ones that could still arrive late.
    Due,
    /// The ones that were paid with these coins.
    Receive(&'a [PublicKey]),
    TakeBack(Uuid),
}

impl Look<'_> {
    fn covers(&self, request: &Request) -> bool {
        match self {
            Look::Due => true,
            Look::Receive(coins) => request.is_for(coins),
            Look::TakeBack(send) => request.purpose == Purpose::TakeBack(*send),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Came,
    /// The mint knows nothing of it, and what it was to be paid with is unused.
    NotMade,
    /// Somebody else used the coins.
    Elsewhere,
    /// The coins are used, and this mint cannot tell what for.
    Unknown,
    /// The mint had signed these numbers for something else, so it refused this request.
    SignedBefore,
}

pub(super) fn coins_of(token: &Token) -> Result<Vec<PublicKey>> {
    (token.token_secrets().iter())
        .map(|secret| Ok(cdk::dhke::hash_to_curve(secret.as_bytes())?))
        .collect()
}

impl CashuWalletService {
    /// Ends the sends in a backup that the original wallet has made since. Their coins are used, and the token never
    /// was here.
    pub(super) async fn end_sends_made_since(&self, wallet: &cdk::Wallet) -> Result<()> {
        let (sends, used) = sends_that_paid(wallet).await?;
        wallet.localstore.update_proofs(vec![], used).await?;
        for send in sends {
            end_send(wallet, send).await?;
        }
        Ok(())
    }
    async fn requests(&self) -> Result<Vec<Request>> {
        let (primary, secondary, key) = PLACE;
        let noted = self.localstore().kv_read(primary, secondary, key).await?;
        let noted = noted
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose();
        Ok(noted
            .context("Failed to read unsettled Cashu requests")?
            .unwrap_or_default())
    }
    async fn change_requests(&self, change: impl FnOnce(&mut Vec<Request>)) -> Result<()> {
        let _notes = self.notes.lock().await;
        let mut requests = self.requests().await?;
        change(&mut requests);
        requests.drain(..requests.len().saturating_sub(MAX_REQUESTS));
        let (primary, secondary, key) = PLACE;
        let bytes = serde_json::to_vec(&requests)?;
        let store = self.localstore();
        Ok(store.kv_write(primary, secondary, key, &bytes).await?)
    }
    /// Notes the requests that wait for an answer, right after the work that `look` is about or when nobody knows
    /// what was going on.
    async fn note_requests(&self, wallet: &cdk::Wallet, look: Look<'_>) -> Result<()> {
        let store = &wallet.localstore;
        let mut sagas = store.get_incomplete_sagas().await?;
        sagas.retain(|saga| saga.mint_url == wallet.mint_url && saga.unit == wallet.unit);
        let noted: HashSet<_> = (self.requests().await?.iter())
            .map(|request| request.operation)
            .collect();
        // After a crash the send still says that it was being taken back.
        let sends: Vec<_> = (sagas.iter())
            .filter_map(|saga| match (&saga.state, &saga.data) {
                (WalletSagaState::Send(state), OperationData::Send(data))
                    if *state == SendSagaState::RollingBack
                        || matches!(look, Look::TakeBack(send) if send == saga.id) =>
                {
                    Some((saga.id, data.proofs.as_ref()?))
                }
                _ => None,
            })
            .collect();
        let mut waiting = Vec::new();
        for saga in &sagas {
            if saga.state == WalletSagaState::Send(SendSagaState::ProofsReserved) {
                let aside = store.get_reserved_proofs(&saga.id).await?;
                let sum: u64 = aside.iter().map(|coin| coin.proof.amount.to_u64()).sum();
                let ys: Vec<_> = aside.into_iter().map(|coin| coin.y).collect();
                waiting.push((saga.id, ys, sum));
            }
        }
        let (mut new, now) = (Vec::new(), wallet_activity_now_unix());
        for saga in &sagas {
            let (mut purpose, outputs, numbers) = match (&saga.state, &saga.data) {
                (
                    WalletSagaState::Receive(ReceiveSagaState::SwapRequested),
                    OperationData::Receive(data),
                ) => (
                    Purpose::Receive,
                    &data.blinded_messages,
                    data.counter_start.zip(data.counter_end),
                ),
                (
                    WalletSagaState::Swap(SwapSagaState::SwapRequested),
                    OperationData::Swap(data),
                ) => (
                    Purpose::Other,
                    &data.blinded_messages,
                    data.counter_start.zip(data.counter_end),
                ),
                _ => continue,
            };
            let (Some(outputs), Some((start, end))) = (outputs, numbers) else {
                continue;
            };
            if noted.contains(&saga.id) || outputs.is_empty() {
                continue;
            }
            let paid_with = store.get_reserved_proofs(&saga.id).await?;
            let mut paid_with: Vec<_> = paid_with.into_iter().map(|coin| coin.y).collect();
            // In the order they were sent in: only the very same request gets the same answer again.
            if let Look::Receive(coins) = look {
                paid_with.sort_by_key(|y| coins.iter().position(|coin| coin == y));
            }
            let mut asking = Vec::new();
            if let (true, OperationData::Swap(swap)) = (paid_with.is_empty(), &saga.data) {
                let input = swap.input_amount.to_u64();
                let of = |proofs: &&Vec<Proof>| {
                    let sum: u64 = proofs.iter().map(|proof| proof.amount.to_u64()).sum();
                    sum == input
                };
                if let Some((send, proofs)) = sends.iter().find(|(_, proofs)| of(proofs)) {
                    purpose = Purpose::TakeBack(*send);
                    let ys = proofs.iter().map(Proof::y);
                    paid_with = ys.collect::<Result<_, _>>()?;
                } else {
                    let able = waiting.iter().filter(|(_, _, sum)| *sum >= input);
                    let able: Vec<_> = able.collect();
                    match able[..] {
                        [(_, ys, sum)] if *sum == input => paid_with = ys.clone(),
                        // CDK doesn't say which of them it uses for this.
                        _ => {}
                    }
                    asking.extend(able.into_iter().map(|(send, ys, _)| (*send, ys.clone())));
                }
            }
            new.push(Request {
                operation: saga.id,
                mint_url: wallet.mint_url.to_string(),
                purpose,
                paid_with,
                sends: asking,
                numbers: start..end,
                outputs: outputs.clone(),
                noted_at: now,
                look_at: now,
                came: None,
            });
        }
        if !new.is_empty() {
            self.change_requests(|requests| requests.extend(new))
                .await?;
        }
        Ok(())
    }
    /// Asks the mint what became of these requests, and finishes them. An error means that some are still open.
    pub(super) async fn settle_requests(
        &self,
        wallet: &cdk::Wallet,
        look: Look<'_>,
    ) -> Result<cdk::wallet::RecoveryReport> {
        self.note_requests(wallet, look).await?;
        let (mint, now) = (wallet.mint_url.to_string(), wallet_activity_now_unix());
        let mut report = cdk::wallet::RecoveryReport::default();
        let mut open = Ok(());
        for request in self.requests().await? {
            if request.mint_url != mint || !look.covers(&request) {
                continue;
            }
            let saga = wallet.localstore.get_saga(&request.operation).await?;
            let finished = request.came.is_some() && saga.is_none();
            let later = matches!(look, Look::Due) && saga.is_none() && now < request.look_at;
            if finished || later {
                continue;
            }
            match self.settle(wallet, &request, saga.as_ref()).await {
                Ok(Outcome::Came) => report.recovered += 1,
                Ok(_) => report.compensated += usize::from(saga.is_some()),
                Err(error) => {
                    report.skipped += usize::from(saga.is_some());
                    self.look_later(request.operation).await?;
                    open = Err(error);
                }
            }
        }
        match look {
            // One that hangs is reported, and doesn't stop the others.
            Look::Due => Ok(report),
            _ => open.map(|()| report),
        }
    }
    async fn look_later(&self, operation: Uuid) -> Result<()> {
        let now = wallet_activity_now_unix();
        self.change_requests(|requests| {
            requests.retain(|request| now < request.noted_at.saturating_add(FORGET_SECS));
            for request in requests.iter_mut().filter(|r| r.operation == operation) {
                let waited = now.saturating_sub(request.noted_at);
                request.look_at = now.saturating_add(waited.max(polling::POLL_INTERVAL_SECS));
            }
        })
        .await
    }
    async fn settle(
        &self,
        wallet: &cdk::Wallet,
        request: &Request,
        saga: Option<&WalletSaga>,
    ) -> Result<Outcome> {
        let store = &wallet.localstore;
        let (outcome, used) = self.outcome(wallet, request).await?;
        match (outcome, request.purpose) {
            (Outcome::Came, Purpose::TakeBack(send)) => end_send(wallet, send).await?,
            (Outcome::Came, _) => {}
            (_, Purpose::Receive) if saga.is_some() => {
                let token = request.paid_with.clone();
                store.update_proofs(vec![], token).await?
            }
            // Another copy of this wallet can have used some of them. The others are still good.
            (_, Purpose::Other) => {
                store.update_proofs(vec![], used).await?;
                store.release_proofs(&request.operation).await?
            }
            // The send itself is still there, and recovery sees whether somebody took it.
            _ => {}
        }
        let status = match outcome {
            Outcome::Came => TransactionStatus::Completed,
            _ => TransactionStatus::Failed,
        };
        finish_transaction(wallet, request.operation, status).await?;
        store.delete_saga(&request.operation).await?;
        match outcome {
            Outcome::NotMade | Outcome::Unknown => self.look_later(request.operation).await?,
            Outcome::Came if request.purpose != Purpose::Other => {}
            _ => {
                let done = request.operation;
                self.change_requests(|requests| requests.retain(|r| r.operation != done))
                    .await?;
            }
        }
        if outcome == Outcome::SignedBefore {
            self.count_on(wallet, From::Start).await?;
        }
        Ok(outcome)
    }
    /// What became of it, and which of the coins that were set aside for it are used now.
    async fn outcome(
        &self,
        wallet: &cdk::Wallet,
        request: &Request,
    ) -> Result<(Outcome, Vec<PublicKey>)> {
        let keyset = request.outputs[0].keyset_id;
        let mut can_tell = true;
        let answer = signatures(wallet, request.outputs.clone()).await;
        self.patience.heard(wallet);
        let answer = match answer {
            // This mint cannot be asked. Some give the same answer to the same request again.
            Err(error) if cannot_look_up(&error) => {
                can_tell = false;
                self.repeat(wallet, request).await?
            }
            answer => answer?,
        };
        let made = made_from_seed(self, keyset, request.numbers.clone())?;
        let coins = coins(wallet, &made, answer).await?;
        let aside = request.sends.iter().flat_map(|(_, ys)| ys);
        let aside: HashSet<_> = aside.chain(&request.paid_with).copied().collect();
        let states = mint_states(wallet, &aside.into_iter().collect::<Vec<_>>()).await?;
        let used = states.iter().filter(|(_, state)| **state == State::Spent);
        let used: Vec<_> = used.map(|(y, _)| *y).collect();
        if !coins.is_empty() {
            // An earlier payment can have used the same numbers. Then this request was refused, and those coins are
            // no answer to it.
            let ours: HashSet<_> = (made.iter())
                .map(|made| made.blinded_message.blinded_secret)
                .collect();
            let mut asked = request.outputs.clone();
            asked.retain(|output| ours.contains(&output.blinded_secret));
            let mut asked: Vec<_> = asked.iter().map(|output| output.amount).collect();
            let mut signed: Vec<_> = coins.iter().map(|coin| coin.proof.amount).collect();
            asked.sort();
            signed.sort();
            let new = new_here(wallet, coins).await?;
            // Nobody had the coins of this request yet, so they can't be used.
            let old = new.iter().any(|coin| coin.state == State::Spent);
            if used.is_empty() || signed != asked || old {
                return Ok((Outcome::SignedBefore, used));
            }
            let came = signed.iter().map(|amount| amount.to_u64()).sum();
            wallet.localstore.update_proofs(new, used.clone()).await?;
            for (send, ys) in &request.sends {
                if ys.iter().any(|y| used.contains(y)) {
                    end_send(wallet, *send).await?;
                }
            }
            self.write_down(request, came).await?;
            return Ok((Outcome::Came, used));
        }
        let busy = states.values().any(|state| *state == State::Pending);
        anyhow::ensure!(!busy, "The mint is still working on it");
        let outcome = match used.is_empty() {
            true => Outcome::NotMade,
            false if can_tell => Outcome::Elsewhere,
            false => Outcome::Unknown,
        };
        Ok((outcome, used))
    }
    async fn repeat(&self, wallet: &cdk::Wallet, request: &Request) -> Result<RestoreResponse> {
        let ys = request.paid_with.clone();
        let mut inputs = match ys.is_empty() {
            true => Vec::new(),
            false => wallet.localstore.get_proofs_by_ys(ys).await?,
        };
        inputs.sort_by_key(|coin| request.paid_with.iter().position(|y| *y == coin.y));
        let inputs: Vec<_> = inputs.into_iter().map(|coin| coin.proof).collect();
        let (mut outputs, mut signatures) = (request.outputs.clone(), Vec::new());
        if !inputs.is_empty() && inputs.len() == request.paid_with.len() {
            let swap = SwapRequest::new(inputs, outputs.clone());
            match wallet.mint_connector().post_swap(swap).await {
                Ok(answer) => signatures = answer.signatures,
                Err(cdk::Error::TokenAlreadySpent) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if signatures.is_empty() {
            outputs.clear();
        }
        Ok(RestoreResponse {
            outputs,
            signatures,
        })
    }
    /// The coins are here. Doing this twice changes nothing.
    async fn write_down(&self, request: &Request, came: u64) -> Result<()> {
        let store = self.localstore().as_ref();
        let _history = self.history.lock().await;
        match request.purpose {
            Purpose::TakeBack(send) => {
                mark_wallet_activity_reclaimed(store, &send.to_string()).await?;
            }
            Purpose::Receive => {
                let id = request.operation.to_string();
                let entries = load_wallet_activity_entries_from_store(store).await?;
                if entries.iter().all(|entry| entry.id != id) {
                    let entry = received_entry(id, request.mint_url.clone(), came);
                    append_wallet_activity_entry(store, entry).await?;
                }
            }
            Purpose::Other => {}
        }
        self.change_requests(|requests| {
            for noted in requests {
                if noted.operation == request.operation {
                    noted.came = Some(came);
                }
            }
        })
        .await
    }
    /// Settles these requests, and says how much one of them brought. That is told once.
    async fn came(&self, wallet: &cdk::Wallet, look: Look<'_>) -> Result<Option<u64>> {
        self.settle_requests(wallet, look).await?;
        let requests = self.requests().await?;
        let mut covered = requests.iter().filter(|request| look.covers(request));
        let came = covered.find_map(|request| request.came);
        if came.is_some() {
            self.forget_requests(look).await?;
        }
        Ok(came)
    }
    async fn forget_requests(&self, look: Look<'_>) -> Result<()> {
        self.change_requests(|requests| requests.retain(|request| !look.covers(request)))
            .await
    }
    async fn operations(&self, look: Look<'_>) -> Result<HashSet<Uuid>> {
        let requests = self.requests().await?;
        let covered = requests.iter().filter(|request| look.covers(request));
        Ok(covered.map(|request| request.operation).collect())
    }
    /// Turns coins into new ones, unless an earlier try did that already. When the answer gets lost, the mint is asked
    /// what came of it. With an `AsyncFn` here, an app that runs the wallet on another thread does not compile.
    pub(super) async fn settled<'a>(
        &self,
        wallet: &cdk::Wallet,
        look: Look<'_>,
        work: impl Fn() -> BoxFuture<'a, Result<u64>>,
    ) -> Result<Settled> {
        let earlier = self.in_time(wallet, self.came(wallet, look)).await;
        if let Some(amount) = earlier.context(CashuPaymentUnsettled)? {
            return Ok(Settled::Earlier(amount));
        }
        let tries = self.operations(look).await?;
        let mut again = true;
        loop {
            let error = match self.in_time(wallet, work()).await {
                Ok(amount) => {
                    self.forget_requests(look).await?;
                    return Ok(Settled::Now(amount));
                }
                Err(error) => error,
            };
            let wallet = &self.connected(wallet).await;
            self.note_requests(wallet, look).await?;
            match self.in_time(wallet, self.came(wallet, look)).await {
                Ok(Some(amount)) => return Ok(Settled::Earlier(amount)),
                Ok(None) if self.operations(look).await?.is_subset(&tries) => {
                    let reason = error.downcast_ref::<cdk::Error>();
                    if !(std::mem::take(&mut again) && reason.is_some_and(signed_before)) {
                        // The mint answered, and this try is over.
                        return Err(error);
                    }
                    self.count_on(wallet, From::Start).await?;
                }
                _ => return Err(error.context(CashuPaymentUnsettled)),
            }
        }
    }
    pub(super) async fn has_unsettled_requests(&self, wallet: &cdk::Wallet) -> Result<bool> {
        let mint = wallet.mint_url.to_string();
        for request in self.requests().await? {
            let saga = wallet.localstore.get_saga(&request.operation).await?;
            if request.mint_url == mint && saga.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// The sends that are being taken back, and nobody knows yet whether that worked.
    pub(super) async fn taking_back(&self) -> Result<HashSet<String>> {
        let requests = self.requests().await?;
        let open = requests.iter().filter(|request| request.came.is_none());
        Ok(open
            .filter_map(|request| match request.purpose {
                Purpose::TakeBack(send) => Some(send.to_string()),
                _ => None,
            })
            .collect())
    }
}

/// How much a request brought.
pub(super) enum Settled {
    Now(u64),
    /// Found out afterwards. It is in the history already.
    Earlier(u64),
}

/// The sends that were about to swap the coins they had set aside, and which of those coins are used by now.
async fn sends_that_paid(wallet: &cdk::Wallet) -> Result<(Vec<Uuid>, Vec<PublicKey>)> {
    let store = &wallet.localstore;
    let (mut sends, mut used) = (Vec::new(), Vec::new());
    for saga in store.get_incomplete_sagas().await? {
        let preparing = saga.state == WalletSagaState::Send(SendSagaState::ProofsReserved);
        if !preparing || saga.mint_url != wallet.mint_url || saga.unit != wallet.unit {
            continue;
        }
        let coins = store.get_reserved_proofs(&saga.id).await?;
        let ys: Vec<_> = coins.iter().map(|coin| coin.y).collect();
        let states = mint_states(wallet, &ys).await?;
        let before = used.len();
        used.extend(ys.into_iter().filter(|y| states[y] == State::Spent));
        if used.len() > before {
            sends.push(saga.id);
        }
    }
    Ok((sends, used))
}

/// Nobody has a token of this send: its money is back here.
pub(super) async fn end_send(wallet: &cdk::Wallet, send: Uuid) -> Result<()> {
    finish_transaction(wallet, send, TransactionStatus::Failed).await?;
    wallet.localstore.release_proofs(&send).await?;
    Ok(wallet.localstore.delete_saga(&send).await?)
}

async fn finish_transaction(
    wallet: &cdk::Wallet,
    operation: Uuid,
    status: TransactionStatus,
) -> Result<()> {
    let id = TransactionId::from_saga_id(operation);
    if let Some(mut transaction) = wallet.localstore.get_transaction(id).await? {
        transaction.status = status;
        wallet.localstore.add_transaction(transaction).await?;
    }
    Ok(())
}
