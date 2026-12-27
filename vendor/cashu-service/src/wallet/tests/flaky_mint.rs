//! A genuine CDK mint on loopback whose answers can get lost. Every wallet, key and coin exists only in one test.
use crate::simulation::{IssuerMode, LocalMint, PaymentNetwork, VirtualClock};
use crate::CashuWalletService;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::{IntoResponse, Response},
};
use std::{
    collections::HashSet,
    num::NonZeroU32,
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Fault {
    /// The mint does the work and its answer never arrives.
    LoseAnswer,
    /// The same, and from then on nothing reaches the mint until it works again.
    LastWork,
    /// The mint does the work, and the connection just stays open.
    SilentWork,
    /// The request never reaches the mint.
    Unreachable,
    /// The request is held up on the way, until the test delivers it.
    Held,
    /// Nothing ever comes back.
    Silent,
    /// The mint has no such path.
    Unknown,
    /// The mint looks at it and says no.
    Refused,
    /// The connection stays open for so many milliseconds, then the mint works as usual.
    Slow(u64),
}

#[derive(Default)]
struct Faults {
    /// Path prefix, what goes wrong, and how often.
    planned: Vec<(String, Fault, usize)>,
    requests: Vec<String>,
    swaps: HashSet<Vec<u8>>,
    held: Vec<Vec<u8>>,
    /// Whether a repeated swap gets its first answer again.
    forgets: bool,
}

pub(super) struct FlakyMint {
    pub(super) url: String,
    pub(super) local: LocalMint,
    network: PaymentNetwork,
    faults: Arc<Mutex<Faults>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for FlakyMint {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn mint_error(code: u16, detail: &str) -> Response {
    let body = serde_json::json!({"code": code, "detail": detail}).to_string();
    let kind = [("content-type", "application/json")];
    (StatusCode::BAD_REQUEST, kind, body).into_response()
}

async fn answer(faults: Arc<Mutex<Faults>>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1 << 20).await.unwrap().to_vec();
    let (fault, repeated) = {
        let mut faults = faults.lock().unwrap();
        faults.requests.push(path.clone());
        let planned = faults
            .planned
            .iter_mut()
            .find(|(prefix, _, left)| path.starts_with(prefix.as_str()) && *left > 0);
        let fault = planned.map(|(_, fault, left)| {
            *left -= 1;
            *fault
        });
        if fault == Some(Fault::LastWork) {
            let gone = ("/".to_owned(), Fault::Unreachable, usize::MAX);
            faults.planned.insert(0, gone);
        }
        if fault == Some(Fault::Held) {
            faults.held.push(body.clone());
        }
        let reaches = !matches!(
            fault,
            Some(
                Fault::Unreachable | Fault::Held | Fault::Silent | Fault::Unknown | Fault::Refused
            )
        );
        let repeated = path == "/v1/swap" && reaches && !faults.swaps.insert(body.clone());
        (fault, repeated && faults.forgets)
    };
    if repeated {
        return mint_error(11001, "Token Already Spent");
    }
    let request = Request::from_parts(parts, Body::from(body));
    let gone = || (StatusCode::GATEWAY_TIMEOUT, "no answer").into_response();
    match fault {
        None => next.run(request).await,
        Some(Fault::Unreachable | Fault::Held) => gone(),
        Some(Fault::Unknown) => StatusCode::NOT_FOUND.into_response(),
        Some(Fault::Refused) => mint_error(11005, "Transaction unbalanced"),
        Some(Fault::Silent) => std::future::pending().await,
        Some(Fault::Slow(millis)) => {
            tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
            next.run(request).await
        }
        Some(Fault::SilentWork) => {
            let _ = next.run(request).await;
            std::future::pending().await
        }
        Some(Fault::LoseAnswer | Fault::LastWork) => {
            let _ = next.run(request).await;
            gone()
        }
    }
}

impl FlakyMint {
    pub(super) async fn start(root: &Path, name: &str) -> Self {
        let clock = Arc::new(VirtualClock::new(super::wallet_activity_now_unix()));
        let network = PaymentNetwork::new(42, 0, clock);
        let mode = IssuerMode::Withdrawable;
        let local = LocalMint::start(root, network.clone(), name, mode)
            .await
            .unwrap();
        let faults = Arc::new(Mutex::new(Faults::default()));
        let shared = faults.clone();
        let router = cdk_axum::create_mint_router(local.mint().clone(), vec!["bolt11".into()])
            .await
            .unwrap()
            .layer(from_fn(move |request, next| {
                answer(shared.clone(), request, next)
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            url,
            local,
            network,
            faults,
            server,
        }
    }
    /// The next `times` requests to paths that start like this go wrong.
    pub(super) fn plan(&self, path: &str, fault: Fault, times: usize) {
        let mut faults = self.faults.lock().unwrap();
        faults.planned.push((path.into(), fault, times));
    }
    pub(super) fn works_again(&self) {
        self.faults.lock().unwrap().planned.clear();
    }
    /// This mint cannot tell which coins it has signed.
    pub(super) fn cannot_restore(&self) {
        self.plan("/v1/restore", Fault::Unknown, usize::MAX);
    }
    /// A repeated request is refused instead of answered as before.
    pub(super) fn forgets_answers(&self) {
        self.faults.lock().unwrap().forgets = true;
    }
    /// Swaps that were held up reach the mint now.
    pub(super) async fn deliver_held(&self) {
        let held = std::mem::take(&mut self.faults.lock().unwrap().held);
        assert!(!held.is_empty());
        for swap in held {
            let swap = serde_json::from_slice(&swap).unwrap();
            self.local.mint().process_swap_request(swap).await.unwrap();
        }
    }
    pub(super) fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.faults.lock().unwrap().requests)
    }
    pub(super) fn pay(&self, invoice: &str) {
        let funding = self.network.orchestrator_funding();
        funding.settle_external(invoice).unwrap();
    }
    pub(super) async fn set_input_fee(&self, ppk: u64) {
        let amounts = (0..20).map(|bit| 1 << bit).collect();
        let unit = cdk::nuts::CurrencyUnit::Sat;
        let mint = self.local.mint();
        mint.rotate_keyset(unit, amounts, ppk, true, None)
            .await
            .unwrap();
    }
    pub(super) async fn fund(&self, service: &CashuWalletService, sats: u64) {
        let quote = service.create_topup_quote(&self.url, sats).await.unwrap();
        self.pay(&quote.payment_request);
        look_again(service).await;
        let seen = service.load_wallet_overview(true).await.unwrap();
        assert!(seen.warnings.is_empty(), "{:?}", seen.warnings);
    }
}

/// Without the pauses that protect public mints.
pub(super) async fn open(directory: &Path) -> CashuWalletService {
    let service = CashuWalletService::open_file_backed(directory)
        .await
        .unwrap();
    let many = NonZeroU32::new(100_000).unwrap();
    service.set_request_budget(many, many);
    service
}

/// The next refresh asks the mints, however long the pause was going to be.
pub(super) async fn look_again(service: &CashuWalletService) {
    use cdk::cdk_database::WalletDatabase;
    let store = service.localstore();
    let (place, space, key) = ("iris_wallet", "unsettled_requests", "v1");
    if let Some(noted) = store.kv_read(place, space, key).await.unwrap() {
        let mut noted: serde_json::Value = serde_json::from_slice(&noted).unwrap();
        for request in noted.as_array_mut().unwrap() {
            request["look_at"] = 0.into();
        }
        let noted = serde_json::to_vec(&noted).unwrap();
        store.kv_write(place, space, key, &noted).await.unwrap();
    }
    store
        .kv_remove("nvpn_wallet", "", "mint_polls")
        .await
        .unwrap();
}

pub(super) async fn balance(service: &CashuWalletService, mint: &FlakyMint) -> u64 {
    let balance = service.load_mint_balance(&mint.url).await.unwrap();
    balance.balance_sat
}

pub(super) async fn at(service: &CashuWalletService, mint: &FlakyMint) -> cdk::Wallet {
    let url = mint.url.parse().unwrap();
    let wallet = super::ensure_sat_wallet(service.repository(), &url).await;
    wallet.unwrap()
}

/// Any payment needs a swap now.
pub(super) async fn one_coin(service: &CashuWalletService, mint: &FlakyMint) {
    let wallet = at(service, mint).await;
    let coins = wallet.get_unspent_proofs().await.unwrap();
    let whole = coins.iter().map(|coin| coin.amount.to_u64()).sum::<u64>();
    let split = cdk::amount::SplitTarget::Value(whole.into());
    wallet
        .swap(None, split, coins, None, false, false)
        .await
        .unwrap();
}
