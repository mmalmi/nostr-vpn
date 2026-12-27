//! A backup is older than the wallet it was made of, and the recovery words know nothing but the key.
use super::flaky_mint::{balance, look_again, one_coin, open, Fault, FlakyMint};
use super::*;
use CashuWalletActivityStatus::Complete;

struct Wallets {
    root: tempfile::TempDir,
    mint: FlakyMint,
    wallet: CashuWalletService,
    friend: CashuWalletService,
}

/// A wallet and a friend's, with 64 sats each.
async fn wallets() -> Wallets {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let wallet = open(&root.path().join("wallet")).await;
    let friend = open(&root.path().join("friend")).await;
    mint.fund(&wallet, 64).await;
    mint.fund(&friend, 64).await;
    Wallets {
        root,
        mint,
        wallet,
        friend,
    }
}

impl Wallets {
    /// The same key on another device, with this backup or with nothing else.
    async fn restore(&self, backup: Option<&[u8]>) -> CashuWalletService {
        let place = self.root.path().join("restored");
        let store = FileCashuWalletSeedStore::for_data_dir(&self.root.path().join("wallet"));
        let seed = store.load_seed().unwrap().unwrap();
        fs::create_dir_all(cashu_wallet_dir(&place)).unwrap();
        FileCashuWalletSeedStore::for_data_dir(&place)
            .store_seed(&seed)
            .unwrap();
        if let Some(backup) = backup {
            restore_wallet_database(&place, backup).unwrap();
        }
        open(&place).await
    }
    async fn pay(&self, from: &CashuWalletService) -> Result<crate::helper::CashuSentPayment> {
        from.send_payment_token_reviewed(&self.mint.url, 21, 0, "order")
            .await
    }
    async fn give(&self, to: &CashuWalletService, sats: u64) -> u64 {
        let sent = self.friend.send_payment_token(&self.mint.url, sats).await;
        let came = to.receive_payment_token(&sent.unwrap().token).await;
        came.unwrap().amount_sat
    }
}

async fn status(service: &CashuWalletService, id: &str) -> CashuWalletActivityStatus {
    let entries = service.load_wallet_activity().await.unwrap();
    let is_it = |entry: &&CashuWalletActivityEntry| {
        entry.operation_id.as_deref() == Some(id) || entry.quote_id.as_deref() == Some(id)
    };
    entries.iter().find(is_it).unwrap().status.clone()
}

#[tokio::test]
async fn a_restored_wallet_counts_on_after_the_last_coin() {
    let all = wallets().await;
    let backup = all.wallet.export_wallet_database().await.unwrap();
    // Some of the money that came later is used again.
    all.give(&all.wallet, 21).await;
    one_coin(&all.wallet, &all.mint).await;
    all.give(&all.wallet, 7).await;
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 + 21 + 7);
    assert_eq!(all.give(&restored, 5).await, 5);
    let sent = restored.send_payment_token(&all.mint.url, 50).await;
    all.friend
        .receive_payment_token(&sent.unwrap().token)
        .await
        .unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 + 21 + 7 + 5 - 50);
}

#[tokio::test]
async fn the_words_alone_bring_the_money_back() {
    let all = wallets().await;
    all.give(&all.wallet, 21).await;
    let restored = all.restore(None).await;
    let found = restored.recover_from_mint(&all.mint.url).await.unwrap();
    assert_eq!((found, balance(&restored, &all.mint).await), (85, 85));
    assert_eq!(restored.recover_from_mint(&all.mint.url).await.unwrap(), 0);
    assert_eq!(all.give(&restored, 5).await, 5);
    assert_eq!(balance(&restored, &all.mint).await, 90);
}

/// Nobody looked for the old money first, so the first new coins have old numbers.
#[tokio::test]
async fn old_coins_are_not_taken_for_a_new_payment() {
    let all = wallets().await;
    all.give(&all.wallet, 21).await;
    let restored = all.restore(None).await;
    // The answer gets lost as well: whoever asks later sees coins with these numbers.
    all.mint.plan("/v1/swap", Fault::LastWork, 1);
    let sent = all.friend.send_payment_token(&all.mint.url, 5).await;
    let token = sent.unwrap().token;
    restored.receive_payment_token(&token).await.unwrap_err();
    all.mint.works_again();
    let came = restored.receive_payment_token(&token).await.unwrap();
    assert_eq!(came.amount_sat, 5);
    assert_eq!(balance(&restored, &all.mint).await, 64 + 21 + 5);
    assert!(restored.receive_payment_token(&token).await.is_err());
}

#[tokio::test]
async fn an_invoice_paid_to_a_wallet_with_a_wrong_count_is_added_once() {
    let all = wallets().await;
    let restored = all.restore(None).await;
    let quote = restored.create_topup_quote(&all.mint.url, 16).await;
    let quote = quote.unwrap();
    all.mint.pay(&quote.payment_request);
    look_again(&restored).await;
    let overview = restored.load_wallet_overview(true).await.unwrap();
    assert!(overview.warnings.is_empty(), "{:?}", overview.warnings);
    assert_eq!(status(&restored, &quote.quote_id).await, Complete);
    assert_eq!(balance(&restored, &all.mint).await, 64 + 16);
}

/// Both copies stay in use. That is not supported, and still no money may get lost.
#[tokio::test]
async fn two_copies_of_a_wallet_can_both_pay() {
    let all = wallets().await;
    one_coin(&all.wallet, &all.mint).await;
    let backup = all.wallet.export_wallet_database().await.unwrap();
    let copy = all.restore(Some(&backup)).await;
    copy.review_restored_wallet().await.unwrap();
    for reviewed in [false, true] {
        one_coin(&copy, &all.mint).await;
        // The original gets ahead.
        all.give(&all.wallet, 21).await;
        let (url, before) = (&all.mint.url, balance(&all.friend, &all.mint).await);
        let sent = match reviewed {
            true => copy.send_payment_token_reviewed(url, 3, 0, "order").await,
            false => copy.send_payment_token(url, 3).await,
        };
        let token = sent.unwrap().token;
        all.friend.receive_payment_token(&token).await.unwrap();
        assert_eq!(balance(&all.friend, &all.mint).await, before + 3);
    }
    // Both know all of the money now: 64 and twice 21, less twice 3.
    assert_eq!(balance(&copy, &all.mint).await, 100);
}
