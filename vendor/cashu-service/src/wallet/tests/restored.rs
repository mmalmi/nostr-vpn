//! A backup is older than the wallet it was made of, and the recovery words know nothing but the key.
use super::flaky_mint::{at, balance, look_again, one_coin, open, Fault, FlakyMint};
use super::*;
use CashuWalletActivityStatus::{Complete, Pending};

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

#[tokio::test]
async fn a_receive_the_backup_did_not_know_the_end_of_is_finished() {
    let all = wallets().await;
    all.mint.forgets_answers();
    let sent = all
        .friend
        .send_payment_token(&all.mint.url, 21)
        .await
        .unwrap();
    all.mint.plan("/v1/swap", Fault::LastWork, 1);
    all.wallet
        .receive_payment_token(&sent.token)
        .await
        .unwrap_err();
    let backup = all.wallet.export_wallet_database().await.unwrap();
    all.mint.works_again();
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 + 21);
}

#[tokio::test]
async fn payments_that_were_open_in_the_backup_are_finished() {
    let all = wallets().await;
    let taken = all
        .wallet
        .send_payment_token(&all.mint.url, 8)
        .await
        .unwrap();
    let open = all
        .wallet
        .send_payment_token(&all.mint.url, 4)
        .await
        .unwrap();
    let quote = all
        .wallet
        .create_topup_quote(&all.mint.url, 16)
        .await
        .unwrap();
    let backup = all.wallet.export_wallet_database().await.unwrap();
    all.friend
        .receive_payment_token(&taken.token)
        .await
        .unwrap();
    all.mint.pay(&quote.payment_request);
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(status(&restored, &taken.operation_id).await, Complete);
    assert_eq!(status(&restored, &open.operation_id).await, Pending);
    assert_eq!(status(&restored, &quote.quote_id).await, Complete);
    assert_eq!(balance(&restored, &all.mint).await, 64 - 12 + 16);
    let back = restored.revoke_pending_payment(&all.mint.url, &open.operation_id);
    assert_eq!(back.await.unwrap(), 4);
}

/// The backup has a payment that was approved and never left. The original made it afterwards.
#[tokio::test]
async fn an_approved_payment_the_original_made_does_not_hold_up_the_restored_wallet() {
    let all = wallets().await;
    one_coin(&all.wallet, &all.mint).await;
    all.mint.plan("/v1/swap", Fault::Refused, 1);
    all.pay(&all.wallet).await.unwrap_err();
    let backup = all.wallet.export_wallet_database().await.unwrap();
    let sent = all.pay(&all.wallet).await.unwrap();
    all.friend.receive_payment_token(&sent.token).await.unwrap();
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 - 21);
    let error = all.pay(&restored).await.unwrap_err();
    assert!(error.to_string().contains("no replacement"), "{error:#}");
    assert_eq!(all.give(&restored, 5).await, 5);
    look_again(&restored).await;
    let report = restored.recover_startup_state().await;
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

/// The mint paid the invoice, and its answer came after the backup.
#[tokio::test]
async fn an_invoice_that_was_being_paid_is_shown_as_paid() {
    let all = wallets().await;
    let url = &all.mint.url;
    let invoice = all.friend.create_topup_quote(url, 8).await.unwrap();
    let look = (all.wallet).preview_lightning_payment_reviewed(url, &invoice.payment_request);
    let quote = look.await.unwrap().quote_id;
    all.mint.plan("/v1/melt/bolt11", Fault::LastWork, 1);
    let paying = (all.wallet).confirm_lightning_payment_reviewed(url, &quote, 9);
    assert!(paying.await.is_err());
    let backup = all.wallet.export_wallet_database().await.unwrap();
    all.mint.works_again();
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 - 8);
    assert_eq!(status(&restored, &quote).await, Complete);
    let again = restored.confirm_lightning_payment_reviewed(url, &quote, 9);
    assert_eq!(again.await.unwrap().state, "paid");
    assert_eq!(all.give(&restored, 5).await, 5);
}

/// Whoever sells something would hand it over for nothing.
#[tokio::test]
async fn a_used_token_is_refused_before_a_restored_wallet_was_checked() {
    let all = wallets().await;
    let backup = all.wallet.export_wallet_database().await.unwrap();
    // The first payment since the backup got the numbers that the restored wallet uses next.
    all.give(&all.wallet, 21).await;
    let used = all.friend.send_payment_token(&all.mint.url, 21).await;
    let used = used.unwrap().token;
    all.wallet.receive_payment_token(&used).await.unwrap();
    let restored = all.restore(Some(&backup)).await;
    restored.receive_payment_token(&used).await.unwrap_err();
    assert_eq!(all.give(&restored, 5).await, 5);
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(balance(&restored, &all.mint).await, 64 + 21 + 21 + 5);
}

#[tokio::test]
async fn coins_that_were_used_since_are_no_answer_to_a_new_payment() {
    let all = wallets().await;
    // Its first coins are gone when the words are all that is left.
    one_coin(&all.wallet, &all.mint).await;
    all.mint.fund(&all.friend, 64).await;
    let used = all.friend.send_payment_token(&all.mint.url, 64).await;
    let used = used.unwrap().token;
    all.wallet.receive_payment_token(&used).await.unwrap();
    let restored = all.restore(None).await;
    restored.receive_payment_token(&used).await.unwrap_err();
    assert_eq!(balance(&restored, &all.mint).await, 128);
}

#[tokio::test]
async fn a_restored_wallet_can_pay_at_a_mint_that_cannot_look_up_coins() {
    let all = wallets().await;
    let backup = all.wallet.export_wallet_database().await.unwrap();
    all.mint.cannot_restore();
    let restored = all.restore(Some(&backup)).await;
    restored.review_restored_wallet().await.unwrap();
    assert_eq!(all.pay(&restored).await.unwrap().amount_sat, 21);
    assert_eq!(all.give(&restored, 5).await, 5);
    let error = restored.recover_from_mint(&all.mint.url).await;
    error.expect_err("nobody looked for the money");
}

/// Nobody but the other copy of this wallet knows what they were set aside for.
#[tokio::test]
async fn coins_that_were_busy_when_they_were_found_come_back() {
    let all = wallets().await;
    let wallet = at(&all.wallet, &all.mint).await;
    let coins = wallet.get_unspent_proofs().await.unwrap();
    let ys: Vec<_> = coins.iter().map(|coin| coin.y().unwrap()).collect();
    let store = &wallet.localstore;
    store.update_proofs_state(ys, State::Pending).await.unwrap();
    assert_eq!(balance(&all.wallet, &all.mint).await, 0);
    look_again(&all.wallet).await;
    all.wallet.recover_startup_state().await;
    assert_eq!(balance(&all.wallet, &all.mint).await, 64);
}

#[tokio::test]
async fn coins_are_found_behind_many_numbers_that_were_never_used() {
    let all = wallets().await;
    let wallet = at(&all.wallet, &all.mint).await;
    let keyset = wallet.active_keyset().await.unwrap().id;
    let count = wallet.localstore.increment_keyset_counter(&keyset, 1000);
    count.await.unwrap();
    all.give(&all.wallet, 21).await;
    let coins = wallet.get_unspent_proofs().await.unwrap();
    let ys = coins.iter().map(|coin| coin.y().unwrap()).collect();
    wallet.localstore.update_proofs(vec![], ys).await.unwrap();
    let found = all.wallet.recover_from_mint(&all.mint.url).await.unwrap();
    assert_eq!(found, 64 + 21);
}

/// The original got ahead, so the mint has signed the numbers for this payment's change.
#[tokio::test]
async fn an_invoice_can_be_paid_after_its_change_got_old_numbers() {
    let all = wallets().await;
    let url = &all.mint.url;
    let backup = all.wallet.export_wallet_database().await.unwrap();
    let copy = all.restore(Some(&backup)).await;
    copy.review_restored_wallet().await.unwrap();
    one_coin(&copy, &all.mint).await;
    all.give(&all.wallet, 21).await;
    let invoice = all.friend.create_topup_quote(url, 8).await.unwrap();
    let invoice = &invoice.payment_request;
    let look = copy.preview_lightning_payment_reviewed(url, invoice).await;
    let quote = look.unwrap().quote_id;
    let first = copy
        .confirm_lightning_payment_reviewed(url, &quote, 9)
        .await;
    if first.is_err() {
        let look = copy.preview_lightning_payment_reviewed(url, invoice).await;
        let quote = look.unwrap().quote_id;
        let paid = copy.confirm_lightning_payment_reviewed(url, &quote, 9);
        assert_eq!(paid.await.unwrap().state, "paid");
    }
    assert!(first.is_err(), "its change had new numbers");
}
