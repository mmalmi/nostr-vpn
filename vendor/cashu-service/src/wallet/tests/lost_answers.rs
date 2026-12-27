//! The mint swapped the coins and its answer never arrived: the money is there, and nobody may be told it is gone.
use super::flaky_mint::{balance, open, Fault, FlakyMint};
use super::*;
use crate::helper::CashuSentPayment;

/// A payer with 64 sats and somebody whose wallet doesn't know the mint yet.
async fn payer_and_payee() -> (
    tempfile::TempDir,
    FlakyMint,
    CashuWalletService,
    CashuWalletService,
) {
    let root = tempfile::tempdir().unwrap();
    let mint = FlakyMint::start(root.path(), "flaky").await;
    let payer = open(&root.path().join("payer")).await;
    let payee = open(&root.path().join("payee")).await;
    mint.fund(&payer, 64).await;
    (root, mint, payer, payee)
}

async fn token(payer: &CashuWalletService, mint: &FlakyMint, sats: u64) -> CashuSentPayment {
    payer.send_payment_token(&mint.url, sats).await.unwrap()
}

async fn received(service: &CashuWalletService) -> Vec<u64> {
    let entries = service.load_wallet_activity().await.unwrap();
    let received = |entry: &CashuWalletActivityEntry| {
        entry.kind == CashuWalletActivityKind::TokenReceive
            && entry.status == CashuWalletActivityStatus::Complete
    };
    let entries = entries.iter().filter(|entry| received(entry));
    entries.map(|entry| entry.amount_sat).collect()
}

async fn status(service: &CashuWalletService, operation: &str) -> CashuWalletActivityStatus {
    let entries = service.load_wallet_activity().await.unwrap();
    let mut entries = entries.into_iter();
    entries
        .find(|entry| entry.operation_id.as_deref() == Some(operation))
        .unwrap()
        .status
}

#[tokio::test]
async fn a_receive_whose_answer_got_lost_is_finished_at_once() {
    for forgets in [false, true] {
        let (_root, mint, payer, payee) = payer_and_payee().await;
        if forgets {
            mint.forgets_answers();
        }
        let sent = token(&payer, &mint, 21).await;
        mint.plan("/v1/swap", Fault::LoseAnswer, 1);
        let came = payee.receive_payment_token(&sent.token).await.unwrap();
        assert_eq!(came.amount_sat, 21);
        assert_eq!(balance(&payee, &mint).await, 21);
        assert_eq!(received(&payee).await, [21]);
        // Whoever counts payments must not count this one twice.
        assert!(payee.receive_payment_token(&sent.token).await.is_err());
        assert_eq!(received(&payee).await, [21]);
    }
}

#[tokio::test]
async fn a_receive_is_reported_once_the_mint_answers_again() {
    let (root, mint, payer, payee) = payer_and_payee().await;
    mint.forgets_answers();
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::LastWork, 1);
    let error = payee.receive_payment_token(&sent.token).await.unwrap_err();
    assert!(
        error.is::<CashuPaymentUnsettled>(),
        "not known yet: {error:#}"
    );
    assert_eq!(received(&payee).await, [0_u64; 0]);
    // Also after a restart, and as often as somebody asks.
    drop(payee);
    let payee = open(&root.path().join("payee")).await;
    let error = payee.receive_payment_token(&sent.token).await.unwrap_err();
    assert!(error.is::<CashuPaymentUnsettled>(), "{error:#}");
    mint.works_again();
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!((came.amount_sat, balance(&payee, &mint).await), (21, 21));
    assert_eq!(received(&payee).await, [21]);
    assert!(payee.receive_payment_token(&sent.token).await.is_err());
}

#[tokio::test]
async fn a_receive_that_a_refresh_finished_is_in_the_history_and_reported_when_asked_again() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::LastWork, 1);
    payee.receive_payment_token(&sent.token).await.unwrap_err();
    flaky_mint::look_again(&payee).await;
    let report = payee.recover_startup_state().await;
    let unsettled = CashuPaymentUnsettled.to_string();
    assert_eq!(report.warnings, [unsettled]);
    mint.works_again();
    flaky_mint::look_again(&payee).await;
    let report = payee.recover_startup_state().await;
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!((report.wallets, report.recovered_sagas), (1, 1));
    assert_eq!(balance(&payee, &mint).await, 21);
    assert_eq!(received(&payee).await, [21]);
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!(came.amount_sat, 21);
    assert_eq!(received(&payee).await, [21], "one payment, one entry");
    assert!(payee.receive_payment_token(&sent.token).await.is_err());
}

#[tokio::test]
async fn a_token_that_somebody_else_took_meanwhile_is_reported_as_spent() {
    let (root, mint, payer, payee) = payer_and_payee().await;
    let other = open(&root.path().join("other")).await;
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/", Fault::Unreachable, usize::MAX);
    payee.receive_payment_token(&sent.token).await.unwrap_err();
    mint.works_again();
    // The request reached nobody here: it can still be made.
    mint.plan("/v1/swap", Fault::Unreachable, 1);
    mint.plan("/v1/checkstate", Fault::Unreachable, 1);
    let error = payee.receive_payment_token(&sent.token).await.unwrap_err();
    assert!(error.is::<CashuPaymentUnsettled>(), "{error:#}");
    other.receive_payment_token(&sent.token).await.unwrap();
    let error = payee.receive_payment_token(&sent.token).await.unwrap_err();
    assert!(!error.is::<CashuPaymentUnsettled>(), "{error:#}");
    let error = format!("{error:#}").to_lowercase();
    assert!(error.contains("already spent"), "{error}");
    assert_eq!(balance(&payee, &mint).await, 0);
    assert_eq!(received(&payee).await, [0_u64; 0]);
}

#[tokio::test]
async fn a_request_that_reaches_the_mint_late_still_counts() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    mint.forgets_answers();
    let sent = token(&payer, &mint, 21).await;
    // Held up on the way. Meanwhile the mint knows nothing of it, and the wallet lets go of the token.
    mint.plan("/v1/swap", Fault::Held, 1);
    mint.plan("/v1/swap", Fault::Unreachable, 2);
    payee.receive_payment_token(&sent.token).await.unwrap_err();
    mint.works_again();
    mint.deliver_held().await;
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!((came.amount_sat, balance(&payee, &mint).await), (21, 21));
    assert_eq!(received(&payee).await, [21]);
}

#[tokio::test]
async fn a_take_back_whose_answer_got_lost_is_finished_at_once() {
    for forgets in [false, true] {
        let (_root, mint, payer, _) = payer_and_payee().await;
        if forgets {
            mint.forgets_answers();
        }
        let sent = token(&payer, &mint, 21).await;
        mint.plan("/v1/swap", Fault::LoseAnswer, 1);
        let back = payer
            .revoke_pending_payment(&mint.url, &sent.operation_id)
            .await
            .unwrap();
        assert_eq!((back, balance(&payer, &mint).await), (21, 64));
        let status = status(&payer, &sent.operation_id).await;
        assert_eq!(status, CashuWalletActivityStatus::Reclaimed);
    }
}

#[tokio::test]
async fn a_take_back_is_reported_once_the_mint_answers_again() {
    for reviewed in [false, true] {
        let (root, mint, payer, _) = payer_and_payee().await;
        mint.forgets_answers();
        let sent = if reviewed {
            let sent = payer.send_payment_token_reviewed(&mint.url, 21, 0, "order");
            sent.await.unwrap()
        } else {
            token(&payer, &mint, 21).await
        };
        let back = || payer.revoke_pending_payment(&mint.url, &sent.operation_id);
        mint.plan("/v1/swap", Fault::LoseAnswer, 1);
        mint.plan("/v1/swap", Fault::Unreachable, usize::MAX);
        mint.plan("/v1/restore", Fault::Unreachable, usize::MAX);
        let error = back().await.unwrap_err();
        assert!(error.is::<CashuPaymentUnsettled>(), "{error:#}");
        // The library behind this one throws the request away when it can't be answered.
        let error = back().await.unwrap_err();
        assert!(error.is::<CashuPaymentUnsettled>(), "{error:#}");
        let now = status(&payer, &sent.operation_id).await;
        assert_eq!(now, CashuWalletActivityStatus::Pending);
        drop(payer);
        mint.works_again();
        let payer = open(&root.path().join("payer")).await;
        let back = payer
            .revoke_pending_payment(&mint.url, &sent.operation_id)
            .await
            .unwrap();
        assert_eq!((back, balance(&payer, &mint).await), (21, 64));
        let now = status(&payer, &sent.operation_id).await;
        assert_eq!(now, CashuWalletActivityStatus::Reclaimed);
    }
}

#[tokio::test]
async fn a_take_back_that_a_refresh_finished_is_in_the_history() {
    let (_root, mint, payer, _) = payer_and_payee().await;
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::LastWork, 1);
    payer
        .revoke_pending_payment(&mint.url, &sent.operation_id)
        .await
        .unwrap_err();
    mint.works_again();
    flaky_mint::look_again(&payer).await;
    payer.recover_startup_state().await;
    assert_eq!(balance(&payer, &mint).await, 64);
    let now = status(&payer, &sent.operation_id).await;
    assert_eq!(now, CashuWalletActivityStatus::Reclaimed);
}

/// The app was closed while the mint worked.
async fn cut_off<T>(work: impl std::future::Future<Output = T>) {
    let soon = std::time::Duration::from_millis(500);
    assert!(tokio::time::timeout(soon, work).await.is_err());
}

#[tokio::test]
async fn payments_that_were_cut_off_are_finished_after_a_restart() {
    let (root, mint, payer, payee) = payer_and_payee().await;
    mint.set_input_fee(1000).await;
    mint.forgets_answers();
    let sent = token(&payer, &mint, 20).await;
    let left = balance(&payer, &mint).await;
    mint.plan("/v1/swap", Fault::SilentWork, 1);
    cut_off(payee.receive_payment_token(&sent.token)).await;
    drop(payee);
    let payee = open(&root.path().join("payee")).await;
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert!(came.amount_sat >= 20, "{}", came.amount_sat);
    assert_eq!(balance(&payee, &mint).await, came.amount_sat);
    assert_eq!(received(&payee).await, [came.amount_sat]);

    let sent = token(&payer, &mint, 20).await;
    let after = balance(&payer, &mint).await;
    assert!(after < left);
    mint.plan("/v1/swap", Fault::SilentWork, 1);
    cut_off(payer.revoke_pending_payment(&mint.url, &sent.operation_id)).await;
    drop(payer);
    let payer = open(&root.path().join("payer")).await;
    let back = payer.revoke_pending_payment(&mint.url, &sent.operation_id);
    let back = back.await.unwrap();
    assert!(back >= 20, "{back}");
    assert_eq!(balance(&payer, &mint).await, after + back);
    let now = status(&payer, &sent.operation_id).await;
    assert_eq!(now, CashuWalletActivityStatus::Reclaimed);
}

#[tokio::test]
async fn a_mint_that_cannot_look_up_coins_gets_the_same_request_again() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    mint.cannot_restore();
    let sent = token(&payer, &mint, 1).await;
    payee.receive_payment_token(&sent.token).await.unwrap();
    let sent = payer
        .revoke_pending_payment(&mint.url, &token(&payer, &mint, 1).await.operation_id)
        .await;
    assert_eq!(sent.unwrap(), 1);
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::LoseAnswer, 1);
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!((came.amount_sat, balance(&payee, &mint).await), (21, 22));
    let sent = token(&payer, &mint, 7).await;
    mint.plan("/v1/swap", Fault::LoseAnswer, 1);
    let back = payer
        .revoke_pending_payment(&mint.url, &sent.operation_id)
        .await
        .unwrap();
    assert_eq!((back, balance(&payer, &mint).await), (7, 42));
}

#[tokio::test]
async fn a_token_that_was_accepted_cannot_be_taken_back() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::Unreachable, usize::MAX);
    let back = || payer.revoke_pending_payment(&mint.url, &sent.operation_id);
    back().await.unwrap_err();
    mint.works_again();
    payee.receive_payment_token(&sent.token).await.unwrap();
    let error = back().await.unwrap_err();
    assert!(!error.is::<CashuPaymentUnsettled>(), "{error:#}");
    assert_eq!(balance(&payer, &mint).await, 43);
    let now = status(&payer, &sent.operation_id).await;
    assert_eq!(now, CashuWalletActivityStatus::Complete);
}

#[tokio::test]
async fn a_payment_that_waits_for_its_confirmation_does_not_hold_up_money_that_came() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    mint.fund(&payee, 32).await;
    flaky_mint::one_coin(&payee, &mint).await;
    // Its reservation was saved, and then the mint was gone.
    mint.plan("/v1/swap", Fault::Unreachable, usize::MAX);
    let paying = payee.send_payment_token_reviewed(&mint.url, 5, 9, "order");
    paying.await.unwrap_err();
    mint.works_again();
    let sent = token(&payer, &mint, 21).await;
    mint.plan("/v1/swap", Fault::LoseAnswer, 1);
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!(came.amount_sat, 21);
    let paid = payee.send_payment_token_reviewed(&mint.url, 5, 9, "order");
    assert_eq!(paid.await.unwrap().amount_sat, 5);
    assert_eq!(balance(&payee, &mint).await, 32 + 21 - 5);
}

#[tokio::test]
async fn a_send_whose_answer_got_lost_gives_its_coins_back_once() {
    for reviewed in [false, true] {
        let (_root, mint, payer, _payee) = payer_and_payee().await;
        mint.forgets_answers();
        flaky_mint::one_coin(&payer, &mint).await;
        mint.plan("/v1/swap", Fault::LastWork, 1);
        let send = || async {
            match reviewed {
                true => payer.send_payment_token_reviewed(&mint.url, 21, 9, "order"),
                false => return payer.send_payment_token(&mint.url, 21).await,
            }
            .await
        };
        send().await.unwrap_err();
        // Nobody knows yet, and a look that finds nobody there changes nothing.
        flaky_mint::look_again(&payer).await;
        payer.recover_startup_state().await;
        mint.works_again();
        flaky_mint::look_again(&payer).await;
        payer.recover_startup_state().await;
        assert_eq!(balance(&payer, &mint).await, 64);
        if reviewed {
            // This request had its one payment, and doesn't become a second one.
            let error = send().await.unwrap_err();
            assert!(error.to_string().contains("no replacement"), "{error:#}");
        }
        // The next payment is an ordinary one.
        let sent = token(&payer, &mint, 21).await;
        assert_eq!((sent.amount_sat, balance(&payer, &mint).await), (21, 43));
        let overview = payer.load_wallet_overview(true).await.unwrap();
        assert!(overview.warnings.is_empty(), "{:?}", overview.warnings);
    }
}

/// A look, with everything that is due.
async fn refresh(service: &CashuWalletService) {
    flaky_mint::look_again(service).await;
    let report = service.recover_startup_state().await;
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[tokio::test]
async fn a_send_that_reaches_the_mint_late_is_counted_once() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    mint.forgets_answers();
    flaky_mint::one_coin(&payer, &mint).await;
    mint.plan("/v1/swap", Fault::Held, 1);
    mint.plan("/v1/swap", Fault::Unreachable, usize::MAX);
    let sending = payer.send_payment_token(&mint.url, 21).await;
    sending.unwrap_err();
    mint.works_again();
    // The mint knows nothing of it, so the coin can be used again.
    refresh(&payer).await;
    assert_eq!(balance(&payer, &mint).await, 64);
    mint.deliver_held().await;
    refresh(&payer).await;
    assert_eq!(balance(&payer, &mint).await, 64);
    let sent = token(&payer, &mint, 64).await;
    let came = payee.receive_payment_token(&sent.token).await.unwrap();
    assert_eq!((came.amount_sat, balance(&payer, &mint).await), (64, 0));
}

#[tokio::test]
async fn a_send_that_failed_at_a_mint_that_cannot_look_up_coins_blocks_nothing() {
    for (fault, times) in [(Fault::Unreachable, usize::MAX), (Fault::LastWork, 1)] {
        let (_root, mint, payer, _payee) = payer_and_payee().await;
        mint.cannot_restore();
        flaky_mint::one_coin(&payer, &mint).await;
        mint.plan("/v1/swap", fault, times);
        let sending = payer.send_payment_token(&mint.url, 21).await;
        sending.unwrap_err();
        mint.works_again();
        mint.cannot_restore();
        refresh(&payer).await;
        assert_eq!(balance(&payer, &mint).await, 64, "{fault:?}");
        assert_eq!(token(&payer, &mint, 21).await.amount_sat, 21);
    }
}

/// Another copy of the wallet used one of the coins. The others are still good.
#[tokio::test]
async fn coins_that_nobody_used_stay_when_a_request_was_refused() {
    let (root, mint, payer, payee) = payer_and_payee().await;
    flaky_mint::one_coin(&payer, &mint).await;
    mint.fund(&payer, 16).await;
    let backup = payer.export_wallet_database().await.unwrap();
    let place = root.path().join("copy");
    let seed = FileCashuWalletSeedStore::for_data_dir(&root.path().join("payer"));
    fs::create_dir_all(cashu_wallet_dir(&place)).unwrap();
    FileCashuWalletSeedStore::for_data_dir(&place)
        .store_seed(&seed.load_seed().unwrap().unwrap())
        .unwrap();
    restore_wallet_database(&place, &backup).unwrap();
    let copy = open(&place).await;
    copy.review_restored_wallet().await.unwrap();
    let wallet = flaky_mint::at(&copy, &mint).await;
    let coins = wallet.get_unspent_proofs().await.unwrap();
    mint.plan("/v1/swap", Fault::Unreachable, usize::MAX);
    let split = cdk::amount::SplitTarget::None;
    let swapping = wallet.swap(None, split, coins, None, false, false).await;
    swapping.unwrap_err();
    mint.works_again();
    let sent = token(&payer, &mint, 16).await;
    payee.receive_payment_token(&sent.token).await.unwrap();
    refresh(&copy).await;
    assert_eq!(balance(&copy, &mint).await, 64);
}

/// The app was closed after the coins were swapped and before the token was saved.
#[tokio::test]
async fn an_approved_payment_without_its_coins_does_not_hold_up_the_wallet() {
    let (_root, mint, payer, payee) = payer_and_payee().await;
    flaky_mint::one_coin(&payer, &mint).await;
    mint.plan("/v1/swap", Fault::Refused, 1);
    let paying = payer.send_payment_token_reviewed(&mint.url, 21, 9, "order");
    paying.await.unwrap_err();
    let wallet = flaky_mint::at(&payer, &mint).await;
    let coins = wallet
        .get_proofs_with(Some(vec![State::Reserved]), None)
        .await
        .unwrap();
    assert_eq!(coins.len(), 1, "it still waits for this payment");
    let ys = coins.iter().map(|coin| coin.y().unwrap()).collect();
    let store = &wallet.localstore;
    store.update_proofs_state(ys, State::Unspent).await.unwrap();
    let split = cdk::amount::SplitTarget::None;
    let swapped = wallet.swap(Some(21.into()), split, coins, None, false, false);
    swapped.await.unwrap();
    refresh(&payer).await;
    assert_eq!(balance(&payer, &mint).await, 64);
    let sent = token(&payer, &mint, 50).await;
    payee.receive_payment_token(&sent.token).await.unwrap();
}
