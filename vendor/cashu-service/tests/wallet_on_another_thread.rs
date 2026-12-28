//! An app runs the wallet on a worker thread, through its own type. That only compiles while every step of the
//! library can move between threads.
#![cfg(feature = "wallet")]

use cashu_service::CashuWalletService;

struct App(CashuWalletService);

macro_rules! steps {
    ($($step:ident: |$wallet:ident| $worked:expr;)*) => {
        impl App {
            $(async fn $step(&self) -> bool {
                let $wallet = &self.0;
                $worked
            })*
        }
        #[tokio::test(flavor = "multi_thread")]
        async fn an_app_can_run_every_step_on_another_thread() {
            let dir = tempfile::tempdir().unwrap();
            let wallet = CashuWalletService::open_file_backed(dir.path()).await;
            let app = std::sync::Arc::new(App(wallet.unwrap()));
            $({
                let app = app.clone();
                let worked = tokio::spawn(async move { app.$step().await }).await.unwrap();
                // An empty wallet can be read, and has nothing to send.
                assert_eq!(worked, stringify!($step).starts_with("read"), stringify!($step));
            })*
        }
    };
}

steps! {
    read_open_work: |wallet| wallet.recover_startup_state().await.warnings.is_empty();
    read_connections: |wallet| wallet.refresh_network_connections().await.is_ok();
    read_history: |wallet| wallet.load_wallet_activity().await.is_ok();
    read_overview: |wallet| wallet.load_wallet_overview(true).await.is_ok();
    read_backup: |wallet| wallet.export_wallet_database().await.is_ok();
    read_restored: |wallet| wallet.review_restored_wallet().await.is_ok();
    balance: |wallet| wallet.load_mint_balance("").await.is_ok();
    receive: |wallet| wallet.receive_payment_token("").await.is_ok();
    take_back: |wallet| wallet.revoke_pending_payment("", "").await.is_ok();
    taking_back: |wallet| wallet.payment_token_is_reclaiming("").await.unwrap();
    top_up: |wallet| wallet.create_topup_quote("", 1).await.is_ok();
    pay_invoice: |wallet| wallet.send_lightning_payment("", "").await.is_ok();
    send: |wallet| wallet.send_payment_token("", 1).await.is_ok();
    import: |wallet| wallet.import_payment_proofs("", "sat", "").await.is_ok();
    recover: |wallet| wallet.recover_from_mint("").await.is_ok();
    preview_send: |wallet| wallet.preview_payment_token_reviewed("", 1, "").await.is_ok();
    send_reviewed: |wallet| wallet.send_payment_token_reviewed("", 1, 0, "").await.is_ok();
    preview_invoice: |wallet| wallet.preview_lightning_payment_reviewed("", "").await.is_ok();
    pay_reviewed: |wallet| wallet.confirm_lightning_payment_reviewed("", "", 0).await.is_ok();
}
