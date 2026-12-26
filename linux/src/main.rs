mod deep_link;
mod qr;
mod qr_scan;
mod tray;
mod updater;

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};
use nostr_vpn_app_core::desktop_update::{
    desktop_update, desktop_update_restore_download, DesktopUpdateView, UpdateRequest,
    ACTION_DISMISS, ACTION_INSTALL, ACTION_VIEW,
};
use nostr_vpn_app_core::native_state::{
    NativePaidExitSellerState, NativePaidRouteOfferState, NativePaidRouteSessionState,
    NativePaidRouteWalletMintState,
};
use nostr_vpn_app_core::{
    FfiApp, NativeAppAction, NativeAppState, NativeNetworkState, NativeParticipantState,
    SettingsPatch, UpdateAutoCheckPolicy,
};

pub(crate) const APP_ID: &str = "fi.siriusbusiness.nvpn";
const DEFAULT_UPDATE_POLL_INTERVAL_SECS: u32 = 6 * 60 * 60;
const SEARCH_VISIBILITY_THRESHOLD: usize = 7;

thread_local! {
    static TRAY_APP_HOLD: RefCell<Option<gio::ApplicationHoldGuard>> = const { RefCell::new(None) };
}

type AppRef = Rc<RefCell<AppModel>>;
type LiveUpdate = Rc<dyn Fn(&NativeAppState)>;

#[derive(Clone, Default)]
struct AppRuntime {
    config_path: Rc<OnceCell<PathBuf>>,
    model: Rc<RefCell<Option<AppRef>>>,
    pending_urls: Rc<RefCell<Vec<String>>>,
    pending_files: Rc<RefCell<Vec<PathBuf>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Devices,
    Share,
    AddNetwork,
    ExitNodes,
    PaidRoutes,
    SellInternet,
    Wallet,
    Settings,
    NetworkOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkSetupMode {
    Create,
    Join,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct PageScrollOffsets {
    devices: f64,
    share: f64,
    add_network: f64,
    exit_nodes: f64,
    paid_routes: f64,
    sell_internet: f64,
    wallet: f64,
    settings: f64,
    network_options: f64,
}

impl PageScrollOffsets {
    fn get(self, page: Page) -> f64 {
        match page {
            Page::Devices => self.devices,
            Page::Share => self.share,
            Page::AddNetwork => self.add_network,
            Page::ExitNodes => self.exit_nodes,
            Page::PaidRoutes => self.paid_routes,
            Page::SellInternet => self.sell_internet,
            Page::Wallet => self.wallet,
            Page::Settings => self.settings,
            Page::NetworkOptions => self.network_options,
        }
    }

    fn set(&mut self, page: Page, offset: f64) {
        match page {
            Page::Devices => self.devices = offset,
            Page::Share => self.share = offset,
            Page::AddNetwork => self.add_network = offset,
            Page::ExitNodes => self.exit_nodes = offset,
            Page::PaidRoutes => self.paid_routes = offset,
            Page::SellInternet => self.sell_internet = offset,
            Page::Wallet => self.wallet = offset,
            Page::Settings => self.settings = offset,
            Page::NetworkOptions => self.network_options = offset,
        }
    }
}

#[derive(Clone, Default)]
struct Drafts {
    join_request: String,
    manual_admin_npub: String,
    manual_mesh_id: String,
    participant_npub: String,
    participant_alias: String,
    network_name: String,
    mesh_id: String,
    new_network_name: String,
    node_name: String,
    endpoint: String,
    tunnel_ip: String,
    listen_port: String,
    relay_input: String,
    fips_host_inbound_tcp_ports: String,
    advertised_routes: String,
    exit_search: String,
    device_search: String,
    wireguard_exit_config: String,
    exit_dns_mode: String,
    exit_dns_doh_provider: String,
    exit_dns_custom_doh_url: String,
    exit_dns_custom_doh_bootstrap_ips: String,
    exit_dns_through_exit_servers: String,
    paid_route_country: String,
    manual_paid_exit_provider: String,
    paid_exit_price_msat_per_gb: String,
    paid_exit_country_code: String,
    paid_exit_network_class: String,
    paid_exit_accepted_mints: String,
    paid_route_mint_url: String,
    paid_route_top_up_amount: String,
    paid_route_send_amount: String,
    paid_route_token: String,
    paid_route_withdraw_invoice: String,
}

impl Drafts {
    fn sync_from_state(&mut self, state: &NativeAppState) {
        self.node_name = state.node_name.clone();
        self.endpoint = state.endpoint.clone();
        self.tunnel_ip = state.tunnel_ip.clone();
        self.listen_port = state.listen_port.to_string();
        self.fips_host_inbound_tcp_ports = state.fips_host_inbound_tcp_ports.clone();
        self.advertised_routes = state.advertised_routes.join(", ");
        self.wireguard_exit_config = state.wireguard_exit_config.clone();
        self.exit_dns_mode = state.exit_dns_mode.clone();
        self.exit_dns_doh_provider = state.exit_dns_doh_provider.clone();
        self.exit_dns_custom_doh_url = state.exit_dns_custom_doh_url.clone();
        self.exit_dns_custom_doh_bootstrap_ips = state.exit_dns_custom_doh_bootstrap_ips.clone();
        self.exit_dns_through_exit_servers = state.exit_dns_through_exit_servers.clone();
        self.manual_paid_exit_provider = state.paid_route_market.manual_provider_link.clone();
        self.paid_exit_price_msat_per_gb = state.paid_exit_seller.price_msat_per_gb.to_string();
        self.paid_exit_country_code = state.paid_exit_seller.country_code.clone();
        self.paid_exit_network_class = state.paid_exit_seller.network_class.clone();
        self.paid_exit_accepted_mints = state.paid_exit_seller.accepted_mints.join(", ");
        if let Some(network) = active_network(state) {
            self.network_name = display_network_name(network);
            self.mesh_id = display_network_id(&network.network_id);
        } else {
            self.network_name = "Nostr VPN".to_string();
            self.mesh_id.clear();
        }
    }
}

struct AppModel {
    core_requests: Sender<Option<NativeAppAction>>,
    core_results: Receiver<CoreResult>,
    core_ready: bool,
    refresh_pending: bool,
    pending_actions: VecDeque<PendingAction>,
    state: NativeAppState,
    window: adw::ApplicationWindow,
    page: Page,
    rendered_page: Page,
    scroll_offsets: PageScrollOffsets,
    sidebar: gtk::Box,
    update_bar: gtk::Box,
    content: gtk::Box,
    header_status_label: gtk::Label,
    header_status_dot: gtk::Box,
    header_vpn_switch: gtk::Switch,
    selected_device_pubkey: Option<String>,
    device_pane_position: i32,
    focused_transfer_id: Option<String>,
    drafts: Drafts,
    notice: String,
    tray: tray::TrayRuntime,
    tray_available: bool,
    tray_error: Option<String>,
    update: updater::UpdateState,
    update_policy: UpdateAutoCheckPolicy,
    update_sender: Sender<updater::UpdateEvent>,
    update_receiver: Receiver<updater::UpdateEvent>,
    add_network_join_status: String,
    network_setup_mode: Option<NetworkSetupMode>,
    allow_close: bool,
    service_settling: bool,
    render_pending: bool,
    live_updates: Vec<LiveUpdate>,
    manual_join_expanded: bool,
    wireguard_setup_expanded: bool,
    diagnostics_expanded: bool,
    device_network_expanded: bool,
    domain_dns_expanded: bool,
    access_rules_expanded: bool,
    saved_networks_expanded: bool,
    /// Unsaved access rules and the network they belong to. Saving rebuilds the
    /// page, and a rejected edit must not be lost with it.
    access_rules_draft: Option<(String, String)>,
}

impl AppModel {
    fn new(
        config_path: PathBuf,
        window: adw::ApplicationWindow,
        sidebar: gtk::Box,
        update_bar: gtk::Box,
        content: gtk::Box,
        header_status_label: gtk::Label,
        header_status_dot: gtk::Box,
        header_vpn_switch: gtk::Switch,
    ) -> Self {
        // Pass empty so the FFI falls back to its own CARGO_PKG_VERSION
        // (workspace-inherited). The linux crate is excluded from the workspace
        // so its CARGO_PKG_VERSION drifts from nostr-vpn-app-core's.
        let worker_config_path = config_path.clone();
        let (core_requests, core_results) = start_core_worker(worker_config_path, move || {
            FfiApp::new_with_config_path(config_path, String::new(), None)
        });
        let state = NativeAppState::default();
        let mut drafts = Drafts::default();
        drafts.sync_from_state(&state);
        let tray = tray::TrayRuntime::start(&state);
        let tray_available = tray.is_available();
        let tray_error = tray.last_error();
        let diagnostics_expanded = !state.health.is_empty();
        let (update_sender, update_receiver) = mpsc::channel();
        let update_preferences = updater::load_preferences(&update_preferences_path());
        let update = updater::UpdateState {
            auto_download: update_preferences.auto_download,
            downloaded: update_preferences.downloaded,
            view: desktop_update(ACTION_VIEW, &UpdateRequest::default()),
            ..updater::UpdateState::default()
        };
        let update_policy =
            UpdateAutoCheckPolicy::new(Duration::from_secs(update_poll_interval_secs() as u64));
        Self {
            core_requests,
            core_results,
            core_ready: false,
            refresh_pending: true,
            pending_actions: VecDeque::new(),
            state,
            window,
            page: Page::Devices,
            rendered_page: Page::Devices,
            scroll_offsets: PageScrollOffsets::default(),
            sidebar,
            update_bar,
            content,
            header_status_label,
            header_status_dot,
            header_vpn_switch,
            selected_device_pubkey: None,
            device_pane_position: 440,
            focused_transfer_id: None,
            drafts,
            notice: String::new(),
            tray,
            tray_available,
            tray_error,
            update,
            update_policy,
            update_sender,
            update_receiver,
            add_network_join_status: String::new(),
            network_setup_mode: None,
            allow_close: false,
            service_settling: false,
            render_pending: false,
            live_updates: Vec::new(),
            manual_join_expanded: false,
            wireguard_setup_expanded: false,
            diagnostics_expanded,
            device_network_expanded: false,
            domain_dns_expanded: false,
            access_rules_expanded: false,
            saved_networks_expanded: false,
            access_rules_draft: None,
        }
    }
}

include!("main/startup.rs");
include!("main/core_worker.rs");
include!("main/runtime_events.rs");
include!("main/shell.rs");
include!("main/devices_page.rs");
include!("main/file_transfers.rs");
include!("main/share_page.rs");
include!("main/exit_nodes_page.rs");
include!("main/paid_routes_page.rs");
include!("main/settings_page.rs");
include!("main/network_controls.rs");
include!("main/saved_networks.rs");
include!("main/widgets.rs");
include!("main/tests_and_selection.rs");
include!("main/network_options_tests.rs");
include!("main/update_stripe_tests.rs");
include!("main/utilities.rs");
