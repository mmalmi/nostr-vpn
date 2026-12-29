mod paid_routes_wallet {
    use super::*;

    include!("paid_routes_page/wallet.rs");
}

fn paid_internet_available(state: &NativeAppState) -> bool {
    state.paid_route_market.supported || state.paid_exit_seller.supported
}

fn build_paid_routes_page(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    page_title(page, "Buy Internet", "network-wireless-symbolic");
    page.append(&badge("Experimental", "warn"));
    page.append(&badge(
        &state.exit_node_status_text,
        if state.exit_node_blocked {
            "bad"
        } else if state.exit_node_active {
            "ok"
        } else {
            "muted"
        },
    ));
    build_paid_route_market_card(app, page, state);
}

fn build_paid_exit_seller_page(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    page_title(page, "Sell Internet", "mail-send-symbolic");
    page.append(&badge("Experimental", "warn"));
    build_paid_exit_seller_card(app, page, state);
}

fn build_paid_route_wallet_page(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    page_title(page, "Wallet", "wallet-symbolic");
    let explanation = gtk::Label::new(Some(
        "Pay for internet access and receive earnings when you sell bandwidth.",
    ));
    explanation.set_wrap(true);
    explanation.set_xalign(0.0);
    explanation.add_css_class("dim-label");
    page.append(&explanation);
    paid_routes_wallet::build_paid_route_wallet_card(app, page, state);
    append_wallet_display(app, page, state);
}

fn build_paid_route_market_card(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    let market = &state.paid_route_market;
    let buyer = card();
    let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    header.set_valign(gtk::Align::Center);
    section_header(&header, "Internet Sellers", "");
    let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    header.append(&spacer);
    let find = icon_text_button("Find", "system-search-symbolic");
    find.set_sensitive(market.supported);
    {
        let app = app.clone();
        find.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::DiscoverPaidRouteOffers { duration_secs: 5 },
            );
        });
    }
    header.append(&find);
    let pay = icon_text_button("Pay", "mail-send-symbolic");
    pay.set_sensitive(
        market
            .sessions
            .iter()
            .any(paid_route_session_can_sign_payment),
    );
    {
        let app = app.clone();
        pay.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::StreamPaidRoutePayments {
                    publish: true,
                    min_increment_msat: 1,
                    limit: 0,
                },
            );
        });
    }
    header.append(&pay);
    buyer.append(&header);

    detail_row(
        &buyer,
        "Wallet",
        &non_empty_or(
            &market.wallet.total_balance_text,
            &format_paid_route_msat(market.wallet.total_balance_msat),
        ),
    );
    detail_row(&buyer, "Status", &market.status_text);
    let provider_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let provider = entry(
        "Provider Device ID or paid exit link",
        &app.borrow().drafts.manual_paid_exit_provider,
    );
    provider.set_hexpand(true);
    {
        let app = app.clone();
        provider.connect_changed(move |entry| {
            app.borrow_mut().drafts.manual_paid_exit_provider = entry.text().to_string();
        });
    }
    provider_row.append(&provider);
    let add_provider = icon_text_button("Add provider", "list-add-symbolic");
    {
        let app = app.clone();
        let provider = provider.clone();
        add_provider.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::SetManualPaidExitProvider {
                    provider: provider.text().to_string(),
                },
            );
        });
    }
    provider_row.append(&add_provider);
    if !market.manual_provider_link.is_empty() {
        let clear = icon_text_button("Clear", "edit-clear-symbolic");
        {
            let app = app.clone();
            clear.connect_clicked(move |_| {
                app.borrow_mut().drafts.manual_paid_exit_provider.clear();
                dispatch(&app, NativeAppAction::ClearManualPaidExitProvider);
            });
        }
        provider_row.append(&clear);
    }
    buyer.append(&provider_row);
    detail_row(&buyer, "Provider", &market.manual_provider_status_text);
    detail_row(
        &buyer,
        "Payments",
        &paid_route_payment_action_text(&market.last_payment_action),
    );
    if !market.supported {
        empty_row(&buyer, "Buying internet is not supported on this platform");
        page.append(&buyer);
        return;
    }

    build_paid_route_filter(app, &buyer);

    section_header(&buyer, "Available", "");
    let offers = if market.hidden_offer_count > 0 || !market.visible_offers.is_empty() {
        &market.visible_offers
    } else {
        &market.offers
    };
    if market.offers.is_empty() {
        empty_row(&buyer, "No internet sellers found");
    } else if offers.is_empty() {
        empty_row(&buyer, "No matching sellers");
    } else {
        if market.hidden_offer_count > 0 {
            buyer.append(&badge(
                &format!("{} hidden by filters", market.hidden_offer_count),
                "muted",
            ));
        }
        for offer in offers.iter().take(8) {
            paid_route_offer_row(app, &buyer, state, offer);
        }
    }

    section_header(&buyer, "Your Paid Internet", "");
    if market.sessions.is_empty() {
        empty_row(&buyer, "No sessions yet");
    } else {
        for session in &market.sessions {
            paid_route_session_row(
                app,
                &buyer,
                session,
                market.last_payment_action.envelope_json.as_str(),
                false,
            );
        }
    }

    page.append(&buyer);
}

fn build_paid_route_filter(app: &AppRef, parent: &gtk::Box) {
    let filter = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let country = entry("Country", &app.borrow().drafts.paid_route_country);
    {
        let app = app.clone();
        country.connect_changed(move |entry| {
            let normalized = normalize_paid_route_country_input(&entry.text());
            if entry.text() != normalized {
                entry.set_text(&normalized);
            }
            app.borrow_mut().drafts.paid_route_country = normalized;
        });
    }
    let apply = icon_text_button("Filter", "view-filter-symbolic");
    {
        let app = app.clone();
        apply.connect_clicked(move |_| {
            let drafts = app.borrow().drafts.clone();
            dispatch(
                &app,
                NativeAppAction::SetPaidRouteMarketFilter {
                    query: String::new(),
                    country_code: drafts.paid_route_country.trim().to_string(),
                    mint_url: String::new(),
                    require_ipv4: false,
                    require_ipv6: false,
                    sort: "quality".to_string(),
                },
            );
        });
    }
    let clear = icon_text_button("Clear", "edit-clear-symbolic");
    {
        let app = app.clone();
        clear.connect_clicked(move |_| {
            {
                let mut model = app.borrow_mut();
                model.drafts.paid_route_country.clear();
            }
            dispatch(
                &app,
                NativeAppAction::SetPaidRouteMarketFilter {
                    query: String::new(),
                    country_code: String::new(),
                    mint_url: String::new(),
                    require_ipv4: false,
                    require_ipv6: false,
                    sort: "quality".to_string(),
                },
            );
        });
    }
    filter.append(&country);
    filter.append(&apply);
    filter.append(&clear);
    parent.append(&filter);
}

fn normalize_paid_route_country_input(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphabetic)
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn paid_exit_rating_buttons(app: &AppRef, parent: &gtk::Box, seller: &str, rating: i64) {
    for (label, value, help) in [
        ("👍", 1, "Publish a positive rating"),
        (
            "👎",
            -1,
            "Publish a negative rating and stop using this provider",
        ),
    ] {
        let button = gtk::Button::with_label(label);
        button.set_tooltip_text(Some(if rating == value {
            "Clear your public rating"
        } else {
            help
        }));
        if rating == value {
            button.add_css_class("suggested-action");
        }
        let app = app.clone();
        let seller = seller.to_string();
        button.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::RatePaidExit {
                    seller_npub: seller.clone(),
                    rating: if rating == value { 0 } else { value },
                },
            );
        });
        parent.append(&button);
    }
}

fn paid_route_offer_row(
    app: &AppRef,
    parent: &gtk::Box,
    state: &NativeAppState,
    offer: &NativePaidRouteOfferState,
) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    row.set_valign(gtk::Align::Center);
    let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
    text.set_hexpand(true);

    let title = gtk::Label::new(Some(&paid_route_offer_title(offer)));
    title.add_css_class("heading");
    title.set_xalign(0.0);
    text.append(&title);
    let mut status_text = non_empty_or(&offer.status_text, &offer.seller_npub);
    if offer.has_rating {
        status_text.push_str(&format!(" · Rating {}", offer.rating_score));
    }
    let status = gtk::Label::new(Some(&status_text));
    status.add_css_class("caption");
    status.add_css_class("dim-label");
    status.set_xalign(0.0);
    status.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    text.append(&status);
    for mint in &offer.accepted_mints {
        if let Some(notice) = nostr_vpn_core::paid_routes::paid_exit_mint_notice(mint) {
            let label = gtk::Label::new(Some(&format!("{mint} · {notice}")));
            label.set_xalign(0.0);
            label.set_wrap(true);
            label.add_css_class("caption");
            label.add_css_class("warning");
            text.append(&label);
        }
    }
    let metrics = paid_route_metric_text(
        &non_empty_or(
            &offer.quality_text,
            &paid_route_quality_text(offer.latency_ms, offer.jitter_ms, offer.packet_loss_ppm),
        ),
        &offer.bandwidth_text,
    );
    if !metrics.is_empty() {
        let label = gtk::Label::new(Some(&metrics));
        label.add_css_class("caption");
        label.add_css_class("dim-label");
        label.set_xalign(0.0);
        text.append(&label);
    }
    row.append(&text);

    if offer.can_rate {
        paid_exit_rating_buttons(app, &row, &offer.seller_npub, offer.personal_rating);
    }
    let selected = state.internet_source == "paid_manual" && state.exit_node == offer.seller_npub;
    let compatible_mint = offer.price_msat_per_gb == 0
        || offer.accepted_mints.iter().any(|accepted| {
            state
                .paid_route_market
                .wallet
                .mints
                .iter()
                .any(|mint| mint.url == *accepted)
        });
    let connect = icon_text_button(
        if selected { "Selected" } else { "Connect" },
        if selected {
            "emblem-ok-symbolic"
        } else {
            "go-next-symbolic"
        },
    );
    connect.set_sensitive(
        !selected && compatible_mint && !offer.key.is_empty() && offer.personal_rating >= 0,
    );
    {
        let app = app.clone();
        let offer_key = offer.key.clone();
        connect.connect_clicked(move |_| {
            dispatch(
                &app,
                NativeAppAction::BuyPaidRouteOffer {
                    offer_key: offer_key.clone(),
                    mint_url: None,
                    channel_capacity_sat: None,
                },
            );
        });
    }
    row.append(&connect);
    parent.append(&row);
    if !compatible_mint {
        let help = gtk::Label::new(Some(if offer.accepted_mints.is_empty() {
            "This seller has not listed a payment mint"
        } else {
            "Trust an accepted mint to buy"
        }));
        help.add_css_class("caption");
        help.add_css_class("warning");
        help.set_xalign(0.0);
        parent.append(&help);
        for mint in &offer.accepted_mints {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            let label = gtk::Label::new(Some(mint));
            label.add_css_class("caption");
            label.set_xalign(0.0);
            label.set_selectable(true);
            label.set_wrap(true);
            label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            label.set_width_chars(1);
            label.set_hexpand(true);
            row.append(&label);
            let trust = gtk::Button::with_label("Trust mint");
            trust.set_tooltip_text(Some(&format!("Allow this wallet to hold funds at {mint}")));
            // GtkButton links its child label by default, overriding a custom name.
            trust.reset_relation(gtk::AccessibleRelation::LabelledBy);
            trust.update_property(&[gtk::accessible::Property::Label(&format!("Trust mint {mint}"))]);
            {
                let app = app.clone();
                let url = mint.clone();
                trust.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::AddPaidRouteWalletMint {
                            url: url.clone(),
                            label: None,
                        },
                    );
                });
            }
            row.append(&trust);
            parent.append(&row);
        }
    }
}

fn paid_route_session_row(
    app: &AppRef,
    parent: &gtk::Box,
    session: &NativePaidRouteSessionState,
    envelope_json: &str,
    seller_view: bool,
) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    row.set_valign(gtk::Align::Center);
    let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
    text.set_hexpand(true);

    let title_text = if seller_view {
        paid_exit_seller_session_title(session)
    } else {
        paid_route_buyer_session_title(session)
    };
    let title = gtk::Label::new(Some(&title_text));
    title.add_css_class("heading");
    title.set_xalign(0.0);
    text.append(&title);

    for line in paid_route_session_lines(session) {
        let label = gtk::Label::new(Some(&line));
        label.add_css_class("caption");
        label.add_css_class("dim-label");
        label.set_xalign(0.0);
        label.set_ellipsize(gtk::pango::EllipsizeMode::End);
        text.append(&label);
    }
    row.append(&text);

    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    if !seller_view && session.can_rate {
        paid_exit_rating_buttons(app, &buttons, &session.seller_npub, session.personal_rating);
    }
    if seller_view {
        let collect = icon_text_button(
            &non_empty_or(&session.collect_action_text, "Collect"),
            "folder-download-symbolic",
        );
        collect.set_sensitive(paid_exit_seller_session_can_collect(session));
        {
            let app = app.clone();
            let channel_id = session.channel_id.clone();
            collect.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::CollectPaidExitChannel {
                        channel_id: channel_id.clone(),
                    },
                );
            });
        }
        buttons.append(&collect);
    } else {
        let connect = icon_text_button("Connect", "go-next-symbolic");
        connect.set_sensitive(session.personal_rating >= 0);
        {
            let app = app.clone();
            let session_id = session.session_id.clone();
            connect.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::SelectPaidRouteSession {
                        session_id: session_id.clone(),
                        connect: true,
                    },
                );
            });
        }
        buttons.append(&connect);

        let probe = icon_text_button("Probe", "network-wireless-symbolic");
        {
            let app = app.clone();
            let session_id = session.session_id.clone();
            probe.connect_clicked(move |_| {
                dispatch(
                    &app,
                    NativeAppAction::ProbePaidRouteSession {
                        session_id: session_id.clone(),
                        timeout_secs: 5,
                    },
                );
            });
        }
        buttons.append(&probe);

        if paid_route_session_can_open_channel(session) {
            let fund = icon_text_button("Fund", "wallet-symbolic");
            {
                let app = app.clone();
                let session_id = session.session_id.clone();
                fund.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::OpenPaidRouteChannelFromWallet {
                            session_id: session_id.clone(),
                            mint_url: None,
                            paid_msat: None,
                            max_amount_per_output: None,
                            keyset_id: None,
                        },
                    );
                });
            }
            buttons.append(&fund);
        }
        if paid_route_session_can_sign_payment(session) {
            let pay = icon_text_button("Pay", "mail-send-symbolic");
            {
                let app = app.clone();
                let session_id = session.session_id.clone();
                pay.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::SignPaidRoutePaymentEnvelopeFromWallet {
                            session_id: session_id.clone(),
                            kind: "balance-update".to_string(),
                            delivered_units: None,
                            paid_msat: None,
                        },
                    );
                });
            }
            buttons.append(&pay);
        }
        if paid_route_session_can_close_channel(session) {
            let settle = icon_text_button("Settle", "emblem-ok-symbolic");
            {
                let app = app.clone();
                let session_id = session.session_id.clone();
                settle.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::ClosePaidRouteChannelFromWallet {
                            session_id: session_id.clone(),
                            publish: true,
                        },
                    );
                });
            }
            buttons.append(&settle);
        }
        if !envelope_json.is_empty() {
            let send = icon_text_button("Send", "mail-send-symbolic");
            {
                let app = app.clone();
                let envelope_json = envelope_json.to_string();
                send.connect_clicked(move |_| {
                    dispatch(
                        &app,
                        NativeAppAction::SendPaidRoutePaymentEnvelope {
                            envelope_json: envelope_json.clone(),
                        },
                    );
                });
            }
            buttons.append(&send);
        }
    }
    row.append(&buttons);
    parent.append(&row);
}

const PAID_EXIT_PRICE_ERROR: &str = "Price must be a whole number in msat/GB.";

fn paid_exit_seller_settings_patch(drafts: &Drafts) -> Result<SettingsPatch, &'static str> {
    let price = drafts
        .paid_exit_price_msat_per_gb
        .trim()
        .parse::<u64>()
        .map_err(|_| PAID_EXIT_PRICE_ERROR)?;
    Ok(SettingsPatch {
        paid_exit_price_msat_per_gb: Some(price),
        paid_exit_network_class: Some(drafts.paid_exit_network_class.clone()),
        paid_exit_country_code: Some(normalize_paid_route_country_input(
            &drafts.paid_exit_country_code,
        )),
        paid_exit_accepted_mints: Some(drafts.paid_exit_accepted_mints.clone()),
        ..SettingsPatch::default()
    })
}

fn build_paid_exit_seller_card(app: &AppRef, page: &gtk::Box, state: &NativeAppState) {
    let seller = &state.paid_exit_seller;
    let seller_card = card();
    let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    header.set_valign(gtk::Align::Center);
    section_header(&header, "Sell Internet", "");
    let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    header.append(&spacer);
    let enabled = gtk::Switch::builder().active(seller.enabled).build();
    enabled.update_property(&[gtk::accessible::Property::Label(
        "nvpn-paid-exit-seller-enabled",
    )]);
    enabled.set_sensitive(seller.supported);
    {
        let app = app.clone();
        enabled.connect_active_notify(move |switch| {
            dispatch(
                &app,
                NativeAppAction::UpdateSettings {
                    patch: SettingsPatch {
                        paid_exit_enabled: Some(switch.is_active()),
                        ..SettingsPatch::default()
                    },
                },
            );
        });
    }
    header.append(&enabled);
    seller_card.append(&header);

    detail_row(
        &seller_card,
        "Status",
        &paid_exit_seller_status_text(seller),
    );
    detail_row(
        &seller_card,
        "Internet",
        &paid_exit_seller_internet_text(seller),
    );
    detail_row(
        &seller_card,
        "Pricing",
        &format!(
            "{} · {}",
            non_empty_or(&seller.country_code, "Country unset"),
            &seller.price_text
        ),
    );
    let price_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    price_row.set_valign(gtk::Align::Center);
    price_row.append(&gtk::Label::new(Some("Price (msat/GB)")));
    let price = entry("0", &app.borrow().drafts.paid_exit_price_msat_per_gb);
    price.update_property(&[gtk::accessible::Property::Label(
        "nvpn-paid-exit-price-msat-per-gb",
    )]);
    price_row.append(&price);
    price_row.append(&gtk::Label::new(Some("Country")));
    let country = entry("2-letter code", &app.borrow().drafts.paid_exit_country_code);
    country.update_property(&[gtk::accessible::Property::Label(
        "nvpn-paid-exit-country-code",
    )]);
    country.set_hexpand(false);
    country.set_width_chars(4);
    price_row.append(&country);
    const NETWORK_CLASSES: [&str; 5] =
        ["unknown", "residential", "datacenter", "mobile", "business"];
    let network_class = gtk::DropDown::from_strings(&[
        "Unspecified",
        "Residential",
        "Datacenter",
        "Mobile",
        "Business",
    ]);
    network_class.set_selected(
        NETWORK_CLASSES
            .iter()
            .position(|value| *value == app.borrow().drafts.paid_exit_network_class)
            .unwrap_or(0) as u32,
    );
    network_class.set_tooltip_text(Some("Network type declared to buyers"));
    {
        let app = app.clone();
        network_class.connect_selected_notify(move |dropdown| {
            app.borrow_mut().drafts.paid_exit_network_class = NETWORK_CLASSES
                .get(dropdown.selected() as usize)
                .unwrap_or(&"unknown")
                .to_string();
        });
    }
    price_row.append(&network_class);
    seller_card.append(&price_row);

    let mints_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    mints_row.set_valign(gtk::Align::Center);
    mints_row.append(&gtk::Label::new(Some("Accepted mints")));
    let mints = entry(
        "Mint URLs, comma-separated",
        &app.borrow().drafts.paid_exit_accepted_mints,
    );
    mints.update_property(&[gtk::accessible::Property::Label(
        "nvpn-paid-exit-accepted-mints",
    )]);
    mints_row.append(&mints);
    seller_card.append(&mints_row);

    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    actions.set_valign(gtk::Align::Center);
    let save = icon_text_button("Save", "document-save-symbolic");
    save.update_property(&[gtk::accessible::Property::Label(
        "nvpn-paid-exit-seller-save",
    )]);
    let price_error = gtk::Label::new(Some(PAID_EXIT_PRICE_ERROR));
    price_error.add_css_class("caption");
    price_error.add_css_class("warning");
    let price_valid = paid_exit_seller_settings_patch(&app.borrow().drafts).is_ok();
    price_error.set_visible(!price_valid);
    save.set_sensitive(price_valid);
    {
        let app = app.clone();
        let save = save.clone();
        let price_error = price_error.clone();
        price.connect_changed(move |entry| {
            let valid = {
                let mut model = app.borrow_mut();
                model.drafts.paid_exit_price_msat_per_gb = entry.text().to_string();
                paid_exit_seller_settings_patch(&model.drafts).is_ok()
            };
            save.set_sensitive(valid);
            price_error.set_visible(!valid);
        });
    }
    {
        let app = app.clone();
        country.connect_changed(move |entry| {
            let normalized = normalize_paid_route_country_input(&entry.text());
            if entry.text() != normalized {
                entry.set_text(&normalized);
            }
            app.borrow_mut().drafts.paid_exit_country_code = normalized;
        });
    }
    {
        let app = app.clone();
        mints.connect_changed(move |entry| {
            app.borrow_mut().drafts.paid_exit_accepted_mints = entry.text().to_string();
        });
    }
    {
        let app = app.clone();
        let price_error = price_error.clone();
        save.connect_clicked(move |_| {
            let patch = paid_exit_seller_settings_patch(&app.borrow().drafts);
            match patch {
                Ok(patch) => {
                    dispatch(&app, NativeAppAction::UpdateSettings { patch });
                }
                Err(error) => {
                    price_error.set_text(error);
                    price_error.set_visible(true);
                }
            }
        });
    }
    actions.append(&save);
    actions.append(&price_error);
    seller_card.append(&actions);
    detail_row(&seller_card, "Paid exit link", &seller.provider_link);
    detail_row(
        &seller_card,
        "Trial",
        &format!(
            "Free {} · grace {}",
            non_empty_or(
                &seller.free_probe_text,
                &paid_route_traffic_unit_text(seller.free_probe_units),
            ),
            non_empty_or(
                &seller.grace_text,
                &paid_route_traffic_unit_text(seller.grace_units),
            )
        ),
    );
    detail_row(&seller_card, "Public IP", &seller.public_ip_text);
    detail_row(&seller_card, "Settlement", &seller.settlement_text);
    detail_row(
        &seller_card,
        "Credit",
        &format!(
            "{} {}",
            non_empty_or(&seller.channel_credit_title_text, "Pending buyer credit"),
            non_empty_or(
                &seller.channel_credit_text,
                &format_paid_route_msat(seller.channel_credit_msat),
            )
        ),
    );
    detail_row(
        &seller_card,
        "Totals",
        &paid_exit_seller_totals_text(seller),
    );
    if seller.total_unpaid_msat > 0 {
        seller_card.append(&badge(
            &format!(
                "{} behind",
                non_empty_or(
                    &seller.total_unpaid_text,
                    &format_paid_route_msat(seller.total_unpaid_msat),
                )
            ),
            "warn",
        ));
    }

    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let collect = icon_text_button("Collect due", "folder-download-symbolic");
    collect.set_sensitive(seller.supported);
    {
        let app = app.clone();
        collect.connect_clicked(move |_| {
            dispatch(&app, NativeAppAction::CollectDuePaidExitChannels);
        });
    }
    actions.append(&collect);
    seller_card.append(&actions);

    section_header(&seller_card, "Customers", "");
    if seller.sessions.is_empty() {
        empty_row(&seller_card, "No customers connected");
    } else {
        for session in &seller.sessions {
            paid_route_session_row(app, &seller_card, session, "", true);
        }
    }

    page.append(&seller_card);
}

include!("paid_routes_page/session_text.rs");
include!("paid_routes_action_text.rs");
