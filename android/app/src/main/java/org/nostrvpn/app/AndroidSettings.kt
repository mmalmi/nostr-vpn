package org.nostrvpn.app

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import org.nostrvpn.app.core.AppState
import org.nostrvpn.app.core.NativeActions
import org.nostrvpn.app.core.NetworkState
import org.nostrvpn.app.update.AndroidSelfUpdateState

/** The pages below Settings, each naming the page its back arrow returns to. */
internal enum class SettingsPage(val title: String, val parent: SettingsPage?) {
    Network("Network", null),
    DomainDns("DNS by domain", Network),
    AccessRules("Access rules", Network),
    Updates("Updates", null),
    Diagnostics("Diagnostics", null),
    Advanced("Advanced", null),
}

internal fun LazyListScope.settingsPage(
    page: SettingsPage?,
    state: AppState,
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
    dispatchSucceeded: (JSONObject) -> Boolean,
    selfUpdateState: AndroidSelfUpdateState,
    selfUpdateActions: SelfUpdateActions,
    onOpenNetwork: (String) -> Unit,
    onDeleteNetwork: () -> Unit,
    onNavigate: (SettingsPage?) -> Unit,
) {
    fun title(page: SettingsPage) = if (page == SettingsPage.Network) networkTitle(network) else page.title
    if (page != null) {
        item {
            Column {
                TextButton(
                    onClick = { onNavigate(page.parent) },
                    modifier = Modifier.mobileUiSelector(id = "settings-back", description = "Back"),
                ) {
                    Text("‹ ${page.parent?.let(::title) ?: "Settings"}")
                }
                Text(title(page), style = MaterialTheme.typography.headlineSmall)
            }
        }
    }
    when (page) {
        null -> {
            item { GeneralSettingsCard(state, dispatch) }
            item { NetworksCard(state, onOpenNetwork) }
            item { AppLinksCard(state, selfUpdateState, onNavigate) }
        }
        SettingsPage.Network -> networkSettingsPage(state, network, dispatch, onNavigate, onDeleteNetwork)
        SettingsPage.DomainDns -> item { DomainDnsCard(network, dispatch, dispatchSucceeded) }
        SettingsPage.AccessRules -> item { AccessRulesEditor(network, dispatch) }
        SettingsPage.Updates -> item { SelfUpdateCard(selfUpdateState, selfUpdateActions) }
        SettingsPage.Diagnostics -> item { DiagnosticsCard(state) }
        SettingsPage.Advanced -> {
            item { DeviceAddressCard(state, dispatch) }
            item { RelaySettingsCard(state, dispatch) }
            item { FipsSettingsCard(state, dispatch) }
        }
    }
}

@Composable
private fun NetworksCard(state: AppState, onOpenNetwork: (String) -> Unit) {
    AppCard {
        Text(
            if (state.networks.size == 1) "Network" else "Networks",
            style = MaterialTheme.typography.titleMedium,
        )
        state.networks.forEach { network ->
            SettingsLinkRow(
                title = networkTitle(network),
                detail = "DNS, access rules and shared networks",
                value = when {
                    !network.enabled -> "Inactive"
                    network.dnsBlocked -> "DNS problem"
                    else -> ""
                },
                attention = network.enabled && network.dnsBlocked,
                onClick = { onOpenNetwork(network.id) },
            )
        }
    }
}

@Composable
private fun AppLinksCard(
    state: AppState,
    selfUpdateState: AndroidSelfUpdateState,
    onNavigate: (SettingsPage?) -> Unit,
) {
    AppCard {
        Text("App", style = MaterialTheme.typography.titleMedium)
        if (selfUpdateState.supported) {
            val updateReady = selfUpdateState.available || selfUpdateState.downloaded
            SettingsLinkRow(
                title = "Updates",
                value = if (updateReady) "Update available" else "",
                attention = updateReady,
                onClick = { onNavigate(SettingsPage.Updates) },
            )
        }
        SettingsLinkRow(
            title = "Diagnostics",
            value = when (val count = state.health.size) {
                0 -> "No warnings"
                1 -> "1 warning"
                else -> "$count warnings"
            },
            attention = state.health.isNotEmpty(),
            onClick = { onNavigate(SettingsPage.Diagnostics) },
        )
        SettingsLinkRow(
            title = "Advanced",
            detail = "Relays, finding peers and addresses",
            onClick = { onNavigate(SettingsPage.Advanced) },
        )
    }
}

@Composable
private fun SettingsLinkRow(
    title: String,
    detail: String = "",
    value: String = "",
    attention: Boolean = false,
    onClick: () -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clickable(onClick = onClick),
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (detail.isNotEmpty()) Hint(detail)
        }
        Spacer(Modifier.width(8.dp))
        if (value.isNotEmpty()) {
            Text(value, color = if (attention) Color(0xFFA16207) else Muted)
            Spacer(Modifier.width(8.dp))
        }
        Text("›", color = Muted, style = MaterialTheme.typography.titleLarge)
    }
}

@Composable
private fun GeneralSettingsCard(state: AppState, dispatch: (JSONObject) -> Unit) {
    var name by remember(state.nodeName) { mutableStateOf(state.nodeName) }
    AppCard {
        Text("General", style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(
            name,
            { name = it },
            Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Device name") },
        )
        if (name.isNotBlank() && name != state.nodeName) {
            Button(onClick = { dispatch(NativeActions.updateSettings("nodeName" to name.trim())) }) {
                Text("Save")
            }
        }
        SwitchRow("Start VPN automatically", state.autoconnect) { enabled ->
            dispatch(NativeActions.updateSettings("autoconnect" to enabled))
        }
    }
}

@Composable
internal fun WalletDisplaySettingsCard(state: AppState, dispatch: (JSONObject) -> Unit) {
    AppCard {
        Text("Display", style = MaterialTheme.typography.titleMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = state.walletFiatEnabled,
                onCheckedChange = { enabled ->
                    dispatch(NativeActions.updateSettings("walletFiatEnabled" to enabled))
                },
            )
            Spacer(Modifier.width(8.dp))
            Text("Show fiat value")
        }
        if (state.walletFiatEnabled) {
            Text("Rates from Coinbase and Kraken", color = Muted, style = MaterialTheme.typography.bodySmall)
            var currencyMenuExpanded by remember { mutableStateOf(false) }
            Box {
                Button(onClick = { currencyMenuExpanded = true }) {
                    Text("Currency ${state.walletFiatCurrency}")
                }
                DropdownMenu(
                    expanded = currencyMenuExpanded,
                    onDismissRequest = { currencyMenuExpanded = false },
                ) {
                    listOf("USD", "EUR", "GBP", "CAD", "AUD", "JPY", "CHF").forEach { currency ->
                        DropdownMenuItem(
                            text = { Text(currency) },
                            onClick = {
                                currencyMenuExpanded = false
                                dispatch(NativeActions.updateSettings("walletFiatCurrency" to currency))
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SelfUpdateCard(
    state: AndroidSelfUpdateState,
    actions: SelfUpdateActions,
) {
    AppCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = state.autoCheckEnabled,
                onCheckedChange = actions.setAutoCheck,
            )
            Spacer(Modifier.width(8.dp))
            Text("Check automatically")
        }
        if (state.status.isNotBlank()) {
            Text(state.status, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
        Button(
            enabled = !state.busy,
            onClick = {
                when {
                    state.downloaded -> actions.install()
                    state.available -> actions.download()
                    else -> actions.check()
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(selfUpdateButtonText(state))
        }
    }
}

private fun selfUpdateButtonText(state: AndroidSelfUpdateState): String =
    when {
        state.checking -> "Checking…"
        state.downloading -> "Downloading…"
        state.downloaded -> "Install update"
        state.available -> "Download update"
        else -> "Check for updates"
    }
