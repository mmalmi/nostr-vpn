package org.nostrvpn.app

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import org.nostrvpn.app.core.AppState
import org.nostrvpn.app.core.NativeActions
import org.nostrvpn.app.core.NetworkState
import org.nostrvpn.app.core.ParticipantState

// Network-wide DNS, access rules and shared networks. Most people never need
// these, so they live one level below Devices and collapsed on a device.

/** The pages below Devices, each naming the page its back arrow returns to. */
internal enum class NetworkOptionsPage(val title: String, val parent: NetworkOptionsPage?) {
    Overview("Network options", null),
    DomainDns("DNS by domain", Overview),
    AccessRules("Access rules", Overview),
}

/** The Devices page mentions network DNS only while lookups are failing. */
@Composable
internal fun NetworkDnsWarning(network: NetworkState) {
    AppCard {
        Text(
            network.dnsStatusText,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
internal fun DeviceNetworkOptions(
    network: NetworkState,
    participant: ParticipantState,
    dispatch: (JSONObject) -> Unit,
) {
    var expanded by remember(participant.pubkeyHex) { mutableStateOf(false) }
    var ipDraft by remember(participant.pubkeyHex, participant.customTunnelIp) {
        mutableStateOf(participant.customTunnelIp)
    }
    // Cleared once the network it named has been allowed.
    var sharedDraft by remember(participant.pubkeyHex, participant.approvedRoutes) { mutableStateOf("") }
    val requested = participant.advertisedRoutes.filter { route ->
        route != "0.0.0.0/0" && route != "::/0" && route !in participant.approvedRoutes
    }
    fun setShared(cidr: String, allowed: Boolean) =
        dispatch(NativeActions.setNetworkApprovedRoute(network.id, participant.npub, cidr, allowed))

    requested.forEach { cidr ->
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text("Wants to share $cidr", modifier = Modifier.weight(1f))
            OutlinedButton(onClick = { setShared(cidr, true) }) { Text("Allow") }
        }
    }
    LinkRow("IP and shared networks", indicator = if (expanded) "▴" else "▾") { expanded = !expanded }
    if (!expanded) return

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = ipDraft,
            onValueChange = { ipDraft = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("VPN IP") },
            placeholder = { Text("Automatic") },
            supportingText = { Text("Leave empty for an automatic address.") },
        )
        Button(
            enabled = ipDraft.trim() != participant.customTunnelIp,
            onClick = {
                dispatch(NativeActions.setParticipantTunnelAddress(network.id, participant.npub, ipDraft.trim()))
            },
        ) { Text("Save IP") }
        participant.approvedRoutes.forEach { cidr ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(cidr, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                TextButton(onClick = { setShared(cidr, false) }) { Text("Remove") }
            }
        }
        OutlinedTextField(
            value = sharedDraft,
            onValueChange = { sharedDraft = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Shared network") },
            placeholder = { Text("192.168.10.0/24") },
        )
        Button(
            enabled = sharedDraft.isNotBlank(),
            onClick = { setShared(sharedDraft.trim(), true) },
        ) { Text("Allow") }
    }
}

@Composable
internal fun NetworkOptionsCard(onOpen: () -> Unit) {
    AppCard {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onOpen)
                .mobileUiSelector(id = "network-options-open", description = "Network options"),
        ) {
            Column(Modifier.weight(1f)) {
                Text("Network options", style = MaterialTheme.typography.titleMedium)
                Hint("DNS, access rules and shared networks")
            }
            Text("›", color = Muted, style = MaterialTheme.typography.titleLarge)
        }
    }
}

internal fun LazyListScope.networkOptionsPage(
    page: NetworkOptionsPage,
    state: AppState,
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
    dispatchSucceeded: (JSONObject) -> Boolean,
    onNavigate: (NetworkOptionsPage?) -> Unit,
) {
    item {
        Column {
            TextButton(onClick = { onNavigate(page.parent) }) {
                Text("‹ ${page.parent?.title ?: "Devices"}")
            }
            Text(page.title, style = MaterialTheme.typography.headlineSmall)
            if (page == NetworkOptionsPage.Overview && !network.localIsAdmin) {
                Hint("Only admins can change DNS and access rules")
            }
        }
    }
    when (page) {
        NetworkOptionsPage.Overview -> {
            item { SharedNetworksCard(state, dispatch) }
            if (network.localIsAdmin || network.dnsNodeNpubs.isNotEmpty() ||
                network.dnsOverride || network.splitDnsRules.isNotEmpty()
            ) {
                item { NetworkDnsCard(state, network, dispatch) { onNavigate(NetworkOptionsPage.DomainDns) } }
            }
            if (network.localIsAdmin || network.policyEnabled) {
                item { AccessRulesCard(network) { onNavigate(NetworkOptionsPage.AccessRules) } }
            }
        }
        NetworkOptionsPage.DomainDns -> item { DomainDnsCard(network, dispatch, dispatchSucceeded) }
        NetworkOptionsPage.AccessRules -> item { AccessRulesEditor(network, dispatch) }
    }
}

@Composable
private fun SharedNetworksCard(state: AppState, dispatch: (JSONObject) -> Unit) {
    AppCard {
        Text("Shared networks", style = MaterialTheme.typography.titleMedium)
        SwitchRow("Use networks shared by other devices", state.acceptRoutes) { enabled ->
            dispatch(NativeActions.updateSettings("acceptRoutes" to enabled))
        }
        Hint("Reach local networks, such as 192.168.10.0/24, through devices that share them.")
    }
}

@Composable
private fun NetworkDnsCard(
    state: AppState,
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
    onOpenDomains: () -> Unit,
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val servers = network.dnsNodeNpubs
    val candidates = network.participants.filter { it.npub !in servers }
    fun save(next: List<String>, inUse: Boolean) =
        dispatch(NativeActions.setNetworkDns(network.id, next, inUse))
    val hint = when {
        network.dnsBlocked -> network.dnsStatusText
        servers.isEmpty() -> "Let your own devices answer DNS lookups for this network."
        !network.dnsOverride -> "Not in use yet. Devices keep their own DNS settings."
        network.localIsDnsNode -> "This device is a DNS server, so it keeps its own DNS settings."
        else -> "Every device looks up names here. If no server is online, lookups stop."
    }

    AppCard {
        Text("Network DNS", style = MaterialTheme.typography.titleMedium)
        Hint(hint, error = network.dnsBlocked)
        servers.forEachIndexed { index, npub ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text(
                        network.participants.firstOrNull { it.npub == npub }?.displayName(state) ?: npub,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Hint(if (index == 0) "Primary" else "Backup")
                }
                if (network.localIsAdmin) {
                    TextButton(onClick = {
                        val next = servers - npub
                        save(next, next.isNotEmpty() && network.dnsOverride)
                    }) { Text("Remove") }
                }
            }
        }
        if (network.localIsAdmin && candidates.isNotEmpty()) {
            Box {
                OutlinedButton(onClick = { menuExpanded = true }) { Text("Add server") }
                DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                    candidates.forEach { participant ->
                        DropdownMenuItem(
                            text = { Text(participant.displayName(state)) },
                            onClick = {
                                menuExpanded = false
                                save(servers + participant.npub, network.dnsOverride)
                            },
                        )
                    }
                }
            }
        }
        // Still shown without servers, so lookups that are stuck can be freed.
        if (servers.isNotEmpty() || network.dnsOverride) {
            SwitchRow("Use for all DNS lookups", network.dnsOverride, enabled = network.localIsAdmin) { enabled ->
                save(servers, enabled)
            }
        }
        if (network.localIsAdmin || network.splitDnsRules.isNotEmpty()) {
            HorizontalDivider()
            LinkRow(
                "DNS by domain",
                value = network.splitDnsRules.size.takeIf { it > 0 }?.toString().orEmpty(),
                onClick = onOpenDomains,
            )
        }
    }
}

@Composable
private fun DomainDnsCard(
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
    dispatchSucceeded: (JSONObject) -> Boolean,
) {
    var domain by remember(network.id) { mutableStateOf("") }
    var targetsDraft by remember(network.id) { mutableStateOf("") }
    val targets = targetsDraft.split(',', '\n', '\r', '\t', ' ').filter { it.isNotEmpty() }

    AppCard {
        Hint("Send lookups for one domain to a device or an IP address.")
        network.splitDnsRules.forEach { rule ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text(rule.domain, fontFamily = FontFamily.Monospace)
                    Hint(rule.displayTargets)
                }
                if (network.localIsAdmin) {
                    TextButton(onClick = {
                        dispatch(NativeActions.setNetworkSplitDns(network.id, rule.domain, emptyList()))
                    }) { Text("Remove") }
                }
            }
        }
        if (network.localIsAdmin) {
            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Domain") },
                placeholder = { Text("corp.internal") },
            )
            OutlinedTextField(
                value = targetsDraft,
                onValueChange = { targetsDraft = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Device names or IPs") },
            )
            Button(
                enabled = domain.isNotBlank() && targets.isNotEmpty(),
                onClick = {
                    if (dispatchSucceeded(NativeActions.setNetworkSplitDns(network.id, domain.trim(), targets))) {
                        domain = ""
                        targetsDraft = ""
                    }
                },
            ) { Text("Add") }
        }
    }
}

@Composable
private fun AccessRulesCard(network: NetworkState, onEdit: () -> Unit) {
    AppCard {
        Text("Access rules", style = MaterialTheme.typography.titleMedium)
        Hint(
            if (network.policyEnabled) {
                "${network.policySummaryText}. Devices can only make the connections these rules allow."
            } else {
                "Off. Every device can connect to every other. Add rules to limit that."
            },
        )
        if (network.localIsAdmin) {
            HorizontalDivider()
            LinkRow("Edit rules", onClick = onEdit)
        }
    }
}

@Composable
private fun AccessRulesEditor(network: NetworkState, dispatch: (JSONObject) -> Unit) {
    var draft by remember(network.id, network.policyToml) { mutableStateOf(network.policyToml) }
    var confirmingRemoval by remember { mutableStateOf(false) }

    AppCard {
        OutlinedTextField(
            value = draft,
            onValueChange = { draft = it },
            modifier = Modifier
                .fillMaxWidth()
                .mobileUiSelector(id = "access-rules-editor", description = "Access rules"),
            minLines = 10,
            textStyle = TextStyle(fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurface),
        )
        if (draft.isEmpty() && network.policyExampleToml.isNotEmpty()) {
            TextButton(onClick = { draft = network.policyExampleToml }) { Text("Start from an example") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = draft != network.policyToml,
                onClick = { dispatch(NativeActions.setNetworkPolicyToml(network.id, draft)) },
            ) { Text("Save") }
            if (network.policyEnabled) {
                TextButton(onClick = { confirmingRemoval = true }) {
                    Text("Remove all rules", color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
    if (confirmingRemoval) {
        AlertDialog(
            onDismissRequest = { confirmingRemoval = false },
            title = { Text("Remove all access rules?") },
            text = { Text("Every device will be able to connect to every other.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmingRemoval = false
                    dispatch(NativeActions.setNetworkPolicyToml(network.id, ""))
                }) { Text("Remove") }
            },
            dismissButton = {
                TextButton(onClick = { confirmingRemoval = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun Hint(text: String, error: Boolean = false) {
    Text(
        text,
        color = if (error) MaterialTheme.colorScheme.error else Muted,
        style = MaterialTheme.typography.bodySmall,
    )
}

@Composable
private fun SwitchRow(
    text: String,
    checked: Boolean,
    enabled: Boolean = true,
    onChange: (Boolean) -> Unit,
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Switch(checked = checked, enabled = enabled, onCheckedChange = onChange)
        Spacer(Modifier.width(8.dp))
        Text(text)
    }
}

@Composable
private fun LinkRow(text: String, value: String = "", indicator: String = "›", onClick: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
    ) {
        Text(text, modifier = Modifier.weight(1f))
        Text("$value $indicator".trim(), color = Muted)
    }
}
