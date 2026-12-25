package org.nostrvpn.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import org.nostrvpn.app.core.AppState
import org.nostrvpn.app.core.NativeActions
import org.nostrvpn.app.core.NetworkState
import org.nostrvpn.app.core.ParticipantState

@Composable
internal fun NetworkDnsStatusBanner(network: NetworkState) {
    if (network.dnsStatusText.isBlank()) return
    AppCard {
        Text(
            network.dnsStatusText,
            color = if (network.dnsBlocked) Color(0xFFB00020) else MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
internal fun DeviceNetworkAdminControls(
    network: NetworkState,
    participant: ParticipantState,
    dispatch: (JSONObject) -> Unit,
) {
    var customIpDraft by remember(participant.pubkeyHex, participant.customTunnelIp) {
        mutableStateOf(participant.customTunnelIp)
    }
    var routeCidrDraft by remember(participant.pubkeyHex) { mutableStateOf("") }
    val unapprovedAdvertised = participant.advertisedRoutes.filter { route ->
        route != "0.0.0.0/0" && route != "::/0" && route !in participant.approvedRoutes
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = customIpDraft,
            onValueChange = { customIpDraft = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("VPN IP (optional)") },
            placeholder = { Text("Automatic (e.g. 100.64.0.10)") },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                dispatch(
                    NativeActions.setParticipantTunnelAddress(
                        network.id,
                        participant.npub,
                        customIpDraft,
                    ),
                )
            }) {
                Text("Save IP")
            }
            if (participant.customTunnelIp.isNotBlank()) {
                OutlinedButton(onClick = {
                    customIpDraft = ""
                    dispatch(
                        NativeActions.setParticipantTunnelAddress(
                            network.id,
                            participant.npub,
                            "",
                        ),
                    )
                }) {
                    Text("Automatic")
                }
            }
        }

        Spacer(Modifier.height(4.dp))
        Text("Network DNS role", style = MaterialTheme.typography.labelMedium, color = Muted)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!participant.servesNetworkDns) {
                OutlinedButton(onClick = {
                    val next = listOf(participant.npub) + network.dnsNodeNpubs.filter { it != participant.npub }
                    dispatch(NativeActions.setNetworkDns(network.id, next, network.dnsOverride))
                }) {
                    Text("DNS server")
                }
            }
            if (!participant.servesNetworkDns && !participant.servesNetworkDnsBackup) {
                OutlinedButton(
                    enabled = network.dnsNodeNpubs.isNotEmpty(),
                    onClick = {
                        val next = network.dnsNodeNpubs.filter { it != participant.npub } + participant.npub
                        dispatch(NativeActions.setNetworkDns(network.id, next, network.dnsOverride))
                    },
                ) {
                    Text("Backup DNS")
                }
            }
            if (participant.servesNetworkDns || participant.servesNetworkDnsBackup) {
                OutlinedButton(onClick = {
                    val next = network.dnsNodeNpubs.filter { it != participant.npub }
                    dispatch(
                        NativeActions.setNetworkDns(
                            network.id,
                            next,
                            if (next.isEmpty()) false else network.dnsOverride,
                        ),
                    )
                }) {
                    Text("Remove DNS")
                }
            }
        }

        Spacer(Modifier.height(4.dp))
        Text("Shared local networks", style = MaterialTheme.typography.labelMedium, color = Muted)
        participant.approvedRoutes.forEach { cidr ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(cidr, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                TextButton(onClick = {
                    dispatch(NativeActions.setNetworkApprovedRoute(network.id, participant.npub, cidr, false))
                }) {
                    Text("Remove")
                }
            }
        }
        unapprovedAdvertised.forEach { cidr ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(cidr, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                OutlinedButton(onClick = {
                    dispatch(NativeActions.setNetworkApprovedRoute(network.id, participant.npub, cidr, true))
                }) {
                    Text("Approve")
                }
            }
        }
        OutlinedTextField(
            value = routeCidrDraft,
            onValueChange = { routeCidrDraft = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Approve subnet (e.g. 192.168.10.0/24)") },
        )
        Button(
            enabled = routeCidrDraft.trim().isNotEmpty(),
            onClick = {
                val cidr = routeCidrDraft.trim()
                if (cidr.isNotEmpty()) {
                    dispatch(NativeActions.setNetworkApprovedRoute(network.id, participant.npub, cidr, true))
                    routeCidrDraft = ""
                }
            },
        ) {
            Text("Approve subnet")
        }
    }
}

@Composable
internal fun NetworkDnsSettingsCard(
    state: AppState,
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
) {
    var menuExpanded by remember { mutableStateOf(false) }
    var splitDomain by remember(network.id) { mutableStateOf("") }
    var splitTargets by remember(network.id) { mutableStateOf("") }
    val primaryNpub = network.dnsNodeNpubs.firstOrNull().orEmpty()
    val primaryLabel = if (primaryNpub.isBlank()) {
        "Off"
    } else {
        network.participants.firstOrNull { it.npub == primaryNpub }?.displayName(state) ?: primaryNpub
    }
    val dnsHint = when {
        !network.dnsOverride -> "Selected, but not enforced. Devices keep using their local DNS."
        network.localIsDnsNode -> "This device serves the network's DNS, so it keeps its own resolver settings."
        else -> "All DNS resolves through the selected server. If it goes offline, lookups fail instead of falling back."
    }

    AppCard {
        Text("Network DNS", style = MaterialTheme.typography.titleMedium)
        Box {
            OutlinedButton(
                enabled = network.localIsAdmin,
                onClick = { menuExpanded = true },
            ) {
                Text("DNS server: $primaryLabel")
            }
            DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                DropdownMenuItem(
                    text = { Text("Off") },
                    onClick = {
                        menuExpanded = false
                        dispatch(NativeActions.setNetworkDns(network.id, emptyList(), false))
                    },
                )
                network.participants.forEach { participant ->
                    DropdownMenuItem(
                        text = { Text(participant.displayName(state)) },
                        onClick = {
                            menuExpanded = false
                            val next = listOf(participant.npub) + network.dnsNodeNpubs.filter { it != participant.npub }
                            dispatch(NativeActions.setNetworkDns(network.id, next, network.dnsOverride))
                        },
                    )
                }
            }
        }

        if (primaryNpub.isNotBlank()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(
                    checked = network.dnsOverride,
                    enabled = network.localIsAdmin,
                    onCheckedChange = { enabled ->
                        dispatch(NativeActions.setNetworkDns(network.id, network.dnsNodeNpubs, enabled))
                    },
                )
                Spacer(Modifier.width(8.dp))
                Text("Override local DNS")
            }
            Text(
                dnsHint,
                color = if (network.dnsBlocked) Color(0xFFB00020) else Muted,
                style = MaterialTheme.typography.bodySmall,
            )
        }

        Spacer(Modifier.height(6.dp))
        Text("Split DNS by domain", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        network.splitDnsRules.forEach { rule ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text(rule.domain, fontFamily = FontFamily.Monospace)
                    Text(rule.displayTargets, color = Muted, style = MaterialTheme.typography.bodySmall)
                }
                if (network.localIsAdmin) {
                    TextButton(onClick = {
                        dispatch(NativeActions.setNetworkSplitDns(network.id, rule.domain, emptyList()))
                    }) {
                        Text("Remove")
                    }
                }
            }
        }
        if (network.localIsAdmin) {
            OutlinedTextField(
                value = splitDomain,
                onValueChange = { splitDomain = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Domain (e.g. corp.internal)") },
            )
            OutlinedTextField(
                value = splitTargets,
                onValueChange = { splitTargets = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Servers (device name or IP)") },
            )
            Button(
                enabled = splitDomain.trim().isNotEmpty() && splitTargets.trim().isNotEmpty(),
                onClick = {
                    val domain = splitDomain.trim()
                    val targets = splitTargets.split(',', '\n', '\r', '\t', ' ')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    if (domain.isNotEmpty() && targets.isNotEmpty()) {
                        dispatch(NativeActions.setNetworkSplitDns(network.id, domain, targets))
                        splitDomain = ""
                        splitTargets = ""
                    }
                },
            ) {
                Text("Add split DNS rule")
            }
        }
    }
}

@Composable
internal fun NetworkPolicySettingsCard(
    network: NetworkState,
    dispatch: (JSONObject) -> Unit,
) {
    var expanded by remember(network.id) { mutableStateOf(false) }
    var policyDraft by remember(network.id, network.policyToml) { mutableStateOf(network.policyToml) }

    AppCard {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text("Access Rules", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            Text(
                network.policySummaryText.ifBlank { "Allow all" },
                color = if (network.policyEnabled) Accent else Muted,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(
            "When enabled, connections between devices are blocked unless allowed by a rule.",
            color = Muted,
            style = MaterialTheme.typography.bodySmall,
        )
        if (network.localIsAdmin) {
            TextButton(onClick = { expanded = !expanded }) {
                Text(if (expanded) "Hide rules editor ▴" else "Edit access rules ▾")
            }
            if (expanded) {
                OutlinedTextField(
                    value = policyDraft,
                    onValueChange = { policyDraft = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 6,
                    label = { Text("Access rules (TOML)") },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        dispatch(NativeActions.setNetworkPolicyToml(network.id, policyDraft))
                    }) {
                        Text("Save Rules")
                    }
                    if (network.policyEnabled) {
                        OutlinedButton(onClick = {
                            policyDraft = ""
                            dispatch(NativeActions.setNetworkPolicyToml(network.id, ""))
                        }) {
                            Text("Allow All")
                        }
                    }
                }
            }
        }
    }
}
