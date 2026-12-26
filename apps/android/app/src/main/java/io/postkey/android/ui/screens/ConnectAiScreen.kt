package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SmartToy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.data.AllowedOAuthScopes
import io.postkey.android.data.MintedAgentTokenResponse
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.components.SensitiveClipboard
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

private data class AgentPreset(
    val displayName: String,
    val clientId: String,
    val isCli: Boolean = false
)

private val AGENT_PRESETS = listOf(
    AgentPreset("Grok Bot", "grok-bot"),
    AgentPreset("Claude", "claude"),
    AgentPreset("OpenClaw", "openclaw"),
    AgentPreset("CLI", "postkey-cli", isCli = true)
)

/**
 * First-class "Connect AI" tab:
 * - 1-tap copy MCP Server URL (`https://<worker>/mcp`)
 * - 1-tap "Add AI Agent" presets (Grok Bot, Claude, OpenClaw, CLI) minting scoped read/propose-only
 *   keys via `POST /v1/device/tokens` (NEVER signing scopes!) with `EXTRA_IS_SENSITIVE` clipboard copy
 * - Connected agents list with 1-tap Mute / Revoke + Pending OAuth login banners.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ConnectAiScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onOpenPairing: () -> Unit,
    onOpenConsents: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var customAgentName by remember { mutableStateOf("") }
    var showCustomPermissions by remember { mutableStateOf(false) }
    var selectedScopes by remember { mutableStateOf(AllowedOAuthScopes.DEFAULT_AGENT_SCOPES.toSet()) }
    var copiedNotice by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(uiState.pairedWorker?.workerId) {
        if (uiState.pairedWorker != null) {
            controller.refreshAgentTokens()
        }
    }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Connect AI",
                subtitle = if (uiState.pairedWorker != null) "Link Grok, Claude, OpenClaw, or CLI" else "Connect your server first",
                actions = {
                    if (uiState.pairedWorker != null) {
                        IconButton(onClick = { scope.launch { controller.refreshAgentTokens() } }) {
                            Icon(
                                imageVector = Icons.Default.Refresh,
                                contentDescription = "Refresh agents",
                                tint = PostkeyColors.TextSecondary
                            )
                        }
                    }
                }
            )
        }
    ) {
        if (uiState.pairedWorker == null) {
            PostkeyCard(containerColor = PostkeyColors.SurfaceElevated, borderColor = PostkeyColors.AccentBlue) {
                Icon(
                    imageVector = Icons.Default.Link,
                    contentDescription = null,
                    tint = PostkeyColors.AccentBlue,
                    modifier = Modifier.size(28.dp)
                )
                Text(
                    text = "Connect Your Server First",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Scan your server QR code to get your personal MCP link and create API keys for your AI assistants.",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp
                )
                Button(
                    onClick = onOpenPairing,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Connect Server via QR", fontWeight = FontWeight.SemiBold)
                }
            }
            return@AdaptivePageContainer
        }

        val mcpUrl = uiState.mcpServerUrl.orEmpty()

        // Pending OAuth Sign-In Banner
        if (uiState.pendingConsents.isNotEmpty()) {
            PostkeyCard(
                containerColor = PostkeyColors.AccentBlueContainer,
                borderColor = PostkeyColors.AccentBlue,
                modifier = Modifier.clickable(onClick = onOpenConsents)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "${uiState.pendingConsents.size} AI Sign-In Request(s) Waiting",
                            color = PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = "Tap to approve or deny access.",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                    Text("Review →", color = PostkeyColors.AccentBlue, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 1. MCP Server URL Card
        PostkeyCard {
            Text(
                text = "MCP Server URL",
                color = PostkeyColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Paste this URL into Grok, Claude, OpenClaw, or any MCP client.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp
            )
            Text(
                text = mcpUrl,
                color = PostkeyColors.TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Background, RoundedCornerShape(10.dp))
                    .border(1.dp, PostkeyColors.Border, RoundedCornerShape(10.dp))
                    .padding(12.dp)
            )
            Button(
                onClick = {
                    SensitiveClipboard.copyPublic(context, "Postkey MCP URL", mcpUrl)
                    copiedNotice = "Copied MCP URL"
                },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp)
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(8.dp))
                Text("Copy MCP URL", fontWeight = FontWeight.SemiBold)
            }
        }

        // 2. Newly Created One-Time API Key Card
        uiState.lastMintedToken?.let { minted ->
            MintedTokenSetupCard(
                minted = minted,
                mcpUrl = mcpUrl,
                workerUrl = uiState.pairedWorker.workerUrl,
                onCopyUrl = {
                    SensitiveClipboard.copyPublic(context, "Postkey MCP URL", mcpUrl)
                    copiedNotice = "Copied MCP URL"
                },
                onCopyApiKey = {
                    SensitiveClipboard.copySensitive(context, "Postkey API Key", minted.token)
                    copiedNotice = "Copied API Key (marked sensitive)"
                },
                onCopySnippet = { snippet ->
                    SensitiveClipboard.copySensitive(context, "Postkey Agent Config", snippet)
                    copiedNotice = "Copied setup snippet (marked sensitive)"
                },
                onDismiss = { controller.clearLastMintedToken() }
            )
        }

        // 3. 1-Tap Add AI Agent Presets
        PostkeyCard {
            Text(
                text = "Add AI Agent",
                color = PostkeyColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Agents can check balances and prepare transactions, but can NEVER send funds without your biometric approval.",
                color = PostkeyColors.TextSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )

            val scopesList = selectedScopes.filter { AllowedOAuthScopes.ALLOWED.contains(it) }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                AGENT_PRESETS.forEach { preset ->
                    OutlinedButton(
                        onClick = {
                            if (scopesList.isNotEmpty()) {
                                scope.launch {
                                    controller.mintAgentToken(
                                        name = preset.displayName,
                                        clientId = preset.clientId,
                                        scopes = scopesList
                                    )
                                }
                            }
                        },
                        enabled = !uiState.isBusy && scopesList.isNotEmpty(),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Icon(Icons.Default.SmartToy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(preset.displayName, fontWeight = FontWeight.Medium)
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = customAgentName,
                    onValueChange = { customAgentName = it },
                    label = { Text("Custom agent name") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        val clean = customAgentName.trim()
                        if (clean.isNotEmpty() && scopesList.isNotEmpty()) {
                            customAgentName = ""
                            scope.launch {
                                controller.mintAgentToken(name = clean, clientId = null, scopes = scopesList)
                            }
                        }
                    },
                    enabled = customAgentName.isNotBlank() && !uiState.isBusy && scopesList.isNotEmpty(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Add")
                }
            }

            TextButton(
                onClick = { showCustomPermissions = !showCustomPermissions },
                modifier = Modifier.align(Alignment.Start)
            ) {
                Text(
                    if (showCustomPermissions) "Hide custom permissions ▲" else "Custom permissions ▼",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
            if (showCustomPermissions) {
                AllowedOAuthScopes.DEFAULT_AGENT_SCOPES.forEach { scopeName ->
                    val checked = selectedScopes.contains(scopeName)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                selectedScopes = if (checked) selectedScopes - scopeName else selectedScopes + scopeName
                            },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { isChecked ->
                                selectedScopes = if (isChecked) selectedScopes + scopeName else selectedScopes - scopeName
                            }
                        )
                        Text(
                            text = friendlyScopeLabel(scopeName),
                            color = PostkeyColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }

        copiedNotice?.let {
            Text(it, color = PostkeyColors.HardwareGreen, fontSize = 12.sp, fontWeight = FontWeight.Medium)
        }

        // 4. Connected Agents List (Mute / Revoke)
        PostkeyCard {
            Text(
                text = "Connected Agents",
                color = PostkeyColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
            val activeTokens = uiState.agentTokens.filter { !it.revoked && it.tokenType != "oauth_refresh" }
            if (activeTokens.isEmpty()) {
                Text(
                    text = "No AI agents connected yet. Tap a preset above to create your first API key.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 13.sp
                )
            } else {
                activeTokens.forEach { tok ->
                    val safeName = AntiPoisoningFormatter.sanitizeUntrustedText(tok.name, 48).ifBlank { "AI Agent" }
                    val isMuted = uiState.mutedAgentIds.contains(tok.clientId)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(PostkeyColors.Background, RoundedCornerShape(12.dp))
                            .border(
                                1.dp,
                                if (isMuted) PostkeyColors.WarningAmber else PostkeyColors.Border,
                                RoundedCornerShape(12.dp)
                            )
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = safeName,
                                    color = PostkeyColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 14.sp
                                )
                                Text(
                                    text = if (isMuted) "Paused on this phone" else "Active • Can request approvals",
                                    color = if (isMuted) PostkeyColors.WarningAmber else PostkeyColors.HardwareGreen,
                                    fontSize = 11.sp
                                )
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { scope.launch { controller.toggleAgentMute(tok.clientId, !isMuted) } },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (isMuted) "Unpause" else "Mute")
                            }
                            OutlinedButton(
                                onClick = { scope.launch { controller.revokeAgentToken(tok.tokenId) } },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = PostkeyColors.DangerRed),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Revoke")
                            }
                        }
                    }
                }
            }
        }

        uiState.errorMessage?.let { err ->
            Text(err, color = PostkeyColors.DangerRed, fontSize = 13.sp)
        }
    }
}

@Composable
private fun MintedTokenSetupCard(
    minted: MintedAgentTokenResponse,
    mcpUrl: String,
    workerUrl: String,
    onCopyUrl: () -> Unit,
    onCopyApiKey: () -> Unit,
    onCopySnippet: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val safeName = AntiPoisoningFormatter.sanitizeUntrustedText(minted.name, 48).ifBlank { "AI Agent" }
    val isCli = minted.clientId.contains("cli", ignoreCase = true) || safeName.equals("CLI", ignoreCase = true)
    // Security (#130.2): postkey-cli intentionally has NO `--token` flag (to avoid shell history/ps leaks).
    // Emit `postkey login --url ...` so the user pastes the copied API key into the hidden stdin prompt.
    val snippet = if (isCli) {
        "postkey login --url \"${workerUrl.trimEnd('/')}\""
    } else {
        """
        {
          "mcpServers": {
            "postkey": {
              "url": "$mcpUrl",
              "headers": {
                "Authorization": "Bearer ${minted.token}"
              }
            }
          }
        }
        """.trimIndent()
    }

    PostkeyCard(
        containerColor = PostkeyColors.SurfaceElevated,
        borderColor = PostkeyColors.HardwareGreen,
        borderWidthDp = 2
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(Icons.Default.Key, contentDescription = null, tint = PostkeyColors.HardwareGreen, modifier = Modifier.size(20.dp))
            Text(
                text = "Paste into $safeName",
                color = PostkeyColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp
            )
        }
        Text(
            text = "This API key is shown only once. Copy it into your AI tool now.",
            color = PostkeyColors.WarningAmber,
            fontSize = 12.sp
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onCopyUrl, modifier = Modifier.weight(1f)) {
                Text("Copy MCP URL", fontSize = 12.sp)
            }
            Button(
                onClick = onCopyApiKey,
                colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.AccentBlue),
                modifier = Modifier.weight(1f)
            ) {
                Text("Copy API Key", fontSize = 12.sp)
            }
        }
        OutlinedButton(
            onClick = { onCopySnippet(snippet) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isCli) "Copy CLI Login Command" else "Copy Ready-to-Use MCP Config")
        }
        TextButton(
            onClick = onDismiss,
            modifier = Modifier.align(Alignment.End)
        ) {
            Text("Done — Hide Key", color = PostkeyColors.TextSecondary)
        }
    }
}

private fun friendlyScopeLabel(scope: String): String = when (scope) {
    "portfolio:read" -> "View wallet balances"
    "inspect:read" -> "Check tokens & addresses"
    "quote:create" -> "Prepare transfer & swap quotes"
    "approval:request" -> "Send approval requests to your phone"
    "approval:read" -> "Check approval status"
    "approval:cancel" -> "Cancel its own pending requests"
    else -> scope
}
