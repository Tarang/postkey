package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.data.AllowedOAuthScopes
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OAuthConsentScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "OAuth Agent Consent",
                color = PostkeyColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
            OutlinedButton(onClick = onBack) { Text("Back") }
        }
        Text(
            text = "Approve or deny AI agent OAuth 2.1 login requests using device-auth (spending key is never unlocked). Agents can NEVER request signing, approval, policy, or vault scopes.",
            color = PostkeyColors.TextSecondary,
            fontSize = 12.sp
        )

        if (uiState.pendingConsents.isEmpty()) {
            Text(
                text = "No pending OAuth consent requests.",
                color = PostkeyColors.TextMuted,
                fontSize = 13.sp,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            )
        } else {
            val nowSec = System.currentTimeMillis() / 1000
            uiState.pendingConsents.forEach { consent ->
                // Sanitize ALL untrusted OAuth metadata against BiDi / Tag / emoji spoofing (#29 Finding 6a)
                val safeClientName = AntiPoisoningFormatter.sanitizeUntrustedText(consent.clientName, 48)
                val safeRedirectHost = AntiPoisoningFormatter.sanitizeUntrustedText(consent.redirectHost, 64)
                val safeClientId = AntiPoisoningFormatter.sanitizeUntrustedText(consent.clientId, 64)
                val forbidden = AllowedOAuthScopes.forbiddenScopesIn(consent.scopes)
                val hostHomoglyph = AntiPoisoningFormatter.hasSuspiciousHomoglyph(consent.redirectHost)
                val expired = nowSec > consent.expiresAt
                val emptyScopes = consent.scopes.isEmpty()
                val blocked = forbidden.isNotEmpty() || hostHomoglyph || expired || emptyScopes

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(12.dp))
                        .border(
                            1.dp,
                            if (!blocked) PostkeyColors.AccentBlue else PostkeyColors.DangerRed,
                            RoundedCornerShape(12.dp)
                        )
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = safeClientName.ifBlank { "(Unnamed Client)" },
                        color = PostkeyColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )
                    Text(
                        text = "Redirect Host: $safeRedirectHost",
                        color = if (hostHomoglyph) PostkeyColors.DangerRed else PostkeyColors.TextSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp
                    )
                    Text(
                        text = "Client ID: $safeClientId",
                        color = PostkeyColors.TextMuted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        consent.scopes.forEach { rawScope ->
                            val sc = AntiPoisoningFormatter.sanitizeUntrustedText(rawScope, 36)
                            val isBad = !AllowedOAuthScopes.ALLOWED.contains(rawScope)
                            Text(
                                text = sc,
                                color = if (isBad) PostkeyColors.DangerRed else PostkeyColors.TextPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                modifier = Modifier
                                    .background(
                                        if (isBad) PostkeyColors.DangerRedContainer else PostkeyColors.NeutralBadgeBg,
                                        RoundedCornerShape(6.dp)
                                    )
                                    .padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }

                    if (forbidden.isNotEmpty()) {
                        Text(
                            text = "BLOCKED: Forbidden scope(s) requested: ${forbidden.joinToString(", ") { AntiPoisoningFormatter.sanitizeUntrustedText(it, 32) }}",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    if (hostHomoglyph) {
                        Text(
                            text = "BLOCKED: Redirect host contains suspicious Unicode/homoglyph characters.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    if (emptyScopes) {
                        Text(
                            text = "BLOCKED: OAuth request declares zero scopes.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    if (expired) {
                        Text(
                            text = "BLOCKED: OAuth consent request has expired.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { scope.launch { controller.decideConsent(consent, approve = false) } },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Deny")
                        }
                        if (!blocked) {
                            Button(
                                onClick = { scope.launch { controller.decideConsent(consent, approve = true) } },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Approve Access")
                            }
                        }
                    }
                }
            }
        }
    }
}
