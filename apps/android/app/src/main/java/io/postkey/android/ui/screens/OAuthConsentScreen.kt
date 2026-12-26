package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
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
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors
import kotlinx.coroutines.launch
import okhttp3.HttpUrl.Companion.toHttpUrl

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OAuthConsentScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "AI Sign-In Requests",
                subtitle = "Review app name & permissions",
                onBack = onBack
            )
        }
    ) {
        Text(
            text = "Allow or deny AI apps trying to link to your server. Agents can never request signing, approval, or wallet-recovery permissions.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )

        if (uiState.pendingConsents.isEmpty()) {
            PostkeyCard {
                Text(
                    text = "No pending sign-in requests right now.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 13.sp
                )
            }
        } else {
            val nowSec = System.currentTimeMillis() / 1000
            uiState.pendingConsents.forEach { consent ->
                // Sanitize ALL untrusted metadata against BiDi / Tag / emoji spoofing (#29 Finding 6a, #130.1)
                val safeClientName = AntiPoisoningFormatter.sanitizeUntrustedText(consent.clientName, 48)
                val parsedUri = runCatching { consent.redirectUri.trim().toHttpUrl() }.getOrNull()
                val rawEffectiveHost = consent.redirectHost.trim().ifBlank { parsedUri?.host.orEmpty() }
                val safeRedirectHost = AntiPoisoningFormatter.sanitizeUntrustedText(rawEffectiveHost, 64)
                val safeClientId = AntiPoisoningFormatter.sanitizeUntrustedText(consent.clientId, 64)
                val safeCode = consent.verificationCode?.let { AntiPoisoningFormatter.sanitizeUntrustedText(it, 24) }
                val forbidden = AllowedOAuthScopes.forbiddenScopesIn(consent.scopes)
                val hostHomoglyph = AntiPoisoningFormatter.hasSuspiciousHomoglyph(rawEffectiveHost) ||
                    (parsedUri != null && AntiPoisoningFormatter.hasSuspiciousHomoglyph(parsedUri.host)) ||
                    AntiPoisoningFormatter.hasSuspiciousHomoglyph(consent.redirectUri)
                val expired = nowSec > consent.expiresAt
                val emptyScopes = consent.scopes.isEmpty()
                val invalidRedirect = parsedUri == null
                val blocked = forbidden.isNotEmpty() || hostHomoglyph || expired || emptyScopes || invalidRedirect

                PostkeyCard(
                    containerColor = PostkeyColors.SurfaceElevated,
                    borderColor = if (!blocked) PostkeyColors.AccentBlue else PostkeyColors.DangerRed
                ) {
                    Text(
                        text = safeClientName.ifBlank { "(Unnamed App)" },
                        color = PostkeyColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )
                    if (!safeCode.isNullOrBlank()) {
                        Text(
                            text = "Verification Code: $safeCode",
                            color = PostkeyColors.WarningAmber,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                            modifier = Modifier
                                .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(8.dp))
                                .padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                    Text(
                        text = "Website: ${safeRedirectHost.ifBlank { "(invalid redirect URL)" }}",
                        color = if (hostHomoglyph || invalidRedirect) PostkeyColors.DangerRed else PostkeyColors.TextSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp
                    )
                    Text(
                        text = "App ID: $safeClientId",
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
                            text = "BLOCKED: Website name contains deceptive lookalike characters.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    if (emptyScopes) {
                        Text(
                            text = "BLOCKED: Sign-in request declares zero permissions.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }
                    if (expired) {
                        Text(
                            text = "BLOCKED: Sign-in request has expired.",
                            color = PostkeyColors.DangerRed,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedButton(
                            onClick = { scope.launch { controller.decideConsent(consent, approve = false) } },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(46.dp)
                        ) {
                            Text("Deny")
                        }
                        if (!blocked) {
                            Button(
                                onClick = { scope.launch { controller.decideConsent(consent, approve = true) } },
                                enabled = !uiState.isBusy,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(46.dp)
                            ) {
                                Text("Allow")
                            }
                        }
                    }
                }
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}
