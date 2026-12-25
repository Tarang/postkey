package io.postkey.android.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.components.SecurityStatusBanner
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.theme.PostkeyColors

enum class PostkeyRoute(val label: String, val requiresFlagSecure: Boolean) {
    ONBOARDING("Setup", true),
    PAIRING("Pair", true),
    INBOX("Inbox", false),
    RECEIVE("Receive", false),
    CONSENTS("OAuth", true),
    CONTACTS("Contacts", false),
    FREEZE("Freeze", false),
    HISTORY("History", true)
}

@Composable
fun PostkeyRootScreen(
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onFlagSecureChanged: (Boolean) -> Unit
) {
    val uiState by controller.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    var currentRoute by remember(uiState.isProvisioned) {
        mutableStateOf(
            if (uiState.isProvisioned && uiState.backupVerified) PostkeyRoute.INBOX else PostkeyRoute.ONBOARDING
        )
    }

    val showingApprovalSheet = uiState.selectedApproval != null
    LaunchedEffect(currentRoute, showingApprovalSheet) {
        onFlagSecureChanged(currentRoute.requiresFlagSecure || showingApprovalSheet)
    }

    LaunchedEffect(uiState.statusBannerMessage) {
        uiState.statusBannerMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            controller.clearMessages()
        }
    }

    Scaffold(
        containerColor = PostkeyColors.Background,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (uiState.isProvisioned && !showingApprovalSheet && currentRoute != PostkeyRoute.ONBOARDING) {
                NavigationBar(containerColor = PostkeyColors.Surface) {
                    NavigationBarItem(
                        selected = currentRoute == PostkeyRoute.INBOX,
                        onClick = { currentRoute = PostkeyRoute.INBOX },
                        icon = { Icon(Icons.Default.Inbox, contentDescription = "Inbox") },
                        label = { Text("Inbox") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == PostkeyRoute.RECEIVE,
                        onClick = { currentRoute = PostkeyRoute.RECEIVE },
                        icon = { Icon(Icons.Default.QrCode2, contentDescription = "Receive") },
                        label = { Text("Receive") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == PostkeyRoute.CONTACTS,
                        onClick = { currentRoute = PostkeyRoute.CONTACTS },
                        icon = { Icon(Icons.Default.Contacts, contentDescription = "Contacts") },
                        label = { Text("Book") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == PostkeyRoute.FREEZE,
                        onClick = { currentRoute = PostkeyRoute.FREEZE },
                        icon = { Icon(Icons.Default.Lock, contentDescription = "Freeze") },
                        label = { Text("Freeze") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == PostkeyRoute.HISTORY,
                        onClick = { currentRoute = PostkeyRoute.HISTORY },
                        icon = { Icon(Icons.Default.History, contentDescription = "History") },
                        label = { Text("History") }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            // Persistent hardware & freeze status bar (shows "TEE (No StrongBox)" whenever on TEE fallback!)
            SecurityStatusBanner(
                hardwareLevel = uiState.hardwareSecurityLevel,
                isLocallyFrozen = uiState.isLocallyFrozen,
                isKeyPermanentlyInvalidated = uiState.isKeyPermanentlyInvalidated,
                onRecoverInvalidatedKey = { currentRoute = PostkeyRoute.ONBOARDING }
            )

            Box(modifier = Modifier.weight(1f)) {
                val activeApproval = uiState.selectedApproval
                if (activeApproval != null) {
                    ApprovalSheet(
                        displayModel = activeApproval.displayModel,
                        uiState = uiState,
                        controller = controller,
                        biometricRunner = biometricRunner,
                        onClose = { controller.dismissApprovalSheet() }
                    )
                } else {
                    when (currentRoute) {
                        PostkeyRoute.ONBOARDING -> OnboardingScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onFinishedOnboarding = { currentRoute = PostkeyRoute.INBOX }
                        )

                        PostkeyRoute.PAIRING -> PairingScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onPaired = { currentRoute = PostkeyRoute.INBOX }
                        )

                        PostkeyRoute.INBOX -> InboxScreen(
                            uiState = uiState,
                            controller = controller,
                            onOpenPairing = { currentRoute = PostkeyRoute.PAIRING },
                            onOpenConsents = { currentRoute = PostkeyRoute.CONSENTS },
                            onOpenFreeze = { currentRoute = PostkeyRoute.FREEZE }
                        )

                        PostkeyRoute.RECEIVE -> ReceiveScreen(
                            uiState = uiState,
                            onGoToBackupVerify = { currentRoute = PostkeyRoute.ONBOARDING }
                        )

                        PostkeyRoute.CONSENTS -> OAuthConsentScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { currentRoute = PostkeyRoute.INBOX }
                        )

                        PostkeyRoute.CONTACTS -> AddressBookScreen(
                            uiState = uiState,
                            controller = controller
                        )

                        PostkeyRoute.FREEZE -> FreezeScreen(
                            uiState = uiState,
                            controller = controller
                        )

                        PostkeyRoute.HISTORY -> HistoryRecoveryScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onOpenRecoveryOnboarding = { currentRoute = PostkeyRoute.ONBOARDING },
                            onOpenPairing = { currentRoute = PostkeyRoute.PAIRING }
                        )
                    }
                }
            }
        }
    }
}
