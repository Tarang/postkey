package io.postkey.android.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SmartToy
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.ui.components.SecurityStatusBanner
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.theme.PostkeyColors

enum class PostkeyRoute(
    val label: String,
    val requiresFlagSecure: Boolean,
    val isRootTab: Boolean = false
) {
    ONBOARDING("Setup", requiresFlagSecure = true),
    RESTORE_WALLET("Restore", requiresFlagSecure = true),
    HOME("Home", requiresFlagSecure = false, isRootTab = true),
    CONNECT_AI("Connect AI", requiresFlagSecure = true, isRootTab = true),
    ACTIVITY("Activity", requiresFlagSecure = false, isRootTab = true),
    SETTINGS("Settings", requiresFlagSecure = false, isRootTab = true),
    PAIRING("Connect Server", requiresFlagSecure = true),
    RECEIVE("Receive", requiresFlagSecure = false),
    CONSENTS("Sign-In Request", requiresFlagSecure = true),
    CONTACTS("Address Book", requiresFlagSecure = false),
    FREEZE("Freeze Wallet", requiresFlagSecure = false),
    BACKUP_RECOVERY("Backup & Recovery", requiresFlagSecure = true),
    NETWORKS("Networks & SwapGuard", requiresFlagSecure = false),
    SECURITY_DETAILS("Security Details", requiresFlagSecure = true)
}

@Composable
fun PostkeyRootScreen(
    controller: PostkeyAppController,
    biometricRunner: BiometricCryptoRunner?,
    onFlagSecureChanged: (Boolean) -> Unit
) {
    val uiState by controller.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    val initialRoute = if (uiState.isProvisioned && uiState.backupVerified) {
        PostkeyRoute.HOME
    } else {
        PostkeyRoute.ONBOARDING
    }
    val backStack = remember(uiState.isProvisioned && uiState.backupVerified) {
        mutableStateListOf(initialRoute)
    }

    val currentRoute = backStack.lastOrNull() ?: initialRoute
    val showingApprovalSheet = uiState.selectedApproval != null

    fun navigateTo(route: PostkeyRoute) {
        if (backStack.lastOrNull() != route) {
            backStack.add(route)
        }
    }

    fun selectRootTab(tab: PostkeyRoute) {
        if (currentRoute == PostkeyRoute.CONNECT_AI && tab != PostkeyRoute.CONNECT_AI) {
            controller.clearLastMintedToken()
        }
        backStack.clear()
        backStack.add(tab)
    }

    fun popBack() {
        if (currentRoute == PostkeyRoute.CONNECT_AI) {
            controller.clearLastMintedToken()
        }
        if (backStack.size > 1) {
            backStack.removeAt(backStack.lastIndex)
        } else if (currentRoute.isRootTab && currentRoute != PostkeyRoute.HOME) {
            backStack.clear()
            backStack.add(PostkeyRoute.HOME)
        }
    }

    val canHandleBack = showingApprovalSheet ||
        backStack.size > 1 ||
        (currentRoute.isRootTab && currentRoute != PostkeyRoute.HOME)

    BackHandler(enabled = canHandleBack) {
        if (showingApprovalSheet) {
            controller.dismissApprovalSheet()
        } else {
            popBack()
        }
    }

    val showingMintedApiKey = currentRoute == PostkeyRoute.CONNECT_AI && uiState.lastMintedToken != null
    LaunchedEffect(currentRoute, showingApprovalSheet, showingMintedApiKey) {
        onFlagSecureChanged(currentRoute.requiresFlagSecure || showingApprovalSheet || showingMintedApiKey)
    }

    LaunchedEffect(uiState.statusBannerMessage) {
        uiState.statusBannerMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            controller.clearMessages()
        }
    }

    val showBottomNav = uiState.isProvisioned &&
        uiState.backupVerified &&
        !showingApprovalSheet &&
        currentRoute.isRootTab

    Scaffold(
        containerColor = PostkeyColors.Background,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (showBottomNav) {
                Column {
                    HorizontalDivider(color = PostkeyColors.Border, thickness = 1.dp)
                    NavigationBar(containerColor = PostkeyColors.Surface) {
                        val navColors = NavigationBarItemDefaults.colors(
                            selectedIconColor = PostkeyColors.AccentBlue,
                            selectedTextColor = PostkeyColors.AccentBlue,
                            indicatorColor = PostkeyColors.AccentBlueContainer,
                            unselectedIconColor = PostkeyColors.TextMuted,
                            unselectedTextColor = PostkeyColors.TextMuted
                        )
                        NavigationBarItem(
                            selected = currentRoute == PostkeyRoute.HOME,
                            onClick = { selectRootTab(PostkeyRoute.HOME) },
                            icon = { Icon(Icons.Default.Home, contentDescription = "Home") },
                            label = { Text("Home") },
                            colors = navColors
                        )
                        NavigationBarItem(
                            selected = currentRoute == PostkeyRoute.CONNECT_AI,
                            onClick = { selectRootTab(PostkeyRoute.CONNECT_AI) },
                            icon = { Icon(Icons.Default.SmartToy, contentDescription = "Connect AI") },
                            label = { Text("Connect AI") },
                            colors = navColors
                        )
                        NavigationBarItem(
                            selected = currentRoute == PostkeyRoute.ACTIVITY,
                            onClick = { selectRootTab(PostkeyRoute.ACTIVITY) },
                            icon = { Icon(Icons.Default.History, contentDescription = "Activity") },
                            label = { Text("Activity") },
                            colors = navColors
                        )
                        NavigationBarItem(
                            selected = currentRoute == PostkeyRoute.SETTINGS,
                            onClick = { selectRootTab(PostkeyRoute.SETTINGS) },
                            icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                            label = { Text("Settings") },
                            colors = navColors
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            // Persistent hardware & freeze status banner (always surfaces "TEE (No StrongBox)" when on TEE!)
            SecurityStatusBanner(
                hardwareLevel = uiState.hardwareSecurityLevel,
                isLocallyFrozen = uiState.isLocallyFrozen,
                isKeyPermanentlyInvalidated = uiState.isKeyPermanentlyInvalidated,
                onRecoverInvalidatedKey = { navigateTo(PostkeyRoute.RESTORE_WALLET) }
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
                            onFinishedOnboarding = { selectRootTab(PostkeyRoute.HOME) },
                            onCancel = if (backStack.size > 1) ({ popBack() }) else null
                        )

                        PostkeyRoute.RESTORE_WALLET -> OnboardingScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onFinishedOnboarding = { selectRootTab(PostkeyRoute.HOME) },
                            onCancel = if (backStack.size > 1) ({ popBack() }) else null,
                            startInRestoreMode = true
                        )

                        PostkeyRoute.HOME -> InboxScreen(
                            uiState = uiState,
                            controller = controller,
                            onOpenPairing = { navigateTo(PostkeyRoute.PAIRING) },
                            onOpenConnectAi = { selectRootTab(PostkeyRoute.CONNECT_AI) },
                            onOpenReceive = { navigateTo(PostkeyRoute.RECEIVE) },
                            onOpenContacts = { navigateTo(PostkeyRoute.CONTACTS) },
                            onOpenConsents = { navigateTo(PostkeyRoute.CONSENTS) },
                            onOpenFreeze = { navigateTo(PostkeyRoute.FREEZE) },
                            onOpenBackupVerify = { navigateTo(PostkeyRoute.ONBOARDING) }
                        )

                        PostkeyRoute.CONNECT_AI -> ConnectAiScreen(
                            uiState = uiState,
                            controller = controller,
                            onOpenPairing = { navigateTo(PostkeyRoute.PAIRING) },
                            onOpenConsents = { navigateTo(PostkeyRoute.CONSENTS) }
                        )

                        PostkeyRoute.ACTIVITY -> ActivityScreen(
                            uiState = uiState,
                            controller = controller
                        )

                        PostkeyRoute.SETTINGS -> SettingsHomeScreen(
                            uiState = uiState,
                            onOpenPairing = { navigateTo(PostkeyRoute.PAIRING) },
                            onOpenContacts = { navigateTo(PostkeyRoute.CONTACTS) },
                            onOpenFreeze = { navigateTo(PostkeyRoute.FREEZE) },
                            onOpenBackupRecovery = { navigateTo(PostkeyRoute.BACKUP_RECOVERY) },
                            onOpenNetworks = { navigateTo(PostkeyRoute.NETWORKS) },
                            onOpenSecurityDetails = { navigateTo(PostkeyRoute.SECURITY_DETAILS) }
                        )

                        PostkeyRoute.PAIRING -> PairingScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onPaired = { selectRootTab(PostkeyRoute.HOME) },
                            onBack = { popBack() }
                        )

                        PostkeyRoute.RECEIVE -> ReceiveScreen(
                            uiState = uiState,
                            onGoToBackupVerify = { navigateTo(PostkeyRoute.ONBOARDING) },
                            onBack = { popBack() }
                        )

                        PostkeyRoute.CONSENTS -> OAuthConsentScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { popBack() }
                        )

                        PostkeyRoute.CONTACTS -> AddressBookScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { popBack() }
                        )

                        PostkeyRoute.FREEZE -> FreezeScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { popBack() }
                        )

                        PostkeyRoute.BACKUP_RECOVERY -> BackupRecoveryScreen(
                            uiState = uiState,
                            controller = controller,
                            biometricRunner = biometricRunner,
                            onOpenRestoreWallet = { navigateTo(PostkeyRoute.RESTORE_WALLET) },
                            onBack = { popBack() }
                        )

                        PostkeyRoute.NETWORKS -> NetworksConfigScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { popBack() }
                        )

                        PostkeyRoute.SECURITY_DETAILS -> SecurityDetailsScreen(
                            uiState = uiState,
                            controller = controller,
                            onBack = { popBack() }
                        )
                    }
                }
            }
        }
    }
}
