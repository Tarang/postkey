package io.postkey.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.security.HardwareSecurityLevel
import io.postkey.android.ui.theme.PostkeyColors

/**
 * Persistent hardware & safety status banner rendered cleanly at the top of the app.
 *
 * Security invariants:
 * - When `hardwareLevel == TEE_FALLBACK`, ALWAYS displays the persistent `"TEE (No StrongBox)"`
 *   warning badge — never silently disguises TEE fallback as dedicated StrongBox hardware.
 * - When `isKeyPermanentlyInvalidated`, displays explicit recovery CTA (never silently regenerates).
 * - When `isLocallyFrozen`, displays unmistakable red Wallet Frozen banner.
 */
@Composable
fun SecurityStatusBanner(
    hardwareLevel: HardwareSecurityLevel,
    isLocallyFrozen: Boolean,
    isKeyPermanentlyInvalidated: Boolean,
    onRecoverInvalidatedKey: () -> Unit,
    modifier: Modifier = Modifier
) {
    val showTeeBadge = hardwareLevel == HardwareSecurityLevel.TEE_FALLBACK
    if (!showTeeBadge && !isLocallyFrozen && !isKeyPermanentlyInvalidated) return

    Box(
        modifier = modifier
            .fillMaxWidth()
            .background(PostkeyColors.Background),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 520.dp)
                .padding(horizontal = 16.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            if (showTeeBadge) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.WarningAmberContainer, RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.WarningAmber.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Warning,
                        contentDescription = hardwareLevel.badgeLabel,
                        tint = PostkeyColors.WarningAmber,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = hardwareLevel.badgeLabel,
                            color = PostkeyColors.WarningAmber,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Dedicated StrongBox chip unavailable; protected by device hardware TEE.",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                }
            }

            if (isLocallyFrozen) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.DangerRed, RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = "Wallet Frozen",
                        tint = PostkeyColors.DangerRed,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "WALLET FROZEN — All approvals blocked offline",
                        color = PostkeyColors.DangerRed,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            if (isKeyPermanentlyInvalidated) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(12.dp))
                        .border(1.dp, PostkeyColors.DangerRed, RoundedCornerShape(12.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Wallet Key Needs Recovery",
                        color = PostkeyColors.DangerRed,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Your phone's biometrics changed, which locked hardware access. Restore from your backup file or Ledger recovery owner.",
                        color = PostkeyColors.TextPrimary,
                        fontSize = 12.sp
                    )
                    Button(
                        onClick = onRecoverInvalidatedKey,
                        colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.DangerRed)
                    ) {
                        Text("Recover Wallet")
                    }
                }
            }
        }
    }
}
