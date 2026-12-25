package io.postkey.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Shield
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
 * Persistent hardware & safety banner rendered at the top of the app.
 *
 * Security invariants:
 * - When `hardwareLevel == TEE_FALLBACK`, ALWAYS displays the persistent `"TEE (No StrongBox)"`
 *   warning badge — never silently disguises TEE fallback as StrongBox.
 * - When `isKeyPermanentlyInvalidated`, displays explicit recovery CTA (never silently regenerates).
 * - When `isLocallyFrozen`, displays unmistakable red Panic Freeze banner.
 */
@Composable
fun SecurityStatusBanner(
    hardwareLevel: HardwareSecurityLevel,
    isLocallyFrozen: Boolean,
    isKeyPermanentlyInvalidated: Boolean,
    onRecoverInvalidatedKey: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        if (hardwareLevel != HardwareSecurityLevel.UNINITIALIZED) {
            val isWarning = hardwareLevel.requiresWarningBadge
            val bg = if (isWarning) PostkeyColors.WarningAmberContainer else PostkeyColors.SurfaceElevated
            val fg = if (isWarning) PostkeyColors.WarningAmber else PostkeyColors.HardwareGreen
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(bg, RoundedCornerShape(10.dp))
                    .border(1.dp, fg.copy(alpha = 0.5f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (isWarning) Icons.Default.Warning else Icons.Default.Shield,
                    contentDescription = hardwareLevel.badgeLabel,
                    tint = fg,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = hardwareLevel.badgeLabel,
                        color = fg,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (hardwareLevel == HardwareSecurityLevel.TEE_FALLBACK) {
                        Text(
                            text = "Dedicated StrongBox HSM unavailable; key bound to hardware TEE.",
                            color = PostkeyColors.TextSecondary,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }

        if (isLocallyFrozen) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(10.dp))
                    .border(1.dp, PostkeyColors.DangerRed, RoundedCornerShape(10.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Default.Lock,
                    contentDescription = "Panic Freeze Active",
                    tint = PostkeyColors.DangerRed,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "LOCAL PANIC FREEZE ACTIVE — All signing blocked offline",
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
                    .background(PostkeyColors.DangerRedContainer, RoundedCornerShape(10.dp))
                    .border(1.dp, PostkeyColors.DangerRed, RoundedCornerShape(10.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Spending Key Permanently Invalidated",
                    color = PostkeyColors.DangerRed,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Device biometrics changed, invalidating hardware spending access. Restore from your offline Recovery Kit or Ledger Stax backup owner.",
                    color = PostkeyColors.TextPrimary,
                    fontSize = 12.sp
                )
                Button(
                    onClick = onRecoverInvalidatedKey,
                    colors = ButtonDefaults.buttonColors(containerColor = PostkeyColors.DangerRed)
                ) {
                    Text("Open Recovery Flow")
                }
            }
        }
    }
}
