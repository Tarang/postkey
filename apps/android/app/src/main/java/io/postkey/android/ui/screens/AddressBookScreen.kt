package io.postkey.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.postkey.android.ui.components.AdaptivePageContainer
import io.postkey.android.ui.components.PostkeyCard
import io.postkey.android.ui.components.PostkeyTopBar
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors

@Composable
fun AddressBookScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController,
    onBack: () -> Unit
) {
    var label by remember { mutableStateOf("") }
    var address by remember { mutableStateOf("") }
    var isExternalVault by remember { mutableStateOf(false) }

    AdaptivePageContainer(
        topBar = {
            PostkeyTopBar(
                title = "Address Book",
                subtitle = "Trusted contacts & cold vault",
                onBack = onBack
            )
        }
    ) {
        Text(
            text = "Saved strictly on this phone. Lookalike address checks compare new recipients only against this list and wallets you have actually sent to.",
            color = PostkeyColors.TextSecondary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )

        PostkeyCard {
            Text(
                "Add Trusted Address",
                color = PostkeyColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 15.sp
            )
            OutlinedTextField(
                value = label,
                onValueChange = { label = it },
                label = { Text("Name (e.g., My Ledger Vault)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = address,
                onValueChange = { address = it },
                label = { Text("Wallet Address (0x…)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = isExternalVault, onCheckedChange = { isExternalVault = it })
                Text(
                    text = "Mark as my Cold Vault (highlights self-transfers)",
                    color = PostkeyColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
            Button(
                onClick = {
                    controller.addAddressBookContact(label, address, isExternalVault)
                    label = ""
                    address = ""
                    isExternalVault = false
                },
                enabled = label.isNotBlank() && address.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Save Contact")
            }
        }

        if (uiState.contacts.isEmpty()) {
            PostkeyCard {
                Text(
                    text = "No saved contacts yet. Add your Ledger or main cold wallet address to recognize self-transfers.",
                    color = PostkeyColors.TextMuted,
                    fontSize = 13.sp
                )
            }
        } else {
            uiState.contacts.forEach { contact ->
                PostkeyCard(
                    containerColor = PostkeyColors.SurfaceElevated,
                    borderColor = if (contact.isExternalVault) PostkeyColors.HardwareGreen else PostkeyColors.Border
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (contact.isExternalVault) "${contact.label} • Cold Vault" else contact.label,
                            color = if (contact.isExternalVault) PostkeyColors.HardwareGreen else PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(onClick = { controller.removeAddressBookContact(contact.id) }) {
                            Text("Remove")
                        }
                    }
                    Text(
                        text = contact.address,
                        color = PostkeyColors.TextSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }
            }
        }

        uiState.errorMessage?.let {
            Text(it, color = PostkeyColors.DangerRed, fontSize = 12.sp)
        }
    }
}
