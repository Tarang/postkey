package io.postkey.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import io.postkey.android.ui.state.PostkeyAppController
import io.postkey.android.ui.state.PostkeyUiState
import io.postkey.android.ui.theme.PostkeyColors

@Composable
fun AddressBookScreen(
    uiState: PostkeyUiState,
    controller: PostkeyAppController
) {
    var label by remember { mutableStateOf("") }
    var address by remember { mutableStateOf("") }
    var isExternalVault by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Local Address Book & External Vault",
            color = PostkeyColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = "Stored strictly on this phone. Anti-address-poisoning compares new recipients ONLY against this Address Book, your External Vault (e.g., Ledger Stax), and your own outbound transfers — never incoming dust spam.",
            color = PostkeyColors.TextSecondary,
            fontSize = 12.sp
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(PostkeyColors.Surface, RoundedCornerShape(12.dp))
                .border(1.dp, PostkeyColors.Border, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("Add Trusted Address", color = PostkeyColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            OutlinedTextField(
                value = label,
                onValueChange = { label = it },
                label = { Text("Label (e.g., Ledger Stax Vault)") },
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = address,
                onValueChange = { address = it },
                label = { Text("Ethereum Address (0x...)") },
                modifier = Modifier.fillMaxWidth()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = isExternalVault, onCheckedChange = { isExternalVault = it })
                Text(
                    text = "Mark as External Vault / Cold Wallet (badges self-transfers)",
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
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Save Contact")
            }
        }

        if (uiState.contacts.isEmpty()) {
            Text(
                text = "No contacts saved yet. Add your External Vault (Ledger Stax) address to recognize self-transfers.",
                color = PostkeyColors.TextMuted,
                fontSize = 12.sp
            )
        } else {
            uiState.contacts.forEach { contact ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PostkeyColors.SurfaceElevated, RoundedCornerShape(10.dp))
                        .border(
                            1.dp,
                            if (contact.isExternalVault) PostkeyColors.HardwareGreen else PostkeyColors.Border,
                            RoundedCornerShape(10.dp)
                        )
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (contact.isExternalVault) "${contact.label} [EXTERNAL VAULT]" else contact.label,
                            color = if (contact.isExternalVault) PostkeyColors.HardwareGreen else PostkeyColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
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
