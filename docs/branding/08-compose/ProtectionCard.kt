package fr.pepouz.design

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.unit.dp

enum class ProtectionState { Active, Paused, Error, Inactive }

@Composable
fun ProtectionCard(state: ProtectionState, onAction: () -> Unit, modifier: Modifier = Modifier) {
    val title = when(state) {
        ProtectionState.Active -> "Vous êtes pépouz’ !"
        ProtectionState.Paused -> "Le blocage est en pause."
        ProtectionState.Error -> "Le blocage est indisponible"
        ProtectionState.Inactive -> "Activez le blocage"
    }
    val action = when(state) {
        ProtectionState.Active -> "Faire une pause"
        ProtectionState.Error -> "Réessayer"
        else -> "Activer le blocage"
    }
    Card(modifier = modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
        Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(16.dp))
            Button(onClick = onAction, modifier = Modifier.heightIn(min = 48.dp)) { Text(action) }
        }
    }
}
