package com.sentrix.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.ui.theme.SentrixTheme

@Composable
fun ThreatLevelBadge(
    threatLevel: ThreatLevel,
    modifier: Modifier = Modifier,
    compact: Boolean = false
) {
    val palette = when (threatLevel) {
        ThreatLevel.LOW -> SentrixTheme.colors.lowRisk
        ThreatLevel.MEDIUM -> SentrixTheme.colors.mediumRisk
        ThreatLevel.HIGH -> SentrixTheme.colors.highRisk
        ThreatLevel.UNKNOWN -> SentrixTheme.colors.unknownRisk
    }

    val label = when (threatLevel) {
        ThreatLevel.LOW -> "Low Risk"
        ThreatLevel.MEDIUM -> "Medium Risk"
        ThreatLevel.HIGH -> "High Risk"
        ThreatLevel.UNKNOWN -> "Unknown"
    }

    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = palette.container,
        border = BorderStroke(1.dp, palette.border)
    ) {
        Row(
            modifier = Modifier.padding(
                horizontal = if (compact) 9.dp else 12.dp,
                vertical = if (compact) 4.dp else 6.dp
            ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(if (compact) 6.dp else 7.dp)
                    .clip(CircleShape)
                    .background(palette.accent)
            )
            Text(
                text = label,
                style = if (compact) {
                    MaterialTheme.typography.labelSmall
                } else {
                    MaterialTheme.typography.labelMedium
                },
                color = palette.onContainer,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun ThreatLevelBadgePreview() {
    SentrixTheme {
        Row(
            modifier = Modifier.padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            ThreatLevelBadge(threatLevel = ThreatLevel.HIGH)
            ThreatLevelBadge(threatLevel = ThreatLevel.MEDIUM)
            ThreatLevelBadge(threatLevel = ThreatLevel.LOW)
            ThreatLevelBadge(threatLevel = ThreatLevel.UNKNOWN)
        }
    }
}
