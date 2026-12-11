package com.sentrix.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.sentrix.app.R
import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConstants
import com.sentrix.app.ui.theme.SentrixTheme

/**
 * Displays mandatory Google Safe Browsing attribution and threat-type Learn-More links.
 *
 * Strictly gated: renders ONLY when [indicators] contains at least one
 * [ThreatIndicatorType.isGoogleSafeBrowsing] indicator. Never rendered for PhishTank-only,
 * local-DB-only, or offline heuristic scans.
 */
@Composable
fun GoogleSafeBrowsingAttributionCard(
    indicators: List<ThreatIndicator>,
    modifier: Modifier = Modifier
) {
    val gsbTypes = indicators
        .map { it.type }
        .filter { it.isGoogleSafeBrowsing }
        .distinct()

    if (gsbTypes.isEmpty()) return

    val uriHandler = LocalUriHandler.current

    val learnMoreLinks = buildList {
        if (ThreatIndicatorType.GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING in gsbTypes) {
            add(
                "Learn more about Social Engineering" to
                    GoogleSafeBrowsingConstants.LEARN_MORE_SOCIAL_ENGINEERING_URL
            )
        }
        if (ThreatIndicatorType.GOOGLE_SAFE_BROWSING_MALWARE in gsbTypes ||
            ThreatIndicatorType.GOOGLE_SAFE_BROWSING_UNWANTED_SOFTWARE in gsbTypes
        ) {
            add(
                "Learn more about Malware & Unwanted Software" to
                    GoogleSafeBrowsingConstants.LEARN_MORE_MALWARE_URL
            )
        }
        if (ThreatIndicatorType.GOOGLE_SAFE_BROWSING_PHA in gsbTypes) {
            add(
                "Learn more about Potentially Harmful Apps" to
                    GoogleSafeBrowsingConstants.LEARN_MORE_PHA_URL
            )
        }
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_info_outline),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "Safe Browsing Advisory",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            Text(
                text = "Online reputation checks indicate this destination may be unsafe or suspected of deceptive behavior. False positives and false negatives can occur; verify independently before proceeding.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            HorizontalDivider(color = SentrixTheme.colors.subtleBorder)

            TextButton(
                onClick = { uriHandler.openUri(GoogleSafeBrowsingConstants.ADVISORY_URL) },
                contentPadding = PaddingValues(horizontal = 0.dp, vertical = 4.dp)
            ) {
                Text(
                    text = "Advisory provided by Google",
                    style = MaterialTheme.typography.labelLarge
                )
            }

            learnMoreLinks.forEach { (label, url) ->
                TextButton(
                    onClick = { uriHandler.openUri(url) },
                    contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp)
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium
                    )
                }
            }
            Spacer(modifier = Modifier.size(0.dp))
        }
    }
}
