package com.sentrix.app.di

import android.content.Context
import androidx.work.WorkManager
import com.sentrix.app.BuildConfig
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.feed.HttpsPhishingFeedClient
import com.sentrix.app.intelligence.feed.OpenPhishFeedParser
import com.sentrix.app.intelligence.feed.PhishTankFeedParser
import com.sentrix.app.intelligence.feed.PhishingFeedConfiguration
import com.sentrix.app.intelligence.feed.PhishingFeedParser
import com.sentrix.app.intelligence.feed.PhishingFeedProvider
import com.sentrix.app.intelligence.feed.PhishingFeedSyncOrchestrator
import com.sentrix.app.intelligence.feed.PhishingFeedSyncScheduler
import com.sentrix.app.intelligence.feed.PhishingFeedTransport
import com.sentrix.app.intelligence.feed.ThreatFeedSyncStatusStore
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.LocalPhishingThreatProvider
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingClient
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConfig
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingStore
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncScheduler
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingThreatProvider
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingTransport
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingUrlExpressionGenerator
import com.sentrix.app.intelligence.safebrowsing.HttpsGoogleSafeBrowsingClient
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoSet
import kotlinx.coroutines.CoroutineDispatcher
import java.io.File
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class ThreatIntelligenceModule {
    @Binds
    @IntoSet
    abstract fun bindLocalPhishingThreatProvider(
        provider: LocalPhishingThreatProvider
    ): ThreatIntelligenceProvider

    @Binds
    @IntoSet
    abstract fun bindGoogleSafeBrowsingThreatProvider(
        provider: GoogleSafeBrowsingThreatProvider
    ): ThreatIntelligenceProvider

    companion object {
        private const val THREAT_INTEL_DIR = "threat_intel"
        private const val PHISHING_DB_FILE = "phishing_intel.db"
        private const val GOOGLE_SAFE_BROWSING_DIR = "google_safe_browsing"

        @Provides
        @Singleton
        fun providePublicSuffixList(): PublicSuffixList = PublicSuffixList.default()

        @Provides
        @Singleton
        fun provideThreatIntelDirectory(
            @ApplicationContext context: Context
        ): File = File(context.noBackupFilesDir, THREAT_INTEL_DIR)

        @Provides
        @Singleton
        fun provideLocalPhishingDatabaseStore(
            threatIntelDirectory: File
        ): LocalPhishingDatabaseStore = LocalPhishingDatabaseStore(
            databaseFile = File(threatIntelDirectory, PHISHING_DB_FILE)
        )

        @Provides
        @Singleton
        fun provideLocalPhishingThreatProvider(
            databaseStore: LocalPhishingDatabaseStore,
            @IoDispatcher ioDispatcher: CoroutineDispatcher
        ): LocalPhishingThreatProvider = LocalPhishingThreatProvider(
            databaseStore = databaseStore,
            ioDispatcher = ioDispatcher
        )

        @Provides
        @Singleton
        fun providePhishingFeedConfiguration(): PhishingFeedConfiguration =
            PhishingFeedConfiguration(
                phishtankAppKey = BuildConfig.PHISHTANK_APP_KEY,
                openPhishWrittenPermissionGranted = BuildConfig.OPENPHISH_WRITTEN_PERMISSION_GRANTED
            )

        @Provides
        @Singleton
        fun providePhishingFeedTransport(
            @IoDispatcher ioDispatcher: CoroutineDispatcher
        ): PhishingFeedTransport = HttpsPhishingFeedClient(ioDispatcher = ioDispatcher)

        @Provides
        @Singleton
        fun providePhishTankFeedParser(
            urlNormalizer: UrlNormalizer
        ): PhishTankFeedParser = PhishTankFeedParser(urlNormalizer)

        @Provides
        @Singleton
        fun provideOpenPhishFeedParser(
            urlNormalizer: UrlNormalizer
        ): OpenPhishFeedParser = OpenPhishFeedParser(urlNormalizer)

        @Provides
        @Singleton
        fun provideThreatFeedSyncStatusStore(
            threatIntelDirectory: File
        ): ThreatFeedSyncStatusStore = ThreatFeedSyncStatusStore(threatIntelDirectory)

        @Provides
        @Singleton
        fun providePhishingFeedSyncOrchestrator(
            transport: PhishingFeedTransport,
            phishtankFeedParser: PhishTankFeedParser,
            openPhishFeedParser: OpenPhishFeedParser,
            databaseStore: LocalPhishingDatabaseStore,
            statusStore: ThreatFeedSyncStatusStore,
            feedConfiguration: PhishingFeedConfiguration
        ): PhishingFeedSyncOrchestrator {
            val registeredParsers: List<PhishingFeedParser> = buildList {
                if (feedConfiguration.isEnabled(PhishingFeedProvider.PHISHTANK)) {
                    add(phishtankFeedParser)
                }
                if (feedConfiguration.isEnabled(PhishingFeedProvider.OPENPHISH)) {
                    add(openPhishFeedParser)
                }
            }
            return PhishingFeedSyncOrchestrator(
                transport = transport,
                parsers = registeredParsers,
                databaseStore = databaseStore,
                statusStore = statusStore,
                feedConfiguration = feedConfiguration
            )
        }

        @Provides
        @Singleton
        fun provideWorkManager(
            @ApplicationContext context: Context
        ): WorkManager = WorkManager.getInstance(context)

        @Provides
        @Singleton
        fun providePhishingFeedSyncScheduler(
            workManager: WorkManager,
            statusStore: ThreatFeedSyncStatusStore,
            databaseStore: LocalPhishingDatabaseStore,
            feedConfiguration: PhishingFeedConfiguration
        ): PhishingFeedSyncScheduler = PhishingFeedSyncScheduler(
            workManager = workManager,
            statusStore = statusStore,
            databaseStore = databaseStore,
            feedConfiguration = feedConfiguration
        )

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingConfig(): GoogleSafeBrowsingConfig =
            GoogleSafeBrowsingConfig(apiKey = BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY)

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingUrlExpressionGenerator(
            publicSuffixList: PublicSuffixList
        ): GoogleSafeBrowsingUrlExpressionGenerator =
            GoogleSafeBrowsingUrlExpressionGenerator(publicSuffixList)

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingStore(
            @ApplicationContext context: Context,
            config: GoogleSafeBrowsingConfig
        ): GoogleSafeBrowsingStore = GoogleSafeBrowsingStore(
            baseDirectory = File(context.noBackupFilesDir, GOOGLE_SAFE_BROWSING_DIR),
            config = config
        )

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingTransport(
            @IoDispatcher ioDispatcher: CoroutineDispatcher
        ): GoogleSafeBrowsingTransport = HttpsGoogleSafeBrowsingClient(ioDispatcher = ioDispatcher)

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingClient(
            config: GoogleSafeBrowsingConfig,
            store: GoogleSafeBrowsingStore,
            transport: GoogleSafeBrowsingTransport,
            expressionGenerator: GoogleSafeBrowsingUrlExpressionGenerator
        ): GoogleSafeBrowsingClient = GoogleSafeBrowsingClient(
            config = config,
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator
        )

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingThreatProvider(
            client: GoogleSafeBrowsingClient,
            @IoDispatcher ioDispatcher: CoroutineDispatcher
        ): GoogleSafeBrowsingThreatProvider = GoogleSafeBrowsingThreatProvider(
            client = client,
            ioDispatcher = ioDispatcher
        )

        @Provides
        @Singleton
        fun provideGoogleSafeBrowsingSyncScheduler(
            workManager: WorkManager,
            store: GoogleSafeBrowsingStore,
            config: GoogleSafeBrowsingConfig
        ): GoogleSafeBrowsingSyncScheduler = GoogleSafeBrowsingSyncScheduler(
            workManager = workManager,
            store = store,
            config = config
        )
    }
}
