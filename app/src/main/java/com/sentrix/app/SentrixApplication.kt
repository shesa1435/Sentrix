package com.sentrix.app

import android.app.Application
import androidx.hilt.work.HiltWorkerFactory
import androidx.work.Configuration
import com.sentrix.app.intelligence.feed.PhishingFeedSyncScheduler
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncScheduler
import dagger.Lazy
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject

@HiltAndroidApp
class SentrixApplication : Application(), Configuration.Provider {

    @Inject
    lateinit var workerFactory: HiltWorkerFactory

    @Inject
    lateinit var syncScheduler: Lazy<PhishingFeedSyncScheduler>

    @Inject
    lateinit var googleSafeBrowsingSyncScheduler: Lazy<GoogleSafeBrowsingSyncScheduler>

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .build()

    override fun onCreate() {
        super.onCreate()
        syncScheduler.get().ensurePeriodicSyncScheduled()
        googleSafeBrowsingSyncScheduler.get().syncScheduleWithConsent()
    }
}
