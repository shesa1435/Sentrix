package com.sentrix.app.di

import android.content.Context
import androidx.room.Room
import com.sentrix.app.database.ScanAnnotationDao
import com.sentrix.app.database.ScanResultDao
import com.sentrix.app.database.SentrixDatabase
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {
    private const val DATABASE_NAME = "sentrix.db"

    @Provides
    @Singleton
    fun provideSentrixDatabase(
        @ApplicationContext context: Context
    ): SentrixDatabase =
        Room.databaseBuilder(
            context,
            SentrixDatabase::class.java,
            DATABASE_NAME
        )
            .addMigrations(SentrixDatabase.MIGRATION_1_2)
            .build()

    @Provides
    fun provideScanResultDao(database: SentrixDatabase): ScanResultDao =
        database.scanResultDao()

    @Provides
    fun provideScanAnnotationDao(database: SentrixDatabase): ScanAnnotationDao =
        database.scanAnnotationDao()
}
