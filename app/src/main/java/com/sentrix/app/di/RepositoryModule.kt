package com.sentrix.app.di

import com.sentrix.app.data.RoomScanRepository
import com.sentrix.app.data.ScanPayloadCodec
import com.sentrix.app.data.ScanRepository
import com.sentrix.app.data.ScanResultMapper
import com.sentrix.app.database.ScanAnnotationDao
import com.sentrix.app.database.ScanResultDao
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class RepositoryModule {
    @Binds
    @Singleton
    abstract fun bindScanRepository(repository: RoomScanRepository): ScanRepository

    companion object {
        @Provides
        @Singleton
        fun provideScanPayloadCodec(): ScanPayloadCodec = ScanPayloadCodec()

        @Provides
        @Singleton
        fun provideScanResultMapper(codec: ScanPayloadCodec): ScanResultMapper =
            ScanResultMapper(codec)

        @Provides
        @Singleton
        fun provideRoomScanRepository(
            scanResultDao: ScanResultDao,
            scanAnnotationDao: ScanAnnotationDao,
            mapper: ScanResultMapper
        ): RoomScanRepository = RoomScanRepository(
            scanResultDao = scanResultDao,
            scanAnnotationDao = scanAnnotationDao,
            mapper = mapper
        )
    }
}
