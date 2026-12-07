package com.sentrix.app.di

import com.sentrix.app.analysis.RiskClassifier
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.UrlScanner
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object AnalysisModule {
    @Provides
    @Singleton
    fun provideRiskClassifier(): RiskClassifier = RiskClassifier()

    @Provides
    @Singleton
    fun provideThreatAnalyzer(riskClassifier: RiskClassifier): ThreatAnalyzer =
        ThreatAnalyzer(riskClassifier)

    @Provides
    @Singleton
    fun provideUrlScanner(): UrlScanner = UrlScanner()

    @Provides
    @Singleton
    fun provideMessageScanner(urlScanner: UrlScanner): MessageScanner =
        MessageScanner(urlScanner)

    @Provides
    @Singleton
    fun provideAnalyzeUrlUseCase(
        urlScanner: UrlScanner,
        threatAnalyzer: ThreatAnalyzer
    ): AnalyzeUrlUseCase = AnalyzeUrlUseCase(urlScanner, threatAnalyzer)

    @Provides
    @Singleton
    fun provideAnalyzeMessageUseCase(
        messageScanner: MessageScanner,
        threatAnalyzer: ThreatAnalyzer
    ): AnalyzeMessageUseCase = AnalyzeMessageUseCase(messageScanner, threatAnalyzer)
}
