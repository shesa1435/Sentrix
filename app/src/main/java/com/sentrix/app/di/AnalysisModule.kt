package com.sentrix.app.di

import com.sentrix.app.analysis.RiskClassifier
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlScanner
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.Multibinds
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class AnalysisModule {
    @Multibinds
    abstract fun bindThreatIntelligenceProviders(): Set<ThreatIntelligenceProvider>

    companion object {
        @Provides
        @Singleton
        fun provideRiskClassifier(): RiskClassifier = RiskClassifier()

        @Provides
        @Singleton
        fun provideThreatAnalyzer(riskClassifier: RiskClassifier): ThreatAnalyzer =
            ThreatAnalyzer(riskClassifier)

        @Provides
        @Singleton
        fun provideUrlNormalizer(publicSuffixList: PublicSuffixList): UrlNormalizer =
            UrlNormalizer(publicSuffixList)

        @Provides
        @Singleton
        fun provideUrlScanner(urlNormalizer: UrlNormalizer): UrlScanner =
            UrlScanner(urlNormalizer)

        @Provides
        @Singleton
        fun provideMessageScanner(urlScanner: UrlScanner): MessageScanner =
            MessageScanner(urlScanner)

        @Provides
        @Singleton
        fun provideThreatAnalysisPipeline(
            urlScanner: UrlScanner,
            messageScanner: MessageScanner,
            threatAnalyzer: ThreatAnalyzer,
            intelligenceProviders: Set<@JvmSuppressWildcards ThreatIntelligenceProvider>
        ): ThreatAnalysisPipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = messageScanner,
            threatAnalyzer = threatAnalyzer,
            intelligenceProviders = intelligenceProviders.sortedBy { it.providerId }
        )

        @Provides
        @Singleton
        fun provideAnalyzeUrlUseCase(
            urlScanner: UrlScanner,
            threatAnalyzer: ThreatAnalyzer,
            pipeline: ThreatAnalysisPipeline
        ): AnalyzeUrlUseCase = AnalyzeUrlUseCase(urlScanner, threatAnalyzer, pipeline)

        @Provides
        @Singleton
        fun provideAnalyzeMessageUseCase(
            messageScanner: MessageScanner,
            threatAnalyzer: ThreatAnalyzer,
            pipeline: ThreatAnalysisPipeline
        ): AnalyzeMessageUseCase = AnalyzeMessageUseCase(messageScanner, threatAnalyzer, pipeline)
    }
}
