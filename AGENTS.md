# AGENTS.md — Sentrix

## 1. Project Overview

**Project:** Sentrix  
**Platform:** Android  
**Language:** Kotlin  
**UI:** Jetpack Compose  
**Purpose:** Privacy-first Android cybersecurity assistant.

Sentrix analyzes suspicious URLs and messages locally to identify potential security threats and explain detected indicators.

This file is the shared operating guide for all coding agents working on Sentrix, including Codex, Google Antigravity, and future agents.

All agents must follow these instructions when working in this repository.

---

## 2. Core Development Principles

1. Privacy comes before convenience.
2. Prefer local processing over network-dependent analysis.
3. Keep threat detection deterministic and explainable.
4. Preserve existing architecture unless a change is justified.
5. Avoid unnecessary dependencies and frameworks.
6. Never silently weaken security or privacy protections.
7. Do not duplicate existing implementations.
8. Inspect before editing.
9. Make small, testable changes.
10. Never claim tests passed unless they were actually executed successfully.

---

## 3. Technology Stack

Verified project configuration from the architecture inspection:

- Kotlin: 2.2.10
- Android Gradle Plugin: 9.5.3
- Jetpack Compose
- Material 3
- Gradle Kotlin DSL
- JUnit 4
- Minimum SDK: 31
- Compile SDK: 37
- Target SDK: 37

- Room: 2.8.5 (with KSP 2.3.15)
- Hilt: 2.61 (with KSP 2.3.15)
- WorkManager: 2.12.0 (`androidx-hilt-work` 1.4.0)
- Kotlinx Serialization JSON: 1.9.0

Do not upgrade unrelated dependencies without approval.

---

## 4. Existing Architecture

The approved unified threat-analysis pipeline is:

Input Source → Source-specific Extraction → Normalization → Threat Intelligence Lookup Interface → Threat Indicators → Threat Analyzer → Risk Classifier → Scan Result

Existing components include:

### Analysis

- `analysis/ThreatIndicators.kt`
- `analysis/ThreatAnalyzer.kt`
- `analysis/RiskClassifier.kt`
- `analysis/ScanSource.kt`
- `analysis/ThreatAnalysisPipeline.kt`

### Threat Intelligence Contract, Local Phishing DB & Feed Sync

- `intelligence/ThreatIntelligence.kt`
- `intelligence/local/LocalPhishingModels.kt`
- `intelligence/local/LocalPhishingDatabaseCodec.kt`
- `intelligence/local/LocalPhishingDatabaseStore.kt`
- `intelligence/local/LocalPhishingThreatProvider.kt`
- `intelligence/feed/PhishingFeedModels.kt`
- `intelligence/feed/PhishingFeedParsers.kt`
- `intelligence/feed/PhishingFeedTransport.kt`
- `intelligence/feed/ThreatFeedSyncStatusStore.kt`
- `intelligence/feed/PhishingFeedSyncOrchestrator.kt`
- `intelligence/feed/PhishingFeedSyncWorker.kt`
- `intelligence/feed/PhishingFeedSyncScheduler.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingModels.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingUrlExpressionGenerator.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingRiceDecoder.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingResponseParser.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingTransport.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingStore.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingClient.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingThreatProvider.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingSyncWorker.kt`
- `intelligence/safebrowsing/GoogleSafeBrowsingSyncScheduler.kt`

### Scanners and Normalization

- `scanner/PublicSuffixList.kt` (backed by bundled `resources/sentrix/public_suffix_list.dat`, MPL-2.0)
- `scanner/UrlNormalizer.kt`
- `scanner/UrlScanner.kt`
- `scanner/MessageScanner.kt`

### Domain use cases

- `domain/usecase/AnalyzeUrlUseCase.kt`
- `domain/usecase/AnalyzeMessageUseCase.kt`

### Data models and persistence

- `data/ScanResult.kt`
- `data/ScanAnnotation.kt`
- `data/SavedScan.kt`
- `data/ThreatLevel.kt`
- `data/ScanRepository.kt`
- `data/RoomScanRepository.kt`
- `data/ScanResultMapper.kt`
- `data/ScanPayloadCodec.kt`

### Database foundation

- `database/ScanEntity.kt`
- `database/ScanAnnotationEntity.kt`
- `database/ScanWithAnnotation.kt`
- `database/ScanResultDao.kt`
- `database/ScanAnnotationDao.kt`
- `database/SentrixDatabase.kt`

### Dependency injection and application

- `SentrixApplication.kt`
- `di/DatabaseModule.kt`
- `di/RepositoryModule.kt`
- `di/AnalysisModule.kt`
- `di/ThreatIntelligenceModule.kt`
- `di/DispatcherModule.kt`

### UI

- `ui/viewmodel/ScanViewModel.kt`
- `ui/viewmodel/HistoryViewModel.kt`
- `ui/viewmodel/ThreatFeedSettingsViewModel.kt`
- `ui/screens/home/HomeScreen.kt`
- `ui/screens/scanner/ScannerScreen.kt`
- `ui/screens/scanner/ScanResultScreen.kt`
- `ui/screens/history/HistoryScreen.kt`
- `ui/screens/history/ScanDetailScreen.kt`
- `ui/screens/settings/SettingsScreen.kt`
- `ui/components/BottomNavigationBar.kt`
- `ui/components/SecurityScoreCard.kt`
- `ui/components/QuickActionCard.kt`
- `ui/components/ThreatLevelBadge.kt`
- `ui/components/GoogleSafeBrowsingAttributionCard.kt`
- `ui/navigation/SentrixNavigation.kt`
- `ui/theme/Color.kt`
- `ui/theme/Type.kt`
- `ui/theme/Theme.kt`

The UI and persistence layers must remain separate from threat-analysis logic.

For full end-to-end data flows, Room v2 schema details, DI wiring, testing layout, and Stage 6 readiness gaps, see `docs/ARCHITECTURE.md`.

---

## 5. Threat Analysis Rules

- Scanners extract indicators; they must not implement separate risk scoring.
- `ThreatAnalyzer` and `RiskClassifier` remain the central analysis engine.
- Preserve the existing risk thresholds and confidence calculation unless explicitly approved.
- An absence of detected indicators must not be presented as proof of safety.
- Unknown evidence must remain non-actionable.
- Do not store original user-submitted content in indicator summaries.

Never introduce automatic network lookups or remote analysis without explicit architectural approval.

---

## 6. Privacy Requirements

These rules are mandatory.

Never persist or log:

- Original messages.
- Full submitted URLs.
- Passwords.
- OTPs.
- UPI PINs.
- Authentication secrets.
- Other sensitive user-submitted content.

Store only the minimum structured information needed for the feature.

As approved in Stage 5, `ScanViewModel` automatically persists redacted `ScanResult` summaries locally upon completed scans (`LOW`, `MEDIUM`, `HIGH`, `UNKNOWN`), while `AnalyzeUrlUseCase` and `AnalyzeMessageUseCase` remain strictly decoupled from persistence.

Users must be able to delete saved history.

Saved scan history must remain local to the device and must be excluded from cloud backup and device transfer.

Review backup and data-extraction rules whenever persistence changes.

---

## 7. Current Development Milestone

### Milestone 2 — Core Scanning and Application Integration

Previously completed stages:

- Stage 1: URL Scanner.
- Stage 2: Message Scanner.
- Stage 3: Analysis Integration.

These stages were previously verified with unit tests and debug builds.

### Stage 4 — Local Persistence

Goal: Implement privacy-first local scan history using Room.

Status: **Completed and verified**.

Verified implementation:

- Nine-field `ScanEntity` (`scan_history`) with auto-generated `id` primary key.
- Room database (`SentrixDatabase`, schema v1 exported) with KSP.
- `ScanResultDao` for insert, ordered Flow observation (`analyzedAtEpochMillis DESC, id DESC`), deletion by ID, and clearing all rows.
- `ScanRepository` contract separated from Room implementation.
- `RoomScanRepository` and `SavedScan` supporting explicit save, Flow-based history observation, deletion by ID, and clearing history.
- `ScanResultMapper` and versioned `ScanPayloadCodec` (`version = 1`) storing enum names, preserving explicit zero-weight `UNKNOWN` indicator summaries, converting unrecognized indicator types and threat levels safely to `UNKNOWN`, and excluding malformed or unsupported records.
- Database excluded from cloud backup (`backup_rules.xml`) and device transfer (`data_extraction_rules.xml`) while preserving `allowBackup="true"`.
- No automatic persistence from analysis use cases; no UI or ViewModel integration.
- Verified with `testDebugUnitTest`, `connectedDebugAndroidTest` (all 6 instrumentation tests passed on device `CPH2805 - 16`, including 5 `RoomPersistenceTest` cases), and `assembleDebug`.

### Stage 5A — Hilt and Application Foundation

Goal: Add Hilt dependency injection foundation without modifying Room schema, ViewModels, or UI navigation behavior.

Status: **Completed and verified**.

Verified implementation:

- Hilt `2.61` (`com.google.dagger.hilt.android`, `hilt-android`, `hilt-compiler`) configured with KSP `2.3.15` for AGP `9.5.3` and Kotlin `2.2.10`.
- `SentrixApplication` (`@HiltAndroidApp`) registered in `AndroidManifest.xml`.
- `DatabaseModule` providing singleton `SentrixDatabase` (`sentrix.db`) and `ScanResultDao`.
- `RepositoryModule` providing `ScanPayloadCodec`, `ScanResultMapper`, `RoomScanRepository`, and binding `ScanRepository`.
- `AnalysisModule` providing `RiskClassifier`, `ThreatAnalyzer`, `UrlScanner`, `MessageScanner`, `AnalyzeUrlUseCase`, and `AnalyzeMessageUseCase`.
- `MainActivity` annotated with `@AndroidEntryPoint` while preserving existing UI behavior.
- Verified with Gradle sync, `testDebugUnitTest` (56 unit tests passed), `compileDebugAndroidTestKotlin`, and `assembleDebug`.

### Stage 5B — Room Version 2 and Personal Annotations

Goal: Extend Room to version 2 with personal scan annotations (`scan_annotations`), explicit `Migration(1, 2)`, and cascade deletion without implementing ViewModels or UI.

Status: **Completed and verified**.

Verified implementation:

- Preserved nine-field `ScanEntity` (`scan_history`) unchanged.
- Added `ScanAnnotationEntity` (`scan_annotations`) with `scanId` as primary key and foreign key referencing `scan_history(id)` with `ON DELETE CASCADE` (one annotation per scan).
- Added `ScanAnnotationDao` (upsert, observe by `scanId`, observe all, get by `scanId`, delete by `scanId`) and `ScanWithAnnotation` `@Transaction` queries on `ScanResultDao`.
- Updated `SentrixDatabase` to `version = 2` with exported schema (`2.json`) and explicit `MIGRATION_1_2` (no destructive migration).
- Registered `MIGRATION_1_2` and `ScanAnnotationDao` in `DatabaseModule`; preserved database exclusions in `backup_rules.xml` and `data_extraction_rules.xml`.
- Verified with `testDebugUnitTest` (56 unit tests passed), `connectedDebugAndroidTest` (all 10 instrumentation tests passed on device `CPH2805 - 16`, including `MigrationTestHelper` validation from exported v1 schema to v2, annotation upsert/update, cascade deletion, and clear-all), and `assembleDebug`.

### Stage 5C — Repository Enhancements and ViewModels

Goal: Extend the repository layer for personal annotations and combined history observation, and implement `ScanViewModel` and `HistoryViewModel` without UI screens, navigation, or automatic save triggers.

Status: **Completed and verified**.

Verified implementation:

- Added `ScanAnnotation` and extended `SavedScan` with optional `annotation: ScanAnnotation?`.
- Extended `ScanRepository`, `RoomScanRepository`, `ScanResultMapper`, and `RepositoryModule` to observe scans with annotations (`observeSavedScans()`, `observeSavedScan(id)`), save/update personal `label` and `note` only (deleting empty annotations when both are blank), delete individual scans, and clear all history and annotations while keeping scanner-generated rows immutable.
- Added `DispatcherModule` (`@DefaultDispatcher`, `@IoDispatcher`) and `kotlinx-coroutines-test` (`1.9.0`) test dependency.
- Implemented `ScanViewModel` (`@HiltViewModel`) exposing URL and message scanning states, invoking `AnalyzeUrlUseCase` and `AnalyzeMessageUseCase` independently of `PersistenceStatus`, guarding against duplicate/concurrent saves via `Mutex` + `PersistenceStatus.Saved` (in-memory only; does not guarantee durable exactly-once persistence across process death), and supporting `retrySave()` using the cached `ScanResult` without rerunning analysis.
- Implemented `HistoryViewModel` (`@HiltViewModel`) with `StateFlow<HistoryUiState>` (`WhileSubscribed(5_000)`), threat-level filtering, single-scan observation, personal label/note editing, individual deletion, and clear-all confirmation state.
- Verified with `testDebugUnitTest` (69 unit tests passed, including `ScanViewModelTest`, `HistoryViewModelTest`, and `ScanPersistenceTest`), `connectedDebugAndroidTest` (all 11 instrumentation tests passed on device `CPH2805 - 16`), and `assembleDebug`.

### Stage 5D — Compose Navigation and Dark UI Foundation

Goal: Implement a centralized dark Material 3 cybersecurity theme, bottom navigation (`Home`, `History`, `Settings`), foundational reusable components, and foundational screens without automatic save triggers, scanner logic changes, or database changes.

Status: **Completed and verified**.

Verified implementation:

- Added `androidx-navigation-compose` (`2.10.2`), `androidx-hilt-navigation-compose` (`1.4.0`), and `androidx-lifecycle-runtime-compose` (`2.9.4`), plus custom vector drawable icons (`res/drawable/ic_*.xml`).
- Updated `ui/theme/Color.kt`, `ui/theme/Type.kt`, `ui/theme/Theme.kt`, `res/values/colors.xml`, and `res/values/themes.xml` with a dark Material 3 cybersecurity palette, electric-blue accents, and semantic threat-level tokens (`SentrixTheme.colors`).
- Implemented reusable components `BottomNavigationBar`, `SecurityScoreCard`, `QuickActionCard`, and `ThreatLevelBadge`.
- Implemented `SentrixRoutes`, `SentrixDestination`, and `SentrixApp` in `ui/navigation/SentrixNavigation.kt` with bottom navigation for `Home`, `History`, and `Settings`.
- Implemented `HomeScreen`, `HistoryScreen` (with `collectAsStateWithLifecycle()`, threat-level filtering, delete scan, and clear-all confirmation), and `SettingsScreen` (verified-only privacy claims), and updated `MainActivity` to host `SentrixApp` with dark edge-to-edge styling.
- Verified with `testDebugUnitTest` (70 unit tests passed, including `SentrixNavigationTest`), `compileDebugAndroidTestKotlin`, `connectedDebugAndroidTest` (16 instrumentation tests passed on device `CPH2805 - 16`, including `SentrixUiFoundationTest`), and `assembleDebug`.

### Stage 5E — Functional Completion and UI Redesign

Goal: Complete end-to-end interactive URL and message scanning, results presentation, automatic local persistence of completed scans with retry support, scan detail annotation editing, and a refined dark cybersecurity UI.

Status: **Completed and verified**.

Verified implementation:

- Added `ScannerScreen` (URL/Message segmented toggle, input validation, IME-aware scrolling, local processing state, cached result card) and `ScanResultScreen` (persistence status banner with `Retry Save` and `Details`, risk/confidence progress bars, indicators, explanations, recommendations, and `Edit Note`/`Scan Another` actions).
- Added `ScanDetailScreen` observing individual scans (`HistoryViewModel.observeSavedScan`), displaying immutable findings alongside personal label/note editing (`AnnotationEditorDialog`) and single-scan deletion confirmation.
- Wired `ScanViewModel` to automatically trigger redacted persistence after every completed scan (`LOW`, `MEDIUM`, `HIGH`, `UNKNOWN`) with `Mutex` + `PersistenceStatus.Saved` duplicate-save protection and `retrySave()` using the cached `ScanResult`, while keeping `AnalyzeUrlUseCase`, `AnalyzeMessageUseCase`, and failed/cancelled scans free of persistence.
- Redesigned `HomeScreen`, `HistoryScreen`, `SettingsScreen`, `SecurityScoreCard` (custom Canvas threat posture gauge), `QuickActionCard` (`CompactQuickActionTile`), `ThreatLevelBadge` (single-line, zero wrapping), and `SentrixNavigation` (`SCAN_FLOW` scoped `ScanViewModel` + `SCAN_DETAIL` route); fixed `HistoryScreen` filter chip horizontal clipping, bottom navigation scroll insets across tab screens, `ScanDetailScreen` / `ScannerScreen` / `ScanResultScreen` toolbar dividers and `contentWindowInsets`, and singular/plural grammar in `ThreatAnalyzer` and `HistoryScreen`.
- Verified with `testDebugUnitTest` (74 unit tests passed), `connectedDebugAndroidTest` (21 instrumentation tests passed on device `CPH2805 - 16`), `assembleDebug`, Compose Previews (`360dp` and `300dp`), and live device runs with captured screenshots across Home, Scanner (URL and Message), Results, Scan Details, History, and Settings.

---

### Milestone 3 — Unified Protection & Hybrid Phishing Intelligence (Stage 6)

Status: **Stages 6A, 6D, 6E, and 6E.1 complete and verified; Stages 6B–6C and 6F–6I planned (not yet implemented)**.

**Rule:** Do not implement any Stage 6B, 6C, or 6F–6I code, Gradle dependencies, permissions, or database changes until the specific stage is explicitly authorized by the user.

### Stage 6A — Unified Architecture and URL Intelligence

Goal: Implement the unified threat-analysis pipeline, URL intelligence/normalization, `ThreatIntelligenceProvider` lookup interface, and multi-source pipeline compatibility without database schema changes or Stage 6D–6I features.

Status: **Completed and verified**.

Verified implementation:

- Added `scanner/UrlNormalizer.kt` for deterministic URL validation, explicit authority/port parsing, hostname normalization, `IDN.toASCII` Unicode/Punycode handling, domain/subdomain extraction (including common two-label public suffixes), default-port normalization (`http:80`, `https:443`), canonicalization (stripping `userInfo` and `#fragment`), structural signals, and SHA-256 `ThreatLookupKeys`.
- Refactored `UrlScanner` (`inspect` + `scan`) and `MessageScanner` (`inspect` + `scan`) to reuse `UrlNormalizer` without duplicating scoring or exposing raw URLs.
- Added `intelligence/ThreatIntelligence.kt` (`ThreatLookupKeys`, `ThreatLookupRequest`, `ThreatIntelligenceProvider`, `ThreatIntelligenceMatch` with mandatory `recordValidated` enforcement) and `ThreatIndicatorType.REPORTED_PHISHING_URL`.
- Added `analysis/ScanSource.kt` (`URL`, `MESSAGE`, `SMS`, `NOTIFICATION`, `QR`, `SCREENSHOT_OCR`) and `analysis/ThreatAnalysisPipeline.kt`, wired into `AnalyzeUrlUseCase.analyze()`, `AnalyzeMessageUseCase.analyze()`, `AnalysisModule` (empty `@Multibinds` provider set), and `ScanViewModel` while preserving Room v2 compatibility and `ScanPayloadCodec` v1.
- Verified with `testDebugUnitTest` (98/98 unit tests passed, including `UrlNormalizerTest`, `ThreatAnalysisPipelineTest`, expanded `UrlScannerTest`, and `ScanPersistenceTest`), `connectedDebugAndroidTest` (21/21 instrumentation tests passed on `CPH2805 - 16`), and `assembleDebug`.

### Stage 6D — Local Phishing Database

Goal: Implement an isolated, integrity-verified offline-first local phishing database (`phishing_intel.db`), upgrade URL registrable-domain parsing with bundled Mozilla PSL data, and register `LocalPhishingThreatProvider` via Hilt without external feed downloads or Room migrations on `sentrix.db`.

Status: **Completed and verified**.

Verified implementation:

- Added `scanner/PublicSuffixList.kt` backed by bundled `app/src/main/resources/sentrix/public_suffix_list.dat` (official Mozilla PSL, MPL-2.0) supporting ICANN + Private sections, wildcard (`*.`), and exception (`!`) rules, and wired it into `UrlNormalizer`.
- Added `intelligence/local/LocalPhishingModels.kt`, `LocalPhishingDatabaseCodec.kt` (`SXDB` v1 binary format with magic header, schema version `1`, SHA-256 payload digest, per-record invariant validation, and zero trailing bytes), `LocalPhishingDatabaseStore.kt` (isolated in `noBackupFilesDir/threat_intel/phishing_intel.db`, staging verification, `ATOMIC_MOVE` replacement, `.bak` rollback, and graceful missing/empty/corrupted DB handling), and `LocalPhishingThreatProvider.kt` (`EXACT_URL`/`HOSTNAME` → `VERIFIED_MATCH`; `REGISTRABLE_DOMAIN` → `SUSPICIOUS_SIGNAL` only).
- Added `di/ThreatIntelligenceModule.kt` binding `LocalPhishingThreatProvider` into `Set<ThreatIntelligenceProvider>` via `@IntoSet` and providing `PublicSuffixList` to `AnalysisModule`.
- Verified with `testDebugUnitTest` (117/117 unit tests passed, including `PublicSuffixListTest`, `LocalPhishingDatabaseTest`, `LocalPhishingThreatProviderPipelineTest`, and updated `UrlNormalizerTest`), `connectedDebugAndroidTest` (23/23 instrumentation tests passed on `CPH2805 - 16`, including `ThreatIntelligenceHiltTest`), and `assembleDebug`.

### Stage 6E — PhishTank and OpenPhish Integration

Goal: Integrate PhishTank and OpenPhish threat-intelligence acquisition, strict HTTPS transport, constrained provenance/trust evaluation, WorkManager background & manual sync, and Settings sync disclosures without uploading user data or violating provider licensing terms.

Status: **Completed and verified**.

Verified implementation:

- Added `PhishingFeedModels.kt` (`PhishingFeedProvider`, `PhishingFeedConfiguration`, `PhishingFeedTrustPolicy`, `FeedAuthenticityLevel`, `FeedProvenanceVerdict`, `FeedSyncMetadata`, `FeedSyncOutcome`), `PhishingFeedParsers.kt` (`PhishTankFeedParser` with bounded GZIP + JSON parsing, `OpenPhishFeedParser` for `feed.txt`, emitting `EXACT_URL` SHA-256 records only with zero raw URLs), and `PhishingFeedTransport.kt` (`HttpsPhishingFeedClient` with allowlisted HTTPS hosts, bounded redirect verification, descriptive `User-Agent`, `ETag`/`304`, `Content-Length` verification, and `429`/`509` handling).
- Configured `app/build.gradle.kts` (`buildConfig = true`) to read optional untracked `sentrix.phishtank.appKey` / `PHISHTANK_APP_KEY` (default `""`, falling back to keyless PhishTank URL) and `sentrix.openphish.writtenPermissionGranted` / `SENTRIX_OPENPHISH_WRITTEN_PERMISSION_GRANTED` (default `false`). Kept OpenPhish Community disabled by default in both `ThreatIntelligenceModule` and `PhishingFeedSyncOrchestrator` due to OpenPhish Community terms restrictions.
- Updated `LocalPhishingThreatProvider` with `PhishingFeedTrustPolicy` so external transport-only feeds emit `SUSPICIOUS_SIGNAL` (PhishTank weight `45`, OpenPhish weight `35`) instead of `VERIFIED_MATCH`, while unrecognized provenance remains non-actionable (`INCONCLUSIVE`, `recordValidated = false`).
- Added `ThreatFeedSyncStatusStore`, `PhishingFeedSyncOrchestrator` (`Mutex`-serialized, cached fallback, last-known-good `phishing_intel.db` preservation), `PhishingFeedSyncWorker` (`@HiltWorker`, max 3 retries), and `PhishingFeedSyncScheduler` (`NetworkType.CONNECTED` Wi-Fi + mobile data, 12h periodic + manual sync, `KEEP` deduplication, 30s exponential backoff); updated `SentrixApplication` (`Configuration.Provider`) and `AndroidManifest.xml` (`INTERNET`, `ACCESS_NETWORK_STATE`, `WorkManagerInitializer` disabled).
- Added `ThreatFeedSettingsViewModel` and updated `SettingsScreen` (`Local Threat Intelligence` card showing DB health, sync status, Wi-Fi & mobile data policy, `"Sync Threat Feeds"` manual trigger, and accurate PhishTank/OpenPhish trust & license disclosures).
- Verified with `testDebugUnitTest` (129/129 unit tests passed), `connectedDebugAndroidTest` (27/27 instrumentation tests passed on `CPH2805 - 16`), and `assembleDebug`.

### Stage 6E.1 — Google Safe Browsing v5 Integration (Opt-In Real-Time URL Reputation)

Goal: Integrate Google Safe Browsing v5 Real-Time Mode as an opt-in, privacy-preserving `ThreatIntelligenceProvider` without uploading full URLs/messages, modifying Room v2 schema, or disrupting Stage 6D/6E local phishing intelligence.

Status: **Completed and verified**.

Verified implementation:

- Configured `app/build.gradle.kts` to read optional untracked `sentrix.googleSafeBrowsing.apiKey` / `GOOGLE_SAFE_BROWSING_API_KEY` (default `""`) into `BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY`.
- Added `GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING`, `GOOGLE_SAFE_BROWSING_MALWARE`, `GOOGLE_SAFE_BROWSING_UNWANTED_SOFTWARE`, and `GOOGLE_SAFE_BROWSING_PHA` (`isGoogleSafeBrowsing`) to `ThreatIndicatorType` while preserving Room v2 and `ScanPayloadCodec` v1 compatibility.
- Implemented `intelligence/safebrowsing/`: Google v5 URL canonicalization & host-suffix/path-prefix SHA-256 expression generation (`GoogleSafeBrowsingUrlExpressionGenerator`), 32-bit/256-bit Golomb-Rice decoding & SHA-256 list checksum verification (`GoogleSafeBrowsingRiceDecoder`), forward-compatible JSON parsing (`GoogleSafeBrowsingResponseParser`), strict `safebrowsing.googleapis.com` HTTPS transport (`HttpsGoogleSafeBrowsingClient`, using `hashes:search` and `hashLists:batchGet` only—never `urls.search`), isolated `noBackupFilesDir/google_safe_browsing/` storage with 24h empty-cache cap and 30-min unsafe freshness enforcement (`GoogleSafeBrowsingStore`), full Real-Time Mode (`gc-32b` + 4-byte threat lists + prefix cache fallback) in `GoogleSafeBrowsingClient`, opt-in `GoogleSafeBrowsingThreatProvider`, and consent-gated `GoogleSafeBrowsingSyncWorker` / `GoogleSafeBrowsingSyncScheduler` (`SentrixApplication`).
- Wired `ThreatIntelligenceModule`, updated `ThreatFeedSettingsViewModel` & `SettingsScreen` (opt-in switch default OFF, pre-enablement false-positive/negative & non-commercial disclosures, API key configured/not-configured status, service state, list counts, manual sync trigger), and added `GoogleSafeBrowsingAttributionCard` (`"Advisory provided by Google"` + threat-type Learn-More links) strictly gated to `ThreatIndicatorType.isGoogleSafeBrowsing` on `ScanResultScreen` and `ScanDetailScreen`.
- Verified with `testDebugUnitTest` (145/145 unit tests passed), `connectedDebugAndroidTest` (33/33 instrumentation tests passed on `CPH2805 - 16`), and `assembleDebug`.

#### Finalized Implementation Order

1. **Stage 6A** — Unified Architecture and URL Intelligence (**Completed and verified**)
2. **Stage 6D** — Local Phishing Database (**Completed and verified**)
3. **Stage 6E** — PhishTank and OpenPhish Integration (**Completed and verified**)
4. **Stage 6E.1** — Google Safe Browsing v5 Integration (**Completed and verified**)
5. **Stage 6B** — Default SMS Application (**Planned**)
6. **Stage 6C** — Automatic Message Protection (**Planned**)
7. **Stage 6F** — QR Analyzer (**Planned**)
8. **Stage 6G** — Screenshot Analyzer (**Planned**)
9. **Stage 6H** — Optional Online Reputation (**Planned**)
10. **Stage 6I** — Integration and Release Verification (**Planned**)

#### Finalized Technical & Product Decisions (Planned)

- **Core stack:** Kotlin + Jetpack Compose + existing Hilt + Room/SQLite.
- **Threat-feed synchronization:** WorkManager background sync (Wi-Fi and mobile data) plus manual updates, with integrity verification and safe atomic installation.
- **Hybrid intelligence:** Local-first threat analysis combining a local phishing database (PhishTank and OpenPhish evaluated as feed providers) with existing offline `UrlScanner` heuristics, plus optional user-opt-in online reputation lookup configured through Settings.
- **Messaging protection:** Sentrix can serve as the Default SMS application (Stage 6B); other messaging apps use Notification Access + manual scanning (Stage 6C).
- **QR & Screenshot analyzers:** Custom CameraX + ML Kit QR scanner (Stage 6F) and bundled on-device ML Kit OCR (Stage 6G), keeping `ThreatAnalyzer` and `RiskClassifier` central.

#### Stage 6 Privacy & Safety Rules

- Never auto-open suspicious URLs.
- Never persist complete submitted URLs, raw messages, OTPs, passwords, or UPI PINs in threat history.
- Process QR codes and screenshot OCR strictly locally on-device.
- Never auto-connect to Wi-Fi networks parsed from QR payloads.
- Never access private databases of other messaging apps.
- Online reputation checks must respect explicit user consent in Settings.
- Threat-feed synchronization must never upload personal messages or scan history.
- Never replace an active threat database with an unverified or invalid feed.
- Preserve existing `scan_history` and `scan_annotations` compatibility across migrations.

---

## 8. Architecture Restrictions

Do not introduce these without explicit approval:

- Koin.
- DataStore.
- Networking frameworks (except `HttpsURLConnection` / `WorkManager` within explicitly approved Stage 6E feed-sync or consent-gated Stage 6H reputation lookup).
- CameraX or ML Kit dependencies (until Stages 6F and 6G are explicitly approved).
- Cloud databases.
- Remote AI services.
- Unnecessary abstraction layers.

Hilt (`2.61` with KSP) is approved as of Stage 5.

Do not integrate persistence into `AnalyzeUrlUseCase` or `AnalyzeMessageUseCase` unless a later stage explicitly approves it.

---

## 9. Testing Requirements

Preserve existing scanner and analysis tests.

For persistence, verify:

- Serialization and deserialization.
- JSON payload version handling.
- Unknown enum handling.
- Malformed payload handling.
- Entity-to-domain mapping.
- Privacy and sensitive-data exclusion.
- Room insert and delete behavior.
- History ordering.
- Flow emissions.
- Repository behavior.

Use an in-memory Room database for database instrumentation tests.

### Build and test commands

Run from the repository root on Windows:

```powershell
.\gradlew.bat testDebugUnitTest
```

If an emulator or device is available:

```powershell
.\gradlew.bat connectedDebugAndroidTest
```

Build the application:

```powershell
.\gradlew.bat assembleDebug
```

Report the actual result of every command.

---

## 10. Git Safety

Before making changes:

```powershell
git status --short
git log -5 --oneline
```

Rules:

- Do not overwrite unrelated user changes.
- Do not reset or clean the repository without permission.
- Do not force-push.
- Do not delete existing work.
- Do not commit or push unless explicitly requested.
- Keep changes scoped to the requested task.

---

## 11. Agent Handoff Protocol

When switching between coding agents:

1. Read this AGENTS.md first.
2. Inspect the actual repository state.
3. Read relevant source files.
4. Check Git status and recent commits.
5. Identify the previous agent's unfinished work.
6. Continue without duplicating existing changes.
7. Run relevant tests.
8. Report exact files created, modified, and deleted.
9. Report test results and remaining issues.
10. Update this document only when project architecture or milestone status has been verified to change.

Never trust a previous agent's completion claim without checking the source code.

---

## 12. Required Final Report

At the end of every implementation task, report:

### Implementation
- What was implemented.
- Important architectural decisions.

### Files
- Files created.
- Files modified.
- Files deleted, if any.

### Verification
- Tests executed.
- Build results.
- Failures and warnings.

### Privacy
- Any privacy-sensitive behavior introduced or changed.

### Remaining Work
- Incomplete tasks.
- Known limitations.
- Recommended next step.

Do not proceed to another milestone or stage without user approval.

---

**Project rule:** Inspect carefully, implement narrowly, preserve privacy, verify everything, and leave the repository in a clear state for the next agent.