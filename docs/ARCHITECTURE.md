# Sentrix Architecture

This document describes the verified, currently implemented architecture of **Sentrix** (through **Stage 6E.1**) and outlines the remaining **Stage 6** architecture roadmap. Sections marked **Planned (Not Yet Implemented)** describe future Stage 6 work that must not be implemented until each corresponding stage is explicitly approved.

---

## 1. Verified Technology Stack & Build Configuration

| Area | Verified Configuration |
| --- | --- |
| Application ID / Namespace | `com.sentrix.app` |
| Language & Compiler | Kotlin `2.2.10` (`kotlin.code.style=official`), Java `11` bytecode target |
| Android Gradle Plugin / Gradle | AGP `9.5.3`, Gradle `9.6.0`, JVM Daemon Toolchain `25` |
| SDK Targets | `minSdk = 31`, `compileSdk = 37`, `targetSdk = 37` |
| UI Toolkit | Jetpack Compose (BOM `2026.02.01`), Material 3, edge-to-edge dark theme |
| Navigation & Lifecycle | `androidx.navigation:navigation-compose` (`2.10.2`), `androidx.hilt:hilt-navigation-compose` (`1.4.0`), `androidx.lifecycle:lifecycle-runtime-compose` (`2.9.4`) |
| Dependency Injection | Hilt `2.61` with KSP `2.3.15` |
| Persistence & Serialization | Room `2.8.5` (schema v2 exported to `app/schemas/`), `kotlinx-serialization-json` `1.9.0` |
| Background Feed Sync | `androidx.work:work-runtime-ktx` `2.12.0`, `androidx.hilt:hilt-work` `1.4.0`, `HttpsURLConnection` (strict HTTPS) |
| Testing | JUnit `4.13.2`, `kotlinx-coroutines-test` `1.9.0`, `androidx.room:room-testing` `2.8.5`, `androidx.work:work-testing` `2.12.0`, Compose UI Test, AndroidX JUnit `1.1.5`, Espresso `3.5.1` |
| Release Optimization | `optimization.enable = true`, `packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")`, `app/src/main/keepRules/rules.keep` |
| Manifest & Permissions | Single exported launcher `MainActivity` (`adjustResize`), `SentrixApplication` (`Configuration.Provider` with `WorkManagerInitializer` disabled for `HiltWorkerFactory`), `allowBackup="true"` with database backup/transfer exclusions, `INTERNET` and `ACCESS_NETWORK_STATE` (feed sync only; 0 runtime/special permissions declared) |

---

## 2. Package Structure & Responsibilities

All production source lives under `app/src/main/java/com/sentrix/app/`:

- **`analysis/`** — Pure Kotlin threat-analysis engine and unified pipeline with no Android or UI dependencies:
  - `ThreatIndicators.kt`: `EvidenceCategory`, `ThreatIndicatorType` (17 types including `REPORTED_PHISHING_URL` and 4 `GOOGLE_SAFE_BROWSING_*` types with `isGoogleSafeBrowsing`), `ThreatIndicator`, and `ThreatIndicators` (aggregate risk score capped at `100`, max-weight-per-type deduplication, actionable counts).
  - `RiskClassifier.kt`: Deterministic rule-based severity classification (`UNKNOWN`, `LOW`, `MEDIUM`, `HIGH`) and confidence calculation (`0.0..0.90`).
  - `ThreatAnalyzer.kt`: Converts `ScanTargetType` + `ThreatIndicators` into an explainable, privacy-preserving `ScanResult`.
  - `ScanSource.kt`: `ScanSource` (`URL`, `MESSAGE`, `SMS`, `NOTIFICATION`, `QR`, `SCREENSHOT_OCR`) and `ScanInput` (`Url`, `Message`, `Structured`) decoupling pipeline source origin from persisted `ScanTargetType`.
  - `ThreatAnalysisPipeline.kt`: Unified pipeline orchestrating extraction, normalization, `ThreatIntelligenceProvider` queries (including `recordValidated` guard), indicator merging, `ThreatAnalyzer`, and `RiskClassifier`.
- **`intelligence/`** — Threat-intelligence contracts and offline local phishing database:
  - `ThreatIntelligence.kt`: `ThreatLookupKeys` (normalized keys + UTF-8 SHA-256 hashes), `ThreatLookupRequest`, `ThreatIntelligenceSourceType`, `ThreatIntelligenceVerdict`, `ThreatIntelligenceMatch` (`recordValidated` flag), `LookupStatus`, `ThreatIntelligenceResult`, and `ThreatIntelligenceProvider`.
  - `local/LocalPhishingModels.kt`: `PhishingMatchScope` (`EXACT_URL`, `HOSTNAME`, `REGISTRABLE_DOMAIN`), `PhishingThreatCategory`, `PhishingRecordStatus`, `PhishingIndicatorRecord`, `PhishingDatabaseMetadata`, `PhishingDatabaseHealth`, `PhishingRecordValidator`, and `PhishingRecordBuilder`.
  - `local/LocalPhishingDatabaseCodec.kt`: `SXDB` v1 binary snapshot encoder/decoder with magic header (`"SXDB"`), schema version (`1`), SHA-256 payload digest validation, per-record invariant checks, and zero-trailing-bytes enforcement.
  - `local/LocalPhishingDatabaseStore.kt`: Thread-safe file-backed store (`noBackupFilesDir/threat_intel/phishing_intel.db`), O(1) in-memory SHA-256 hash indices (`exactUrlIndex`, `hostIndex`, `domainIndex`), staging verification, atomic swap (`ATOMIC_MOVE`), and `.bak` rollback.
  - `local/LocalPhishingThreatProvider.kt`: Offline `ThreatIntelligenceProvider` bound via Hilt `@IntoSet`, executing lookups on `@IoDispatcher` with strict scope-to-verdict and provenance-to-trust mapping (`PhishingFeedTrustPolicy`).
  - `feed/PhishingFeedModels.kt`: `PhishingFeedProvider`, `PhishingFeedConfiguration` (key validation & OpenPhish license gate), `PhishingFeedTrustPolicy`, `FeedAuthenticityLevel`, `FeedProvenanceVerdict`, `ProviderSyncSnapshot`, `FeedSyncMetadata`, and `FeedSyncOutcome`.
  - `feed/PhishingFeedParsers.kt`: `PhishTankFeedParser` (bounded GZIP decompression + JSON array streaming, filtering `verified == "yes"` & `online == "yes"`) and `OpenPhishFeedParser` (line-delimited `feed.txt` parser rejecting HTML/JSON/malformed feeds), emitting `EXACT_URL` SHA-256 records only without raw URLs in metadata.
  - `feed/PhishingFeedTransport.kt`: `PhishingFeedTransport` abstraction and `HttpsPhishingFeedClient` (`HttpsURLConnection` with strict HTTPS + allowlisted host checks, bounded manual redirect verification, descriptive `User-Agent`, `ETag`/`304` support, `Content-Length` integrity check, and `429`/`509` rate-limit classification).
  - `feed/ThreatFeedSyncStatusStore.kt`: Atomic JSON sync metadata (`sync_metadata.json`) and integrity-verified per-provider `SXDB` snapshots (`provider_cache/*.sxdb`) under `noBackupFilesDir/threat_intel/`.
  - `feed/PhishingFeedSyncOrchestrator.kt`: `Mutex`-serialized multi-provider orchestrator handling license gates, `304 Not Modified`, cached fallback on single-provider failure, malformed-feed rejection, and last-known-good `phishing_intel.db` preservation.
  - `feed/PhishingFeedSyncWorker.kt`: `@HiltWorker` `CoroutineWorker` mapping sync outcomes to WorkManager `Result` with bounded retries (`MAX_RETRY_ATTEMPTS = 3`).
  - `feed/PhishingFeedSyncScheduler.kt`: Schedules 12-hour periodic sync (`2h` flex, `ExistingPeriodicWorkPolicy.KEEP`), manual one-time sync (`ExistingWorkPolicy.KEEP`, expedited with non-expedited fallback), `NetworkType.CONNECTED`, 30s exponential backoff, and combined `Flow<ThreatFeedSyncSnapshot>`.
  - `safebrowsing/`: Opt-in Google Safe Browsing v5 Real-Time Mode URL reputation (`GoogleSafeBrowsingModels`, `GoogleSafeBrowsingUrlExpressionGenerator`, `GoogleSafeBrowsingRiceDecoder`, `GoogleSafeBrowsingResponseParser`, `GoogleSafeBrowsingTransport` / `HttpsGoogleSafeBrowsingClient`, `GoogleSafeBrowsingStore`, `GoogleSafeBrowsingClient`, `GoogleSafeBrowsingThreatProvider`, `GoogleSafeBrowsingSyncWorker`, `GoogleSafeBrowsingSyncScheduler`).
- **`scanner/`** — Pure Kotlin deterministic local extractors, PSL parser, and URL normalizer (must not score risk separately or perform network calls):
  - `PublicSuffixList.kt`: Offline Mozilla Public Suffix List rule engine supporting exact, wildcard (`*.`), and exception (`!`) rules across ICANN and Private sections, loading bundled `resources/sentrix/public_suffix_list.dat` (`MPL-2.0`).
  - `UrlNormalizer.kt`: Safe URI & explicit authority parsing, validation, scheme/host normalization, `IDN.toASCII` Unicode/Punycode handling, PSL-backed domain/subdomain extraction, default-port normalization (`http:80`, `https:443`), canonicalization (stripping `userInfo` and `#fragment`, normalizing empty path to `/`), SHA-256 `ThreatLookupKeys`, and `UrlStructuralSignals`.
  - `UrlScanner.kt`: Wraps `UrlNormalizer` via `inspect(urlText): UrlInspectionResult` and `scan(urlText): ThreatIndicators` for user-info segments, IPv4/IPv6 literal hosts, URL shorteners, Punycode/Unicode IDN lookalikes, encoded delimiters, non-web schemes, and malformed/empty URLs (`UNKNOWN`).
  - `MessageScanner.kt`: Scans text for urgency, credential, OTP, UPI PIN, payment, and unofficial APK/malware download patterns (suppressing matches preceded within 48 chars by educational/warning words), extracts unique `http(s)` URLs via `urlScanner.inspect()`, and returns `MessageInspectionResult` / deduplicated `ThreatIndicators`.
- **`domain/usecase/`** — Thin stateless orchestrators decoupled from persistence:
  - `AnalyzeUrlUseCase.kt` (synchronous `invoke` + `suspend fun analyze()` via `ThreatAnalysisPipeline`)
  - `AnalyzeMessageUseCase.kt` (synchronous `invoke` + `suspend fun analyze()` via `ThreatAnalysisPipeline`)
- **`data/`** — Domain models, repository contract, Room mapping, and redacted payload serialization:
  - `ThreatLevel.kt`, `ScanResult.kt` (`ScanTargetType.URL`, `ScanTargetType.MESSAGE`), `ScanAnnotation.kt`, `SavedScan.kt`
  - `ScanRepository.kt`, `RoomScanRepository.kt`
  - `ScanResultMapper.kt`, `ScanPayloadCodec.kt` (`PAYLOAD_VERSION = 1`)
- **`database/`** — Room v2 entities, relation, DAOs, and database definition:
  - `ScanEntity.kt` (`scan_history`), `ScanAnnotationEntity.kt` (`scan_annotations`), `ScanWithAnnotation.kt`
  - `ScanResultDao.kt`, `ScanAnnotationDao.kt`, `SentrixDatabase.kt` (`version = 2`, `MIGRATION_1_2`)
- **`di/`** — Hilt singleton bindings and providers:
  - `DatabaseModule.kt`, `RepositoryModule.kt`, `AnalysisModule.kt`, `ThreatIntelligenceModule.kt`, `DispatcherModule.kt`
- **`ui/`** — Compose presentation layer:
  - `viewmodel/`: `ScanViewModel.kt`, `HistoryViewModel.kt`, `ThreatFeedSettingsViewModel.kt`
  - `navigation/SentrixNavigation.kt`: `SentrixRoutes`, `SentrixDestination`, `SentrixApp`
  - `screens/home/HomeScreen.kt`, `screens/scanner/ScannerScreen.kt`, `screens/scanner/ScanResultScreen.kt`, `screens/history/HistoryScreen.kt`, `screens/history/ScanDetailScreen.kt`, `screens/settings/SettingsScreen.kt`
  - `components/`: `BottomNavigationBar.kt`, `SecurityScoreCard.kt`, `QuickActionCard.kt`, `ThreatLevelBadge.kt`, `GoogleSafeBrowsingAttributionCard.kt`
  - `theme/`: `Color.kt`, `Type.kt`, `Theme.kt`
- **`utils/`**:
  - `Constants.kt`, `DataUtils.kt`, `UrlValidator.kt` — currently empty placeholder `object` declarations.

---

## 3. Core Data Flows (Current Implemented Behavior)

```text
Compose UI (Home / Scanner / Results / History / Details / Settings)
   │                                          ▲
   ▼                                          │ StateFlow / Flow
ViewModels (ScanViewModel / HistoryViewModel) ┤
   │ (@DefaultDispatcher)                     │ (@IoDispatcher)
   ▼                                          ▼
AnalyzeUrlUseCase / AnalyzeMessageUseCase    ScanRepository (RoomScanRepository)
   │                                          │
   ▼                                          ▼
ThreatAnalysisPipeline                       Room v2 (sentrix.db: scan_history + scan_annotations)
   ├── UrlScanner / MessageScanner -> UrlNormalizer (PSL) -> ThreatLookupKeys
   ├── ThreatIntelligenceProvider(s): LocalPhishingThreatProvider -> phishing_intel.db (SXDB v1)
   └── ThreatIndicators -> ThreatAnalyzer -> RiskClassifier -> ScanResult
```

### 3.1 Manual URL Scan
1. User navigates from `HomeScreen` (`onScanUrl`) to `SentrixRoutes.scanner(ScanTargetType.URL)` inside the `SCAN_FLOW` navigation subgraph.
2. `ScannerScreen` enters text via `ScanViewModel.updateInputText` and triggers `ScanViewModel.analyze()`.
3. Blank input sets `ScanUiState.inputError` (`"Enter a URL to analyze."`) and aborts without calling use cases or persistence.
4. On valid non-blank input, `ScanViewModel` sets `AnalysisStatus.Analyzing`, switches to `@DefaultDispatcher` (`Dispatchers.Default`), and invokes `AnalyzeUrlUseCase.analyze(rawInput)` → `ThreatAnalysisPipeline` (`UrlScanner.inspect()` + `UrlNormalizer.parseAndNormalize()` → `ThreatIntelligenceProvider` lookup on valid `ThreatLookupKeys` → `ThreatAnalyzer.analyze(ScanTargetType.URL, indicators)`).
5. On completion, `ScanViewModel` updates `analysisStatus = AnalysisStatus.Completed(scanKey, result)`, sets `pendingResultNavigation = true`, and automatically calls `launchSave(allowRetryFromFailure = false)`.
6. `ScannerScreen` consumes `pendingResultNavigation` and navigates to `SentrixRoutes.RESULTS` (`ScanResultScreen`), sharing the `SCAN_FLOW`-scoped `ScanViewModel`.

### 3.2 Manual Message Scan
1. Same UI/ViewModel pipeline with `ScanTargetType.MESSAGE` and `AnalyzeMessageUseCase.analyze(rawInput)` → `ThreatAnalysisPipeline`.
2. `MessageScanner.inspect()` checks urgency, credential, OTP, UPI PIN, payment, and malware-download regexes (ignoring matches with nearby educational/warning context), extracts distinct `http(s)` URLs, delegates each URL to `UrlScanner.inspect(url)` (which normalizes and validates each URL via `UrlNormalizer`), merges all indicators deduplicated by `ThreatIndicatorType`, and supplies all valid `NormalizedUrl.lookupKeys` to registered `ThreatIntelligenceProvider`s.
3. `ThreatAnalyzer.analyze(ScanTargetType.MESSAGE, indicators)` produces the final `ScanResult`.

### 3.3 Threat Analysis & Classification
1. `ThreatIndicators.riskScore` filters `detected` to `riskWeight > 0`, groups by `ThreatIndicatorType`, takes `maxOf { it.riskWeight }` per type, sums them, and caps at `100`. `UNKNOWN` has `defaultWeight = 0` and is non-actionable.
2. `RiskClassifier.classify` maps `riskScore`: `0` → `UNKNOWN`, `1..29` → `LOW`, `30..59` → `MEDIUM`, `>= 60` → `HIGH`.
3. Confidence is computed independently of severity: `0.0` when there is no actionable evidence; otherwise `min(0.90, 0.30 + (uniqueActionableTypeCount - 1) * 0.15 + (actionableCategoryCount - 1) * 0.10)`.
4. `ThreatAnalyzer` emits deterministic explanations and recommendations. An absence of actionable evidence produces `"This result is not a guarantee that the content is safe."`

### 3.4 Automatic Redacted Persistence & Duplicate Protection
1. `AnalyzeUrlUseCase` and `AnalyzeMessageUseCase` never touch persistence.
2. `ScanViewModel.launchSave` executes on `@IoDispatcher` (`Dispatchers.IO`) inside `saveMutex.withLock`.
3. It checks `PersistenceStatus`: if already `Saved` or `Saving`, or `Failed` without explicit retry, it returns immediately without duplicating the row. (Note: `saveMutex` + `PersistenceStatus.Saved` protects only the active `ScanViewModel` instance in memory and cannot guarantee durable exactly-once persistence across process death.)
4. `RoomScanRepository.save(result)` maps `ScanResult` via `ScanResultMapper.toEntity` and `ScanPayloadCodec` into `ScanEntity` and inserts it via `ScanResultDao.insert` (`OnConflictStrategy.ABORT`).
5. Raw user inputs (original message, full URL, passwords, OTPs, UPI PINs) are absent from `ScanResult`, `ScanEntity`, and `ScanPayloadCodec`.

### 3.5 History Observation & Filtering
1. `HistoryViewModel.uiState` (`StateFlow<HistoryUiState>` with `SharingStarted.WhileSubscribed(5_000L)`) combines `ScanRepository.observeSavedScans()` with local `HistoryControls` (selected `ThreatLevel?` filter, confirmation dialog visibility, annotation editor state, error message).
2. `ScanResultDao.observeAllWithAnnotations()` runs a `@Transaction` query ordered by `analyzedAtEpochMillis DESC, id DESC`.
3. `HistoryScreen` and `HomeScreen` collect `uiState` via `collectAsStateWithLifecycle()`. `HistoryScreen` filters by `All`, `High`, `Medium`, `Low`, or `Unknown`; `HomeScreen` displays the latest scan score in `SecurityScoreCard` and up to 2 recent scans.

### 3.6 Personal Annotation Editing & Deletion
1. `ScanDetailScreen` observes `HistoryViewModel.observeSavedScan(scanId)`.
2. Scanner-generated fields in `scan_history` are **never updated** after insertion.
3. Users edit only personal `label` (`MAX_LABEL_LENGTH = 60`) and `note` (`MAX_NOTE_LENGTH = 500`) in `AnnotationEditorDialog`.
4. `RoomScanRepository.saveAnnotation` trims both fields; if both are empty it deletes any existing row in `scan_annotations`, otherwise it upserts `ScanAnnotationEntity`.
5. Deleting a single scan (`ScanResultDao.deleteById`) removes the `scan_history` row and cascades deletion to `scan_annotations`. Clearing history (`deleteAll()`) removes all rows from both tables.

### 3.7 Room Schema, Migration (1 → 2), & Codec Redaction / Validation
- **`SentrixDatabase` (`sentrix.db`, `version = 2`, `exportSchema = true`)**:
  - `scan_history`: 9 columns (`id`, `targetTypeName`, `analyzedAtEpochMillis`, `threatLevelName`, `confidence`, `riskScore`, `indicatorsPayload`, `explanationsPayload`, `recommendationsPayload`).
  - `scan_annotations`: 4 columns (`scanId` PK, `label`, `note`, `updatedAtEpochMillis`), foreign key `scanId → scan_history(id)` with `ON DELETE CASCADE`.
  - `MIGRATION_1_2` creates `scan_annotations` via SQL; destructive migration is not enabled.
- **`ScanPayloadCodec` (`PAYLOAD_VERSION = 1`)** & **`ScanResultMapper`**:
  - Rejects JSON with missing/unknown keys (`ignoreUnknownKeys = false`), unsupported payload `version`, blank summaries/items, out-of-range weights (`!in 0..100`), or non-zero `UNKNOWN` weights.
  - `ScanResultMapper` excludes malformed rows or unrecognized `ScanTargetType` (`return null`), and downgrades unrecognized `ThreatLevel` or `ThreatIndicatorType` names to `UNKNOWN` (`riskWeight = 0`).
- **Backup & Transfer Exclusions**:
  - Both `app/src/main/res/xml/backup_rules.xml` and `app/src/main/res/xml/data_extraction_rules.xml` declare `<exclude domain="database" path="." />` while keeping `allowBackup="true"`.

### 3.8 Error Handling & Retry
- **Analysis validation & errors**: Blank input sets `inputError`; active `Analyzing` state ignores duplicate `analyze()` or `selectTargetType()` calls; non-cancellation throwables transition `analysisStatus` to `AnalysisStatus.Error` without attempting persistence.
- **Persistence failure & retry**: If `scanRepository.save` fails, `AnalysisStatus.Completed` and the cached `ScanResult` remain intact while `persistenceStatus` becomes `PersistenceStatus.Failed`. Calling `ScanViewModel.retrySave()` (`Retry Save` button in `ScanResultScreen`) persists the cached result without rerunning analysis.
- **History errors**: `observeSavedScans().catch` emits `emptyList()` and surfaces `errorMessage`; failed annotation saves, deletions, or clear-all operations restore loading flags and surface a dismissible `errorMessage`.

---

## 4. Dependency Injection & Navigation Architecture

### Hilt Graph (`SingletonComponent`)
- `SentrixApplication` (`@HiltAndroidApp`, `Configuration.Provider`) initializes `HiltWorkerFactory`, schedules periodic phishing-feed synchronization via `Lazy<PhishingFeedSyncScheduler>`, and aligns Google Safe Browsing v5 WorkManager schedules with user consent via `Lazy<GoogleSafeBrowsingSyncScheduler>`. `MainActivity` (`@AndroidEntryPoint`) hosts Compose UI.
- `DatabaseModule` provides singleton `SentrixDatabase` (`sentrix.db` with `MIGRATION_1_2`), `ScanResultDao`, and `ScanAnnotationDao`.
- `RepositoryModule` provides `ScanPayloadCodec`, `ScanResultMapper`, `RoomScanRepository`, and `@Binds ScanRepository`.
- `AnalysisModule` provides `RiskClassifier`, `ThreatAnalyzer`, `UrlNormalizer`, `UrlScanner`, `MessageScanner`, `Set<ThreatIntelligenceProvider>` (`@Multibinds`), `ThreatAnalysisPipeline`, `AnalyzeUrlUseCase`, and `AnalyzeMessageUseCase`.
- `ThreatIntelligenceModule` provides `PublicSuffixList`, `threatIntelDirectory` (`noBackupFilesDir/threat_intel`), `LocalPhishingDatabaseStore` (`phishing_intel.db`), `LocalPhishingThreatProvider` (`@Binds @IntoSet`), `PhishingFeedConfiguration` (from `BuildConfig`), `PhishingFeedTransport`, `PhishTankFeedParser`, `OpenPhishFeedParser`, `ThreatFeedSyncStatusStore`, `PhishingFeedSyncOrchestrator`, `WorkManager`, `PhishingFeedSyncScheduler`, plus Stage 6E.1 Google Safe Browsing v5 singletons (`GoogleSafeBrowsingConfig`, `GoogleSafeBrowsingUrlExpressionGenerator`, `GoogleSafeBrowsingStore` under `noBackupFilesDir/google_safe_browsing/`, `GoogleSafeBrowsingTransport`, `GoogleSafeBrowsingClient`, `GoogleSafeBrowsingThreatProvider` via `@Binds @IntoSet`, and `GoogleSafeBrowsingSyncScheduler`).
- `DispatcherModule` provides `@DefaultDispatcher` (`Dispatchers.Default`) and `@IoDispatcher` (`Dispatchers.IO`).

### Compose Navigation (`SentrixNavigation.kt`)
- Top-level tabs (`BottomNavigationBar` shown only on tab routes): `HOME` (`home`), `HISTORY` (`history`), `SETTINGS` (`settings`).
- `SCAN_FLOW` nested navigation graph (`scanner/{targetType}` + `results`) shares a single `ScanViewModel` scoped to `SCAN_FLOW` so `ScannerScreen` and `ScanResultScreen` share active scan and persistence state.
- `SCAN_DETAIL` (`scan_detail/{scanId}`) opens `ScanDetailScreen` with `HistoryViewModel`.

---

## 5. Stage 6D — Local Phishing Database Architecture

### 5.1 Storage Format & Isolation (`phishing_intel.db`)
- **Isolated from `sentrix.db`:** Stored in `context.noBackupFilesDir/threat_intel/phishing_intel.db` (excluded from Android cloud backup and device transfer by `noBackupFilesDir`), leaving Room v2 (`sentrix.db`) and its schemas untouched without unnecessary Room migrations.
- **Format (`SXDB` v1):** Integrity-verified binary snapshot file loaded into O(1) in-memory SHA-256 hash indices (`exactUrlIndex`, `hostIndex`, `domainIndex`):
  - Header: `magic` (`"SXDB"`, 4 bytes), `schemaVersion` (`1`, 4-byte Int), `createdAtEpochMillis` (8-byte Long), `feedSummary` (length-bounded UTF-8), `recordCount` (`0..500_000`), and `payloadSha256` (32-byte SHA-256 digest of the serialized records payload).
  - Record fields: `scope` (`EXACT_URL = 1`, `HOSTNAME = 2`, `REGISTRABLE_DOMAIN = 3`), `lookupKeySha256` (64 lowercase hex chars), `indicatorType` (actionable `ThreatIndicatorType`), `threatCategory`, `sourceId`, `status` (`ACTIVE`, `EXPIRED`, `REVOKED`, `INVALID`), `recordedAtEpochMillis`, `expiresAtEpochMillis` (nullable), `confidenceHint` (`0..100`), and `metadataNote` (`<= 160` chars, validated free of raw URLs/control chars).
- **Zero raw URLs:** Only SHA-256 digests (`ThreatLookupKeys`) and redacted threat metadata are stored.

### 5.2 Validation, Atomic Replacement & Failure Behavior
- **Strict validation:** `LocalPhishingDatabaseCodec` rejects files with unrecognized magic bytes, unsupported schema versions (`!= 1`), invalid counts/lengths, SHA-256 checksum mismatches, truncated payloads, trailing unverified bytes, or any invalid `PhishingIndicatorRecord` (`PhishingRecordValidator`).
- **Duplicates & expiration:** Duplicate `(scope, lookupKeySha256)` entries are deterministically deduplicated (preferring active non-expired records, newer timestamps, and higher confidence). Inactive or expired records (`status != ACTIVE` or `expiresAtEpochMillis <= clock()`) are filtered out at lookup time.
- **Atomic installation & rollback:** `LocalPhishingDatabaseStore` writes updates to a staging file in the same directory, flushes/syncs, re-validates the staging file on disk, copies any existing DB to `.bak`, performs `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` (with safe non-atomic fallback + `.bak` rollback), and verifies the swapped file before updating the active in-memory snapshot. Any invalid candidate or swap failure preserves the existing working DB untouched.
- **Graceful failure handling:** Missing (`MISSING`), 0-byte, or corrupted (`CORRUPTED`) database files yield `LookupStatus.UNAVAILABLE` without crashing URL scanning. Valid empty databases (`recordCount = 0`, `EMPTY`) yield `LookupStatus.SUCCESS` with zero matches. Neither state ever marks a URL safe.

### 5.3 URL Matching Semantics & Public Suffix List
- **Lookup precedence per `ThreatLookupKeys`:**
  1. `EXACT_URL` (`urlSha256` over canonical scheme/host/normalized-port/path/query without user-info or fragment) → `VERIFIED_MATCH` (`REPORTED_PHISHING_URL`, weight `60`).
  2. `HOSTNAME` (`hostSha256` over normalized lowercase ASCII/Punycode host or IPv4/bracketed IPv6 literal) → `VERIFIED_MATCH` (`REPORTED_PHISHING_URL`, weight `60`). Does **not** match parent or sibling subdomains.
  3. `REGISTRABLE_DOMAIN` (`registrableDomainSha256`, only when neither `EXACT_URL` nor `HOSTNAME` matched and `registrableDomain != null`) → `SUSPICIOUS_SIGNAL` (`SUSPICIOUS_URL`, weight `20`, i.e., `LOW`). **Never** declares a URL malicious (`HIGH`) or safe on its own.
- **Non-default ports, IDNs, & IP literals:** Non-default ports remain part of `canonicalUrl` (`EXACT_URL` port-specific), Unicode hosts normalize to ASCII Punycode (`IDN.toASCII`), and IPv4/IPv6 literals match only `EXACT_URL` or `HOSTNAME` (`registrableDomain = null`). Broad substring matching is never used.
- **Bundled Public Suffix List:** `PublicSuffixList` loads the official Mozilla Public Suffix List (`sentrix/public_suffix_list.dat`, MPL-2.0, `VERSION: 2026-12-08_20-45-04_UTC`, `COMMIT: 46320cb`) supporting ICANN + Private sections (separating multi-tenant hosting suffixes like `github.io` and `pages.dev`), wildcard (`*.`), and exception (`!`) rules, with a minimal embedded fallback if classpath loading fails.
- **Stage 6E external HTTPS feed trust & licensing:** External feeds (`PhishTank`, `OpenPhish`) lack cryptographic feed signatures and use HTTPS transport verification plus local SHA-256 `SXDB` storage integrity checks only (`FeedAuthenticityLevel.HTTPS_TRANSPORT_ONLY`). Consequently, `LocalPhishingThreatProvider` via `PhishingFeedTrustPolicy` caps PhishTank (`45`) and OpenPhish (`35`) matches to `ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL` rather than `VERIFIED_MATCH`, and OpenPhish Community remains disabled by default until prior written permission is configured.

---

## 5.5 Stage 6E — PhishTank and OpenPhish Feed Synchronization

### Feed Providers, Licensing, & Configuration
- **PhishTank (`phishtank-https`):** Fetches `online-valid.json.gz` (keyless `https://data.phishtank.com/data/online-valid.json.gz` or keyed `https://data.phishtank.com/data/<app_key>/online-valid.json.gz` when an untracked `sentrix.phishtank.appKey` / `PHISHTANK_APP_KEY` is supplied). Keyless downloads are subject to PhishTank daily rate limits (`HTTP 509`), while new PhishTank registrations remain closed. API/feed data is provided as-is for commercial and non-commercial use under Cisco Talos / OpenDNS terms (site terms footer notes `CC BY-SA 2.5`).
- **OpenPhish Community (`openphish-https`):** Disabled by default (`BuildConfig.OPENPHISH_WRITTEN_PERMISSION_GRANTED = false`) because OpenPhish Community Feed terms restrict usage to personal, non-commercial research and prohibit detection, automation, product development, and customer protection without prior written permission. Disabled both at Hilt parser registration (`ThreatIntelligenceModule`) and inside `PhishingFeedSyncOrchestrator` (which also clears any stale OpenPhish provider cache).
- **Zero secret leakage:** Optional `PHISHTANK_APP_KEY` is read at build time from untracked `local.properties` / Gradle property / environment variable, validated via `PhishingFeedConfiguration.sanitizedPhishTankKey()`, and never logged or stored in sync metadata or UI state.

### Synchronization Flow & WorkManager Reliability
1. `SentrixApplication.onCreate()` triggers `PhishingFeedSyncScheduler.ensurePeriodicSyncScheduled()`, registering `sentrix_phishing_feed_periodic_sync` (`12h` interval, `2h` flex, `ExistingPeriodicWorkPolicy.KEEP`).
2. `SettingsScreen` observes `ThreatFeedSettingsViewModel.uiState` (`ThreatFeedSyncScheduler.observeSyncState()`) and invokes `triggerManualSync()` (`sentrix_phishing_feed_manual_sync`, `ExistingWorkPolicy.KEEP`, expedited with non-expedited fallback).
3. Both jobs require `NetworkType.CONNECTED` (supporting Wi-Fi and mobile data) and use `BackoffPolicy.EXPONENTIAL` (`30s` initial delay, max 3 retries in `PhishingFeedSyncWorker`).
4. `PhishingFeedSyncOrchestrator.syncFeeds()` acquires `syncMutex`, sends conditional `If-None-Match` ETags when a valid non-expired `provider_cache/*.sxdb` exists, rejects malformed/empty/HTML payloads, preserves cached provider data on `304 Not Modified` or partial outage, and installs deduplicated `EXACT_URL` SHA-256 records into `LocalPhishingDatabaseStore` atomically (`phishing_intel.db`). Any network, HTTP, parse, or install error preserves the previous working `phishing_intel.db`.

---

## 5.6 Stage 6E.1 — Google Safe Browsing v5 Real-Time Mode

- **Opt-In Consent & Secret Isolation:** Disabled by default (`GoogleSafeBrowsingStore.enabledByUser == false`). `BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY` is supplied via untracked `sentrix.googleSafeBrowsing.apiKey` / `GOOGLE_SAFE_BROWSING_API_KEY`, never logged, persisted to disk, or displayed in UI.
- **Privacy-Preserving Lookups:** `GoogleSafeBrowsingUrlExpressionGenerator` canonicalizes URLs per Google's v5 spec (tab/CR/LF removal, `#fragment` removal, recursive percent-unescaping, flexible IPv4 & RFC 5952/IPv4-mapped/NAT64 IPv6, IDN Punycode, `/./`/`/../` path resolution, `PublicSuffixList` eTLD+1 suffixes, up to 30 expressions) and hashes to 32-byte SHA-256 + 4-byte URL-safe Base64 prefixes. Only 4-byte prefixes are ever transmitted to `https://safebrowsing.googleapis.com/v5/hashes:search` (`urls.search` is never used).
- **Full Real-Time Mode & Local Caching (`noBackupFilesDir/google_safe_browsing/`):**
  - `hashLists:batchGet` synchronizes `gc-32b` (`RiceDeltaEncoded256`) and 4-byte threat lists (`se-4b`, `mw-4b`, `uws-4b`, `uwsa-4b`, `pha-4b` via `RiceDeltaEncoded32`) with `sha256Checksum` verification and `minimumWaitDuration` throttling, storing binary `.glist` snapshots with SHA-256 integrity checks.
  - When local lists are synced, `GoogleSafeBrowsingClient` checks `gc-32b` first and executes Local List Mode against 4-byte threat lists before querying `hashes:search`; otherwise it falls back to `prefix_cache.json` + `hashes:search` without assuming safety.
  - `prefix_cache.json` honors server `cacheDuration` (empty results capped at 24h; positive unsafe matches never extended and invalidated after 30 minutes per ToS).
- **Forward Compatibility & Attribution:** `GoogleSafeBrowsingResponseParser` drops any `FullHashDetail` containing an unknown/unspecified `threatType` or ANY unknown/unspecified `attribute`. `CANARY` / `FRAME_ONLY` matches emit constrained risk weight `20`. `GoogleSafeBrowsingAttributionCard` (`"Advisory provided by Google"` + threat-type Learn-More links) appears on `ScanResultScreen` and `ScanDetailScreen` **only** when `ThreatIndicatorType.isGoogleSafeBrowsing` is present.

---

## 6. Testing Architecture

- **Unit tests (`app/src/test/java/com/sentrix/app/`)**:
  - `scanner/PublicSuffixListTest.kt`, `scanner/UrlNormalizerTest.kt`, `scanner/UrlScannerTest.kt`, `scanner/MessageScannerTest.kt`
  - `intelligence/local/LocalPhishingDatabaseTest.kt`, `intelligence/local/LocalPhishingThreatProviderPipelineTest.kt`
  - `intelligence/feed/PhishingFeedParsersTest.kt`, `intelligence/feed/HttpsPhishingFeedClientTest.kt`, `intelligence/feed/PhishingFeedSyncOrchestratorTest.kt`
  - `intelligence/safebrowsing/GoogleSafeBrowsingUrlExpressionGeneratorTest.kt`, `GoogleSafeBrowsingRiceDecoderTest.kt`, `GoogleSafeBrowsingResponseParserTest.kt`, `GoogleSafeBrowsingClientAndProviderTest.kt`, `HttpsGoogleSafeBrowsingClientTest.kt`
  - `analysis/ThreatAnalysisTest.kt`, `analysis/ThreatAnalysisPipelineTest.kt`, `domain/usecase/AnalyzeUseCasesTest.kt`
  - `data/ScanPersistenceTest.kt` (codec versioning, `REPORTED_PHISHING_URL` v1 round-trip, unknown enum fallback, malformed JSON rejection, privacy exclusion, mapper behavior)
  - `ui/viewmodel/ScanViewModelTest.kt`, `ui/viewmodel/HistoryViewModelTest.kt` (using `kotlinx-coroutines-test`)
  - `ui/navigation/SentrixNavigationTest.kt`
- **Instrumentation tests (`app/src/androidTest/java/com/sentrix/app/`)**:
  - `database/RoomPersistenceTest.kt` (in-memory Room DB CRUD/ordering/Flow emissions + `MigrationTestHelper` validating `1.json` → `2` migration, annotation upsert, and cascade delete)
  - `intelligence/ThreatIntelligenceHiltTest.kt` (verifies bundled `sentrix/public_suffix_list.dat` in APK, `noBackupFilesDir` local phishing DB & Google Safe Browsing store isolation, `MainActivity` Hilt scan pipeline initialization, and Settings navigation with Hilt `ThreatFeedSettingsViewModel`)
  - `intelligence/PhishingFeedSyncWorkerTest.kt` and `intelligence/GoogleSafeBrowsingSyncWorkerTest.kt` (verify WorkManager success/retry/failure mapping, unique work deduplication, `NetworkType.CONNECTED` constraints, and consent cancellation)
  - `ui/SentrixUiFoundationTest.kt` (Compose UI tests across Home, Scanner, Results, History, Scan Details, Settings including manual feed sync and Safe Browsing opt-in toggle/disclosures, plus conditional Google attribution checks)
- **Stage 6E.1 verification**: 145/145 unit tests, 33/33 instrumentation tests on OnePlus `CPH2805` (Android 16), and `assembleDebug` succeeded.

---

## 7. Reusable Foundations & Remaining Stage 6 Gaps

### Reusable Foundations
- `ThreatAnalysisPipeline`, `ScanSource`, `UrlNormalizer`, `PublicSuffixList`, `ThreatIntelligenceProvider`, `LocalPhishingDatabaseStore`, `LocalPhishingThreatProvider`, `PhishingFeedSyncOrchestrator`, `PhishingFeedSyncScheduler`, `ThreatAnalyzer`, `RiskClassifier`, `ThreatIndicators`, `ScanResult`, and `ThreatLevel` provide the unified Stage 6 entry point with deterministic weighted scoring and automated threat-feed updates.
- `UrlScanner` and `MessageScanner` provide reusable local URL and social-engineering pattern extraction for SMS, notifications, QR URL payloads, and OCR text.
- `DispatcherModule`, `RoomScanRepository`, `HistoryViewModel`, and `ScanDetailScreen` already handle redacted local storage, personal annotations, and user deletion.

### Remaining Architecture Gaps for Stages 6B, 6C, & 6F–6I
1. **Multi-Source Persisted Target Types (`ScanTargetType`):** `ScanSource` already models `URL`, `MESSAGE`, `SMS`, `NOTIFICATION`, `QR`, and `SCREENSHOT_OCR` inside the pipeline; `ScanTargetType` remains `URL` and `MESSAGE` until Stages 6B/6C/6F/6G add their corresponding UI surfaces and history labels.
2. **User Preferences & Opt-In Controls:** Settings toggles for auto-protection and consent-gated online reputation lookups (Stage 6H) do not exist yet.
3. **Role & Permission Infrastructure:** SMS/MMS services/receivers (Stage 6B), `NotificationListenerService` (Stage 6C), camera/QR UI (Stage 6F), and Photo Picker/OCR pipelines (Stage 6G) are not yet declared or wired.

---

## 8. Stage 6 Roadmap — Unified Protection & Hybrid Phishing Intelligence

> **Status:** **Stages 6A, 6D, 6E, and 6E.1** are implemented and verified. **Stages 6B, 6C, and 6F–6I are planned only** and must not be implemented until each specific stage is authorized.

### Finalized Implementation Order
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

### Finalized Architectural Decisions (Planned)
- **Core Stack**: Kotlin + Jetpack Compose + Hilt + Room/SQLite.
- **Threat-Feed Sync**: WorkManager background sync (Wi-Fi and mobile data) plus manual user-triggered update, checksum/integrity verification, and safe atomic installation (never replacing the active threat DB with an invalid feed).
- **Hybrid Offline-First Threat Intelligence**: Local-first threat analysis combining a local phishing database (evaluating PhishTank and OpenPhish as feed providers) with existing offline `UrlScanner` heuristics, plus optional user-opt-in online reputation lookup configured through Settings (Stage 6H).
- **Messaging Protection**: Sentrix supports acting as the user-selected Default SMS Application (Stage 6B) and uses Android Notification Access (opt-in) alongside manual scanning for third-party messaging apps (Stage 6C) without ever reading private databases of other apps.
- **Visual Input Analyzers**: Custom CameraX + ML Kit QR scanner (Stage 6F) and bundled on-device ML Kit Text Recognition OCR (Stage 6G), keeping `UrlScanner` / `MessageScanner` / `ThreatAnalyzer` as the central evaluation path.

### Stage 6 Privacy & Safety Invariants
- Never auto-open suspicious URLs.
- Never persist complete submitted URLs, raw messages, OTPs, passwords, or UPI PINs in threat history.
- Process QR codes and screenshot OCR strictly on-device.
- Never auto-connect to Wi-Fi networks parsed from QR payloads.
- Never access private databases of other messaging apps.
- Gate optional online reputation lookups on explicit user consent in Settings.
- Threat-feed synchronization must never upload personal messages or scan history.
- Never replace an active local threat database with an unverified or invalid feed.
- Preserve existing `scan_history` and `scan_annotations` compatibility across all migrations.
