# Sentrix

**A privacy-first Android cybersecurity assistant.**  
**Understand before you act.**

Sentrix is a local, privacy-first Android app designed to help people recognize potential scams and digital threats, understand the evidence behind a warning, and choose safer next steps.

> **Current status (Stage 6E.1 complete):** Sentrix includes the unified threat-analysis pipeline (`ThreatAnalysisPipeline`), deterministic URL intelligence & normalization (`UrlNormalizer` with bundled Mozilla Public Suffix List data), an isolated integrity-verified local phishing database (`phishing_intel.db`, `SXDB` v1) wired via `LocalPhishingThreatProvider`, HTTPS phishing-feed synchronization (`PhishingFeedSyncOrchestrator`, `PhishingFeedSyncWorker`, `PhishingFeedSyncScheduler`), optional opt-in Google Safe Browsing v5 Real-Time Mode URL reputation (`GoogleSafeBrowsingThreatProvider`, off by default), `UrlScanner` and `MessageScanner`, central `ThreatAnalyzer` / `RiskClassifier` scoring, Hilt dependency injection, Room v2 local persistence with personal scan annotations (`1 → 2`), `ScanViewModel` / `HistoryViewModel` / `ThreatFeedSettingsViewModel`, and a dark Material 3 Jetpack Compose UI.

## Vision

Make cybersecurity understandable and useful to everyday users. Sentrix is designed as a **scam decision assistant**: it explains why something may be suspicious, communicates uncertainty clearly, and recommends practical next steps instead of simply displaying a scary warning.

## Product principles

- **Privacy-first:** User-submitted URLs and messages are never uploaded in raw form. Optional Google Safe Browsing checks transmit only SHA-256 hash prefixes derived from URL expressions when explicitly enabled by the user. Core URL and message analysis remains local-first.
- **User-controlled:** Analyze content the user chooses to submit; edit or delete saved local history and annotations anytime.
- **Explainable:** Show the structured signals, risk weights, and explanations behind every assessment in clear language.
- **Evidence-aware:** A risk indicator is not proof of fraud, and an absence of detected indicators (`UNKNOWN` / `LOW`) is never presented as proof of safety.
- **Accessible:** Clear, concise explanations with planned multi-language expansion (such as Tamil) in future milestones.

## Current implementation

### Implemented (Stages 1–6E.1)

- **Unified Threat-Analysis Pipeline & Local Phishing Database (`ThreatAnalysisPipeline`, `LocalPhishingDatabaseStore`, `LocalPhishingThreatProvider`):** Common pipeline routing source-specific extraction, URL normalization, offline-first SHA-256 lookups against an isolated `SXDB` v1 phishing database (`noBackupFilesDir/threat_intel/phishing_intel.db`, separate from `sentrix.db`), `ThreatAnalyzer`, and `RiskClassifier`. Includes schema/checksum validation, atomic replacement with `.bak` rollback, strict scope separation (`EXACT_URL` / `HOSTNAME` vs `REGISTRABLE_DOMAIN` weak signal), constrained trust weighting for external HTTPS feeds (`SUSPICIOUS_SIGNAL` weights `45` / `35` instead of `VERIFIED_MATCH`), and graceful missing/corrupted DB fallback.
- **Threat-Feed Acquisition, WorkManager Sync & Licensing Gates (`intelligence/feed/`):**
  - **PhishTank (`PhishTankFeedParser`, `HttpsPhishingFeedClient`):** Downloads compressed (`online-valid.json.gz`) feeds over strict HTTPS (`HttpsURLConnection` with allowlisted hosts, redirect validation, descriptive `User-Agent`, `ETag` / `304 Not Modified` caching, and `429`/`509` rate-limit handling). Supports optional untracked `app_key` configuration via `local.properties` (`sentrix.phishtank.appKey`) or environment (`PHISHTANK_APP_KEY`) with keyless fallback. PhishTank API/feed data is provided as-is for commercial and non-commercial use under OpenDNS/Cisco Talos terms (site terms footer notes `CC BY-SA 2.5`; new registrations are closed, and feeds carry no cryptographic signatures).
  - **OpenPhish Community (`OpenPhishFeedParser`, `PhishingFeedConfiguration`):** Parser and orchestrator integration are implemented behind a license gate (`OPENPHISH_WRITTEN_PERMISSION_GRANTED` / `sentrix.openphish.writtenPermissionGranted`, defaulting to `false`). OpenPhish is disabled by default in both Hilt parser registration and sync orchestration because OpenPhish Community terms prohibit detection, automation, product development, and customer protection without prior written permission.
  - **WorkManager Synchronization (`PhishingFeedSyncWorker`, `PhishingFeedSyncScheduler`, `ThreatFeedSyncStatusStore`):** Uses `@HiltWorker` + `SentrixApplication` (`Configuration.Provider`) with `NetworkType.CONNECTED` (supporting both Wi-Fi and mobile data), 12-hour periodic sync (`ExistingPeriodicWorkPolicy.KEEP`), manual expedited-with-fallback sync (`ExistingWorkPolicy.KEEP`), exponential backoff (`30s`, max 3 retries), SHA-256 provider caches, and guaranteed last-known-good `phishing_intel.db` preservation on any failure.
- **Optional Google Safe Browsing v5 Real-Time URL Reputation (`intelligence/safebrowsing/`):**
  - **Strict Opt-In & Hash-Prefix Privacy:** Disabled by default in Settings (`GoogleSafeBrowsingStore`); never uploads raw URLs, messages, OTPs, PINs, or secrets. Sends only 4-byte SHA-256 hash prefixes of Google v5 canonicalized host-suffix/path-prefix expressions to `https://safebrowsing.googleapis.com/v5/hashes:search`, never uses `urls.search`, and compares returned 32-byte full hashes locally.
  - **Real-Time Mode & Local Hash Lists:** Supports `hashLists:batchGet` Golomb-Rice (`RiceDeltaEncoded32` / `RiceDeltaEncoded256`) decoding with SHA-256 checksum verification (`gc-32b`, `se-4b`, `mw-4b`, `uws-4b`, `uwsa-4b`, `pha-4b`) stored in `noBackupFilesDir/google_safe_browsing/`, plus local `prefix_cache.json` honoring server `cacheDuration` (max 24h for empty responses, strict 30-minute freshness limit for unsafe matches), `CANARY`/`FRAME_ONLY` constrained weighting, forward-compatibility filtering, and consent-gated WorkManager sync (`GoogleSafeBrowsingSyncWorker`, `GoogleSafeBrowsingSyncScheduler`).
  - **Conditional Google Attribution:** `"Advisory provided by Google"` and relevant threat-type Learn-More links (`GoogleSafeBrowsingAttributionCard`) render on `ScanResultScreen` and `ScanDetailScreen` **only** when a scan has `GOOGLE_SAFE_BROWSING_*` indicators—never on PhishTank-only or local-only scans.
- **URL Intelligence, Public Suffix List, Normalization & Scanners (`PublicSuffixList`, `UrlNormalizer`, `UrlScanner`, `MessageScanner`):** Bundled offline Mozilla Public Suffix List (`sentrix/public_suffix_list.dat`, MPL-2.0) for accurate `.co.in`, `.co.uk`, `.com.au`, wildcard/exception, and multi-tenant hosting boundaries, safe authority/port parsing, `IDN.toASCII` Unicode/Punycode handling, canonicalization, SHA-256 `ThreatLookupKeys`, and pattern/rule-based indicator extraction without separate risk scoring.
- **Threat Analysis Engine (`ThreatAnalyzer`, `RiskClassifier`):** Deduplicates evidence types, classifies results into `UNKNOWN`, `LOW`, `MEDIUM`, and `HIGH`, computes confidence separately from risk score, and generates explainable summaries and safety recommendations.
- **Local Persistence (Room v2, `sentrix.db`):**
  - Stores redacted `ScanResult` summaries (`scan_history`) and optional user-editable personal annotations (`scan_annotations` with `ON DELETE CASCADE` foreign key and explicit `Migration(1, 2)`).
  - Versioned JSON payload serialization (`ScanPayloadCodec`) with safe handling for unknown/malformed payloads.
  - Excludes `sentrix.db` from Android cloud backup (`backup_rules.xml`) and device-to-device transfer (`data_extraction_rules.xml`).
  - Automatically saves redacted summaries of completed scans locally (`LOW`, `MEDIUM`, `HIGH`, `UNKNOWN`) with in-memory `Mutex` duplicate-save protection and `Retry Save` support; raw messages, full URLs, passwords, OTPs, and UPI PINs are never persisted.
- **Dependency Injection & Architecture:** Hilt (`2.61` with KSP), domain use cases (`AnalyzeUrlUseCase`, `AnalyzeMessageUseCase`) decoupled from persistence, and `ScanViewModel` / `HistoryViewModel` / `ThreatFeedSettingsViewModel`.
- **Jetpack Compose Material 3 Dark UI:**
  - **Home:** Local threat posture gauge (`SecurityScoreCard`), quick URL/Message scan actions, recent scans, and zero-raw-storage privacy summary.
  - **Scanner:** Segmented URL / Message mode selector, input validation, IME-aware scrolling, and local processing state.
  - **Scan Results & Scan Details:** Persistence status banner (`Saved locally` / `Retry Save`), risk & confidence indicators, detected signals with risk weights, explanations, recommended actions, and conditional `GoogleSafeBrowsingAttributionCard` (Google-contributed scans only).
  - **History & Scan Details:** Threat-level filtering (`All`, `High`, `Medium`, `Low`, `Unknown`), single-scan and clear-all deletion, and immutable findings paired with editable personal labels/notes.
  - **Settings & Privacy:** Verified on-device security guarantees, local threat-intelligence database status (`phishing_intel.db`), background/manual sync state (`Wi-Fi & Mobile Data (12h)`), `"Sync Threat Feeds"` manual trigger, transparent PhishTank / OpenPhish trust & license disclosures, and the opt-in **Google Safe Browsing v5** toggle, status, manual sync, and pre-enablement accuracy/usage disclosure.

### Future work (planned Stage 6 milestones)

- **Opt-in message protection:** Support for acting as the user-selected Default SMS Application (Stage 6B) and opt-in Notification Access message protection (Stage 6C), alongside manual scanning for other messaging apps without reading private third-party app databases.
- **Local visual input analyzers:** Custom CameraX + ML Kit QR scanner (Stage 6F) and bundled on-device ML Kit Text Recognition OCR for screenshots (Stage 6G).
- **Optional online reputation:** Consent-gated online reputation lookups configured through Settings (Stage 6H).
- **Integration & security education:** End-to-end verification (Stage 6I) and expanded language support (English and Tamil security education).

## Technology stack

| Area | Technology / configuration |
| --- | --- |
| Platform | Android |
| Application ID | `com.sentrix.app` |
| Language | Kotlin (`2.2.10`) |
| UI toolkit | Jetpack Compose & Material 3 |
| Build system | Gradle (Kotlin DSL, AGP `9.5.3`) |
| Compile / Target SDK | API 37 |
| Minimum SDK | API 31 (Android 12) |
| Dependency Injection | Hilt (`2.61`, KSP `2.3.15`) |
| Local persistence | Room (`2.8.5`, schema v2 exported) / SQLite |
| Serialization | `kotlinx-serialization-json` (`1.9.0`) |
| Unit testing | JUnit 4, `kotlinx-coroutines-test` (`1.9.0`) |
| UI / instrumentation testing | Compose UI Test, AndroidX Test, Espresso, Room Migration Testing |
| Background feed sync | WorkManager (`2.12.0`), Hilt Work (`1.4.0`) |
| Threat intelligence feeds | PhishTank HTTPS feed (keyless default / optional local app key); OpenPhish Community disabled by default pending written permission |
| QR scanner | Custom CameraX + ML Kit QR scanner (planned — Stage 6) |
| Screenshot OCR | Bundled on-device ML Kit OCR (planned — Stage 6) |
| Optional online reputation | Consent-gated Google Safe Browsing v5 Real-Time Mode via Settings (Stage 6E.1, off by default); additional online reputation planned in Stage 6H |

## Architecture direction

Sentrix enforces a strict separation between scanning, threat analysis, domain use cases, persistence, and UI. For full details on implemented data flows, Room v2 schema & migrations, DI wiring, testing layout, and Stage 6 readiness, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Planned Stage 6 work extends this core with a **hybrid offline-first threat-intelligence architecture**: local-first analysis using `UrlScanner`, `MessageScanner`, and an isolated local phishing database synchronized via WorkManager (with integrity verification and safe atomic installation), plus optional online reputation lookups only when explicitly enabled in Settings.

```text
Jetpack Compose UI (Home / Scanner / Results / History / Details / Settings)
          |
ViewModels (ScanViewModel / HistoryViewModel)
     |                              |
Domain Use Cases             ScanRepository (RoomScanRepository)
     |                              |
Scanners -> ThreatIndicators   Room DB v2 (sentrix.db: scan_history + scan_annotations)
     |
ThreatAnalyzer -> RiskClassifier -> ScanResult
```

### Source layout

Under `app/src/main/java/com/sentrix/app/`:

- `analysis/` — `ThreatIndicators`, `ThreatAnalyzer`, `RiskClassifier`, `ScanSource`, and `ThreatAnalysisPipeline`.
- `intelligence/` — `ThreatIntelligenceProvider` contracts, `ThreatLookupKeys`, `local/` (`LocalPhishingModels`, `LocalPhishingDatabaseCodec`, `LocalPhishingDatabaseStore`, `LocalPhishingThreatProvider`), `feed/` (`PhishingFeedModels`, `PhishingFeedParsers`, `PhishingFeedTransport`, `ThreatFeedSyncStatusStore`, `PhishingFeedSyncOrchestrator`, `PhishingFeedSyncWorker`, `PhishingFeedSyncScheduler`), and `safebrowsing/` (`GoogleSafeBrowsingModels`, `GoogleSafeBrowsingUrlExpressionGenerator`, `GoogleSafeBrowsingRiceDecoder`, `GoogleSafeBrowsingResponseParser`, `GoogleSafeBrowsingTransport`, `GoogleSafeBrowsingStore`, `GoogleSafeBrowsingClient`, `GoogleSafeBrowsingThreatProvider`, `GoogleSafeBrowsingSyncWorker`, `GoogleSafeBrowsingSyncScheduler`).
- `data/` — domain models (`ScanResult`, `SavedScan`, `ScanAnnotation`, `ThreatLevel`), `ScanRepository`, `RoomScanRepository`, `ScanResultMapper`, and `ScanPayloadCodec`.
- `database/` — Room v2 entities (`ScanEntity`, `ScanAnnotationEntity`), `ScanWithAnnotation`, DAOs, and `SentrixDatabase` (`MIGRATION_1_2`).
- `di/` — Hilt modules (`AnalysisModule`, `ThreatIntelligenceModule`, `DatabaseModule`, `DispatcherModule`, `RepositoryModule`).
- `domain/usecase/` — `AnalyzeUrlUseCase` and `AnalyzeMessageUseCase`.
- `scanner/` — `PublicSuffixList`, `UrlNormalizer`, `UrlScanner`, and `MessageScanner`.
- `ui/` — dark Material 3 theme, reusable components, `SentrixNavigation`, screens (`home`, `scanner`, `history`, `settings`), and ViewModels (`ScanViewModel`, `HistoryViewModel`, `ThreatFeedSettingsViewModel`).
- `utils/` — shared constants and validation helpers.

## Privacy and Android permission boundaries

Sentrix follows an on-device-first approach:

- User-initiated URL and message checks run locally on-device without sending submitted URLs, messages, or history over the network.
- `INTERNET` and `ACCESS_NETWORK_STATE` permissions are declared strictly for WorkManager background/manual synchronization of public phishing feeds (`data.phishtank.com` and allowlisted feed hosts); feed downloads never upload user URLs, messages, or scan history, and use strict HTTPS with atomic local database preservation.
- No covert monitoring or unrestricted access to private conversations.
- Original user-submitted messages, full URLs, passwords, OTPs, and UPI PINs are never persisted or logged.
- Saved scan history (`sentrix.db`) and offline threat intelligence (`noBackupFilesDir/threat_intel/phishing_intel.db`) remain local to the device, are excluded from Android cloud backup and device transfer, and scan history can be deleted individually or cleared at any time.
- Findings always distinguish risk score from confidence and never present an absence of indicators as proof of safety.

Planned future permission and safety boundaries (Stages 6B–6I — not currently active):

- Keep core manual URL and message scanning completely offline with zero special permissions.
- Request camera access only when the custom CameraX + ML Kit QR scanner is opened; process QR codes locally, never auto-open suspicious URLs, and never auto-connect to Wi-Fi networks parsed from QR payloads.
- Use Android's photo-selection mechanisms with bundled on-device ML Kit OCR for screenshot analysis.
- Keep Default SMS Application mode and Notification Access protection strictly opt-in, and never access private databases of other messaging apps.
- Gate optional online reputation lookups (Stage 6H) on explicit user consent in Settings.
- Do not rely on Accessibility Service or Device Administrator.

Sentrix is not a replacement for antivirus software and does not promise complete device protection.

## Getting started

### Requirements

- Android Studio
- Android SDK compatible with Compile SDK 37 / Min SDK 31
- JDK 25 / Gradle toolchain configured by the project
- An Android emulator or compatible Android device

### Run locally

1. Clone the repository:

   ```bash
   git clone https://github.com/shesa1435/Sentrix.git
   ```

2. Open the cloned project in Android Studio and allow Gradle sync to complete.
3. Connect an Android device (USB debugging enabled) or create an AVD, then run the `app` configuration.

### Build and verify

On Windows:

```powershell
.\gradlew.bat testDebugUnitTest assembleDebug
.\gradlew.bat connectedDebugAndroidTest
```

On macOS / Linux:

```bash
./gradlew testDebugUnitTest assembleDebug
./gradlew connectedDebugAndroidTest
```

Latest verified suite (Stage 6E.1): **147/147** unit tests (`testDebugUnitTest`), **37/37** instrumentation tests (`connectedDebugAndroidTest` on OnePlus `CPH2805` / Android 16), and `assembleDebug` passing.

### Optional Threat-Feed Build Configuration (Untracked Local Config)

Never commit API keys or license override flags to Git. Optional build-time settings can be placed in untracked `local.properties` or environment variables:

- **Optional PhishTank Application Key:** Set `sentrix.phishtank.appKey=<your_key>` in `local.properties` (or env `PHISHTANK_APP_KEY`). When omitted, Sentrix automatically falls back to PhishTank's keyless feed (`https://data.phishtank.com/data/online-valid.json.gz`, subject to PhishTank daily rate limits / HTTP `509`).
- **OpenPhish Community License Gate:** Remains disabled (`false`) by default. To enable lawfully after obtaining prior written permission from OpenPhish (`contact@openphish.com`), set `sentrix.openphish.writtenPermissionGranted=true` in `local.properties` (or env `SENTRIX_OPENPHISH_WRITTEN_PERMISSION_GRANTED=true`) and rebuild.
- **Optional Google Safe Browsing v5 API Key:** Set `sentrix.googleSafeBrowsing.apiKey=<your_key>` in untracked `local.properties` (or env `GOOGLE_SAFE_BROWSING_API_KEY`). Sentrix builds and runs safely when omitted (Google Safe Browsing remains disabled/unconfigured, and Settings displays `Not Configured`). Never commit API keys to source control.

## Development roadmap

### Phase 0 — Project setup

- [x] Create the Android Studio project
- [x] Configure the Gradle project and dependencies
- [x] Complete initial Gradle sync
- [x] Verify clean builds and unit/instrumentation test runs
- [x] Record supported physical device checks (OnePlus `CPH2805` / Android 16)

### Phase 1 — Foundation

- [x] Add threat indicator and evidence models
- [x] Add deterministic risk classification (`UNKNOWN`, `LOW`, `MEDIUM`, `HIGH`)
- [x] Add explainable threat-analysis result generation
- [x] Add threat-analysis unit tests
- [x] Finalize Hilt architecture, Room v2 schema (`Migration(1, 2)`), and package responsibilities
- [x] Build Home, Scanner, Results, History, Scan Details, and Settings screens with navigation
- [x] Complete redacted scan-result persistence, personal annotations, and deletion flows
- [x] Add privacy notices, device-only backup exclusions, and verification coverage

### Phase 2 — Core security

- [x] Implement deterministic offline message analysis (`MessageScanner`)
- [x] Implement URL parsing and suspicious-pattern checks (`UrlScanner`)
- [x] Connect scanner evidence to the central `ThreatAnalyzer` engine
- [x] Expand unit and Room/Compose instrumentation tests, edge cases, and privacy assertions

### Stage 6 — Unified Protection & Hybrid Phishing Intelligence

Finalized implementation order:

1. [x] **Stage 6A** — Unified Architecture and URL Intelligence
2. [x] **Stage 6D** — Local Phishing Database
3. [x] **Stage 6E** — PhishTank and OpenPhish Integration
4. [x] **Stage 6E.1** — Google Safe Browsing v5 Integration (Opt-In Real-Time URL Reputation)
5. [ ] **Stage 6B** — Default SMS Application (Planned)
6. [ ] **Stage 6C** — Automatic Message Protection (Planned)
7. [ ] **Stage 6F** — QR Analyzer (Planned)
8. [ ] **Stage 6G** — Screenshot Analyzer (Planned)
9. [ ] **Stage 6H** — Optional Online Reputation (Planned)
10. [ ] **Stage 6I** — Integration and Release Verification (Planned)

### Later

- [ ] Expand English and Tamil security education
- [ ] Evaluate app metadata / permission insights within Android platform limits
- [ ] Prepare privacy, security, and release documentation

## Responsible detection

A suspicious indicator must not automatically be presented as proof of a scam. Sentrix explains the evidence used, distinguishes risk from confidence, accounts for false positives, and encourages users to verify important requests through independently obtained official channels.

Do not use Sentrix as the sole basis for financial, legal, or emergency decisions.

## Contributing

Suggestions, bug reports, and carefully scoped contributions are welcome.

Before proposing a feature, consider:

- Does it solve a real user safety problem?
- Can it be implemented within Android's platform and policy boundaries?
- Does it minimize sensitive data access and retention?
- Can its warnings be explained and tested?

Do not include victims' personal information, passwords, one-time passcodes, full payment details, or private conversations in issues.

## License

No open-source license has been selected yet for Sentrix application source code. Until a license is added, standard copyright applies and reuse is not automatically permitted.

The bundled Public Suffix List data at `app/src/main/resources/sentrix/public_suffix_list.dat` is sourced from the official [Mozilla Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) and remains subject to the **Mozilla Public License, v. 2.0 (MPL-2.0)**; it is bundled statically for offline registrable-domain resolution and updated with app releases.

---

**Sentrix — Understand before you act.**
