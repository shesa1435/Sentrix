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
- Kotlinx Serialization JSON: 1.9.0

Do not upgrade unrelated dependencies without approval.

---

## 4. Existing Architecture

The approved threat-analysis pipeline is:

Scanner → ThreatIndicators → ThreatAnalyzer → RiskClassifier → ScanResult

Existing components include:

### Analysis

- `analysis/ThreatIndicators.kt`
- `analysis/ThreatAnalyzer.kt`
- `analysis/RiskClassifier.kt`

### Scanners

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
- `di/DispatcherModule.kt`

### UI

- `ui/viewmodel/ScanViewModel.kt`
- `ui/viewmodel/HistoryViewModel.kt`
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
- `ui/navigation/SentrixNavigation.kt`
- `ui/theme/Color.kt`
- `ui/theme/Type.kt`
- `ui/theme/Theme.kt`

The UI and persistence layers must remain separate from threat-analysis logic.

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

## 8. Architecture Restrictions

Do not introduce these without explicit approval:

- Koin.
- DataStore.
- Networking frameworks.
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