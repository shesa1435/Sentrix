# Sentrix

**A privacy-first Android cybersecurity assistant.**  
**Understand before you act.**

Sentrix is a local, privacy-first Android app designed to help people recognize potential scams and digital threats, understand the evidence behind a warning, and choose safer next steps.

> **Current status (Stage 5E complete):** Sentrix now includes working deterministic URL and message scanners, the central threat-analysis and risk-classification engine, Hilt dependency injection, Room v2 local persistence with personal scan annotations and schema migration (`1 → 2`), `ScanViewModel` and `HistoryViewModel`, and a dark Material 3 Jetpack Compose UI covering Home, Scanner, Scan Results, History, Scan Details, and Settings.

## Vision

Make cybersecurity understandable and useful to everyday users. Sentrix is designed as a **scam decision assistant**: it explains why something may be suspicious, communicates uncertainty clearly, and recommends practical next steps instead of simply displaying a scary warning.

## Product principles

- **Privacy-first:** All current threat analysis runs locally on-device with zero automatic network lookups and minimal structured retention.
- **User-controlled:** Analyze content the user chooses to submit; edit or delete saved local history and annotations anytime.
- **Explainable:** Show the structured signals, risk weights, and explanations behind every assessment in clear language.
- **Evidence-aware:** A risk indicator is not proof of fraud, and an absence of detected indicators (`UNKNOWN` / `LOW`) is never presented as proof of safety.
- **Accessible:** Clear, concise explanations with planned multi-language expansion (such as Tamil) in future milestones.

## Current implementation

### Implemented (Stages 1–5E)

- **URL & Message Scanners (`UrlScanner`, `MessageScanner`):** Deterministic local pattern and rule-based extractors producing structured `ThreatIndicators` without separate risk scoring.
- **Threat Analysis Engine (`ThreatAnalyzer`, `RiskClassifier`):** Deduplicates evidence types, classifies results into `UNKNOWN`, `LOW`, `MEDIUM`, and `HIGH`, computes confidence separately from risk score, and generates explainable summaries and safety recommendations.
- **Local Persistence (Room v2, `sentrix.db`):**
  - Stores redacted `ScanResult` summaries (`scan_history`) and optional user-editable personal annotations (`scan_annotations` with `ON DELETE CASCADE` foreign key and explicit `Migration(1, 2)`).
  - Versioned JSON payload serialization (`ScanPayloadCodec`) with safe handling for unknown/malformed payloads.
  - Excludes `sentrix.db` from Android cloud backup (`backup_rules.xml`) and device-to-device transfer (`data_extraction_rules.xml`).
  - Automatically saves redacted summaries of completed scans locally (`LOW`, `MEDIUM`, `HIGH`, `UNKNOWN`) with in-memory `Mutex` duplicate-save protection and `Retry Save` support; raw messages, full URLs, passwords, OTPs, and UPI PINs are never persisted.
- **Dependency Injection & Architecture:** Hilt (`2.61` with KSP), domain use cases (`AnalyzeUrlUseCase`, `AnalyzeMessageUseCase`) decoupled from persistence, and `ScanViewModel` / `HistoryViewModel`.
- **Jetpack Compose Material 3 Dark UI:**
  - **Home:** Local threat posture gauge (`SecurityScoreCard`), quick URL/Message scan actions, recent scans, and zero-raw-storage privacy summary.
  - **Scanner:** Segmented URL / Message mode selector, input validation, IME-aware scrolling, and local processing state.
  - **Scan Results:** Persistence status banner (`Saved locally` / `Retry Save`), risk & confidence indicators, detected signals with risk weights, explanations, and recommended actions.
  - **History & Scan Details:** Threat-level filtering (`All`, `High`, `Medium`, `Low`, `Unknown`), single-scan and clear-all deletion, and immutable findings paired with editable personal labels/notes.
  - **Settings & Privacy:** Verified on-device security and local storage guarantees.

### Future work (planned milestones)

- Optional, consent-based notification analysis and local security alerts.
- Screenshot text extraction (ML Kit Text Recognition) and QR code decoding (ZXing).
- Expanded language support (English and Tamil security education) and optional consent-based threat intelligence.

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
| Local persistence | Room (`2.8.5`, schema v2 exported) |
| Serialization | `kotlinx-serialization-json` (`1.9.0`) |
| Unit testing | JUnit 4, `kotlinx-coroutines-test` (`1.9.0`) |
| UI / instrumentation testing | Compose UI Test, AndroidX Test, Espresso, Room Migration Testing |
| Screenshot text extraction | ML Kit Text Recognition (planned) |
| QR decoding | ZXing (planned) |
| Optional networking | Retrofit / OkHttp (future, consent-based only) |

## Architecture direction

Sentrix enforces a strict separation between scanning, threat analysis, domain use cases, persistence, and UI:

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

- `analysis/` — `ThreatIndicators`, `ThreatAnalyzer`, and `RiskClassifier`.
- `data/` — domain models (`ScanResult`, `SavedScan`, `ScanAnnotation`, `ThreatLevel`), `ScanRepository`, `RoomScanRepository`, `ScanResultMapper`, and `ScanPayloadCodec`.
- `database/` — Room v2 entities (`ScanEntity`, `ScanAnnotationEntity`), `ScanWithAnnotation`, DAOs, and `SentrixDatabase` (`MIGRATION_1_2`).
- `di/` — Hilt modules (`AnalysisModule`, `DatabaseModule`, `DispatcherModule`, `RepositoryModule`).
- `domain/usecase/` — `AnalyzeUrlUseCase` and `AnalyzeMessageUseCase`.
- `scanner/` — `UrlScanner` and `MessageScanner`.
- `ui/` — dark Material 3 theme, reusable components, `SentrixNavigation`, screens (`home`, `scanner`, `history`, `settings`), and ViewModels (`ScanViewModel`, `HistoryViewModel`).
- `utils/` — shared constants and validation helpers.

## Privacy and Android permission boundaries

Sentrix follows an on-device-first approach:

- User-initiated URL and message checks work completely offline with zero broad device permissions.
- No automatic cloud uploads or remote analysis calls.
- No covert monitoring or unrestricted access to private conversations.
- Original user-submitted messages, full URLs, passwords, OTPs, and UPI PINs are never persisted or logged.
- Saved scan history (`sentrix.db`) remains local to the device, is excluded from Android cloud backup and device transfer, and can be deleted individually or cleared at any time.
- Findings always distinguish risk score from confidence and never present an absence of indicators as proof of safety.

Planned future permission boundaries (not currently active):

- Request camera access only when a QR scanner feature is opened.
- Use Android's photo-selection mechanisms for screenshot analysis.
- Keep any future notification analysis strictly opt-in via Android's Notification Access special permission.
- Do not rely on Accessibility Service, Device Administrator, or unrestricted SMS/call-log access for core MVP flows.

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

### Phase 3 — User-approved protection

- [ ] Add optional notification analysis
- [ ] Add local security alerts
- [ ] Add monitoring controls and permission-revocation handling

### Phase 4 — Advanced input

- [ ] Add screenshot text extraction
- [ ] Add QR decoding and destination analysis
- [ ] Test supported Android photo-selection behavior

### Later

- [ ] Expand English and Tamil security education
- [ ] Evaluate app metadata / permission insights within Android platform limits
- [ ] Consider consent-based threat intelligence services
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

No open-source license has been selected yet. Until a license is added, standard copyright applies and reuse is not automatically permitted.

---

**Sentrix — Understand before you act.**
