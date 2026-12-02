# Sentrix

**A privacy-first Android cybersecurity assistant.**  
**Understand before you act.**

Sentrix is an Android app in active early development. Its goal is to help people recognize potential scams and digital threats, understand the evidence behind a warning, and choose safer next steps.

> **Current status:** The Android project and initial Gradle sync are complete. The first threat-analysis foundation has been added, including evidence models, risk classification, explainable results, and unit-test coverage. Input scanners, persistent storage, navigation, and the production UI are still under development.

## Vision

Make cybersecurity understandable and useful to everyday users. Sentrix is being designed as a **scam decision assistant**: it should explain why something may be suspicious, communicate uncertainty, and recommend practical actions instead of simply displaying a scary warning.

## Product principles

- **Privacy-first:** Prefer on-device processing and minimize sensitive data collection and retention.
- **User-controlled:** Analyze content the user chooses to submit; make optional monitoring explicit and revocable.
- **Explainable:** Show the signals behind an assessment in clear language.
- **Evidence-aware:** A risk indicator is not proof of fraud. No result guarantees safety.
- **Accessible:** Plan for clear English and Tamil explanations.

## Current implementation

### Implemented foundation

- Structured threat indicators with evidence categories and default risk weights.
- Risk scoring with duplicate evidence of the same type prevented from inflating the score.
- Risk classification into `UNKNOWN`, `LOW`, `MEDIUM`, and `HIGH`.
- Confidence calculated separately from risk severity.
- Explainable scan results with safety recommendations.
- Unit tests for threat-analysis behavior.

### In progress / not implemented yet

- URL and message scanners are currently scaffolding, not working detection engines.
- Dashboard, scanner, history, settings, and navigation UI need implementation.
- Database and repository classes need functional persistence behavior.
- QR scanning, screenshot text extraction, notification analysis, and remote threat intelligence are future work.

## Technology stack

| Area | Technology / configuration |
| --- | --- |
| Platform | Android |
| Application ID | `com.sentrix.app` |
| Language | Kotlin |
| UI toolkit | Jetpack Compose |
| Build system | Gradle (Kotlin DSL) |
| Compile SDK | API 37 (configured) |
| Target SDK | API 37 (configured) |
| Minimum SDK | API 31 / Android 12 (configured) |
| Unit testing | JUnit |
| UI / instrumentation testing | AndroidX Test and Espresso dependencies |
| Local persistence | Room (planned; implementation incomplete) |
| Preferences | DataStore (planned) |
| Screenshot text extraction | ML Kit Text Recognition (planned) |
| QR decoding | ZXing (planned) |
| Optional networking | Retrofit / OkHttp (future, if needed) |
| Possible backend | FastAPI and PostgreSQL (future, consent-based) |

Dependencies and SDK settings may change as the project develops. The configured minimum SDK is API 31; Android 10 / API 29 is not currently the configured minimum.

## Architecture direction

Sentrix separates the user interface, application/domain logic, threat analysis, and data access.

```text
Android UI (Jetpack Compose)
          |
Application / Domain logic
          |
Threat analysis and risk assessment
          |
Scanner inputs and evidence
          |
Repositories
     |             |
 Local data    Optional remote services
```

Key responsibilities:

1. **Input:** Accept URLs, messages, screenshots, or QR content that the user chooses to analyze.
2. **Detection:** Extract relevant signals using local rules and supported security intelligence.
3. **Assessment:** Turn structured evidence into a risk level, score, confidence value, and explanation.
4. **Guidance:** Explain why content may be suspicious and suggest safer next steps.
5. **Privacy controls:** Make optional access, processing, and retention understandable and controllable.

### Current source layout

The code is organized under `app/src/main/java/com/sentrix/app/`:

- `analysis/` — threat indicators, risk classification, and threat analysis.
- `data/` — scan-result and threat-level models; repository work is incomplete.
- `database/` — persistence scaffolding; database/DAO behavior is incomplete.
- `scanner/` — URL and message scanner scaffolding.
- `ui/` — Compose theme, components, navigation, and screen scaffolding.
- `utils/` — utility scaffolding.

## Privacy and Android permission boundaries

Sentrix follows an on-device-first approach.

- User-initiated checks should work without broad device permissions.
- No automatic cloud uploads. Any future cloud analysis must be disclosed and user-approved.
- No covert monitoring or unrestricted access to private conversations.
- Sensitive message and notification content should be processed locally where practical and not retained by default.
- Optional monitoring must be clearly explained and easy to disable.
- Findings should explain their evidence and avoid claiming certainty without it.

Planned permission boundaries:

- Request camera access when the user opens the QR scanner.
- Let users select screenshots through Android's photo-selection mechanisms.
- If notification analysis is introduced, require the user to enable Android's Notification Access special permission in Settings. It can inspect only content Android exposes through notifications; it cannot read every private conversation.
- Treat Usage Access as optional and limited to information Android makes available.
- Do not rely on Accessibility Service, Device Administrator, or unrestricted SMS/call-log access for the MVP.
- Do not intercept VPN traffic, automatically delete apps, or execute potentially malicious applications.

Sentrix is not a replacement for antivirus software and does not promise complete device protection.

## Getting started

### Requirements

- Android Studio
- Android SDK compatible with the project's configured SDK levels
- JDK / Gradle support required by the project
- An Android emulator or compatible Android device

### Run locally

1. Clone the repository:

   ```bash
   git clone https://github.com/shesa1435/Sentrix.git
   ```

2. Open the cloned project in Android Studio.
3. Allow Gradle sync to complete.
4. Create an Android Virtual Device in Device Manager, or connect a compatible Android device with USB debugging enabled.
5. Select the `app` run configuration and your device.
6. Build and run the application.

### Run unit tests

On Windows:

```powershell
.\gradlew.bat test
```

On macOS / Linux:

```bash
./gradlew test
```

The existence of tests in the repository does not by itself mean they have passed; run the command locally to verify the current checkout.

## Development roadmap

### Phase 0 — Project setup

- [x] Create the Android Studio project
- [x] Configure the Gradle project and dependencies
- [x] Complete initial Gradle sync
- [ ] Verify a clean build and test run from the current checkout
- [ ] Record supported device / Android-version checks

### Phase 1 — Foundation

- [x] Add initial threat indicator and evidence models
- [x] Add deterministic risk classification
- [x] Add explainable threat-analysis result generation
- [x] Add initial threat-analysis unit tests
- [ ] Finalize app architecture and package responsibilities
- [ ] Build the dashboard and navigation
- [ ] Complete scan-result persistence models and repository behavior
- [ ] Add settings, consent controls, and privacy information

### Phase 2 — Core security

- [ ] Implement offline message analysis
- [ ] Implement URL parsing and suspicious-pattern checks
- [ ] Connect scanner evidence to the threat-analysis engine
- [ ] Expand tests, edge cases, and false-positive handling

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

A suspicious indicator must not automatically be presented as proof of a scam. Sentrix should explain the evidence used, distinguish risk from confidence, account for false positives, and encourage users to verify important requests through independently obtained official channels.

Do not use Sentrix as the sole basis for financial, legal, or emergency decisions.

## Contributing

Sentrix is an early-stage project. Suggestions, bug reports, and carefully scoped contributions are welcome.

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
