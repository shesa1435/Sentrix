# Sentrix

**A privacy-first Android cybersecurity assistant.**

**Understand before you act.**

Sentrix aims to help everyday users identify potential digital threats, understand suspicious activity, and make safer online decisions.

> **Project status:** Early development — foundation stage. The Android Studio project has been created and the initial Gradle sync has completed successfully. Core security features are planned and are not yet implemented.

## Vision

Make cybersecurity accessible to everyone through understandable threat detection, security awareness, and practical guidance.

Sentrix is designed as a **scam decision assistant**: it should not only flag suspicious activity, but also explain the evidence behind a warning, communicate uncertainty, and suggest safer next steps.

## Product principles

- **Privacy-first:** Prefer on-device processing and minimize sensitive data collection and retention.
- **User-controlled:** Analyze content the user chooses to submit; make optional monitoring explicit and revocable.
- **Explainable:** Describe the signals behind a result in clear language.
- **Evidence-aware:** A risk indicator is not proof of fraud, and no result guarantees safety.
- **Accessible:** Plan for English and Tamil explanations.

## Technology stack

| Component | Technology / direction |
| --- | --- |
| Platform | Android |
| Language | Kotlin |
| UI | Jetpack Compose |
| Minimum SDK | Android 10 (API 29) |
| Build system | Gradle (Kotlin DSL) |
| Local persistence | Room (planned, if needed by features) |
| Preferences | DataStore (planned) |
| Screenshot text extraction | ML Kit Text Recognition (planned) |
| QR decoding | ZXing (planned) |
| Optional networking | Retrofit / OkHttp (planned) |
| Possible backend | FastAPI and PostgreSQL (future, consent-based) |

**Application ID:** `com.sentrix.app`

The project will start as a manageable Android app. Additional libraries and services will be introduced only when a feature requires them.

## Planned features

The following capabilities are product goals, not claims that they are already implemented.

- Suspicious URL analysis
- Scam message detection
- Screenshot-based scam detection
- QR code destination checks
- Security alerts with explanations and safer next steps
- Local scan history with minimal data retention
- Limited app metadata / permission insights where Android allows access
- English and Tamil security awareness
- Optional, user-approved notification analysis
- Future awareness lessons and scam simulations

## Architecture direction

The app will separate the user interface, application logic, detection, and data access.

```text
Android UI (Jetpack Compose)
          |
Application / Domain logic
          |
Detection and risk assessment
          |
Repositories
     |             |
 Local data    Optional remote services
```

Expected responsibilities:

1. **Input:** Accept messages, URLs, screenshots, or QR content the user chooses to analyze.
2. **Analysis:** Extract relevant signals using local rules and supported security intelligence.
3. **Assessment:** Produce a risk assessment with supporting evidence and uncertainty.
4. **Guidance:** Explain why something may be suspicious and suggest safer actions.
5. **Privacy controls:** Make optional access, processing, and retention understandable and controllable.

## Privacy architecture

Sentrix follows an on-device-first approach.

- User-initiated checks should work without broad device permissions.
- No automatic cloud uploads; any future cloud analysis must be disclosed and user-approved.
- No covert monitoring or unrestricted access to private conversations.
- Sensitive message and notification content should be processed locally where practical and not retained by default.
- Optional monitoring must be clearly explained and easy to disable.
- Security findings should include explanations and avoid claiming certainty without evidence.

### Android permission boundaries

- Camera access should be requested when the user opens the QR scanner.
- Screenshots should be selected by the user through Android's photo-selection mechanisms, including a compatible option for Android 10.
- Notification analysis, if implemented, requires the user to enable Android's Notification Access special permission in Settings. It can only inspect content Android exposes through notifications; it cannot read every private conversation.
- Usage Access, if ever introduced, is optional and limited to information Android makes available.
- The MVP will not rely on Accessibility Service, Device Administrator, or unrestricted SMS/call-log access.
- Sentrix will not perform VPN traffic interception, automatic app deletion, or execute potentially malicious applications.

Sentrix is not a replacement for antivirus software and does not promise complete device protection.

## Getting started

### Requirements

- Android Studio
- Android SDK
- Kotlin and Gradle support provided by the Android project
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

The project currently uses minimum SDK API 29 (Android 10). Verify compile and target SDK settings against the installed SDK and current Android requirements as development proceeds.

## Development roadmap

### Phase 0 — Project setup

- [x] Create the Android Studio project
- [x] Install Android SDK components
- [x] Complete initial Gradle sync
- [ ] Create and verify an Android emulator
- [ ] Successfully build and launch the starter application
- [ ] Verify Android 10+ compatibility

### Phase 1 — Foundation

- [ ] Establish app architecture and package structure
- [ ] Build dashboard and navigation
- [ ] Create scan-result and explanation models
- [ ] Add settings, consent controls, and privacy information

### Phase 2 — Core security

- [ ] Implement offline message analysis
- [ ] Implement URL parsing and suspicious-pattern checks
- [ ] Design explainable risk assessment and confidence reporting
- [ ] Add test cases and false-positive handling

### Phase 3 — User-approved protection

- [ ] Add optional notification analysis
- [ ] Add local security alerts
- [ ] Add monitoring controls and permission-revocation handling

### Phase 4 — Advanced input

- [ ] Add screenshot text extraction
- [ ] Add QR decoding and destination analysis
- [ ] Test Android 10 photo-selection compatibility

### Later

- [ ] Expand English and Tamil education content
- [ ] Evaluate app metadata / permission insights within Android platform limits
- [ ] Consider consent-based threat intelligence services
- [ ] Prepare privacy, security, and release documentation

## Responsible detection

A suspicious indicator should not automatically be presented as proof of a scam. Sentrix should explain the evidence it used, distinguish risk from confidence, account for false positives, and encourage users to verify important requests through independently obtained official channels.

Do not use Sentrix as the sole basis for financial, legal, or emergency decisions.

## Contributing

Sentrix is currently an early-stage solo development project. Suggestions, bug reports, and carefully scoped contributions are welcome.

Before proposing a feature, consider:

- Does it solve a real user safety problem?
- Can it be implemented within Android's platform and policy boundaries?
- Does it minimize sensitive data access and retention?
- Can its warnings be explained and tested?

Do not include victims' personal information, passwords, one-time passcodes, full payment details, or private conversations in issues.

## License

No open-source license has been selected yet. Unless and until a license is added, standard copyright applies and reuse is not automatically permitted.

---

**Sentrix — Understand before you act.**
