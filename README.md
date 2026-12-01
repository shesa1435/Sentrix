# Sentrix

**A privacy-first Android cybersecurity assistant.**



Sentrix aims to help everyday users identify potential digital threats, understand suspicious activity, and make safer online decisions.

> **Status:** Early development — Pre-Phase 1. Core features are planned, not yet implemented. Android Studio/Gradle setup is still in progress.

## Vision

Make cybersecurity accessible to everyone through understandable threat detection, security awareness, and practical guidance.

## Technology Stack

| Component           | Technology                   |
| ------------------- | ---------------------------- |
| Platform            | Android                      |
| Language            | Kotlin                       |
| UI                  | Jetpack Compose              |
| Minimum SDK         | Android 10 (API 29)          |
| Local storage       | SQLite / Android persistence |
| Future APK analysis | Python (optional)            |
| Automation          | Bash                         |
| Data exchange       | JSON                         |

**Package:** `com.sentrix.app`

## Planned Features

- Suspicious URL analysis
- Scam message detection
- Screenshot-based scam detection
- QR code safety checks
- Security alerts and explanations
- Local scan history
- App permission analysis
- English and Tamil security awareness
- Optional user-controlled notification analysis

## Development Roadmap

### Phase 0 — Project Setup

- [ ] Resolve Gradle sync issues
- [ ] Successfully build and launch the application
- [ ] Verify Android 10+ compatibility
- [ ] Establish project architecture

### Phase 1 — Foundation

- [ ] Dashboard and navigation
- [ ] Scan-result architecture
- [ ] Local database
- [ ] Security explanation interface

### Phase 2 — Core Security

- [ ] URL analysis
- [ ] Suspicious message analysis
- [ ] Threat explanation system

### Phase 3 — Advanced Input

- [ ] Screenshot analysis
- [ ] QR code scanning
- [ ] Media selection compatibility

### Future Development

- [ ] Optional notification analysis
- [ ] APK static analysis
- [ ] Malware indicators
- [ ] Security reports
- [ ] Local threat intelligence database

## Privacy Architecture

Sentrix follows an on-device-first privacy approach.

- User-initiated security checks.
- Prefer local processing.
- No automatic cloud uploads.
- No covert monitoring.
- Clear explanations for security findings.
- User control over submitted content.

Sentrix is not intended to replace antivirus software.



It will not implement covert SMS/call surveillance, accessibility surveillance, VPN interception, automatic app deletion, or live execution of potentially malicious applications.

## Getting Started

1. Install Android Studio.
2. Clone the repository:
```bash
git clone https://github.com/shesa1435/Sentrix.git
```

3. Open the project in Android Studio.
4. Allow Gradle to sync and download dependencies.
5. Build and run using an Android 10+ emulator or device.

## Contributing

Sentrix is currently in early development. Suggestions, bug reports, and contributions are welcome.

## Disclaimer

Sentrix is an educational and defensive cybersecurity project under development. Its analysis may produce false positives or miss threats. Results should not be treated as guarantees of safety.

---

**Repository:** [https://github.com/shesa1435/Sentrix](https://github.com/shesa1435/Sentrix)
