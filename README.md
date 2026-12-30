# ScamShield 🛡️

**A Java-based cybersecurity tool for detecting suspicious URLs, messages, and emails.**

## About the Project

ScamShield is a beginner-friendly cybersecurity project developed in Java to identify potentially malicious URLs, phishing messages, and suspicious emails.

It analyzes different indicators and assigns a risk score to help users understand potential threats.

## Features

- URL analysis and risk detection
- Suspicious message detection
- Phishing email analysis
- Typosquatting detection
- VirusTotal API integration
- Risk scoring and threat classification

## Technologies Used

- Java
- VirusTotal API
- Git and GitHub

## Project Structure

```text
ScamShield/
├── src/
│   ├── Main.java
│   ├── URLAnalyzer.java
│   ├── MessageAnalyzer.java
│   ├── EmailAnalyzer.java
│   ├── AnalysisResult.java
│   ├── ThreatIntelligenceService.java
│   └── detector/
│       └── TyposquattingDetector.java
├── README.md
└── .gitignore
```

## Getting Started

1. Clone the repository.
2. Open the project in VS Code.
3. Configure your VirusTotal API key as an environment variable.
4. Compile and run the Java application.

## Security

Never expose API keys, passwords, or other sensitive credentials in the repository.

## Project Status

Currently under development.

## Author

Aditya Singh