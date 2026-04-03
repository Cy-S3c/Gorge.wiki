<div align="center">

![Web Application Security](https://img.shields.io/badge/GORGE-Web%20Application%20Security-cc0000?style=for-the-badge&labelColor=0d0d0d)

</div>

![Categories](https://img.shields.io/badge/Categories-22-333333?style=flat-square&labelColor=1a1a1a)
![Types](https://img.shields.io/badge/Attack%20Types-133-555555?style=flat-square&labelColor=1a1a1a)
![Subtypes](https://img.shields.io/badge/Subtypes-665%2B-777777?style=flat-square&labelColor=1a1a1a)
![Standards](https://img.shields.io/badge/Standards-OWASP%20%7C%20CAPEC%20%7C%20CWE%20%7C%20WSTG-222222?style=flat-square&labelColor=cc0000)

# Web Application Security

> **Phase 1 of GORGE** · Coverage: Full modern web attack surface · Based on OWASP Top 10:2025, WSTG 4.2, CAPEC, CWE

---

## Coverage Map

```mermaid
graph LR
    WEB[Web Application] --> INJ[Injection]
    WEB --> BAC[Broken Access Control]
    WEB --> XSS[XSS & Client-Side]
    WEB --> AUTH[Auth & Session]
    WEB --> SSRF[SSRF]
    WEB --> MISC[Misconfiguration]
    WEB --> CRYPTO[Cryptographic]
    WEB --> DESER[Deserialization]
    WEB --> FILE[File & Resource]
    WEB --> BIZ[Business Logic]
    WEB --> HTTP[HTTP Protocol]
    WEB --> API[API Security]
    WEB --> OAUTH[OAuth & Identity]
    WEB --> WS[WebSocket]
    WEB --> PP[Prototype Pollution]
    WEB --> RACE[Race Conditions]
    WEB --> INFO[Info Disclosure]
    WEB --> CLICK[Clickjacking]
    WEB --> SC[Supply Chain]
    WEB --> DOS[App-Layer DoS]
    WEB --> CSRF[CSRF]
    WEB --> EMERGE[Emerging Attacks]
```

---

## Severity Distribution

| Severity | Categories | Attack Types |
|---------|-----------|-------------|
| ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 8 | ~58 |
| ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 9 | ~54 |
| ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 5 | ~21 |

---

## All Categories

| ID | Category | Severity | Types |
|----|----------|---------|-------|
| [CAT-01](./CAT-01-Injection-Attacks/README) | Injection Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 15 |
| [CAT-02](./CAT-02-Broken-Access-Control/README) | Broken Access Control | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 8 |
| [CAT-03](./CAT-03-XSS-Client-Side/README) | XSS & Client-Side Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 10 |
| [CAT-04](./CAT-04-Authentication-Session/README) | Authentication & Session Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-05](./CAT-05-SSRF/README) | Server-Side Request Forgery | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 5 |
| [CAT-06](./CAT-06-Security-Misconfiguration/README) | Security Misconfiguration | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 7 |
| [CAT-07](./CAT-07-Cryptographic-Attacks/README) | Cryptographic Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 6 |
| [CAT-08](./CAT-08-Insecure-Deserialization/README) | Insecure Deserialization | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-09](./CAT-09-File-Resource-Manipulation/README) | File & Resource Manipulation | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |
| [CAT-10](./CAT-10-Business-Logic/README) | Business Logic Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |
| [CAT-11](./CAT-11-HTTP-Protocol-Attacks/README) | HTTP Protocol Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 6 |
| [CAT-12](./CAT-12-API-Security/README) | API Security Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-13](./CAT-13-OAuth-Identity/README) | OAuth & Identity Protocol Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 4 |
| [CAT-14](./CAT-14-WebSocket-Attacks/README) | WebSocket Attacks | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 4 |
| [CAT-15](./CAT-15-Prototype-Pollution/README) | Prototype Pollution | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 4 |
| [CAT-16](./CAT-16-Race-Conditions/README) | Race Conditions & Concurrency | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 4 |
| [CAT-17](./CAT-17-Information-Disclosure/README) | Information Disclosure & Side Channels | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 5 |
| [CAT-18](./CAT-18-Clickjacking-UI-Redress/README) | Clickjacking & UI Redress | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 3 |
| [CAT-19](./CAT-19-Supply-Chain/README) | Supply Chain Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 3 |
| [CAT-20](./CAT-20-Application-DoS/README) | Denial of Service (App Layer) | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 5 |
| [CAT-21](./CAT-21-CSRF/README) | Cross-Site Request Forgery | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 4 |
| [CAT-22](./CAT-22-Emerging-Attacks/README) | Emerging & Protocol-Level Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |
