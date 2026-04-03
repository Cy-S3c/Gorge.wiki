<div align="center">

<img src="https://img.shields.io/badge/GORGE-Vulnerability%20Database-cc0000?style=for-the-badge&labelColor=0d0d0d&color=cc0000" />

```
 ██████╗  ██████╗ ██████╗  ██████╗ ███████╗
██╔════╝ ██╔═══██╗██╔══██╗██╔════╝ ██╔════╝
██║  ███╗██║   ██║██████╔╝██║  ███╗█████╗  
██║   ██║██║   ██║██╔══██╗██║   ██║██╔══╝  
╚██████╔╝╚██████╔╝██║  ██║╚██████╔╝███████╗
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝
```

**Application Security Vulnerability Database**

![Categories](https://img.shields.io/badge/Categories-22-1a1a1a?style=flat-square&labelColor=cc0000)
![Attack Types](https://img.shields.io/badge/Attack%20Types-133-1a1a1a?style=flat-square&labelColor=333333)
![Subtypes](https://img.shields.io/badge/Subtypes-665%2B-1a1a1a?style=flat-square&labelColor=555555)
![Coverage](https://img.shields.io/badge/Coverage-Web%20%7C%20Mobile-1a1a1a?style=flat-square&labelColor=222222)
![Status](https://img.shields.io/badge/Status-Active%20Research-cc0000?style=flat-square&labelColor=1a1a1a)

*Structured for AI Agents · Security Researchers · Learners*

</div>

---

## What is GORGE?

**GORGE** is a comprehensive, research-grade application security vulnerability database. Every entry is built from primary sources — CVEs, academic papers, real-world bug bounty writeups, and original research — not aggregated summaries.

This is not a marketing resource. There is no fluff. Every page answers: **what it is, how it works, how to find it, how to exploit it, and how to fix it** — at every skill level from foundational to elite.

**Designed for three audiences, simultaneously:**
- 🤖 **AI Agents** — machine-readable metadata, structured JSON blocks, consistent taxonomy IDs
- 🔴 **Security Researchers** — full payloads, exploitation chains, real CVE references, tool commands
- 📚 **Learners** — progressive depth, explained context, lab environments, visual attack flows

---

## Scope

| Domain | Status | Categories | Types | Subtypes |
|--------|--------|-----------|-------|---------|
| **Web Application** | 🔴 Active | 22 | 133 | 665+ |
| **Mobile Application** | 🟡 Planned | — | — | — |
| **API Security** | 🟠 Partial (under Web) | Included | Included | Included |

---

## Quick Navigation

### 🔴 Web Application Security

| ID | Category | Severity | Types |
|----|----------|----------|-------|
| [CAT-01](Web-Application/CAT-01-Injection-Attacks/README) | Injection Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 15 |
| [CAT-02](Web-Application/CAT-02-Broken-Access-Control/README) | Broken Access Control | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 8 |
| [CAT-03](Web-Application/CAT-03-XSS-Client-Side/README) | XSS & Client-Side Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 10 |
| [CAT-04](Web-Application/CAT-04-Authentication-Session/README) | Authentication & Session Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-05](Web-Application/CAT-05-SSRF/README) | Server-Side Request Forgery | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 5 |
| [CAT-06](Web-Application/CAT-06-Security-Misconfiguration/README) | Security Misconfiguration | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 7 |
| [CAT-07](Web-Application/CAT-07-Cryptographic-Attacks/README) | Cryptographic Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 6 |
| [CAT-08](Web-Application/CAT-08-Insecure-Deserialization/README) | Insecure Deserialization | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-09](Web-Application/CAT-09-File-Resource-Manipulation/README) | File & Resource Manipulation | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |
| [CAT-10](Web-Application/CAT-10-Business-Logic/README) | Business Logic Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |
| [CAT-11](Web-Application/CAT-11-HTTP-Protocol-Attacks/README) | HTTP Protocol Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 6 |
| [CAT-12](Web-Application/CAT-12-API-Security/README) | API Security Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 7 |
| [CAT-13](Web-Application/CAT-13-OAuth-Identity/README) | OAuth & Identity Protocol Attacks | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 4 |
| [CAT-14](Web-Application/CAT-14-WebSocket-Attacks/README) | WebSocket Attacks | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 4 |
| [CAT-15](Web-Application/CAT-15-Prototype-Pollution/README) | Prototype Pollution | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 4 |
| [CAT-16](Web-Application/CAT-16-Race-Conditions/README) | Race Conditions & Concurrency | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 4 |
| [CAT-17](Web-Application/CAT-17-Information-Disclosure/README) | Information Disclosure & Side Channels | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 5 |
| [CAT-18](Web-Application/CAT-18-Clickjacking-UI-Redress/README) | Clickjacking & UI Redress | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 3 |
| [CAT-19](Web-Application/CAT-19-Supply-Chain/README) | Supply Chain Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 3 |
| [CAT-20](Web-Application/CAT-20-Application-DoS/README) | Denial of Service (App Layer) | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 5 |
| [CAT-21](Web-Application/CAT-21-CSRF/README) | Cross-Site Request Forgery | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 4 |
| [CAT-22](Web-Application/CAT-22-Emerging-Attacks/README) | Emerging & Protocol-Level Attacks | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 5 |

---

## Resources

| Resource | Description |
|----------|-------------|
| [Tools Index](Resources/Tools-Index) | All offensive security tools by category with install + usage |
| [Lab Environments](Resources/Lab-Environments) | Practice labs — DVWA, HackTheBox, PortSwigger, VulnHub |
| [References Master](Resources/References-Master) | All blogs, writeups, papers, YouTube — curated, no marketing |
| [Methodology Framework](Resources/Methodology-Framework) | Recon → Identification → Exploitation → Reporting |
| [Taxonomy](Taxonomy) | Full machine-readable taxonomy with IDs, CWEs, CAPEC mappings |

---

## Standards & Cross-References

This database cross-references:

| Standard | Coverage |
|----------|---------|
| **OWASP Top 10:2025** | Full mapping |
| **OWASP WSTG 4.2** | Test case IDs |
| **CAPEC** | Attack pattern IDs |
| **CWE** | Weakness IDs per subtype |
| **CVSS v3.1** | Base scores where applicable |
| **MITRE ATT&CK** | TTP mappings (where applicable) |

---

## For AI Agents

Every subtype page contains a machine-readable JSON metadata block:

```json
{
  "id": "WEB-CAT01-SQLi-BlindBoolean",
  "category": "Injection Attacks",
  "type": "SQL Injection",
  "subtype": "Boolean-Based Blind SQLi",
  "cwe": ["CWE-89"],
  "capec": ["CAPEC-7"],
  "cvss_base": 9.8,
  "severity": "CRITICAL",
  "owasp_top10_2025": "A05",
  "skill_level": "intermediate",
  "tags": ["sqli", "blind", "boolean", "database", "injection"]
}
```

The [Taxonomy](Taxonomy) page provides the complete enumeration in JSON format for programmatic consumption.

---

## Contributing & Quality Standard

All content must:
- Be sourced from primary technical references (no marketing blogs)
- Include working payloads tested against known-vulnerable environments
- Reference real CVEs or bug bounty reports where applicable
- Follow the [subtype page template](Templates/TEMPLATE-Subtype)

---

<div align="center">

![Last Updated](https://img.shields.io/badge/Last%20Updated-2025-333333?style=flat-square&labelColor=1a1a1a)
![License](https://img.shields.io/badge/License-MIT-555555?style=flat-square&labelColor=1a1a1a)
![Research](https://img.shields.io/badge/For-Research%20%26%20Education-cc0000?style=flat-square&labelColor=1a1a1a)

</div>
