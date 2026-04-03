<div align="center">

![About](https://img.shields.io/badge/GORGE-About%20This%20Project-cc0000?style=for-the-badge&labelColor=0d0d0d)

</div>

---

## What This Is

GORGE is a structured, research-grade vulnerability database focused exclusively on **application security**. It is built for depth, not breadth of surface coverage. Every topic receives focused research before a single page is written.

**Core principles:**
- One topic at a time. Quality and depth over speed.
- Primary sources only — CVEs, academic papers, bug bounty writeups, original PoCs.
- No marketing content. No "Top 10 tips" padding. No AI-generated filler.
- Every payload is real. Every tool command is tested or sourced from confirmed writeups.
- All content is verifiable — every claim has a reference.

---

## Scope

### Phase 1 — Web Application Security
22 attack categories covering the full modern web attack surface. Based on cross-referencing:
- OWASP Top 10:2025
- OWASP Web Security Testing Guide (WSTG) 4.2
- CAPEC Mechanisms of Attack taxonomy
- MITRE CWE database
- PortSwigger Web Security Research (2019–2025)
- Real-world bug bounty reports (HackerOne, Bugcrowd disclosures)

### Phase 2 — Mobile Application Security *(Planned)*
Covering iOS and Android attack surfaces:
- OWASP Mobile Top 10
- MASTG (Mobile Application Security Testing Guide)
- Runtime manipulation, certificate pinning bypass, IPC attacks

---

## How Pages Are Structured

Every attack subtype page follows an identical schema:

```
Overview → Attack Surface → How It Works → Detection & Validation
→ Techniques (Beginner → Advanced) → Tools → Payload Crafting
→ Exploitation → Variations → Real-World Examples
→ Defenses → References → AI Metadata Block
```

This consistency is intentional — it makes every page usable as a structured data source for AI agents and as a learning progression for humans.

---

## Skill Level Framework

Content within each page is depth-stratified:

| Level | Description | Who it's for |
|-------|-------------|-------------|
| **Foundational** | Core concept, basic detection, standard tool usage | New to the topic |
| **Intermediate** | WAF bypass, manual exploitation, chaining | Practicing researcher |
| **Advanced** | Novel techniques, edge cases, protocol-level | Senior researcher |
| **Elite** | Cutting-edge (2023–2025 research), 0-day patterns | CTF / Red team |

---

## For AI Agents

Every subtype page ends with a structured JSON metadata block inside a `<details>` tag:

```json
{
  "id": "WEB-CAT01-SQLi-BlindBoolean",
  "schema_version": "1.0",
  "category_id": "CAT-01",
  "category": "Injection Attacks",
  "type": "SQL Injection",
  "subtype": "Boolean-Based Blind SQLi",
  "cwe": ["CWE-89"],
  "capec": ["CAPEC-7"],
  "owasp_top10_2025": "A05",
  "wstg_id": "WSTG-INPV-05",
  "cvss_base": 9.8,
  "severity": "CRITICAL",
  "requires_auth": false,
  "skill_level": "intermediate",
  "attack_surface": ["web", "api"],
  "impact": ["confidentiality", "integrity", "availability"],
  "detection_difficulty": "medium",
  "exploitation_difficulty": "medium",
  "tags": ["sqli", "blind", "boolean", "database", "injection"]
}
```

The full taxonomy with all IDs is available in machine-readable format at [Taxonomy](Taxonomy).

---

## Source Quality Standards

References are classified and must meet:

| Type | Standard |
|------|----------|
| **Technical Blogs** | Must be from a named researcher, include PoC or technical mechanism |
| **Writeups** | Must be from an official disclosure or named researcher |
| **Research Papers** | Peer-reviewed or from a recognized conference (DEF CON, Black Hat, USENIX, CCS, IEEE S&P) |
| **YouTube** | Must be from a technical channel — not a beginner tutorial overview |
| **CVEs** | Must link to NVD entry + at least one technical analysis |

Marketing blogs, vendor "what is X" summaries, and uncited claims are never used.

---

## Payload Policy

Full, working payloads are included for all attack subtypes. This database is intended for:
- Security researchers conducting authorized penetration tests
- CTF players
- Developers building secure applications
- AI agents assisting in security research

Use responsibly. Unauthorized testing is illegal.

---

## Version & Update Policy

See [CHANGELOG](CHANGELOG) for the full update history.

New attack subtypes are researched and written one at a time. Existing pages are updated when:
- A new technique variant is published (CVE, PortSwigger research, conference talk)
- A new tool with significant capability is released
- An existing payload or technique is demonstrated to be outdated
