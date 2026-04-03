<!--
=============================================================================
  GORGE VULNERABILITY DATABASE — SUBTYPE PAGE TEMPLATE
  Copy this file. Replace ALL placeholders in [BRACKETS].
  Delete this comment block before publishing.
=============================================================================
-->

<!-- SEVERITY BADGE LINE — choose one set, delete the others -->
![CRITICAL](https://img.shields.io/badge/Severity-CRITICAL-cc0000?style=flat-square&labelColor=1a1a1a)
![HIGH](https://img.shields.io/badge/Severity-HIGH-cc5500?style=flat-square&labelColor=1a1a1a)
![MEDIUM](https://img.shields.io/badge/Severity-MEDIUM-cc8800?style=flat-square&labelColor=1a1a1a)
<!-- STANDARD REFERENCE BADGES -->
![CWE-[NUMBER]](https://img.shields.io/badge/CWE-[NUMBER]-333333?style=flat-square&labelColor=1a1a1a)
![CAPEC-[NUMBER]](https://img.shields.io/badge/CAPEC-[NUMBER]-555555?style=flat-square&labelColor=1a1a1a)
![CVSS](https://img.shields.io/badge/CVSS-[SCORE]-777777?style=flat-square&labelColor=1a1a1a)
![OWASP](https://img.shields.io/badge/OWASP-[A0X:2025]-222222?style=flat-square&labelColor=cc0000)

# [Subtype Name]

> **Category:** [[CAT-XX] [Category Name]]([../README](../README)) ·
> **Type:** [[Type Name]]([../Type-Folder/README](../Type-Folder/README)) ·
> **Subtype:** [Subtype Name]

---

## Overview

[2–4 paragraphs. Explain what this attack is, the fundamental vulnerability it exploits,
and the impact. No fluff. No "in today's digital world" openers. Start with the mechanism.
Be technical. Assume the reader knows what a web application is.]

**Root Cause:** [One sentence — the specific vulnerability class / misimplementation]

**Impact:** [What an attacker can achieve — data theft, RCE, authentication bypass, etc.]

**Prerequisites:** [What the attacker needs — network access, auth, specific tech stack, etc.]

---

## Attack Surface Identification

### Where to Look

[Specific locations in a web application where this vulnerability class appears:]

- [Input point 1 — e.g., `id` parameter in GET requests]
- [Input point 2 — e.g., HTTP headers (User-Agent, X-Forwarded-For)]
- [Input point 3 — e.g., JSON body fields in REST API]
- [Input point 4]

### Technology Indicators

[Signs the target may be running a vulnerable stack:]

- [Technology or version indicator 1]
- [Technology or version indicator 2]

### Reconnaissance Approach

```bash
# [Tool/technique for identifying attack surface]
[command]

# [Second technique]
[command]
```

---

## How It Works

[Technical explanation of the exploitation mechanism. Use a diagram if the flow
is non-trivial. No hand-holding — explain at researcher level.]

```
[ASCII flow diagram if helpful]
User Input → [Component A] → [Vulnerable Processing] → [Impact]
```

### Why It Works

[The underlying technical reason — e.g., lack of parameterization, misplaced trust,
interpreter confusion, etc.]

---

## Detection & Validation

### Active Detection (Probing)

[Techniques for confirming the vulnerability exists:]

```[language]
# Probe 1 — [what it tests]
[payload or command]

# Probe 2 — [what it tests]
[payload or command]
```

### Response Analysis

[What to look for in the response to confirm vulnerability:]

| Indicator | Meaning | Confidence |
|-----------|---------|-----------|
| [Observable response 1] | [What it confirms] | High / Medium / Low |
| [Observable response 2] | [What it confirms] | High / Medium / Low |

### Automated Detection

```bash
# [Tool name] — automated scan
[tool command with flags]

# Burp Suite active scan note
[relevant scanner config or extension]
```

---

## Techniques

### 🟢 Foundational

[Simplest form of the attack. Assumes default/basic vulnerable configuration.]

```[language]
[basic payload or technique]
```

[Explanation of what this does and why it works.]

### 🟡 Intermediate

[More capable technique — WAF evasion, chaining, non-standard contexts.]

```[language]
[intermediate payload or technique]
```

### 🔴 Advanced

[Complex technique — requires specific conditions, chaining, or novel approach.]

```[language]
[advanced payload or technique]
```

### ⚫ Elite / Research-Level

[Cutting-edge or 2023–2025 research technique. Include source.]

```[language]
[elite payload or technique]
```

> Source: [Reference to original research/writeup]

---

## Tactics

| Tactic | MITRE ATT&CK (if applicable) | Description |
|--------|------------------------------|-------------|
| [Tactic 1] | [T-XXXX or N/A] | [How this attack serves this tactic] |
| [Tactic 2] | [T-XXXX or N/A] | [How this attack serves this tactic] |

---

## Tools

| Tool | Purpose | Install | Key Command |
|------|---------|---------|-------------|
| [Tool 1] | [What it does for this attack] | `[install command]` | `[key usage command]` |
| [Tool 2] | [What it does for this attack] | `[install command]` | `[key usage command]` |
| [Tool 3] | [What it does for this attack] | `[install command]` | `[key usage command]` |

### Tool Deep-Dive: [Most Important Tool]

```bash
# [Use case 1]
[command]

# [Use case 2 — advanced flags]
[command]

# [Use case 3 — output parsing]
[command]
```

---

## Payload Crafting

### Basic Payloads

```[language]
[payload 1]
[payload 2]
[payload 3]
```

### Intermediate Payloads

```[language]
[payload 1 — with notes on what it does]
[payload 2]
[payload 3]
```

### Advanced Payloads

```[language]
[payload 1 — complex or context-specific]
[payload 2]
```

### WAF Evasion Payloads

```[language]
# Technique: [evasion method name]
[payload]

# Technique: [second evasion method]
[payload]
```

### Payload Generation

```bash
# Generate payloads with [tool]
[command]
```

---

## Exploitation

### Step-by-Step

1. **[Step 1 name]**
   ```[language]
   [command or payload for step 1]
   ```
   [Brief explanation]

2. **[Step 2 name]**
   ```[language]
   [command or payload for step 2]
   ```

3. **[Step 3 name]**
   [Continue...]

### Exploitation Chains

<details>
<summary><b>Chain: [This Attack] → [Higher Impact]</b></summary>

**Conditions:** [What needs to be true]

```
[Attack] → [Intermediate step] → [Final impact]
```

[Explanation of the chain and how to execute it]

```[language]
[chain exploitation code/commands]
```

</details>

---

## Variations & Edge Cases

### [Variation 1 — e.g., specific database, framework, encoding context]

[Technical explanation of how this variation differs]

```[language]
[variation-specific payload]
```

### [Variation 2]

[Technical explanation]

```[language]
[variation-specific payload]
```

---

## Real-World Examples

| CVE / Reference | Target / Context | Impact | Technical Notes |
|----------------|-----------------|--------|----------------|
| [CVE-XXXX-XXXXX](https://nvd.nist.gov/vuln/detail/CVE-XXXX-XXXXX) | [Affected software] | [Impact description] | [What made it exploitable] |
| [Bug Bounty Writeup](URL) | [Program name] | [Impact] | [Technique used] |

---

## Defensive Countermeasures

### Immediate Mitigations

- [Mitigation 1 — specific, actionable]
- [Mitigation 2]
- [Mitigation 3]

### Secure Implementation

```[language]
// VULNERABLE
[vulnerable code example]

// SECURE
[fixed code example]
```

### Defense-in-Depth Controls

| Control | Layer | Effectiveness |
|---------|-------|--------------|
| [Control 1] | [Input / Application / Network] | [High / Medium] |
| [Control 2] | [Input / Application / Network] | [High / Medium] |

---

## References

### Technical Blogs & Writeups
- [Author, Title, Year](URL) — [one-line note on what's valuable here]
- [Author, Title, Year](URL)

### Research Papers & Whitepapers
- [Authors, "Title", Conference/Journal, Year](URL)

### YouTube / Video Resources
- [Channel — Title, Year](URL)

### Official Documentation
- [OWASP / CWE / CAPEC / NVD link](URL)

### Practice Labs
- [Lab name — Platform](URL) — [what it covers]

---

<details>
<summary><code>AI Agent Metadata (JSON)</code></summary>

```json
{
  "schema_version": "1.0",
  "id": "WEB-[CATID]-[TypeShort]-[SubtypeShort]",
  "category_id": "CAT-[XX]",
  "category": "[Category Name]",
  "type": "[Type Name]",
  "subtype": "[Subtype Name]",
  "cwe": ["CWE-[NUMBER]"],
  "capec": ["CAPEC-[NUMBER]"],
  "owasp_top10_2025": "[AXX]",
  "wstg_id": "[WSTG-XXXX-XX]",
  "cvss_base": 0.0,
  "severity": "[CRITICAL|HIGH|MEDIUM|LOW]",
  "requires_auth": false,
  "network_access": "remote",
  "skill_level": "[beginner|intermediate|advanced|elite]",
  "attack_surface": ["web", "api"],
  "impact": ["confidentiality", "integrity", "availability"],
  "detection_difficulty": "[easy|medium|hard]",
  "exploitation_difficulty": "[easy|medium|hard]",
  "common_tools": ["[tool1]", "[tool2]"],
  "tags": ["[tag1]", "[tag2]", "[tag3]"]
}
```

</details>
