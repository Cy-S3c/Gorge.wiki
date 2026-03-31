<div align="center">

![Taxonomy](https://img.shields.io/badge/GORGE-Attack%20Taxonomy-333333?style=for-the-badge&labelColor=0d0d0d)

</div>

# GORGE Attack Taxonomy

> Machine-readable + human-readable attack taxonomy for Web Application Security.
> Schema version: 1.0 | Last updated: 2025

---

## Taxonomy Principles

This taxonomy is built from cross-referencing:
- **OWASP Top 10:2025** — risk categories
- **CAPEC** — Mechanisms of Attack hierarchy (View → Category → Meta → Standard → Detailed)
- **CWE** — Weakness classification per attack
- **OWASP WSTG 4.2** — test case IDs
- **Real-world attack intelligence** (PortSwigger Research 2019–2025, bug bounty disclosures)

Hierarchy: `Domain → Category → Type → Subtype`

---

## Full Taxonomy: Web Application

<details>
<summary><b>Expand Full Human-Readable Taxonomy</b></summary>

### CAT-01 · Injection Attacks · CRITICAL
- **SQLi** — Classic, Union, Error, Boolean Blind, Time Blind, OOB, Second-Order, Stacked, JSON/XML context, ORM
- **NoSQLi** — MongoDB operator injection, JS injection, Blind NoSQLi, Firebase
- **OS Command Injection** — Classic, Blind, Time-based blind, OOB, Argument injection
- **SSTI** — Jinja2, Twig, Freemarker, Velocity, Smarty, Pebble, ERB, Handlebars, Mako
- **LDAP Injection** — Filter, Attribute, DN, Blind
- **XPath Injection** — Classic, Blind, OOB
- **EL / OGNL Injection** — Spring EL, OGNL (Struts), JSP EL, JSF EL, Groovy
- **XML Injection** — Tag, CDATA, XSL, Schema injection
- **HTML Injection** — Stored, Reflected, DOM-based
- **CRLF / HTTP Header Injection** — Response splitting, Log injection, Cookie injection, Redirect
- **SMTP Injection** — CC/BCC, Subject, Body, MIME header
- **Code Injection** — PHP eval, Python exec, Ruby eval, Node eval, Perl eval
- **ORM Injection** — HQL (Hibernate), ActiveRecord, Doctrine DQL, Prisma type confusion
- **JSON Injection** — Key injection, Nested object, Array manipulation, NoSQL operator via JSON
- **Prompt Injection** — Direct, Indirect, Goal hijacking, Context manipulation, Jailbreaking, Data exfiltration

### CAT-02 · Broken Access Control · CRITICAL
- **IDOR** — Numeric, Hash/GUID, Indirect, Chained, Blind, HTTP method switch
- **Path / Directory Traversal** — Classic (../), URL-encoded, Double-encoded, UTF-8, Windows (..\\), Null byte
- **Privilege Escalation** — Horizontal, Vertical, Role parameter, Admin direct access
- **Forced Browsing** — Unlinked resource, Predictable URL, Backup file exposure
- **Missing Function Level Access Control** — Hidden admin, API endpoint without auth, Unpublished endpoint
- **Parameter Tampering** — Cookie, Hidden field, URL parameter, JSON body
- **Mass Assignment** — Rails, Spring MVC, Django, JavaScript object injection
- **Open Redirect** — URL-based, Header-based, JavaScript, Meta refresh

### CAT-03 · XSS & Client-Side · HIGH
- **Reflected XSS** — Classic, Attribute context, JS context, URL context, CSS context, JSON response
- **Stored XSS** — Comment/forum, Profile field, File upload (SVG/HTML), DOM stored, Second-order
- **DOM-Based XSS** — document.write, innerHTML, window.location, eval(), postMessage, location.hash
- **Blind XSS** — Admin panel, Log viewer, PDF export, Email template
- **Mutation XSS (mXSS)** — innerHTML, DOMPurify bypass, HTML parser differential
- **Universal XSS (UXSS)** — Browser extension, SOP bypass
- **CSP Bypass** — JSONP endpoint, Nonce bypass (bfcache), Angular/React bypass, Script gadget, Trusted Types, Base URI
- **Prototype Pollution → XSS** — Client-side PP, Library gadget chain
- **Dangling Markup** — img src, a href, form action
- **XSSI** — JSON hijacking, Callback XSSI, Dynamic JS XSSI

### CAT-04 · Authentication & Session · CRITICAL
- **Credential Attacks** — Brute force, Credential stuffing, Password spraying, Dictionary, Rainbow table
- **Session Hijacking** — Cookie theft via XSS, Session fixation, Session prediction, Cookie tossing, Insecure cookie attributes
- **JWT Attacks** — alg:none, RS256→HS256 confusion, kid injection (SQL/Path), jku/jwks injection, Weak secret brute force, Expiry bypass, Embedded JWK
- **Password Reset Attacks** — Token predictability, Host header injection, Dangling markup, Account enumeration, Race condition on token
- **MFA Bypass** — TOTP brute force, Response manipulation, Backup code abuse, OAuth flow bypass, SIM swapping
- **Authentication Bypass** — SQL auth bypass, HTTP response manipulation, Type confusion, Null byte, Parameter pollution
- **Account Enumeration** — Login error, Registration, Password reset, Timing-based

### CAT-05 · SSRF · CRITICAL
- **Basic SSRF** — Internal IP probing, Localhost service access, Cloud metadata (AWS IMDSv1), Cloud metadata (GCP/Azure), Internal service discovery
- **Blind SSRF** — DNS-based OOB, HTTP-based, Time-based, Error-differential
- **SSRF via Protocol Smuggling** — file://, gopher://, dict://, ftp://, ldap://, sftp://
- **SSRF Filter Bypass** — IP encoding, DNS rebinding, URL shortener, Redirect-based, IPv6, HTTPS downgrade
- **SSRF → RCE Chains** — Redis, Memcached, IMDSv1→credentials→RCE, Internal admin→RCE, Kubernetes API

### CAT-06 · Security Misconfiguration · HIGH
- Default credentials, CORS misconfiguration, HTTP security headers, Cloud storage, Debug/error exposure, Directory listing, Sensitive file exposure

### CAT-07 · Cryptographic Attacks · HIGH
- Padding oracle, Protocol downgrade (BEAST/CRIME/DROWN/FREAK/Logjam/Sweet32), Hash/MAC attacks, Timing attacks, Block cipher mode attacks, JWT cryptographic

### CAT-08 · Insecure Deserialization · CRITICAL
- Java (CommonsCollections, Spring, BeanUtils, JBoss, WebLogic, Groovy, JNDI)
- PHP Object Injection (wakeup, destruct, POP chain, Phar)
- Python (pickle, PyYAML, marshal)
- Ruby Marshal
- .NET (BinaryFormatter, DataContractSerializer, ViewState, JSON.NET)
- Node.js (node-serialize, serialize-javascript, __proto__)
- YAML/XML (SnakeYAML, PyYAML, XStream, Jackson)

### CAT-09 · File & Resource Manipulation · HIGH
- File upload attacks, LFI, RFI, XXE (all variants), Archive/path traversal

### CAT-10 · Business Logic · HIGH
- Price/value manipulation, Workflow bypass, Race condition logic, Feature/API misuse, ATO via logic

### CAT-11 · HTTP Protocol Attacks · HIGH
- HTTP Request Smuggling (CL.TE, TE.CL, TE.TE, H2.CL, H2.TE, CL.0, Chunked extension, Response queue poisoning)
- Web Cache Poisoning, Web Cache Deception, HPP, Host Header Injection, HTTP Method abuse

### CAT-12 · API Security · CRITICAL
- BOLA, Broken function level auth, Excessive data exposure, Mass assignment via API, Rate limit bypass, Credential leakage, GraphQL attacks

### CAT-13 · OAuth & Identity · CRITICAL
- OAuth 2.0 attacks, OIDC attacks, SAML attacks, Account takeover via identity flows

### CAT-14 · WebSocket Attacks · MEDIUM
- CSWSH, Message injection, Auth/session attacks, DoS

### CAT-15 · Prototype Pollution · HIGH
- Client-side PP, Server-side PP, PP → gadget chains, Class pollution

### CAT-16 · Race Conditions · HIGH
- TOCTOU, Limit override, Double spend, Parallel request techniques

### CAT-17 · Information Disclosure · MEDIUM
- Error-based disclosure, Timing side channels, XS-Leaks, Source/config exposure, API spec exposure

### CAT-18 · Clickjacking & UI Redress · MEDIUM
- Classic clickjacking, Advanced (SVG filter, extension), UI redress variants

### CAT-19 · Supply Chain · HIGH
- Dependency attacks, Build system compromise, CDN/third-party script attacks

### CAT-20 · Application DoS · MEDIUM
- ReDoS, XML/JSON/archive bombs, Application logic DoS, Slow HTTP attacks, CPDoS

### CAT-21 · CSRF · MEDIUM
- Classic CSRF, Login CSRF, CSRF token bypass, Same-site gadget chains

### CAT-22 · Emerging Attacks · HIGH
- HTTP/2 & HTTP/3 attacks, Subdomain takeover, DNS rebinding, SMTP smuggling, Browser/platform side channels

</details>

---

## Machine-Readable Taxonomy (JSON)

<details>
<summary><code>taxonomy.json — Full taxonomy for AI agents</code></summary>

```json
{
  "schema_version": "1.0",
  "domain": "web_application",
  "total_categories": 22,
  "total_types": 133,
  "total_subtypes": 665,
  "categories": [
    {
      "id": "CAT-01",
      "name": "Injection Attacks",
      "severity": "CRITICAL",
      "owasp_top10_2025": "A05",
      "cwe_primary": ["CWE-74", "CWE-89", "CWE-78", "CWE-90", "CWE-94", "CWE-917"],
      "capec": ["CAPEC-152"],
      "type_count": 15,
      "types": [
        {
          "id": "CAT-01-T01",
          "name": "SQL Injection",
          "cwe": ["CWE-89"],
          "capec": ["CAPEC-66"],
          "subtypes": [
            {"id": "CAT-01-T01-S01", "name": "Classic / In-Band SQLi"},
            {"id": "CAT-01-T01-S02", "name": "Error-Based SQLi"},
            {"id": "CAT-01-T01-S03", "name": "Union-Based SQLi"},
            {"id": "CAT-01-T01-S04", "name": "Boolean-Based Blind SQLi"},
            {"id": "CAT-01-T01-S05", "name": "Time-Based Blind SQLi"},
            {"id": "CAT-01-T01-S06", "name": "Out-of-Band SQLi"},
            {"id": "CAT-01-T01-S07", "name": "Second-Order SQLi"},
            {"id": "CAT-01-T01-S08", "name": "Stacked Queries SQLi"},
            {"id": "CAT-01-T01-S09", "name": "JSON-Context SQLi"},
            {"id": "CAT-01-T01-S10", "name": "XML-Context SQLi"},
            {"id": "CAT-01-T01-S11", "name": "ORM SQLi"},
            {"id": "CAT-01-T01-S12", "name": "INTO OUTFILE / DUMPFILE"}
          ]
        },
        {
          "id": "CAT-01-T02",
          "name": "NoSQL Injection",
          "cwe": ["CWE-943"],
          "capec": ["CAPEC-676"],
          "subtypes": [
            {"id": "CAT-01-T02-S01", "name": "MongoDB Operator Injection"},
            {"id": "CAT-01-T02-S02", "name": "JavaScript Injection (MongoDB)"},
            {"id": "CAT-01-T02-S03", "name": "Array / Object Injection"},
            {"id": "CAT-01-T02-S04", "name": "Blind NoSQL Injection"},
            {"id": "CAT-01-T02-S05", "name": "Firebase Injection"}
          ]
        },
        {
          "id": "CAT-01-T03",
          "name": "OS Command Injection",
          "cwe": ["CWE-78"],
          "capec": ["CAPEC-88"],
          "subtypes": [
            {"id": "CAT-01-T03-S01", "name": "Classic Command Injection"},
            {"id": "CAT-01-T03-S02", "name": "Blind Command Injection"},
            {"id": "CAT-01-T03-S03", "name": "Time-Based Blind CI"},
            {"id": "CAT-01-T03-S04", "name": "Out-of-Band CI"},
            {"id": "CAT-01-T03-S05", "name": "Argument Injection"}
          ]
        },
        {
          "id": "CAT-01-T04",
          "name": "SSTI",
          "cwe": ["CWE-94", "CWE-1336"],
          "capec": ["CAPEC-242"],
          "subtypes": [
            {"id": "CAT-01-T04-S01", "name": "Jinja2 SSTI"},
            {"id": "CAT-01-T04-S02", "name": "Twig SSTI"},
            {"id": "CAT-01-T04-S03", "name": "Freemarker SSTI"},
            {"id": "CAT-01-T04-S04", "name": "Velocity SSTI"},
            {"id": "CAT-01-T04-S05", "name": "Handlebars SSTI"},
            {"id": "CAT-01-T04-S06", "name": "Pebble SSTI"},
            {"id": "CAT-01-T04-S07", "name": "ERB SSTI"},
            {"id": "CAT-01-T04-S08", "name": "Smarty SSTI"},
            {"id": "CAT-01-T04-S09", "name": "Mako SSTI"}
          ]
        }
      ]
    },
    {
      "id": "CAT-05",
      "name": "Server-Side Request Forgery",
      "severity": "CRITICAL",
      "owasp_top10_2025": "A01",
      "cwe_primary": ["CWE-918"],
      "capec": ["CAPEC-664"],
      "type_count": 5
    },
    {
      "id": "CAT-11",
      "name": "HTTP Protocol Attacks",
      "severity": "HIGH",
      "owasp_top10_2025": "N/A",
      "cwe_primary": ["CWE-444", "CWE-345"],
      "capec": ["CAPEC-33"],
      "type_count": 6
    },
    {
      "id": "CAT-12",
      "name": "API Security Attacks",
      "severity": "CRITICAL",
      "owasp_top10_2025": "A01",
      "cwe_primary": ["CWE-285", "CWE-200"],
      "capec": ["CAPEC-62"],
      "type_count": 7
    }
  ]
}
```

</details>
