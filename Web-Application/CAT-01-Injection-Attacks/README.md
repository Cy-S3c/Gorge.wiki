<div align="center">

![CAT-01](https://img.shields.io/badge/CAT--01-Injection%20Attacks-cc0000?style=for-the-badge&labelColor=0d0d0d)

</div>

![CRITICAL](https://img.shields.io/badge/Severity-CRITICAL-cc0000?style=flat-square&labelColor=1a1a1a)
![Types](https://img.shields.io/badge/Attack%20Types-15-333333?style=flat-square&labelColor=1a1a1a)
![Subtypes](https://img.shields.io/badge/Subtypes-90%2B-555555?style=flat-square&labelColor=1a1a1a)
![OWASP](https://img.shields.io/badge/OWASP-A05%3A2025-222222?style=flat-square&labelColor=cc0000)
![CWE](https://img.shields.io/badge/CWE-89%20%7C%2090%20%7C%2078%20%7C%2094%20%7C%20917-333333?style=flat-square&labelColor=1a1a1a)

# CAT-01: Injection Attacks

> **Domain:** Web Application · **Phase:** 1 · **CAPEC Category:** Inject Unexpected Items

---

## Category Overview

Injection attacks occur when untrusted, attacker-controlled data is sent to an interpreter — a database engine, OS shell, LDAP server, template engine, XML parser, or any other component that evaluates input as code or a command. The interpreter cannot distinguish between the intended instruction and the injected content, executing both.

The fundamental precondition for all injection vulnerabilities is the same: **user-controlled data is concatenated into a query, command, or expression without sufficient sanitization, parameterization, or contextual escaping.** The interpreter is working as designed — the vulnerability is in how the application constructs the input to that interpreter.

Injection vulnerabilities appear in virtually every interpreted technology layer of a web application: the database tier (SQL, NoSQL, ORM), the server OS (command injection), directory services (LDAP), XML/XPath processing, server-side templating, expression language evaluation, and increasingly in AI/LLM pipelines (prompt injection). The impact ranges from data exfiltration and authentication bypass to full remote code execution and complete system compromise.

**Why it persists:** Developer trust of user input remains pervasive in legacy codebases, ORMs create false confidence, and WAF bypass techniques continuously outpace signature-based defenses. Injection was #1 on the OWASP Top 10 for over a decade and remains in the top 5 in 2025.

---

## Attack Surface Map

```mermaid
graph TD
    USER[User / Attacker Input] --> FORMS[HTML Forms]
    USER --> PARAMS[URL Parameters]
    USER --> HEADERS[HTTP Headers]
    USER --> COOKIES[Cookies]
    USER --> JSON[JSON / XML Body]
    USER --> WSOCK[WebSocket Messages]

    FORMS & PARAMS & HEADERS & COOKIES & JSON & WSOCK --> APP[Web Application]

    APP --> SQL[SQL Engine]
    APP --> NOSQL[NoSQL Engine]
    APP --> OS[Operating System Shell]
    APP --> LDAP[LDAP Directory]
    APP --> XPATH[XPath / XML Parser]
    APP --> TMPL[Template Engine]
    APP --> EL[Expression Language]
    APP --> LLM[LLM / AI Model]

    SQL --> |SQLi| SQLI[Data theft · Auth bypass · RCE via xp_cmdshell]
    NOSQL --> |NoSQLi| NOSQLI[Auth bypass · Data exfiltration]
    OS --> |CMDi| CMDI[RCE · Reverse shell · Full system compromise]
    LDAP --> |LDAPi| LDAPI[Auth bypass · Directory enumeration]
    XPATH --> |XPathi| XPATHI[Data extraction · Auth bypass]
    TMPL --> |SSTI| SSTII[RCE · Config read · Reverse shell]
    EL --> |ELi| ELI[RCE via OGNL · Spring SpEL]
    LLM --> |Prompt Inj| PROMPTI[Goal hijack · Data exfiltration · Jailbreak]
```

---

## Attack Types in This Category

| ID | Attack Type | Key CWEs | Subtypes | Severity | Coverage |
|----|------------|---------|---------|---------|---------|
| [SQLi](./SQLi/README) | SQL Injection | CWE-89 | 12 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🟡 In Progress |
| [NoSQLi](./NoSQLi/README) | NoSQL Injection | CWE-943 | 5 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🔲 Planned |
| [Command-Injection](./Command-Injection/README) | OS Command Injection | CWE-78 | 5 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🔲 Planned |
| [SSTI](./SSTI/README) | Server-Side Template Injection | CWE-94, CWE-1336 | 9 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🔲 Planned |
| [LDAP-Injection](./LDAP-Injection/README) | LDAP Injection | CWE-90 | 4 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |
| [XPath-Injection](./XPath-Injection/README) | XPath Injection | CWE-643 | 3 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |
| [EL-OGNL](./EL-OGNL/README) | EL / OGNL Injection | CWE-917 | 5 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🔲 Planned |
| [XML-Injection](./XML-Injection/README) | XML Injection | CWE-91 | 4 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |
| [CRLF-Injection](./CRLF-Injection/README) | CRLF / HTTP Header Injection | CWE-93, CWE-113 | 4 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |
| [Code-Injection](./Code-Injection/README) | Code Injection | CWE-94, CWE-95 | 5 | ![CRITICAL](https://img.shields.io/badge/-CRITICAL-cc0000?style=flat-square) | 🔲 Planned |
| [ORM-Injection](./ORM-Injection/README) | ORM Injection | CWE-89 | 4 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |
| [JSON-Injection](./JSON-Injection/README) | JSON Injection | CWE-74 | 4 | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 🔲 Planned |
| [HTML-Injection](./HTML-Injection/README) | HTML Injection | CWE-79, CWE-80 | 3 | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 🔲 Planned |
| [SMTP-Injection](./SMTP-Injection/README) | SMTP / Email Header Injection | CWE-93 | 4 | ![MEDIUM](https://img.shields.io/badge/-MEDIUM-cc8800?style=flat-square) | 🔲 Planned |
| [Prompt-Injection](./Prompt-Injection/README) | AI / LLM Prompt Injection | CWE-1427 | 6 | ![HIGH](https://img.shields.io/badge/-HIGH-cc5500?style=flat-square) | 🔲 Planned |

---

## Universal Injection Pattern

All injection attacks share the same structural vulnerability:

```
VULNERABLE:
query = "SELECT * FROM users WHERE id = " + userInput
→ userInput = "1 OR 1=1--"
→ query = "SELECT * FROM users WHERE id = 1 OR 1=1--"  ← Logic altered

SECURE:
query = "SELECT * FROM users WHERE id = ?"
execute(query, [userInput])
→ userInput is data, never code — interpreter separation maintained
```

The specific interpreter (SQL, OS, LDAP, template) changes the syntax. The vulnerability class is identical.

---

## Detection Heuristics (All Injection Types)

| Probe Type | Payload Pattern | Indicator |
|-----------|----------------|-----------|
| Error-based | `'`, `"`, `)`, `` ` `` | Interpreter error in response |
| Boolean differential | `AND 1=1`, `AND 1=2` | Different response content |
| Time-based | `SLEEP(5)`, `WAITFOR DELAY` | Delayed response |
| Out-of-band | DNS/HTTP callback payloads | External request received |
| Syntax probe | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` | `49` in response (SSTI/EL) |

---

## Common Attack Surface

**High-Risk Input Vectors for Injection:**

```
GET /search?q=[INJECT]
GET /item?id=[INJECT]
POST /login  →  username=[INJECT] & password=[INJECT]
POST /api/v1/users  →  {"filter": "[INJECT]"}
Cookie: session=[INJECT]
User-Agent: [INJECT]
X-Forwarded-For: [INJECT]
Referer: [INJECT]
```

**Second-Order Injection Contexts:**
Data stored in one request and executed in another. Registration forms, profile fields, import features, and log viewers are common second-order injection sinks.

---

## Injection by Interpreter

<details>
<summary><b>SQL — Database Engines</b></summary>

| Engine | Characteristic Syntax | Time Delay | Comment |
|--------|----------------------|-----------|---------|
| MySQL | `SLEEP(N)`, `-- -` | `SLEEP(5)` | `#` comment also works |
| PostgreSQL | `pg_sleep(N)`, `--` | `pg_sleep(5)` | Stacked queries with `;` |
| MSSQL | `WAITFOR DELAY`, `--` | `WAITFOR DELAY '0:0:5'` | `xp_cmdshell` for RCE |
| Oracle | `dbms_pipe.receive_message` | `dbms_pipe.receive_message(('a'),5)` | No stacked queries |
| SQLite | `randomblob(N)` | `randomblob(500000000)` | Limited OOB options |

</details>

<details>
<summary><b>SSTI — Template Engines by Language</b></summary>

| Engine | Language | Probe | RCE Payload Pattern |
|--------|----------|-------|-------------------|
| Jinja2 | Python | `{{7*7}}` | `{{''.__class__.__mro__[1].__subclasses__()}}` |
| Twig | PHP | `{{7*7}}` | `{{_self.env.registerUndefinedFilterCallback('exec')}}` |
| Freemarker | Java | `${7*7}` | `<#assign ex="freemarker.template.utility.Execute"?new()>` |
| Velocity | Java | `#set($x=7*7)$x` | Reflection-based RCE |
| Smarty | PHP | `{php}phpinfo();{/php}` | Direct PHP execution (legacy) |
| Pebble | Java | `{{7*7}}` | Java reflection chains |
| ERB | Ruby | `<%= 7*7 %>` | `<%= system('id') %>` |
| Handlebars | Node.js | `{{7*7}}` | Prototype pollution chains |

</details>

---

## Prevention — Universal Principles

1. **Parameterized Queries / Prepared Statements** — for all database interactions
2. **Contextual Output Encoding** — HTML, JS, URL, CSS context-aware escaping
3. **Input Validation** — allowlist approach for known-good values
4. **Principle of Least Privilege** — database accounts with minimal permissions
5. **WAF as defense-in-depth** — never as primary control
6. **ORM safely** — avoid raw query methods (`executeQuery`, `$where`, `eval`)
7. **Sandboxed template engines** — no user-controlled template content

---

## References

### Primary Standards
- [OWASP — Injection (A05:2025)](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP WSTG — Testing for Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/)
- [CWE-74: Improper Neutralization of Special Elements in Output](https://cwe.mitre.org/data/definitions/74.html)
- [CAPEC-152: Inject Unexpected Items](https://capec.mitre.org/data/definitions/152.html)

### Deep Research
- [PortSwigger — SQL Injection](https://portswigger.net/web-security/sql-injection)
- [PortSwigger — Server-Side Template Injection](https://portswigger.net/research/server-side-template-injection)
- [PayloadsAllTheThings — Injection](https://github.com/swisskyrepo/PayloadsAllTheThings)
