<div align="center">

![Tools Index](https://img.shields.io/badge/GORGE-Tools%20Index-333333?style=for-the-badge&labelColor=0d0d0d)

</div>

# Tools Index

> All offensive security tools referenced in this database, organized by category. Each entry includes install instructions and a key usage command. Updated as new tools are added per attack subtype.

---

## Injection

| Tool | Category | Purpose | Install |
|------|---------|---------|---------|
| [sqlmap](https://sqlmap.org) | SQLi | Automated SQL injection detection & exploitation | `pip install sqlmap` |
| [SQLNinja](http://sqlninja.sourceforge.net) | SQLi | MSSQL-focused SQLi exploitation | Package managers |
| [NoSQLMap](https://github.com/codingo/NoSQLMap) | NoSQLi | Automated NoSQL injection & exploitation | `pip install nosqlmap` |
| [commix](https://github.com/commixproject/commix) | CMDi | Automated command injection & exploitation | `pip install commix` |
| [tplmap](https://github.com/epinna/tplmap) | SSTI | Server-side template injection detection | `pip install tplmap` |
| [SSTImap](https://github.com/vladko312/SSTImap) | SSTI | Modern SSTI scanner (supports more engines) | `pip install sstimap` |

---

## Scanners & Proxies

| Tool | Purpose | Install |
|------|---------|---------|
| [Burp Suite Pro](https://portswigger.net/burp) | Full-featured web proxy & scanner | Download from PortSwigger |
| [OWASP ZAP](https://zaproxy.org) | Open-source web proxy & scanner | `apt install zaproxy` |
| [Caido](https://caido.io) | Modern web proxy alternative | Download binary |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability scanner | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |

---

## Reconnaissance

| Tool | Purpose | Install |
|------|---------|---------|
| [ffuf](https://github.com/ffuf/ffuf) | Fast web fuzzer | `go install github.com/ffuf/ffuf/v2@latest` |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Recursive content discovery | `cargo install feroxbuster` |
| [httpx](https://github.com/projectdiscovery/httpx) | HTTP probing | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| [gau](https://github.com/lc/gau) | Known URL fetcher | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| [waybackurls](https://github.com/tomnomnom/waybackurls) | Fetch Wayback Machine URLs | `go install github.com/tomnomnom/waybackurls@latest` |

---

## XSS

| Tool | Purpose | Install |
|------|---------|---------|
| [XSStrike](https://github.com/s0md3v/XSStrike) | Advanced XSS scanner | `pip install xsstrike` |
| [dalfox](https://github.com/hahwul/dalfox) | Parameter analysis & XSS scanner | `go install github.com/hahwul/dalfox/v2@latest` |
| [kxss](https://github.com/tomnomnom/kxss) | Reflect XSS parameter finder | `go install github.com/tomnomnom/kxss@latest` |
| [bxss](https://github.com/ethicalhackingplayground/bxss) | Blind XSS injector | `go install github.com/ethicalhackingplayground/bxss@latest` |

---

## SSRF

| Tool | Purpose | Install |
|------|---------|---------|
| [SSRFmap](https://github.com/swisskyrepo/SSRFmap) | SSRF detection & exploitation | `pip install ssrfmap` |
| [Gopherus](https://github.com/tarunkant/Gopherus) | Generate gopher:// SSRF payloads | `pip install gopherus` |
| [interactsh](https://github.com/projectdiscovery/interactsh) | OOB interaction server | `go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest` |
| [Burp Collaborator](https://portswigger.net/burp/documentation/collaborator) | OOB DNS/HTTP callbacks | Built into Burp Suite Pro |

---

## Authentication

| Tool | Purpose | Install |
|------|---------|---------|
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | JWT testing & exploitation | `pip install jwt_tool` |
| [hashcat](https://hashcat.net) | Password hash cracking | `apt install hashcat` |
| [hydra](https://github.com/vanhauser-thc/thc-hydra) | Online brute-forcing | `apt install hydra` |
| [ffuf](https://github.com/ffuf/ffuf) | Credential stuffing & brute force | See Recon section |

---

## HTTP Protocol

| Tool | Purpose | Install |
|------|---------|---------|
| [smuggler](https://github.com/defparam/smuggler) | HTTP request smuggling | `pip install smuggler` |
| [HTTP Request Smuggler (Burp ext.)](https://portswigger.net/bappstore/aaaa60ef945341e8a450217a54a11646) | Smuggling via Burp | Burp Suite BApp Store |
| [param-miner (Burp ext.)](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) | Cache poisoning parameter discovery | Burp Suite BApp Store |

---

## Deserialization

| Tool | Purpose | Install |
|------|---------|---------|
| [ysoserial](https://github.com/frohoff/ysoserial) | Java deserialization gadget chain generator | Download JAR |
| [PHPGGC](https://github.com/ambionics/phpggc) | PHP gadget chain generator | `git clone` |
| [Deserialization Scanner (Burp)](https://portswigger.net/bappstore/93e05132f0a64c92bf8f21ef41c5e8a9) | Automated Java deserialization detection | Burp Suite BApp Store |

---

## Wordlists & Payloads

| Resource | Description | URL |
|---------|-------------|-----|
| SecLists | The largest collection of security testing lists | [github.com/danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) |
| PayloadsAllTheThings | Payloads for every attack type | [github.com/swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) |
| FuzzDB | Attack patterns and payloads | [github.com/fuzzdb-project/fuzzdb](https://github.com/fuzzdb-project/fuzzdb) |
| IntruderPayloads | Burp Suite intruder payload lists | [github.com/1N3/IntruderPayloads](https://github.com/1N3/IntruderPayloads) |
