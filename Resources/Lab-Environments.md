<div align="center">

![Lab Environments](https://img.shields.io/badge/GORGE-Lab%20Environments-333333?style=for-the-badge&labelColor=0d0d0d)

</div>

# Lab Environments

> Practice environments for every attack category in this database. No theory without practice.

---

## Online Platforms (No Setup Required)

| Platform | Best For | URL | Cost |
|---------|---------|-----|------|
| **PortSwigger Web Security Academy** | Web attacks — all categories, lab-aligned with research | [portswigger.net/web-security](https://portswigger.net/web-security) | Free |
| **HackTheBox** | Real-world machines, CTF-style, active community | [hackthebox.com](https://hackthebox.com) | Free / Pro |
| **TryHackMe** | Guided learning paths, beginner-friendly | [tryhackme.com](https://tryhackme.com) | Free / Pro |
| **PentesterLab** | Web-specific, badge-based, good for injection | [pentesterlab.com](https://pentesterlab.com) | Free / Pro |
| **OWASP WebGoat** | Deliberately insecure — all OWASP top 10 | [webgoat.github.io](https://webgoat.github.io) | Free |
| **Root Me** | Challenges across many categories | [root-me.org](https://root-me.org) | Free |
| **BugBountyHunter** | Real-world web app labs | [bugbountyhunter.com](https://bugbountyhunter.com) | Free / Pro |

---

## Self-Hosted Vulnerable Apps

| App | Covers | Setup |
|-----|--------|-------|
| **DVWA** (Damn Vulnerable Web App) | SQLi, XSS, CSRF, File inclusion, Command injection | `docker run -p 80:80 vulnerables/web-dvwa` |
| **bWAPP** | 100+ vulnerabilities across all categories | `docker run -p 80:80 raesene/bwapp` |
| **WebGoat** | OWASP top 10, injection, auth, access control | `docker run -p 8080:8080 webgoat/goat-and-wolf` |
| **Mutillidae** | OWASP top 10, injection-heavy | `docker run -p 80:80 citizenstig/nowasp` |
| **VulnHub VMs** | Full OS-level compromise chains | [vulnhub.com](https://vulnhub.com) |
| **Metasploitable 2/3** | Network + web services | [rapid7/metasploitable3](https://github.com/rapid7/metasploitable3) |
| **NodeGoat** | Node.js-specific OWASP top 10 | `git clone github.com/OWASP/NodeGoat` |
| **RailsGoat** | Rails-specific vulnerabilities | `git clone github.com/OWASP/railsgoat` |
| **django.nV** | Django-specific vulnerabilities | `git clone github.com/nVisium/django.nV` |

---

## Attack-Specific Labs

### SQL Injection
- [PortSwigger SQLi Labs](https://portswigger.net/web-security/sql-injection) — 18 labs from basic to blind to OOB
- [SQLi-labs](https://github.com/Audi-1/sqli-labs) — 75 levels, MySQL-focused
- [DVWA SQLi module](http://www.dvwa.co.uk/) — Low/Medium/High/Impossible difficulty levels

### SSTI
- [PortSwigger SSTI Labs](https://portswigger.net/web-security/server-side-template-injection) — Covers Jinja2, Twig, Freemarker, Smarty
- [TryHackMe — SSTI](https://tryhackme.com/room/learnssti)

### SSRF
- [PortSwigger SSRF Labs](https://portswigger.net/web-security/ssrf) — Basic to blind to protocol smuggling
- [SSRFire](https://github.com/micha3lb3n/SSRFire) — Automated SSRF testing

### XSS
- [PortSwigger XSS Labs](https://portswigger.net/web-security/cross-site-scripting) — 30+ labs including mXSS, CSP bypass, DOM
- [XSS Game (Google)](https://xss-game.appspot.com) — 6-level XSS challenge
- [KNOXSS Playground](https://knoxss.me) — XSS testing environment

### HTTP Request Smuggling
- [PortSwigger Request Smuggling Labs](https://portswigger.net/web-security/request-smuggling) — CL.TE, TE.CL, H2 variants

### Deserialization
- [PortSwigger Deserialization Labs](https://portswigger.net/web-security/deserialization) — Java, PHP, custom gadget chains

### OAuth / JWT
- [PortSwigger OAuth Labs](https://portswigger.net/web-security/oauth)
- [PortSwigger JWT Labs](https://portswigger.net/web-security/jwt)

---

## CTF Platforms (Competitive)

| Platform | Style | URL |
|---------|-------|-----|
| CTFtime | Upcoming CTF event tracker | [ctftime.org](https://ctftime.org) |
| picoCTF | Educational, beginner-friendly | [picoctf.org](https://picoctf.org) |
| pwn.college | Systematic skill development | [pwn.college](https://pwn.college) |
| HackTheBox CTF | Active competition labs | [hackthebox.com](https://hackthebox.com) |

---

## Bug Bounty Programs (Real-World Practice)

For legal real-world practice on production applications:

| Program | Scope | Platform |
|---------|-------|---------|
| HackerOne Public Programs | Wide scope | [hackerone.com](https://hackerone.com/bug-bounty-programs) |
| Bugcrowd Public Programs | Wide scope | [bugcrowd.com/programs](https://bugcrowd.com/programs) |
| Intigriti Public Programs | EU-focused | [intigriti.com](https://app.intigriti.com/programs) |
| YesWeHack | EU-focused | [yeswehack.com](https://www.yeswehack.com) |
| Open Bug Bounty | Non-intrusive XSS / CSRF only | [openbugbounty.org](https://www.openbugbounty.org) |

> Always read program scope and rules before testing. Testing outside scope is illegal.
