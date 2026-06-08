# Python Security Toolkit

A collection of Python scripts for **automated security testing** (penetration testing / security audits).  
All tools rely solely on the Python 3.9+ standard library — no extra dependencies needed.

> **Disclaimer:** Use these tools only on systems you **own** or have **explicit written permission** to test. Unauthorised scanning is illegal in most jurisdictions.

---

## Repository Structure

```
security-toolkit/
├── scanners/
│   └── port_scanner.py        # TCP port scanner
├── recon/
│   ├── subdomain_enum.py      # Subdomain brute-force
│   └── host_discovery.py      # Live host detection
├── web/
│   ├── headers_checker.py     # HTTP security headers analyser
│   ├── ssl_checker.py         # SSL/TLS certificate inspector
│   └── dir_scanner.py         # Hidden directory & file scanner
├── utils/
│   └── password_audit.py      # Password strength + HIBP breach check
├── requirements.txt
└── README.md
```

---

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/security-toolkit.git
cd security-toolkit

# Python 3.9+ ships everything required
python3 --version

# View help for any script
python3 scanners/port_scanner.py --help
```

---

## Tools

---

### 1. `scanners/port_scanner.py` — Port Scanner

**What it does:** Scans open TCP ports on a target host. Supports multi-threading, identifies services by port number, and attempts banner grabbing.

**When to use:** First reconnaissance step — find out which services are exposed on a target.

```bash
# Scan ports 1–1024
python3 scanners/port_scanner.py -t 192.168.1.1

# Specific ports
python3 scanners/port_scanner.py -t example.com -p 22,80,443,8080

# Full range, 200 threads
python3 scanners/port_scanner.py -t 10.0.0.1 -p 1-65535 --threads 200

# Common ports only (fast)
python3 scanners/port_scanner.py -t 192.168.1.1 --common
```

| Flag             | Description                                         |
| ---------------- | --------------------------------------------------- |
| `-t`, `--target` | Target IP or hostname                               |
| `-p`, `--ports`  | Ports: `80`, `22,443`, `1-1024` (default: `1-1024`) |
| `--common`       | Scan ~25 well-known ports only                      |
| `--threads`      | Thread count (default: 100)                         |
| `--timeout`      | Connection timeout in seconds (default: 1.0)        |

---

### 2. `web/headers_checker.py` — HTTP Security Headers Checker

**What it does:** Verifies the presence and configuration of HTTP security response headers:  
`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, and more.  
Also flags headers that leak server/technology information (`Server`, `X-Powered-By`).

**When to use:** Quick web app audit — identify missing security headers in seconds.

```bash
python3 web/headers_checker.py -u https://example.com
python3 web/headers_checker.py -u https://example.com --json
python3 web/headers_checker.py -u https://internal.corp --no-verify
```

| Flag          | Description                       |
| ------------- | --------------------------------- |
| `-u`, `--url` | Target URL                        |
| `--json`      | JSON output                       |
| `--no-verify` | Skip SSL certificate verification |
| `--timeout`   | Request timeout (default: 10 s)   |

**Checked headers and risk levels:**

- `Strict-Transport-Security` — HIGH
- `Content-Security-Policy` — HIGH
- `X-Content-Type-Options` — MEDIUM
- `X-Frame-Options` — MEDIUM
- `Server`, `X-Powered-By` — MEDIUM (information leakage)

---

### 3. `web/ssl_checker.py` — SSL/TLS Certificate Inspector

**What it does:** Connects to a host and analyses its SSL certificate:

- Expiry (critical warning at 14 / 30 / 90 days remaining)
- TLS protocol version (flags deprecated TLSv1.0 / 1.1)
- Cipher suite and key length
- Subject Alternative Names (SAN)
- Issuer and subject information

**When to use:** Pre-release checks, routine certificate monitoring, investigating SSL errors.

```bash
python3 web/ssl_checker.py -H example.com
python3 web/ssl_checker.py -H mail.example.com -p 465
python3 web/ssl_checker.py -H example.com --json
```

| Flag           | Description         |
| -------------- | ------------------- |
| `-H`, `--host` | Target hostname     |
| `-p`, `--port` | Port (default: 443) |
| `--json`       | JSON output         |
| `--timeout`    | Timeout in seconds  |

---

### 4. `web/dir_scanner.py` — Web Directory Scanner

**What it does:** Brute-forces paths on a web server looking for unprotected resources:
admin panels, `.env` files, backups, `.git` directories, and API endpoints.

The built-in list covers ~70 high-value paths. You can supply an external wordlist (e.g. SecLists).

**When to use:** After identifying a web server — check for accidentally exposed sensitive files.

```bash
python3 web/dir_scanner.py -u https://example.com
python3 web/dir_scanner.py -u https://example.com -w /path/to/wordlist.txt
python3 web/dir_scanner.py -u https://example.com --threads 5 --delay 0.5
python3 web/dir_scanner.py -u https://example.com --no-verify
```

| Flag               | Description                                    |
| ------------------ | ---------------------------------------------- |
| `-u`, `--url`      | Base URL of the target                         |
| `-w`, `--wordlist` | Path to a wordlist file                        |
| `--threads`        | Thread count (default: 20)                     |
| `--delay`          | Delay between requests in seconds (default: 0) |
| `--no-verify`      | Skip SSL verification                          |

**Recommended external wordlists:**

- [SecLists/Discovery/Web-Content](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content)

---

### 5. `recon/subdomain_enum.py` — Subdomain Enumerator

**What it does:** Brute-forces subdomains via DNS resolution.  
Built-in wordlist covers ~100 common subdomains; external wordlists are supported.

**When to use:** Domain reconnaissance — uncover forgotten dev/staging environments, internal services, or shadow APIs.

```bash
python3 recon/subdomain_enum.py -d example.com
python3 recon/subdomain_enum.py -d example.com -w subdomains.txt
python3 recon/subdomain_enum.py -d example.com -o found.txt
python3 recon/subdomain_enum.py -d example.com --threads 100
```

| Flag               | Description                            |
| ------------------ | -------------------------------------- |
| `-d`, `--domain`   | Target domain                          |
| `-w`, `--wordlist` | Wordlist file (one subdomain per line) |
| `--threads`        | Thread count (default: 50)             |
| `--timeout`        | DNS timeout in seconds (default: 2.0)  |
| `-o`, `--output`   | File to save results                   |

---

### 6. `recon/host_discovery.py` — Network Host Discovery

**What it does:** Finds live hosts in a subnet using ICMP ping with automatic TCP fallback.  
Also performs reverse DNS lookups for discovered IPs.

**When to use:** Internal network testing — map active devices in a network segment.

```bash
python3 recon/host_discovery.py -n 192.168.1.0/24
python3 recon/host_discovery.py -n 10.0.0.1-50
python3 recon/host_discovery.py -n 192.168.1.0/24 --tcp-ports 22,80,443,8080
python3 recon/host_discovery.py -n 192.168.1.0/24 -o hosts.txt
```

> ICMP ping may require `root` / administrator privileges. Without them the tool automatically falls back to TCP probing.

| Flag              | Description                                 |
| ----------------- | ------------------------------------------- |
| `-n`, `--network` | CIDR, IP range, or single IP                |
| `--threads`       | Thread count (default: 50)                  |
| `--timeout`       | Timeout in seconds (default: 1.0)           |
| `--tcp-ports`     | TCP fallback ports (default: 80,443,22,445) |
| `-o`, `--output`  | File to save results                        |

---

### 7. `utils/password_audit.py` — Password Audit Tool

**What it does:**

1. **Strength analysis** — evaluates length, character variety, repetitions, and dictionary patterns
2. **Breach check** via [Have I Been Pwned](https://haveibeenpwned.com/API/v3) with k-Anonymity  
   (only the first 5 characters of the SHA-1 hash are sent — the password **never** leaves your device)

**When to use:** Auditing corporate password policies, reviewing passwords from dumps, security awareness training.

```bash
# Interactive (recommended — password not stored in shell history)
python3 utils/password_audit.py

python3 utils/password_audit.py -p "MyPassword123!"
python3 utils/password_audit.py -f passwords.txt
python3 utils/password_audit.py -p "secret" --no-hibp
python3 utils/password_audit.py -p "secret" --mask
```

| Flag               | Description                     |
| ------------------ | ------------------------------- |
| `-p`, `--password` | Password to check               |
| `-f`, `--file`     | File with one password per line |
| `--no-hibp`        | Skip HIBP API (offline mode)    |
| `--mask`           | Hide password in output (`***`) |

---

## Typical Workflow

```bash
# 1. Discover live hosts
python3 recon/host_discovery.py -n 192.168.1.0/24 -o hosts.txt

# 2. Scan open ports on a specific host
python3 scanners/port_scanner.py -t 192.168.1.10 -p 1-10000

# 3. Audit the web server (if 80/443 is open)
python3 web/headers_checker.py -u https://192.168.1.10
python3 web/ssl_checker.py -H 192.168.1.10
python3 web/dir_scanner.py -u https://192.168.1.10

# 4. Domain recon
python3 recon/subdomain_enum.py -d target.com -o subdomains.txt

# 5. Audit passwords
python3 utils/password_audit.py -f found_passwords.txt
```

---

## Requirements

- **Python 3.9+** (uses `dict | None` union type syntax)
- Python standard library only (no extra packages)
- Root / administrator privileges for ICMP ping in `host_discovery.py` (optional)
- Internet access for `password_audit.py` HIBP check (optional)

---

## Legal Disclaimer

These tools are intended **exclusively** for:

- Testing infrastructure you **own**
- Authorised penetration testing with **written permission**
- Educational use in isolated lab environments

The author assumes no liability for any unlawful use.  
Always verify local laws and obtain explicit authorisation before testing.

---

## Contributing

Pull requests are welcome. For major changes, please open an issue first.

---

_All scripts are pure Python 3 — zero external dependencies_
