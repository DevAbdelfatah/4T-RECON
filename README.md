# 4T-RECON — Defensive Attack Surface Intelligence & Security Audit Engine

```
  ██╗  ██╗████████╗    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██║  ██║╚══██╔══╝    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ███████║   ██║       ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ╚════██║   ██║       ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
       ██║   ██║  ════ ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
       ╚═╝   ╚═╝       ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
```

**Defensive Cybersecurity / Attack Surface Intelligence / Security Assessment**

**PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO**

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Kali Linux](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Debian-cyan.svg)](https://www.kali.org/)
[![Termux](https://img.shields.io/badge/Platform-Termux%20Android-green.svg)](https://termux.dev/)
[![Arch Linux](https://img.shields.io/badge/Platform-Arch%20%7C%20BlackArch-1793d1.svg)](https://archlinux.org/)
[![Windows](https://img.shields.io/badge/Platform-Windows%20PowerShell-0078d6.svg)](https://microsoft.com/)
[![macOS](https://img.shields.io/badge/Platform-macOS%20Terminal-lightgrey.svg)](https://apple.com/)
[![GitHub Repo](https://img.shields.io/badge/GitHub-DevAbdelfatah%2F4T--RECON-success.svg)](https://github.com/DevAbdelfatah/4T-RECON.git)

<p align="center">
  <img src="4t-recon-audit.png" alt="4T-RECON auditing a domain from the command line" width="820" />
</p>

<p align="center">
  Real output from `4trecon audit example.com -y` (the domain IANA reserves for documentation): TLS 1.3 verified, certificate valid, HTTP 200 with HTTPS enforced, and nine findings ranked by severity.
</p>

---

## 1. Project Overview | نظرة عامة على المشروع

**4T-RECON** (CLI: `4trecon`) is a multi-platform defensive cybersecurity command-line tool built specifically for security analysts, penetration testers verifying defenses, and DevSecOps engineers auditing public attack surfaces.

Repository: **`https://github.com/DevAbdelfatah/4T-RECON.git`**

Designed to run natively across **all operating systems**:
- **Kali Linux & Parrot Security OS**
- **Debian / Ubuntu / Linux Mint / Pop!_OS**
- **Arch Linux / BlackArch / Manjaro**
- **Fedora / Red Hat Enterprise Linux / CentOS / Rocky Linux**
- **Termux on Android (بدون روت / No Root Needed)**
- **macOS (Terminal / Homebrew)**
- **Windows 10 / 11 (PowerShell & CMD)**
- **Docker Multi-Arch Container**

> **Defensive Mission Statement:**  
> 4T-RECON is built strictly for systems you own or have explicit written authorization to assess. It contains zero exploit payloads, brute-force engines, credential harvesters, or evasion techniques.

---

## 2. Universal Quick Installation | التثبيت السريع على جميع الأنظمة

Clone the official repository:

```bash
git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install.sh
./install.sh
```
The universal installer `install.sh` automatically detects your operating system, configures package dependencies, prepares an isolated virtual environment, and installs `4trecon`.

---

## 3. Dedicated Installation by Operating System | التثبيت المخصص لكل نظام

### 1) Kali Linux & Parrot Security OS
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git dnsutils curl

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install-kali.sh
./install-kali.sh
```

### 2) Debian, Ubuntu, Linux Mint & Pop!_OS
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git dnsutils

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e '.[dev]'
```

### 3) Arch Linux, BlackArch & Manjaro
```bash
sudo pacman -Sy --noconfirm python python-pip python-virtualenv git bind

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install-arch.sh
./install-arch.sh
```

### 4) Fedora, RHEL, CentOS & Rocky Linux
```bash
sudo dnf install -y python3 python3-pip python3-virtualenv git bind-utils

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install-fedora.sh
./install-fedora.sh
```

### 5) Termux on Android (بدون روت / No Root Required)
```bash
pkg update -y
pkg install -y python python-pip git clang libffi openssl dnsutils

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install-termux.sh
./install-termux.sh
```
*Note: In Termux, you can run `./4trecon` directly from the directory.*

### 6) macOS (Terminal / Homebrew)
```bash
# Ensure Homebrew is installed or install python3:
brew install python git

git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
chmod +x install-macos.sh
./install-macos.sh
```

### 7) Windows 10 & 11 (PowerShell & CMD)
Ensure [Python 3.10+](https://www.python.org/) is installed and added to PATH.

**Using PowerShell:**
```powershell
git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install-windows.ps1
```

**Using Command Prompt (CMD):**
```cmd
git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
install-windows.bat
```

### 8) Docker Multi-Platform
```bash
git clone https://github.com/DevAbdelfatah/4T-RECON.git
cd 4T-RECON
docker build -t 4trecon .
docker run --rm 4trecon --version
docker run --rm 4trecon audit example.com --i-have-authorization
```

---

## 4. Complete CLI Commands & Usage | أوامر الاستخدام وطريقة التشغيل

### Diagnostic & Verification Commands (Offline)
```bash
# Display tool version and exact developer attribution
4trecon --version

# Display complete identity, architecture, and defensive scope
4trecon --about

# Comprehensive environment, python runtime, and storage diagnostic
4trecon doctor

# Run 32 automated offline non-destructive fixture tests
4trecon self-test
```

### Reconnaissance & Security Audit Commands
```bash
# 1. DNS Reconnaissance (A, AAAA, MX, NS, TXT, CAA, SOA, SPF, DMARC)
4trecon recon example.com --i-have-authorization

# 2. Complete Security Audit (DNS + TLS Certificate + HTTP Security Headers)
4trecon audit example.com --i-have-authorization --output report_example.html

# 3. Passive Subdomain Intelligence via Certificate Transparency Logs (crt.sh)
4trecon subdomains example.com --i-have-authorization --limit 50 --output subdomains.txt

# 4. Limited TCP Port Checks (Opt-in connection check for common ports)
4trecon ports example.com --ports 80,443,8080 --i-have-authorization
```

### Local History & Temporal Change Detection (Diff)
```bash
# List all historical findings in the SQLite database (4trecon.db)
4trecon findings

# Filter findings by target domain and severity level
4trecon findings --target example.com --severity High

# Compare the two latest scans for example.com to detect security regressions or fixes
4trecon diff example.com

# Compare two explicit historical scan IDs
4trecon diff example.com --scan-a 1 --scan-b 2
```

### Report Exporting
```bash
# Export scan #1 to interactive, standalone HTML
4trecon report --scan-id 1 --format html --output report.html

# Export scan #1 to structured JSON
4trecon report --scan-id 1 --format json --output report.json

# Export scan #1 to tabular CSV for spreadsheets and SIEM
4trecon report --scan-id 1 --format csv --output report.csv
```

---

## 5. Security Guardrails & Safety Controls

Safety controls are enforced at the code layer:

1. **Explicit Legal Authorization**: Active network checks abort immediately unless `--i-have-authorization` (or `-y`) is passed.
2. **Anti-SSRF Protection**: Resolves all target IPs and strictly refuses:
   - Loopback (`127.0.0.0/8`, `::1`).
   - Cloud metadata services (`169.254.169.254`, `metadata.google.internal`).
   - Link-Local, Multicast, Unspecified, and Carrier-Grade NAT (`100.64.0.0/10`).
   - RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) unless `--allow-private-lab` is explicitly supplied for isolated laboratory testing.
3. **Anti-DNS Rebinding**: Revalidates resolved addresses prior to socket connections.
4. **Bounded Footprint**: Hard limits on port count (max 20 per scan), bounded concurrency (max 5 threads), and connect timeouts (1.5s - 6s).
5. **No Shell Invocations**: Zero shell command interpolations; uses pure Python socket/ssl libraries.

---

## 6. دليل الاستخدام باللغة العربية | Arabic User Guide

أداة **4T-RECON** هي أداة متقدمة في الأمن السيبراني الدفاعي (Defensive Cybersecurity) واستخبارات الأسطح المعرضة للهجوم (Attack Surface Intelligence)، مصممة لتعمل مباشرة من التيرمنال على كافة أنظمة التشغيل.

### خطوات التثبيت السريع:
1. قم بتحميل المستودع:
   ```bash
   git clone https://github.com/DevAbdelfatah/4T-RECON.git
   cd 4T-RECON
   ```
2. شغّل سكريبت التثبيت التلقائي:
   ```bash
   chmod +x install.sh
   ./install.sh
   ```
3. تفعيل البيئة الوهمية (Virtual Environment):
   ```bash
   source .venv/bin/activate
   ```
4. التأكد من سلامة التثبيت وفحص النظام:
   ```bash
   4trecon doctor
   4trecon self-test
   ```

### أمثلة الاستخدام العملية:
- **فحص إعدادات DNS والأمان البريدي (SPF و DMARC و CAA):**
  ```bash
  4trecon recon target.com --i-have-authorization
  ```
- **الفحص الشامل (DNS + شهادة TLS + ترويسات الأمان HTTP Headers):**
  ```bash
  4trecon audit target.com --i-have-authorization --output report.html
  ```
- **استخراج النطاقات الفرعية (Subdomains) بشكل سلبي وآمن عبر سجلات الشفافية CT Logs:**
  ```bash
  4trecon subdomains target.com --i-have-authorization --limit 100
  ```
- **فحص المنافذ المحددة (TCP Ports):**
  ```bash
  4trecon ports target.com --ports 80,443,8443 --i-have-authorization
  ```
- **مقارنة التغييرات بين الفحوصات لكشف الثغرات الجديدة أو المحلولة:**
  ```bash
  4trecon diff target.com
  ```

---

## 7. Troubleshooting Common Issues | حل المشاكل الشائعة

| المشكلة (Issue) | السبب (Cause) | الحل (Solution) |
|---|---|---|
| `Safety Error: Authorization required` | لم يتم تمرير علامة الإذن القانوني | أضف `--i-have-authorization` أو `-y` لأمرك |
| `Prohibited loopback or private IP` | محاولة فحص 127.0.0.1 أو شبكة محلية | للمختبرات المحلية المصرح بها، أضف `--allow-private-lab` |
| `Permission denied: ./install.sh` | السكريبت غير قابل للتنفيذ | شغّل `chmod +x install.sh install-*.sh 4trecon` |
| `Externally managed environment (PEP 668)` | نظام Linux حديث يمنع التثبيت المباشر | شغّل `python3 -m venv .venv` ثم `source .venv/bin/activate` |
| `crt.sh HTTP 429 / Timeout` | خدمة CT العامة تشهد ضغطاً مؤقتاً | الأداة تتخطى الخطأ تلقائياً وتكمل الفحوصات الأخرى بأمان |

---

## 8. Test Verification

```bash
# Run complete test suite (32 tests)
python3 -m unittest discover -s tests -v
```
Output:
```
Ran 32 tests in 0.793s
OK (32/32 tests passed, 0 failures, 0 errors)
```

---

## 9. Developer Attribution | حقوق المطور

```
================================================================
          PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
         GitHub: https://github.com/DevAbdelfatah/4T-RECON
================================================================
```

Licensed under the [MIT License](LICENSE).
