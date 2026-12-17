# VulnWatch — Team Morning Vulnerability Monitor

VulnWatch is a zero-dependency web application and automated **8:00 AM daily scanner** that checks live internet security news, CISA Known Exploited Vulnerabilities (KEV), NIST NVD CVEs, and vendor RSS/advisory pages against your team's technology stack.

## Included Out of the Box

- **Pre-loaded Technology Stack:**
  - Mura CMS (including Masa CMS)
  - Windows Server
  - ASP.NET (.NET Core / .NET Framework)
  - Hyland OnBase
  - Lucee
  - Red Hat (RHEL)
  - Adobe ColdFusion
  - Citrix NetScaler (ADC / Gateway)
  - Microsoft SQL Server
  - iboss
  - Plus **Quick Bulk Paste** and **+ Add Technology** in the UI to paste the rest of your stack anytime.
- **Pre-loaded Sources (all customizable in the web UI):**
  - Live **Internet Security News Search** (runs per enabled technology)
  - **CISA Known Exploited Vulnerabilities (KEV)**
  - **NIST NVD Recent CVEs (API v2)**
  - **CISA Cybersecurity Advisories**, **Microsoft MSRC**, **BleepingComputer**, **The Hacker News**, **Zero Day Initiative**
  - Add new **RSS/Atom feeds**, **Custom Internet Search queries**, or **Vendor Advisory Web Pages** anytime from the **Sources** tab.
- **Morning Email Push (Built & Ready, Off by Default):**
  - Pure Node.js SMTP client supporting `STARTTLS` (587), `SSL/TLS` (465), and unauthenticated internal relays (port 25).
  - Disabled by default so you can test the dashboard first, preview the HTML email digest, and flip the switch on when ready.

---

## Quick Start (Local Windows Testing)

**Requirement:** Node.js **18+** (`node -v` to verify).

1. Double-click **`start.bat`** (or run `node server.js` in this folder).
2. Open **`http://localhost:3456`** in your browser.
3. Click **Scan Now** in the top right to run your first live sweep.
4. Open the **Technology Stack** tab and paste the rest of your technologies into the **Quick Paste** box.

All data (technologies, sources, findings, scan history, settings) is stored locally in `data/db.json` (auto-created on first launch).

---

## Enabling Morning Email Push Later

1. Open the **Schedule & Email** tab in the web UI.
2. Enter your SMTP settings:
   - **Internal Exchange / Corporate Relay:** Security = `None / Internal Relay (Port 25)`, Host = your relay hostname, leave Username/Password blank if IP-allowlisted.
   - **Microsoft 365 / Standard SMTP:** Security = `STARTTLS (Port 587)`, Host = `smtp.office365.com`, plus your sending account credentials.
   - *(Optional)* Set the `SMTP_PASSWORD` environment variable on your server instead of saving the password in `data/db.json`.
3. Click **Preview Morning Email** to inspect the rendered HTML digest, or **Send Test Email** to verify delivery.
4. Check **Enable Morning Email Push** and click **Save Settings**.

---

## Moving to Your Server

Copy this entire folder to your server (making sure Node.js 18+ is installed) and run it as a background service so the **8:00 AM** scheduler stays active:

### Option A: Windows Server
- Run `node server.js` as a Windows Service using **NSSM** (`nssm install VulnWatch "C:\Program Files\nodejs\node.exe" "C:\path\to\Vunerability Check\server.js"`) or **Windows Task Scheduler** ("At startup").
- Open firewall port `3456` (or set `PORT=8080` environment variable) for internal team access, or put IIS in front as a reverse proxy.

### Option B: Red Hat Enterprise Linux (RHEL)
1. `chmod +x start.sh`
2. Create `/etc/systemd/system/vulnwatch.service`:
   ```ini
   [Unit]
   Description=VulnWatch Morning Vulnerability Monitor
   After=network-online.target

   [Service]
   Type=simple
   WorkingDirectory=/opt/vulnwatch
   ExecStart=/usr/bin/node /opt/vulnwatch/server.js
   Restart=always
   Environment=PORT=3456

   [Install]
   WantedBy=multi-user.target
   ```
3. Run:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now vulnwatch
   ```
