# CyberShield — Suspicious Login Detection System

A **Java 21** security monitoring and suspicious-login detection system powered by **HashMap + Queue + Sliding Window** data structures (DSA-focused, zero AI). Includes both a **localhost SOC Web Dashboard** and a **Java Swing Desktop GUI**.

---

## Quick Start

**Prerequisites:** JDK 17+ (JDK 21 recommended; tested on OpenJDK 21)

### 1. Run the Localhost Web Dashboard (Recommended)
```bash
npm start
```
Then open **http://localhost:8080** in your browser.

*(Or directly on Windows / Linux / macOS without `npm`:)*
```bat
:: Windows
CyberShield\run.bat web
```
```sh
# Linux / macOS
./CyberShield/run.sh web
```

### 2. Run the Java Swing Desktop GUI
```bash
npm run gui
```
Or `CyberShield\run.bat` (Windows) / `./CyberShield/run.sh` (Linux/macOS).

### 3. Run the Engine Tests (24 assertions, no JUnit needed)
```bash
npm test
```
Or `CyberShield\run.bat test` / `./CyberShield/run.sh test`.

---

## Real-World Mode (Default) vs. Optional Demo Mode

CyberShield runs in **Real-World Mode (`demoMode = false`)** by default with local file persistence (`CyberShield/data/`, gitignored):

- **Real-World Mode (Default):**
  - **True Real-Time Updates (SSE):** Dashboard subscribes to `GET /api/stream` (Server-Sent Events) on Java 21 virtual threads — incoming webhooks, threat alerts, and scans push to the UI instantaneously.
  - Persists registered users, salted SHA-256 password hashes, monitored websites, TLS/security-header scan findings, IP blocklists, login events, and threat alerts across restarts.
  - Real login attempts on CyberShield itself (`/api/auth/login`) and live external website webhooks (`POST /api/sites/ingest` with CORS, or `<script src=".../cybershield-agent.js">`) feed real client IPs into the DSA sliding-window engine.
  - **Outbound Threat Webhooks:** Configure an external Slack / Discord / n8n / custom HTTP endpoint in **Admin & Rules** to receive real-time JSON `THREAT_ALERT` payloads.
  - Website scanner checks live reachability, HTTPS/TLS certificate validity & expiry days, security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), cookie flags (`HttpOnly`/`Secure`), and stack leakage (`X-Powered-By`).
- **Optional Demo Mode (Presentation):**
  - Admin can toggle **`Mode: REAL` -> `Mode: DEMO`** in the topbar (or in **Admin & Rules**) during demos/vivas to reveal **Attack Simulation**, **Manual Login Simulator**, per-website attack testing, and quick demo sign-in helpers.

## Localhost Dashboard Features (`http://localhost:8080`)

| Tab | What it does |
|---|---|
| **Dashboard** | Live Security Health Score gauge (`0–100`), explainable penalty breakdown (*Why This Score?*), 7 telemetry KPIs, Accounts table, Suspicious IPs table, Live Login Events feed, and All Monitored User Websites overview |
| **My Websites / All User Websites** | Add real website URLs, run TLS/header/cookie scans, enable 60s continuous background monitoring, connect live websites via `POST /api/sites/ingest`, and route threat alerts to an optional phone number |
| **Threat Alerts** | Filter alerts by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and inspect *Why it was flagged*, *Automatic response*, and *Sliding-window evidence* |
| **Attack Replay** | Play/pause chronological timeline (`0.5x`–`4x`) or scrub with the timeline slider |
| **Admin & Rules** | Manage the IPv4 blocklist, unlock accounts, toggle `autoLock` / `autoBlock` / optional `demoMode`, manage Twilio Alert Center, or reset system state |
| **Attack Simulation & Manual Login** | *(Visible when Optional Demo Mode is ON)* Run 6 scripted attack scenarios or manual test logins for presentations |

---

## Twilio SMS / WhatsApp Alert Integration

CyberShield dispatches real-time SMS / WhatsApp threat alerts automatically whenever a `ThreatAlert` meets your severity threshold (`LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`):

- **Sandbox Preview Mode (Default):** Works out of the box with zero API key setup — every alert appears in the **Admin & Rules -> Live SMS / WhatsApp Dispatch Feed** with the exact formatted message preview (`SIMULATED`).
- **Live Twilio Mode:** Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`, and `TWILIO_TO_NUMBER` via environment variables **or** save them once inside **Admin & Rules -> Connect Live Twilio Keys** (stored locally in gitignored `twilio.local.properties`) to deliver real SMS/WhatsApp messages.
- **Per-Website Alert Routing:** Users can optionally enter an alert phone number when adding a website in **My Websites** without needing any Twilio credentials.

---

## Dashboard Authentication & Roles (`ADMIN` & `USER`)

The localhost dashboard is protected by **session-based authentication** (`HttpOnly; SameSite=Strict` cookies) and **salted SHA-256** password hashing:

- **Sign In / Create Account:** Opening `http://localhost:8080` requires signing in (or registering a new `USER` account).
- **Brute-force Lockout:** `5` consecutive failed dashboard logins temporarily lock sign-in for `30s`.
- **Two Login Roles:**
  - **`USER`** (`vivek`, `guest`, `john`, newly registered users): Opens the **My Websites** portal where the user can submit their own website URL, run security header/HTTPS/availability scans, enable **60s continuous background monitoring**, test attack scenarios against their website, or connect their live website via `POST /api/sites/ingest` (`siteId` + `ingestKey`) to detect future login threats. Users only see their own websites.
  - **`ADMIN`** (`admin`, `riddhika`): Sees **everything** across the platform — the global SOC Dashboard, **All User Websites** (every user's registered websites and detected threats), Attack Simulation, Threat Alerts, Attack Replay, Manual Login, IP Blocklist, Twilio alerts config, and system reset.

## Demo Accounts

| Username | Password | Role |
|---|---|---|
| `admin` | `admin123` | `ADMIN` |
| `riddhika` | `riddhika123` | `ADMIN` |
| `vivek` | `vivek123` | `USER` |
| `guest` | `guest123` | `USER` |
| `john` | `john123` | `USER` |

---

## Detection Rules (Default `SecurityConfig`)

| Threat Type | Rule (60s sliding window) | Automatic Response |
|---|---|---|
| **Brute-force** | `5` failures on one account | Lock account for `30s` |
| **Distributed attack** | `3+` distinct IPs and `4+` failures on one account | Lock account for `30s` |
| **IP attack (spraying)** | `10` failures from one IP | Auto-block IP |
| **Credential stuffing / enumeration** | `4+` distinct usernames from one IP | Auto-block IP |
| **Suspicious success** | Successful login after `3+` recent failures | Flag alert for review |

---

## How the DSA Engine Works

- **Sliding Window (`dsa/SlidingWindow.java`):** Each failed login is pushed to the tail of an `ArrayDeque`. Before every check, timestamps older than `60s` are popped from the head — **O(1) amortized** per login.
- **HashMap Indexing (`dsa/LoginTracker.java`):** Maintains `HashMap<username, SlidingWindow>` and `HashMap<ip, SlidingWindow>` for **O(1)** average lookup; empty expired windows are purged automatically.
- **Risk Scoring (`dsa/RiskCalculator.java`):**
  - Account risk = `failures * 12 + (distinctIps - 1) * 12` (capped at `100`)
  - IP risk = `failures * 7 + (distinctUsers - 1) * 12` (capped at `100`)
  - Severity buckets: `LOW < 25 <= MEDIUM < 50 <= HIGH < 80 <= CRITICAL`
- **Security Health Score (`service/AuthService.java`):** Starts at `100` and subtracts bounded penalties for highest account risk, locked accounts, recent `HIGH`/`CRITICAL` alerts, and failures in the active window — recovering automatically as the window slides.

---

## Project Structure

```text
package.json                        npm scripts (start, gui, test)
CyberShield/
  run.bat / run.sh                  Compile & run scripts (web / gui / test)
  web/
    index.html                      Localhost SOC dashboard layout
    styles.css                      Dark-mode SOC styling
    app.js                          Live polling, simulation & replay UI logic
  src/
    Main.java                       Swing desktop entry point
    SelfTest.java                   24 deterministic engine tests
    web/
      WebMain.java                  Built-in JDK HttpServer + REST API (/api/*)
      JsonUtil.java                 Zero-dependency JSON parser/serializer
    dsa/                            SlidingWindow, LoginTracker, RiskCalculator
    model/                          LoginEvent, ThreatAlert, TimelineEntry, UserAccount, ...
    service/                        AuthService, ThreatDetector, BlocklistService, SecurityConfig
    simulation/                     AttackSimulator (6 scripted scenarios)
    ui/                             Swing GUI panels
```

---

## Notes

- Demo passwords are stored in plain text solely for educational demonstration.
- Attack simulator IPs use reserved documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
