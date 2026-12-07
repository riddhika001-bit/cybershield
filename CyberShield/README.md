# CyberShield - Suspicious Login Detection System

A Java 21 + Swing mini-project that watches login activity, detects suspicious patterns
and responds automatically (lock account / block IP). **DSA-focused, no AI**:
HashMap + Queue + Sliding Window.

## Run it

**VS Code / Antigravity**
1. Install the *Extension Pack for Java* (Antigravity: install the same Java extensions from its extension panel).
2. `File > Open Folder...` and pick the `CyberShield` folder.
3. Open `src/Main.java` and click **Run** above `main`.
   Run `src/SelfTest.java` the same way to execute the engine tests.

**Terminal** (JDK 17+ installed)
```
./run.sh web      # Linux / macOS localhost dashboard (http://localhost:8080)
run.bat web       # Windows localhost dashboard (http://localhost:8080)

./run.sh          # Linux / macOS Swing GUI  (./run.sh test = run the tests)
run.bat           # Windows Swing GUI        (run.bat test)
```

Or from the repository root with npm:
```
npm start         # Localhost dashboard (http://localhost:8080)
npm run gui       # Swing desktop GUI
npm test          # Run SelfTest (24 tests)
```

## Demo accounts
| user | password |
|---|---|
| admin | admin123 |
| riddhika | riddhika123 |
| vivek | vivek123 |
| guest | guest123 |
| john | john123 |

## What to click (2-minute demo)
1. **Attack Simulation** tab -> pick *Full assault* -> **Start attack**. Watch accounts lock and IPs get blocked.
2. **Dashboard** -> health score, live risk, locked accounts, suspicious IPs.
3. **Threat Alerts** -> click an alert to read *why* it was flagged, the evidence and the response.
4. **Attack Replay** -> **Replay from start** (or drag the slider) to see the whole attack as a timeline.
5. **Admin** -> unlock an account, add/remove blocklisted IPs, switch auto-lock / auto-block off.
6. **Login** tab -> try wrong passwords yourself (5 wrong passwords for one user = brute-force lock).

## Project structure
```
src/
  Main.java                 starts the GUI
  SelfTest.java             24 engine tests (no JUnit needed)
  model/                    plain data classes
    LoginEvent, UserAccount, ThreatAlert, ThreatLevel, ThreatType, LoginResult, TimelineEntry
  dsa/                      THE DSA ENGINE
    SlidingWindow           Queue (ArrayDeque) that drops expired events from the head
    LoginTracker            HashMap<username, SlidingWindow> + HashMap<ip, SlidingWindow>
    RiskCalculator          counts -> risk score 0-100
  service/
    AuthService             login flow + automatic response + health score
    ThreatDetector          decides + explains (Threat Intelligence module)
    BlocklistService        admin IP blocklist
    SecurityConfig          ALL thresholds in one file - tweak here
  simulation/
    AttackSimulator         6 scripted attacks
  ui/                       Swing: Dashboard, Login, Simulation, Alerts, Replay, Admin
```

## How it works (for your viva)
**Sliding window.** Each failed login is added to the *tail* of a queue. Before every check, events older
than 60 s are popped from the *head*. The queue size is therefore "failures in the last 60 s".
Each event is added once and removed once -> **O(1) amortized per login**.

**HashMap.** `username -> window` and `ip -> window` give O(1) average lookup, so speed does not
depend on how many users exist. Empty windows are purged so garbage usernames cannot fill memory.

**Login flow** (`AuthService.attemptLogin`): blocklisted IP -> reject; locked account -> reject;
correct password -> success; otherwise record failure -> `ThreatDetector` -> lock / block.

| Threat | Rule (defaults) | Automatic response |
|---|---|---|
| Brute-force | 5 failures on one account in 60 s | lock account 30 s |
| Distributed attack | 3+ IPs and 4+ failures on one account | lock account 30 s |
| IP attack (spraying) | 10 failures from one IP | block IP |
| Credential stuffing | 4+ different usernames from one IP | block IP |
| Suspicious success | login succeeds right after 3+ failures | flag for review |

**Risk score** = `failures x 12 + (extra IPs) x 12` per account, `failures x 7 + (extra usernames) x 12` per IP,
capped at 100. LOW < 25 <= MEDIUM < 50 <= HIGH < 80 <= CRITICAL. It falls back to 0 on its own as the window slides.

**Security health score** starts at 100 and subtracts: highest account risk (max 25), locked accounts (max 15),
recent HIGH/CRITICAL alerts (max 30), failed logins in the window (max 30). The "Why this score?" box shows each penalty.

**Explainable detection.** Every `ThreatAlert` stores a plain-English reason with the exact numbers, the
evidence events, and the action taken.

**Simulated time.** `AuthService.attemptLogin(user, pass, ip, now)` takes the clock as a parameter, so
`SelfTest` can replay a 40-attempt attack instantly and deterministically.

## Easy things to change / extend
- Thresholds, window size, lock time: `service/SecurityConfig.java`
- Risk weights: `dsa/RiskCalculator.java`
- New attack scenario: add an enum value and a method in `simulation/AttackSimulator.java`

## Notes
- Account passwords are hashed with `PBKDF2WithHmacSHA256` (`210,000` iterations, 16-byte random salt, constant-time `MessageDigest.isEqual` check).
- The `5`-failure/`30s` lockout rule is reversible for demo visibility; in production it should be paired with per-IP throttling or step-up verification so attackers cannot intentionally lock out known usernames.
- Attacker IPs in the simulator use the reserved documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
