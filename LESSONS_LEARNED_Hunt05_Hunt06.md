# 📚 Threat Hunt Lessons Learned
## Signals Before the Noise + Signals After the Noise 2
### Hunt 05 + Hunt 06 — Complete Field Notes

**Author:** Sakho Aboubacar &nbsp;|&nbsp; **Reviewer:** Josh Madakor
> Built from live cyber range investigations. Study this like a field manual — every lesson here came from a real detection challenge, a wrong assumption, or a query that needed fixing.

---

## 📋 Table of Contents

1. [The Mindset — How to Think Like a Threat Hunter](#1-the-mindset)
2. [Lesson 01 — Challenge Every Assumption](#2-lesson-01--challenge-every-assumption)
3. [Lesson 02 — Survey Before You Filter](#3-lesson-02--survey-before-you-filter)
4. [Lesson 03 — Hunt by Hash, Never by Name](#4-lesson-03--hunt-by-hash-never-by-name)
5. [Lesson 04 — The RemoteIPType Blindspot](#5-lesson-04--the-remoteiptype-blindspot)
6. [Lesson 05 — Build Funnels, Not Snapshots](#6-lesson-05--build-funnels-not-snapshots)
7. [Lesson 06 — Enrich Both Tables Separately](#7-lesson-06--enrich-both-tables-separately)
8. [Lesson 07 — Same Subnet = Same Actor](#8-lesson-07--same-subnet--same-actor)
9. [Lesson 08 — parse_json() for AdditionalFields](#9-lesson-08--parse_json-for-additionalfields)
10. [Lesson 09 — LogonType Matters for RDP](#10-lesson-09--logontype-matters-for-rdp)
11. [Lesson 10 — Operator Signatures Are Consistent](#11-lesson-10--operator-signatures-are-consistent)
12. [Lesson 11 — Negative Results Are Findings](#12-lesson-11--negative-results-are-findings)
13. [Lesson 12 — The Temporary Exclusion Trap](#13-lesson-12--the-temporary-exclusion-trap)
14. [Lesson 13 — LOLBin Masquerade Detection](#14-lesson-13--lolbin-masquerade-detection)
15. [Lesson 14 — Decode First, Investigate Second](#15-lesson-14--decode-first-investigate-second)
16. [Lesson 15 — LSASS Access Escalation Pattern](#16-lesson-15--lsass-access-escalation-pattern)
17. [KQL Mechanics — Common Mistakes & Fixes](#17-kql-mechanics--common-mistakes--fixes)
18. [The Investigation Workflow](#18-the-investigation-workflow)
19. [One Week Practice Plan](#19-one-week-practice-plan)

---

## 1. The Mindset

Before any query — before any tool — the mindset is everything.

**The hunt brief said it best:**
> *"Most of what the operator did read as routine administration. The value is in spotting deliberate intent inside ordinary-looking activity."*

This is the core challenge of threat hunting. Attackers do not announce themselves. They dress like your environment, name their tools like your services, and time their actions to blend with legitimate activity. Your job is not to find the obviously malicious — anyone can do that. Your job is to find the **deliberately ordinary**.

### The Hunter's Rules

| Rule | What It Means in Practice |
|---|---|
| **Challenge every assumption** | The hunt says "brute force" — prove it before accepting it |
| **Follow the telemetry** | Let the data answer the question, not your expectations |
| **Aggregate and correlate** | Single events lie. Patterns tell the truth |
| **Negative results matter** | "Nothing found" defines the blast radius |
| **The name means nothing** | `PHTGHealthCloudSvc.exe` sounds legitimate. The hash and the parent tell the real story |
| **Time is your axis** | Everything has a sequence. Reconstruct the sequence before drawing conclusions |
| **One IP leads to a subnet** | Attackers use infrastructure, not individual machines |

---

## 2. Lesson 01 — Challenge Every Assumption

### What Happened
Hunt 06 Q01 asked us to confirm or challenge the brute force assumption from Hunt 05. The brief said "failed logons from several regions before the successful one" — easy to call it brute force and move on.

### What the Telemetry Showed
```
173.244.55.131 → 4 failures, 13 successes  (same account vmadminusername)
173.244.55.128 → 8 failures, 8 successes   (same account vmadminusername)
142.111.152.58 → 0 failures, 4 successes   ← zero failures
173.239.218.124 → 0 failures, 2 successes  ← zero failures
```

Two IPs walked straight in with **zero failed attempts**. The attacker already had the credentials. This is T1078 **Credential Reuse** — not brute force.

### The Lesson
**Brute force leaves fingerprints:** many failures, different usernames, varied IPs. When you see the same account across all attempts and some IPs with zero failures — stop. The credentials were obtained before the attack began.

### The Query Pattern
```kql
DeviceLogonEvents
| where ActionType in ("LogonFailed", "LogonSuccess")
| summarize
    FailedAccounts  = make_set_if(AccountName, ActionType == "LogonFailed"),
    SuccessAccounts = make_set_if(AccountName, ActionType == "LogonSuccess"),
    FailCount       = countif(ActionType == "LogonFailed"),
    SuccessCount    = countif(ActionType == "LogonSuccess")
    by RemoteIP
| where SuccessCount > 0
| order by SuccessCount desc
```
> **The key column:** `FailedAccounts` vs `SuccessAccounts` side by side per IP. Same account in both = brute force. Success with empty FailedAccounts = credential reuse.

---

## 3. Lesson 02 — Survey Before You Filter

### What Happened
In Hunt 05, we queried `DeviceEvents` for `AntivirusDetection` and got zero results. The AV data was actually in `AntivirusDetectionActionType` — a completely different ActionType we hadn't guessed at.

### The Wrong Approach
```kql
// ❌ Guessing the ActionType — you'll miss events
DeviceEvents
| where ActionType == "AntivirusDetection"
```

### The Right Approach
```kql
// ✅ Always survey first — let the data show you what exists
DeviceEvents
| where DeviceName == "TARGET_DEVICE"
| where TimeGenerated between (START .. END)
| summarize count() by ActionType
| order by count_ desc
```

### The Lesson
**Never assume an ActionType exists.** Every table has different ActionTypes in different environments. Run the summary first — 30 seconds of surveying saves 30 minutes of empty queries. This applies to every table you touch for the first time on any investigation.

### Where This Matters Most
- `DeviceEvents` — 40+ ActionTypes, most you'll never guess
- `DeviceLogonEvents` — `LogonAttempted` exists alongside `LogonFailed` and `LogonSuccess`
- `DeviceNetworkEvents` — `ConnectionFailed` vs `ConnectionSuccess` vs `InboundConnectionAccepted` vs `ConnectionAttempt`

---

## 4. Lesson 03 — Hunt by Hash, Never by Name

### What Happened
The Hunt 05 payload changed names **5 times** across its lifecycle:
```
Sarah_Chen_Notes.Txt
    → Sarah_Chen_Notes.exe.Txt    (double extension evasion)
        → Sarah_Chen_Notes.exe    (weaponized)
            → Sarah_Chen_Notes.exe (moved to HealthCloud dir)
                → PHTG.exe        (final masquerade)
```

Every name was different. The SHA256 was **identical across all five names.**

### The Wrong Approach
```kql
// ❌ Filename hunting misses every rename event
DeviceFileEvents
| where FileName == "PHTG.exe"
```

### The Right Approach
```kql
// ✅ Hash hunting catches the complete lifecycle
DeviceFileEvents
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| project TimeGenerated, ActionType, FileName, FolderPath
| order by TimeGenerated asc
```

### The Lesson
**File names lie. Hashes do not.** Once you have a SHA256, you can track a file through every rename, move, and directory change. The hash is the file's true identity — the name is just a costume.

**When to hunt by hash:**
- C2 callback detection: `InitiatingProcessSHA256 == "known_hash"` finds beaconing regardless of what the executable was named when it ran
- File lifecycle reconstruction: track payload from delivery through final execution
- Cross-host correlation: same hash appearing on multiple hosts = lateral payload spread

---

## 5. Lesson 04 — The RemoteIPType Blindspot

### What Happened
We were hunting for IPs that showed both `ConnectionAttempt` AND `InboundConnectionAccepted` on port 3389. Every query returned zero because we filtered `RemoteIPType == "Public"`. The `ConnectionAttempt` events had **no RemoteIPType set at all** — they were excluded silently.

### The Wrong Approach
```kql
// ❌ This silently excludes ConnectionAttempt events
DeviceNetworkEvents
| where RemoteIPType == "Public"
| where ActionType in ("ConnectionAttempt", "InboundConnectionAccepted")
```

### The Right Approach
```kql
// ✅ Drop the RemoteIPType filter — let the data show both ActionTypes
DeviceNetworkEvents
| where LocalPort == 3389
| where ActionType in ("ConnectionAttempt", "InboundConnectionAccepted")
| summarize ActionTypes = make_set(ActionType) by RemoteIP
| where set_has_element(ActionTypes, "ConnectionAttempt")
    and set_has_element(ActionTypes, "InboundConnectionAccepted")
```

### The Lesson
**When counts seem suspiciously low — drop a filter and re-run.** Silent exclusion is the hardest bug to spot because the query runs successfully and returns results — just incomplete ones. Always ask: "What am I excluding that I might need?"

**RemoteIPType is inconsistently populated:**
- `InboundConnectionAccepted` — usually has RemoteIPType set
- `ConnectionAttempt` — often has RemoteIPType empty
- `ConnectionFailed` — may or may not have it

---

## 6. Lesson 05 — Build Funnels, Not Snapshots

### What Happened
We needed to understand the full RDP attack surface. Instead of running one count query, we built a funnel that progressively narrowed the population.

### The Funnel Approach
```
194 total RDP network events
    ↓ 173 unique source IPs
        ↓ 57 IPs that both attempted AND were accepted (priority population)
            ↓ 17 countries in auth events
                ↓ 2 countries with successful auths
                    ↓ 1 anomalous country (Uruguay — outside PHTG's US-only operations)
                        ↓ 23 successful sessions from Uruguay
                            ↓ 1 account: vmadminusername
```

### The Lesson
Each step of the funnel **reduces noise and increases signal fidelity**. A snapshot (single count) tells you the size of the problem. A funnel tells you **where the problem lives**. Build funnels when investigating volume-heavy attacks like RDP brute force, password spray, or port scanning.

**The funnel query pattern:**
```kql
// Step 1: Total volume
| summarize count()

// Step 2: Unique actors
| summarize dcount(RemoteIP)

// Step 3: Priority population (both attempted AND accepted)
| summarize ActionTypes = make_set(ActionType) by RemoteIP
| where set_has_element(ActionTypes, "X") and set_has_element(ActionTypes, "Y")

// Step 4: Geographic enrichment
| evaluate ipv4_lookup(GeoTable, RemoteIP, network)

// Step 5: Anomaly isolation
| where country_name == "UNEXPECTED_COUNTRY"
```

---

## 7. Lesson 06 — Enrich Both Tables Separately

### What Happened
We GeoIP-enriched `DeviceNetworkEvents` and found 11 countries. We then enriched `DeviceLogonEvents` and found 17 countries. **Six countries appeared in auth events but NOT in network events.**

### The Lesson
`DeviceNetworkEvents` and `DeviceLogonEvents` record different things at different layers of the stack. An actor can authenticate (appearing in LogonEvents) without generating a distinct network connection event — and vice versa. Always enrich both tables independently and **compare the populations**. The gap between them reveals actors you would otherwise miss.

**The enrichment template:**
```kql
let GeoTable = externaldata(network:string, geoname_id:long,
    continent_code:string, continent_name:string,
    country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
// Apply to DeviceNetworkEvents AND DeviceLogonEvents separately
// Compare results — the delta is your blind spot
```

---

## 8. Lesson 07 — Same Subnet = Same Actor

### What Happened
We found three attacker IPs: `173.244.55.128`, `173.244.55.130`, `173.244.55.131`. They were 3 addresses apart in the same `/24`. Each had a different role:
- `.128` — RDP brute force
- `.130` — Meterpreter C2 listener
- `.131` — Primary RDP authentication

### The Lesson
**Attackers use infrastructure, not individual machines.** When you find one malicious IP, always check the surrounding `/24` — `where RemoteIP startswith "173.244.55."`. You will often find additional C2 nodes, staging servers, or alternate access points that you would have missed by focusing on a single IP.

**The subnet pivot:**
```kql
DeviceNetworkEvents
| where RemoteIP startswith "173.244.55."  // Pivot the whole /24
| where RemoteIPType == "Public"
| summarize count() by RemoteIP, InitiatingProcessFileName
| order by count_ desc
```

---

## 9. Lesson 08 — parse_json() for AdditionalFields

### What Happened
AV detection data in `DeviceEvents` was stored as a JSON blob in `AdditionalFields`. Direct filtering on `AdditionalFields has "passive"` sort of worked but gave messy results. Extracting fields with `parse_json()` gave clean, filterable columns.

### The Wrong Approach
```kql
// ❌ String search in raw JSON — fragile and messy
DeviceEvents
| where AdditionalFields has "passive"
```

### The Right Approach
```kql
// ✅ Parse JSON first, then filter on clean columns
DeviceEvents
| extend ParsedFields  = parse_json(AdditionalFields)
| extend ThreatName    = tostring(ParsedFields.ThreatName)
| extend DefenderMode  = tostring(ParsedFields.ReportSource)
| extend Description   = tostring(ParsedFields.Description)
| where isnotempty(ThreatName)
| project TimeGenerated, ThreatName, DefenderMode, Description
```

### The Formula
```kql
| extend FieldName = tostring(parse_json(AdditionalFields).JsonKeyName)
```
Use this for any JSON blob field: `AdditionalFields`, `RawEventData`, `LocationDetails`, `DeviceDetail`.

---

## 10. Lesson 09 — LogonType Matters for RDP

### What Happened
Our first RDP query only filtered `LogonType == "RemoteInteractive"`. This returned 8 events. The correct answer needed both `RemoteInteractive` AND `Network` — which returned 675 events.

### The Reference Table

| LogonType | Value | Description | RDP Investigation |
|---|---|---|---|
| Interactive | 2 | Physical keyboard at console | ❌ Not RDP |
| **Network** | **3** | **Network auth — RDP brute force tools** | **✅ Include** |
| Batch | 4 | Scheduled tasks | ❌ Not RDP |
| Service | 5 | Service accounts | ❌ Not RDP |
| **RemoteInteractive** | **10** | **Full RDP GUI session** | **✅ Include** |

### The Lesson
`RemoteInteractive` = human sitting at an RDP desktop. `Network` = automated tool authenticating programmatically (brute force, pass-the-hash, credential stuffing). **Both are part of the RDP attack surface.** Missing `Network` logon type means missing the bulk of brute force activity — only seeing the sessions where an attacker actually opened a GUI.

```kql
// Always use both for RDP investigations
| where LogonType in ("RemoteInteractive", "Network")
```

---

## 11. Lesson 10 — Operator Signatures Are Consistent

### What Happened
Every deliberate action the operator took in Hunt 06 carried the same three PowerShell flags: `-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass`. This appeared on:
- `_.ps1` execution (Q04/Q05)
- `amsi_probe.ps1` execution
- `hc_lineage.ps1` execution
- Run key persistence entry (Q12)
- LSASS dump script (Q27)

### The Lesson
**Operators are creatures of habit.** Their tooling is configured once and reused. Once you identify the signature pattern — a specific set of flags, a naming convention, a directory preference — you can pivot on that pattern to find every other operator action in the telemetry, even events you haven't discovered yet.

**The signature hunt:**
```kql
// Once you know the operator's signature — find everything they touched
DeviceProcessEvents
| where TimeGenerated > datetime(2025-12-13T09:48:40Z)
| where ProcessCommandLine has "-WindowStyle Hidden"
| where ProcessCommandLine has "-ExecutionPolicy Bypass"
| project TimeGenerated, FileName, ProcessCommandLine,
    InitiatingProcessAccountName
| order by TimeGenerated asc
```

---

## 12. Lesson 11 — Negative Results Are Findings

### What Happened
Hunt 06 Q03 asked whether the operator pivoted onward from `azwks-phtg-01`. The query returned zero results. The answer was `None`.

### The Lesson
**A clean sweep is a finding.** "No lateral movement from this host" defines the blast radius — it tells you remediation is scoped to two machines, not the entire fleet. Document negative results just as carefully as positive ones. In an incident report, "we confirmed the attacker did NOT reach these systems" is as valuable as "we confirmed they did reach these systems."

**The blast radius query:**
```kql
// Check every subsequent host — document clean results
DeviceLogonEvents
| where RemoteIP == "SECONDARY_HOST_IP"
| where ActionType == "LogonSuccess"
| project TimeGenerated, DeviceName, AccountName, RemoteIP
```

---

## 13. Lesson 12 — The Temporary Exclusion Trap

### What Happened
The operator added a Defender exclusion for `C:\Users\vmAdminUsername\Documents\PHTG`, ran `_.ps1`, then immediately called `Remove-MpPreference` to delete the exclusion — all in a single PowerShell command. The exclusion existed for only seconds.

### Why This Is Dangerous
If you only hunt for `Add-MpPreference`, you find it. But if you check the registry for current exclusions — it's gone. The operator cleaned up their own evidence.

### The Detection
```kql
// Hunt BOTH Add AND Remove — the Remove proves the Add happened
DeviceEvents
| where ActionType == "PowerShellCommand"
| extend Command = tostring(parse_json(AdditionalFields).Command)
| where Command has_any (
    "Add-MpPreference", "Remove-MpPreference")
| project TimeGenerated, Command
| order by TimeGenerated asc
```

### The Lesson
**Always query for both the action AND its reversal.** Sophisticated operators clean up transient artefacts — temporary exclusions, RunOnce keys, temp files. The only way to catch them is process telemetry (`DeviceEvents` PowerShellCommand) which records the command at execution time — before the cleanup happens.

---

## 14. Lesson 13 — LOLBin Masquerade Detection

### What Happened
`PHTGHealthCloudSvc.exe` had `ProcessVersionInfoOriginalFileName = bitsadmin.exe`. The executable was compiled to claim it was `bitsadmin.exe` — a legitimate Windows tool. There were 488 rows with mismatched filenames, but only ONE under a user account (not system): the operator's tool.

### The Detection
```kql
// FileName != OriginalFileName under USER account = operator tooling
DeviceProcessEvents
| where FileName != ProcessVersionInfoOriginalFileName
| where isnotempty(ProcessVersionInfoOriginalFileName)
| where InitiatingProcessAccountName !in (
    "system", "network service", "local service")
| project TimeGenerated, FileName,
    ProcessVersionInfoOriginalFileName,
    ProcessCommandLine, FolderPath
```

### The Lesson
**Legitimate Windows mismatches are case-only** (`EXPLORER.EXE` vs `explorer.exe`). A mismatch where the original filename is a completely different executable is almost always malicious. The filter `InitiatingProcessAccountName not in system accounts` cuts 487 noise rows to find the 1 that matters.

---

## 15. Lesson 14 — Decode First, Investigate Second

### What Happened
The operator used `-EncodedCommand` to hide beacon destinations in base64. KQL's `base64_decode_tostring()` function decoded them inline — no external tools needed — revealing `Invoke-WebRequest` to `health-cloud.cc`.

### The Pattern
```kql
// Inline base64 decode in KQL
DeviceProcessEvents
| where ProcessCommandLine contains "-EncodedCommand"
| extend EncodedBlob = extract(
    @"-EncodedCommand\s+([A-Za-z0-9+/=]+)", 1, ProcessCommandLine)
| extend DecodedCommand = base64_decode_tostring(EncodedBlob)
| project TimeGenerated, ProcessCommandLine, DecodedCommand
```

### The Lesson
**Never leave encoded commands unread.** `-EncodedCommand` is used by operators specifically to hide intent. Every encoded command in your telemetry should be decoded before you draw any conclusions. `base64_decode_tostring()` handles PowerShell's UTF-16LE encoding directly in KQL — you do not need external tools.

---

## 16. Lesson 15 — LSASS Access Escalation Pattern

### What Happened
Two `OpenProcessApiCall` events hit lsass.exe **one second apart** with different `DesiredAccess` values:
1. `0x1410` — `PROCESS_QUERY_INFORMATION` (probe, low privilege)
2. `0x1F0FFF` — `PROCESS_ALL_ACCESS` (full unrestricted access)

Followed immediately by `ReadProcessMemoryApiCall` — the confirmed dump.

### The 3-Step Pattern to Memorise
```
Step 1: OpenProcessApiCall  (low access)   → attacker probing, checking if LSASS is accessible
Step 2: OpenProcessApiCall  (full access)  → escalating to PROCESS_ALL_ACCESS (0x1F0FFF)
Step 3: ReadProcessMemoryApiCall           → CONFIRMED credential dump
```

### The Detection
```kql
DeviceEvents
| where ActionType in (
    "OpenProcessApiCall", "ReadProcessMemoryApiCall")
| where FileName =~ "lsass.exe"
| where InitiatingProcessAccountName !in (
    "system", "network service", "local service")
| extend DesiredAccess = tostring(parse_json(AdditionalFields).DesiredAccess)
| project TimeGenerated, ActionType,
    InitiatingProcessAccountName, DesiredAccess
| order by TimeGenerated asc
```

### Key Values to Memorise
| Hex | Decimal | Meaning |
|---|---|---|
| `0x1410` | 5136 | PROCESS_QUERY_INFORMATION — probe |
| `0x1F0FFF` | 2047999 | **PROCESS_ALL_ACCESS — credential dump imminent** |

---

## 17. KQL Mechanics — Common Mistakes & Fixes

### Mistake 01 — Forgetting to USE the Time Variables

```kql
// ❌ WRONG — defined but never used
let StartTime = datetime(2025-12-09);
let EndTime   = datetime(2025-12-23);
DeviceLogonEvents
| where DeviceName == "target"  // No time filter!
```

```kql
// ✅ CORRECT — defined AND used in EVERY let block
let StartTime = datetime(2025-12-09);
let EndTime   = datetime(2025-12-23);
DeviceLogonEvents
| where TimeGenerated between (StartTime .. EndTime)  // ← First filter
| where DeviceName == "target"
```

### Mistake 02 — Multi-line let Blocks Without Parentheses

```kql
// ❌ WRONG — KQL loses variable scope on multi-line blocks
let Logons = DeviceLogonEvents
| where RemoteDeviceName =~ AttackerDevice
| summarize count() by DeviceName;
// ERROR: The name 'Logons' does not refer to any known table

// ✅ CORRECT — Parentheses explicitly define block boundaries
let Logons = (
    DeviceLogonEvents
    | where RemoteDeviceName =~ AttackerDevice
    | summarize count() by DeviceName
);
```

### Mistake 03 — TimeGenerated Not First

```kql
// ❌ WRONG — Sentinel scans everything before filtering by time
DeviceProcessEvents
| where DeviceName == "target"      // Non-time filter first = full table scan
| where FileName == "powershell.exe"
| where TimeGenerated > datetime(2025-12-13)

// ✅ CORRECT — Time filter first = Sentinel reads only the right partition
DeviceProcessEvents
| where TimeGenerated > datetime(2025-12-13)  // ← ALWAYS FIRST
| where DeviceName == "target"
| where FileName == "powershell.exe"
```

### Mistake 04 — Missing Semicolons on let Statements

```kql
// ❌ WRONG — missing semicolon after let block
let Logons = (
    DeviceLogonEvents | where ...
)  // ← No semicolon

let Processes = (  // ERROR: parser confused

// ✅ CORRECT — every let statement ends with semicolon
let Logons = (
    DeviceLogonEvents | where ...
);  // ← Semicolon terminates the statement

let Processes = (
    ...
);  // ← Semicolon

FinalQuery  // ← NO semicolon on the output query
```

### The Pre-Run Checklist

Before running any multi-`let` query:
```
✅ Did I define StartTime and EndTime?
✅ Did I USE them in EVERY let block?
✅ Is TimeGenerated the FIRST filter in each block?
✅ Are all let blocks wrapped in parentheses ( ... )?
✅ Does each let block end with a semicolon ;
✅ Does the final query have NO semicolon?
```

---

## 18. The Investigation Workflow

This is the systematic approach used across both hunts. Follow this order every time.

```
PHASE 1 — OSINT & CONTEXT
    What do we know before querying?
    What was exposed? What service was running? What's the timeline?
    ↓
PHASE 2 — NETWORK LAYER (DeviceNetworkEvents)
    What ports were targeted? How many IPs? What ActionTypes exist?
    Build the connection funnel.
    ↓
PHASE 3 — AUTHENTICATION LAYER (DeviceLogonEvents)
    Who authenticated? How many failures? What LogonTypes?
    GeoIP enrich independently. Compare to network layer.
    ↓
PHASE 4 — PROCESS LAYER (DeviceProcessEvents)
    What ran? Under which account? What parent process?
    Look for operator signature flags. Check FileName vs OriginalFileName.
    ↓
PHASE 5 — FILE LAYER (DeviceFileEvents)
    What was created/renamed/moved? Track by SHA256.
    Hunt double extensions. Check attrib hiding operations.
    ↓
PHASE 6 — REGISTRY LAYER (DeviceRegistryEvents)
    What persistence was written? What was excluded from AV?
    Filter noise (Desktop/MUI/CLSID), focus on Run keys and Services.
    ↓
PHASE 7 — EVENTS LAYER (DeviceEvents)
    AV detections? PowerShell commands? LSASS access?
    Survey ActionTypes first. Extract JSON fields before filtering.
    ↓
PHASE 8 — C2 IDENTIFICATION
    Hunt by InitiatingProcessSHA256 not filename.
    Decode encoded commands. Check non-standard ports.
    Map domains and pivot the /24.
```

---

## 19. One Week Practice Plan

You have one week. Here is how to use it.

### Day 1 — Hunt 05 Solo Run
Re-run all 38 flags of Signals Before the Noise from scratch without looking at previous answers. Use only the data dictionary and your playbook. Time yourself. Note where you get stuck.

**Focus on:**
- Building the RDP connection funnel from scratch
- GeoIP enrichment pattern
- File lifecycle tracking by SHA256

### Day 2 — Hunt 06 Solo Run
Re-run all 29 flags of Signals After the Noise 2 from scratch. Focus on:
- Challenging the brute force assumption immediately
- Finding operator signature flags
- Decoding the base64 beacons inline
- The 3-step LSASS dump confirmation

### Day 3 — Query Variations
Take every query from the playbook and modify it:
- Change the device name to a placeholder
- Add/remove filters and observe what changes
- Try `dcount` vs `count` vs `make_set` — understand the difference
- Practice the `parse_json()` pattern on every AdditionalFields query

### Day 4 — Build Detection Rules
For each MITRE technique in both hunts, write a **generic detection rule** — not tied to this specific environment:
- RDP brute force → credential reuse transition
- `-WindowStyle Hidden -ExecutionPolicy Bypass` in Run keys
- `FileName != ProcessVersionInfoOriginalFileName` under user accounts
- `OpenProcessApiCall` on lsass.exe from non-system accounts

### Day 5 — Write the Narrative
Without looking at the reports, write a plain-English incident narrative for both hunts from memory. What happened, in what order, what did the attacker achieve? If you can write it from memory, you understood it.

### Day 6 — Playbook Testing
Run every query in the KQL Hunting Playbook against the cyber range data. Confirm each returns results. Note which ones return nothing and investigate why (wrong table, wrong time range, wrong field name).

### Day 7 — Rest and Review
Read through the Lessons Learned one more time. Add your own notes from the week. What surprised you? What do you want to learn next?

---

## Quick Reference — The Pattern Library

### The Brute Force vs Credential Reuse Test
```kql
| summarize
    FailedAccounts  = make_set_if(AccountName, ActionType == "LogonFailed"),
    SuccessAccounts = make_set_if(AccountName, ActionType == "LogonSuccess"),
    FailCount = countif(ActionType == "LogonFailed"),
    SuccessCount = countif(ActionType == "LogonSuccess")
    by RemoteIP
| where SuccessCount > 0
```

### The File Lifecycle Tracker
```kql
DeviceFileEvents
| where SHA256 == "KNOWN_HASH"
| project TimeGenerated, ActionType, FileName, FolderPath
| order by TimeGenerated asc
```

### The Operator Signature Hunt
```kql
DeviceProcessEvents
| where ProcessCommandLine has_all (
    "-WindowStyle Hidden", "-ExecutionPolicy Bypass")
| project TimeGenerated, FileName, ProcessCommandLine,
    InitiatingProcessAccountName
```

### The JSON Extraction Template
```kql
| extend ParsedFields = parse_json(AdditionalFields)
| extend Field1 = tostring(ParsedFields.FieldName1)
| extend Field2 = tostring(ParsedFields.FieldName2)
```

### The Beacon Decoder
```kql
| extend EncodedBlob = extract(
    @"-EncodedCommand\s+([A-Za-z0-9+/=]+)", 1, ProcessCommandLine)
| extend DecodedCommand = base64_decode_tostring(EncodedBlob)
```

### The LSASS Dump Detector
```kql
DeviceEvents
| where ActionType in ("OpenProcessApiCall","ReadProcessMemoryApiCall")
| where FileName =~ "lsass.exe"
| where InitiatingProcessAccountName !in ("system","network service","local service")
| extend DesiredAccess = tostring(parse_json(AdditionalFields).DesiredAccess)
```

### The Persistence Cleanup Check
```kql
// Always check BOTH Add and Remove
DeviceEvents
| where ActionType == "PowerShellCommand"
| extend Command = tostring(parse_json(AdditionalFields).Command)
| where Command has_any ("Add-MpPreference","Remove-MpPreference")
```

---

*Lessons Learned — Built from Signals Before the Noise (Hunt 05) + Signals After the Noise 2 (Hunt 06)*
*Author: Sakho Aboubacar | Reviewer: Josh Madakor*
*Study this. Then go hunt.*
