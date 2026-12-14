# WIDS detection pack: design notes (source material for the report)

## 1. Log format (Task 1)

Every line is a syslog line written by a wireless sensor:

```
<Mon dd hh:mm:ss> widsensor-oprea WIDS: event=<type> sensor=<sensor-id> <fields of that type>
```

| Part | Meaning |
|---|---|
| timestamp | syslog time of the observation (`Dec 15 10:01:05`) |
| host name | `widsensor-oprea`, the sensor host (the surname is required by the assignment) |
| program | always `WIDS`; the parent decoder keys on it |
| `event` | event type, one of the seven below |
| `sensor` | id of the sensor that reports the line (`ws01`, `collector01`) |

The values contain no spaces (SSIDs with spaces are written with `_`).

| Event type | Extra fields | Meaning |
|---|---|---|
| `deauth_flood` | `src` (srcmac), `bssid`, `channel`, `count`, `window` | `count` deauthentication frames from `src` against `bssid` in `window` |
| `unknown_bssid` | `bssid`, `ssid`, `channel`, `security`, `signal` (dBm), `known_ssid` (yes/no) | an AP that is not in the inventory; `known_ssid=yes` if its SSID is one of ours |
| `ssid_security_mismatch` | `bssid`, `ssid`, `channel`, `expected`, `seen` | one of our SSIDs seen with a security type other than the inventory's |
| `channel_change` | `bssid`, `ssid`, `old` (old_channel), `new` (new_channel), `reason` (dfs/manual/unknown) | a known BSSID moved to another channel |
| `sensor_offline` | `target`, `last_seen` (s) | the collector reports that sensor `target` has been silent for `last_seen` seconds |
| `heartbeat` | `uptime` (s) | the sensor is alive (benign) |
| `client_disassoc` | `src` (srcmac), `bssid`, `channel`, `reason` (802.11 reason code) | a client left an AP; 3 = leaving, 8 = roaming (benign) |

## 2. Rules and severity (Task 2)

Bands: 0 = recorded only, 3–6 = low, 7–11 = medium, 12–14 = high. Check these against your Session 1 slides and adjust the wording if your bands differ.

| Rule | Level | Fires on | Why this level |
|---|---|---|---|
| 100200 | 0 | every decoded WIDS line | base rule only (like 5700 for sshd); it never alerts by itself |
| 100201 | 5 (low) | `deauth_flood`, count < 100 | some deauths are normal (clients leaving, APs dropping idle clients) |
| 100202 | 10 (medium) | `deauth_flood`, count ≥ 100 | 100+ frames in one window is far above normal management traffic |
| 100203 | 4 (low) | `unknown_bssid`, foreign SSID | neighbouring networks show up all the time |
| 100204 | 12 (high) | `unknown_bssid` with one of our SSIDs | an unknown AP with our name is the evil twin pattern |
| 100205 | 11 (medium) | our SSID seen as OPEN, WEP or WPA | a downgrade lures clients onto a weaker network; just under high because a misconfigured AP gives the same line |
| 100206 | 3 (low) | `channel_change` | DFS radar events and auto channel selection move APs legitimately |
| 100207 | 8 (medium) | `sensor_offline` | we are blind in that area, by failure, tampering or jamming |
| 100208 | 0 | `heartbeat` | proves the sensor is alive, nothing to do |
| 100209 | 0 | `client_disassoc` reason 3 or 8 | ordinary roaming (Session 2, Assignment 3) |
| 100210 | 12 (high) | 5 deauth events on the same BSSID in 60 s | a sustained deauth campaign is a denial of service, not noise |
| 100211 | 13 (high) | 2 *different* anomaly types on the same BSSID in 120 s | two independent signs on one BSSID (e.g. it changes channel and drops to OPEN) point to a cloned AP |

Not alerted on purpose: a mismatch towards *stronger* security (WPA3), unknown event types, malformed lines and other programs. The corpus tests each of these.

## 3. Correlation rules and how frequency really counts (Task 3)

`wazuh-analysisd` stores `frequency - 2` (src/analysisd/rules.c) and, when an event arrives, counts only the *previous* matching events (src/analysisd/eventinfo.c, `Search_LastSids`/`Search_LastGroups`). After one more match it fires. So **a rule with frequency = F fires on the F-th event**, the current one included.

After a firing, the current event and the most recent counted event are marked with the rule's level, and the backwards search stops at a marked event. The next firing therefore needs F *new* events. The firing event itself has generated 100210, not 100201, so it does not go back into the deauth list either.

Expected numbers, which the test script measures (`report.txt`, section "Correlation rules"):

| Rule | frequency | timeframe | Expected firing | Re-firing |
|---|---|---|---|---|
| 100210 | 5 | 60 s | 5th deauth on the same BSSID (S05) | 10th (S10) |
| 100211 | 2 | 120 s | 2nd event, of a different type, on the same BSSID (C02, C04) | never for the same type twice (C06) |

If your measured positions differ, report them as measured. The point of Task 3 is the measured number set against the configured frequency.

## 4. MITRE ATT&CK mapping (Task 4)

Wazuh 4.14.7 ships an older ATT&CK list, so T1669, T1557.004 and T1695.003 may show in an alert as a bare ID without a tactic name. In the report, argue the mapping and point to attack.mitre.org.

| Rule | Mapped | One-line reason |
|---|---|---|
| 100201/100202/100210 deauth | T1498 Network Denial of Service | deauth frames knock clients off the network. In an ICS setting T1695.003 Block Communications: Wi-Fi is closer. Deauth is also a *precursor* to handshake capture and evil twin, which no technique describes |
| 100203 unknown AP, foreign SSID | none | a neighbour's AP is not adversary behaviour. A technique would need evidence of intent (targeting our clients) |
| 100204 evil twin | T1557.004 Evil Twin | an AP impersonating our SSID to intercept clients is exactly this sub-technique |
| 100205 security downgrade | T1557.004 Evil Twin | an open copy of our SSID is the usual evil-twin bait. T1669 Wi-Fi Networks fits if the goal is initial access |
| 100206 channel change | none | on its own it is radio management. A dedicated technique would need "AP or channel manipulation to steer clients" |
| 100207 sensor offline | T1562 Impair Defenses | a silent sensor is a defence that no longer sees. Only weakly matched: the cause may be a power failure, not an adversary |
| 100211 chain | T1557.004 Evil Twin | channel change plus downgrade on one BSSID is the cloned-AP pattern |

What ATT&CK lacks: a Wi-Fi management-frame technique (deauth/disassoc abuse) with data sources such as "802.11 management frames" and "WIDS sensor". Today it is spread over T1498, T1669 and ICS T1695.003.

## 5. Saved searches (Task 6)

| Name | Query | Who uses it, when |
|---|---|---|
| Wi-Fi attacks (high, 12+) | `rule.groups:wids_pack and rule.level >= 12` | the on-duty analyst, at every triage and shift handover |
| Wi-Fi correlated incidents | `rule.groups:wids_correlation` | incident response, to open a case from a chain instead of single events |
| (optional) Sensor health | `rule.groups:wids_sensor_health` | the sensor owner, in the daily check |

## 6. Stretch goal ideas (only needed for pairs)

* **Benign line fires:** B13 (`channel_change reason=dfs`) raises a level-3 alert, although DFS is legitimate. Tuning: a child rule of 100206 with `<field name="reason">^dfs$</field>` at level 0. Run the corpus before and after, with B13's expected result changed to `none`.
* **Silent sensor:** Wazuh alerts on events, not on their absence. Option: a small cron script on the collector that checks the age of the last heartbeat for each sensor and writes `event=sensor_offline` when it exceeds N seconds; rule 100207 then alerts.
