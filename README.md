# Wi-Fi IDS detection pack for Wazuh

**Radio Systems Security, Lab Capstone, Option 1**
Oprea Andreea Alexandra · SMICES · POLITEHNICA Bucharest

A tested Wazuh rule set that turns wireless-sensor events into alerts an analyst can trust. A regression test proves that every rule fires when it should and stays silent when it should not.

## Results

| Measurement | Result | Source |
| --- | --- | --- |
| Regression test, 47 corpus lines | **47/47 PASS** | `results/report.txt` |
| Live replay in the dashboard | **38 alerts, 6 at level 12+**, 0 from the 9 benign lines | Threat Hunting, `rule.groups:wids_pack` |
| Sustained deauth (`frequency=5`) | fires on the **5th** event, again on the **10th** | `results/report.txt` |
| Attack chain (`frequency=2`) | fires on the **2nd** event of a different type, same BSSID | `results/report.txt` |
| Stretch goal: benign DFS line tuned | **46/47 before, 47/47 after** | `results_before/`, `results_after/` |

Environment: Wazuh 4.14.8 (OVA, Amazon Linux 2023). The sensor is simulated: syslog lines in a watched file. No real radio or network is used.

## What is in the pack

| Path | Content |
| --- | --- |
| `decoders/wids_pack_decoders.xml` | parent decoder `wids-pack` + 7 child decoders, one per event type |
| `rules/wids_pack_rules.xml` | rules 100200–100212: single-event rules, 2 correlation rules, 1 tuning rule |
| `corpus/corpus.txt` | 47 test lines, benign and malicious, each with its expected rule or `none` |
| `tools/run_corpus.py` | feeds the corpus through `wazuh-logtest`, prints PASS/FAIL, measures correlation triggers |
| `install.sh` | installs the pack, backs up the original config, validates, restarts the manager |
| `send_live.sh` | appends corpus lines with the current time to `/var/log/wids-lab.log` (live demo) |
| `set_surname.sh` | puts the student's surname in the sensor host name |
| `results*/` | test output: report, CSV, raw `wazuh-logtest` output |
| `docs/DESIGN.md` | log format, levels, frequency analysis, MITRE mapping |
| `screenshots/` | dashboard and terminal evidence |
| `report/` | final report (PDF) and its LaTeX source |

### Event types

`deauth_flood` · `unknown_bssid` · `ssid_security_mismatch` · `channel_change` · `sensor_offline` · `heartbeat` · `client_disassoc`

Line format: `<Mon dd hh:mm:ss> widsensor-oprea WIDS: event=<type> sensor=<id> <key=value fields>`

### Rules

| Rule | Level | Fires on | MITRE |
| --- | --- | --- | --- |
| 100200 | 0 | every decoded WIDS line (base) | – |
| 100201 | 5 | deauth, count below 100 | T1498 |
| 100202 | 10 | deauth, count 100 or more | T1498 |
| 100203 | 4 | unknown AP, foreign SSID | – |
| 100204 | 12 | unknown AP using our SSID (evil twin) | T1557.004 |
| 100205 | 11 | our SSID seen as OPEN / WEP / WPA | T1557.004 |
| 100206 | 3 | channel change | – |
| 100207 | 8 | sensor offline | T1562 |
| 100208 | 0 | heartbeat | – |
| 100209 | 0 | client roaming / leaving | – |
| 100210 | 12 | 5 deauth events, same BSSID, 60 s | T1498 |
| 100211 | 13 | 2 different anomaly types, same BSSID, 120 s | T1557.004 |
| 100212 | 0 | channel change caused by DFS (tuning) | – |

Wazuh 4.14.8 does not know T1557.004: it logs a warning and drops the ID from the alert. The report discusses this.

## How to run (on the Wazuh VM)

```bash
scp -r wids-pack wazuh-user@192.168.56.101:~   # from the host
ssh wazuh-user@192.168.56.101
cd ~/wids-pack
bash set_surname.sh <surname>
sudo bash install.sh                           # install + validate + restart
sudo python3 tools/run_corpus.py               # regression test
sudo bash send_live.sh                         # live alerts → Threat Hunting: rule.groups:wids_pack
```

## Clean-up

```bash
BK=$(sudo sh -c 'ls -d /var/ossec/etc/wids-pack-backup-* | head -n 1')
sudo cp -a "$BK/ossec.conf" /var/ossec/etc/ossec.conf
sudo rm -f /var/ossec/etc/decoders/wids_pack_decoders.xml /var/ossec/etc/rules/wids_pack_rules.xml /var/log/wids-lab.log
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```
