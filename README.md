# Palo Alto Security Audit

A Python script that connects to your Palo Alto NGFW via the PAN-OS API and audits your firewall rules. It flags the stuff that creates real risk — rules with `any/any`, missing security profiles, disabled rules that are just sitting there, and policies that haven't been hit in 90+ days.

Firewall rulesets grow messy over time. This script helps you clean them up before an auditor or attacker finds the gaps first.

---

## What It Checks

| Check | Why It Matters | Risk Level |
|-------|----------------|------------|
| Rules with `any` as source AND destination | These allow all traffic — basically no policy | Critical |
| Rules missing Antivirus profile | Traffic passes without malware inspection | High |
| Rules missing URL Filtering profile | No web content control on outbound traffic | High |
| Disabled rules still in the ruleset | Clutter and confusion — remove or document them | Medium |
| Rules with zero hit count (90 days) | Likely unused — candidates for cleanup | Medium |
| Rules allowing inbound access from `any` | Unnecessarily exposed internal services | High |

---

## How to Run It

**Requirements:**
```bash
pip install requests xmltodict pandas
```

**Basic usage:**
```bash
python audit.py --host 192.168.1.1 --username admin --output report.csv
```

**What you'll be prompted for:**
- Firewall IP or hostname
- Admin username (password entered securely at runtime — not stored)
- Output file name (defaults to `audit-report.csv`)

---

## Sample Output

```
=== Palo Alto Firewall Security Audit ===
Host: 192.168.1.1
Date: 2024-11-15
Total rules audited: 87

FINDINGS:
-----------------------------------------
[CRITICAL] Rule: Allow-All-Outbound
  Reason: Source=any, Destination=any, No security profiles attached
  Recommendation: Restrict destination zones and add AV + URL filtering

[HIGH] Rule: Legacy-Web-Access
  Reason: No URL Filtering profile, inbound from any
  Recommendation: Apply URL filtering profile or restrict source

[MEDIUM] Rule: Old-VPN-Rule-2021
  Reason: Disabled, 0 hits in 90 days
  Recommendation: Remove or document if intentionally kept

Summary: 3 Critical | 12 High | 8 Medium | 64 Clean
Full report saved to: audit-report.csv
```

---

## Repo Layout

```
palo-alto-security-audit/
├── README.md
├── audit.py               # main script
├── checks/
│   ├── permissive_rules.py  # any/any and inbound any checks
│   ├── security_profiles.py # missing AV, URL filtering checks
│   └── unused_rules.py      # hit count and disabled rule checks
├── utils/
│   ├── pan_api.py           # PAN-OS API connection helper
│   └── report.py            # CSV and console report generator
└── docs/
    ├── setup-guide.md
    └── sample-report.csv
```

---

## Core Script Preview

```python
import requests
import xmltodict
import getpass
import pandas as pd

def connect_to_firewall(host, username):
    """
    Gets an API key from the Palo Alto firewall.
    We ask for the password at runtime so it's never stored in the script.
    """
    password = getpass.getpass(f"Password for {username}@{host}: ")
    url = f"https://{host}/api/?type=keygen&user={username}&password={password}"
    response = requests.get(url, verify=False)
    result = xmltodict.parse(response.text)
    return result['response']['result']['key']

def get_security_rules(host, api_key):
    """
    Pulls all security rules from the firewall via the PAN-OS API.
    """
    url = f"https://{host}/api/?type=config&action=get&xpath=/config/devices/entry/vsys/entry/rulebase/security&key={api_key}"
    response = requests.get(url, verify=False)
    return xmltodict.parse(response.text)

def check_any_any_rules(rules):
    """
    Flags rules where both source and destination are set to 'any'.
    These are essentially open doors — all traffic is allowed.
    """
    findings = []
    for rule in rules:
        src = rule.get('source', {}).get('member', '')
        dst = rule.get('destination', {}).get('member', '')
        if src == 'any' and dst == 'any':
            findings.append({
                'rule': rule.get('@name'),
                'severity': 'CRITICAL',
                'reason': 'Source and destination both set to any',
                'recommendation': 'Restrict to specific zones or addresses'
            })
    return findings
```

---

## Tools & Requirements

- **Python 3.8+**
- **PAN-OS API** — enabled on the firewall (Device > Setup > Management)
- **Libraries:** `requests`, `xmltodict`, `pandas`
- **Tested on:** PAN-OS 10.x and 11.x

---

## About

10 years in IT, 6 years in cybersecurity (network security, SIEM engineering, SOC operations). MS in Information Systems, CCNP Security.

Part of a broader portfolio covering threat detection, incident response, and security automation.

> GitHub: [Solomon-CyberSec](https://github.com/Solomon-CyberSec)
