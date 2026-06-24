\# SOAR Automation: Alert Enrichment \& Triage Pipeline



Automated SIEM alert enrichment, severity classification, and routing to Slack + ticket system.



\## Quick Start



```bash

python3 -m venv venv

venv\\Scripts\\activate

pip install -r requirements.txt

python main.py

```



\## What It Does



\- Reads SIEM alerts (simulated as JSON)

\- Enriches with IP reputation, user risk, threat intel

\- Assigns severity (critical/high/medium/low)

\- Routes to Slack + creates Jira tickets for high/critical

\- Archives low-risk alerts



\## Architecture

SIEM Alert → Enrichment Engine → Severity Assignment → Output Router



├→ Slack + Jira (critical/high)



└→ Archive (medium/low)



\## Production Integration



To connect real SIEM/Slack/Jira:



1\. Update `config/.env` with real webhook URLs and API keys

2\. Replace sample alerts with real webhook listener

3\. Run on a server with proper logging and error handling



\---



Built as a portfolio project demonstrating SOAR automation, alert triage, and Python API integration.

