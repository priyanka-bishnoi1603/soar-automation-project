import requests
import os
from typing import Dict

class AlertOutput:
    """
    Routes enriched alerts to:
    - Slack (instant notification)
    - Ticket system (Jira, ServiceNow, etc.)
    - Archive (if low-risk, store for later review)
    """
    
    def __init__(self):
        self.slack_webhook = os.getenv('SLACK_WEBHOOK_URL', None)
        self.jira_url = os.getenv('JIRA_URL', None)
        self.jira_api_key = os.getenv('JIRA_API_KEY', None)
    
    def send_to_slack(self, alert: Dict) -> bool:
        """
        Send alert to Slack channel for SOC team visibility.
        In production: posts to #security-alerts channel with @channel mention for critical.
        """
        if not self.slack_webhook:
            print(f"⚠ Slack webhook not configured. Skipping Slack notification.")
            return False
        
        severity = alert.get('severity', 'unknown').upper()
        
        severity_colors = {
            'CRITICAL': '#FF0000',
            'HIGH': '#FF9900',
            'MEDIUM': '#FFFF00',
            'LOW': '#00CC00'
        }
        
        payload = {
            "attachments": [
                {
                    "color": severity_colors.get(severity, '#CCCCCC'),
                    "title": f"[{severity}] {alert.get('alert_type', 'Unknown Alert')}",
                    "text": alert.get('description', ''),
                    "fields": [
                        {
                            "title": "Alert ID",
                            "value": alert.get('alert_id', 'N/A'),
                            "short": True
                        },
                        {
                            "title": "Source IP",
                            "value": alert.get('source_ip', 'N/A'),
                            "short": True
                        },
                        {
                            "title": "IP Reputation",
                            "value": f"{alert.get('ip_reputation', 'N/A')}/100",
                            "short": True
                        },
                        {
                            "title": "User",
                            "value": alert.get('destination_user', alert.get('source_user', 'N/A')),
                            "short": True
                        },
                        {
                            "title": "Timestamp",
                            "value": alert.get('timestamp', 'N/A'),
                            "short": False
                        }
                    ],
                    "footer": "SOAR Automation | Alert Enrichment"
                }
            ]
        }
        
        try:
            response = requests.post(self.slack_webhook, json=payload)
            if response.status_code == 200:
                print(f"✓ Slack notification sent for alert {alert.get('alert_id')}")
                return True
            else:
                print(f"✗ Slack error: {response.status_code}")
                return False
        except Exception as e:
            print(f"✗ Slack send failed: {str(e)}")
            return False
    
    def create_ticket(self, alert: Dict) -> bool:
        """
        Create a ticket in Jira/ServiceNow for high/critical alerts.
        In production: uses Jira API to auto-create incident tickets.
        """
        if alert.get('severity') not in ['critical', 'high']:
            print(f"  → Severity {alert.get('severity')} below escalation threshold. Skipping ticket.")
            return False
        
        if not self.jira_url or not self.jira_api_key:
            print(f"⚠ Jira not configured. Would create ticket for alert {alert.get('alert_id')} in production.")
            return False
        
        jira_payload = {
            "fields": {
                "project": {"key": "SEC"},
                "issuetype": {"name": "Security Incident"},
                "summary": f"[{alert.get('severity').upper()}] {alert.get('alert_type')} - {alert.get('alert_id')}",
                "description": alert.get('description', ''),
                "priority": {"name": "High"} if alert.get('severity') == 'critical' else {"name": "Medium"},
                "labels": ["security", "automated", alert.get('alert_type')],
                "customfield_10001": alert.get('source_ip', 'N/A')
            }
        }
        
        try:
            response = requests.post(
                f"{self.jira_url}/rest/api/2/issue",
                json=jira_payload,
                auth=(self.jira_url.split('@')[0], self.jira_api_key)
            )
            if response.status_code in [200, 201]:
                ticket_id = response.json().get('key', 'unknown')
                print(f"✓ Jira ticket {ticket_id} created for alert {alert.get('alert_id')}")
                return True
            else:
                print(f"✗ Jira error: {response.status_code}")
                return False
        except Exception as e:
            print(f"✗ Jira ticket creation failed: {str(e)}")
            return False
    
    def process_alert(self, alert: Dict) -> Dict:
        """
        Main output orchestration.
        Routes alert based on severity and sends notifications.
        """
        result = {
            'alert_id': alert.get('alert_id'),
            'severity': alert.get('severity'),
            'slack_sent': False,
            'ticket_created': False,
            'archived': False
        }
        
        if alert.get('escalate'):
            result['slack_sent'] = self.send_to_slack(alert)
            result['ticket_created'] = self.create_ticket(alert)
        
        else:
            print(f"  → Alert {alert.get('alert_id')} archived (severity: {alert.get('severity')})")
            result['archived'] = True
        
        return result