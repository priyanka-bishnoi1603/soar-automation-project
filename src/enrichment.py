import requests
from typing import Dict, List
import os

class AlertEnricher:
    """
    Enriches alerts with additional context:
    - IP geolocation & reputation
    - Threat intelligence (is this IP known malicious?)
    - User risk scoring
    - Asset criticality
    """
    
    def __init__(self):
        self.threat_intel_api = os.getenv('THREAT_INTEL_API', None)
    
    def enrich_ip(self, ip_address: str) -> Dict:
        """
        Enrich an IP with geolocation and threat intel.
        Production: calls VirusTotal, AbuseIPDB, or internal threat intel platform.
        Portfolio mode: returns realistic mock data.
        """
        threat_intel = {
            '203.0.113.45': {
                'country': 'CN',
                'reputation_score': 92,
                'threat_type': 'Brute force attacker',
                'reports': 2847,
                'last_seen': '2024-06-22T15:30:00Z'
            },
            '192.168.50.200': {
                'country': 'US',
                'reputation_score': 5,
                'threat_type': 'Legitimate',
                'reports': 0,
                'last_seen': 'Never'
            }
        }
        
        return threat_intel.get(ip_address, {
            'country': 'Unknown',
            'reputation_score': 50,
            'threat_type': 'Unknown',
            'reports': 0,
            'last_seen': 'Never'
        })
    
    def enrich_user(self, username: str) -> Dict:
        """
        Enrich user context: department, role, risk history.
        Production: queries Active Directory, HR system, SIEM historical data.
        """
        user_intel = {
            'admin@company.com': {
                'department': 'IT',
                'role': 'System Administrator',
                'risk_score': 25,
                'login_failures_24h': 3,
                'locations': ['US-NY', 'US-CA']
            },
            'john.doe@company.com': {
                'department': 'Engineering',
                'role': 'Developer',
                'risk_score': 30,
                'login_failures_24h': 0,
                'locations': ['US-CA']
            }
        }
        
        return user_intel.get(username, {
            'department': 'Unknown',
            'role': 'Unknown',
            'risk_score': 50,
            'login_failures_24h': 0,
            'locations': []
        })
    
    def assign_severity(self, alert: Dict, enrichment: Dict) -> str:
        """
        Assign severity level: critical, high, medium, low
        Rule-based decision based on alert type + enrichment data
        """
        alert_type = alert.get('alert_type', '')
        reputation_score = enrichment.get('ip_reputation', 50)
        event_count = alert.get('event_count', 1)
        user_risk = enrichment.get('user_risk', 50)
        
        if alert_type == 'failed_login_attempt' and reputation_score > 80 and event_count > 30:
            return 'critical'
        
        if alert_type == 'failed_login_attempt' and 'admin' in alert.get('destination_user', '').lower():
            return 'high'
        
        if alert_type == 'suspicious_process_execution' and reputation_score > 60:
            return 'high'
        
        if alert_type == 'unusual_cloud_access':
            return 'medium'
        
        return 'low'
    
    def enrich_alert(self, alert: Dict) -> Dict:
        """
        Main enrichment orchestration: add all context to an alert.
        """
        enriched = alert.copy()
        
        source_ip = alert.get('source_ip', None)
        destination_user = alert.get('destination_user', alert.get('source_user', None))
        
        if source_ip:
            ip_data = self.enrich_ip(source_ip)
            enriched['ip_reputation'] = ip_data['reputation_score']
            enriched['ip_country'] = ip_data['country']
            enriched['threat_type'] = ip_data['threat_type']
            enriched['ip_reports'] = ip_data['reports']
        
        if destination_user:
            user_data = self.enrich_user(destination_user)
            enriched['user_department'] = user_data['department']
            enriched['user_role'] = user_data['role']
            enriched['user_risk'] = user_data['risk_score']
        
        enriched['severity'] = self.assign_severity(alert, enriched)
        enriched['escalate'] = enriched['severity'] in ['critical', 'high']
        
        return enriched