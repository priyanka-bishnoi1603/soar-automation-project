import json
from datetime import datetime

class AlertIngestion:
    """
    Reads alerts from SIEM (or in this case, a JSON file).
    In production, this would:
    - Listen for webhook from Splunk/Microsoft Sentinel
    - Pull alerts from SIEM API
    - Parse vendor-specific alert formats
    """
    
    def __init__(self, alert_file):
        self.alert_file = alert_file
    
    def load_alerts(self):
        """Load sample alerts from JSON file."""
        try:
            with open(self.alert_file, 'r') as f:
                alerts = json.load(f)
            print(f"✓ Loaded {len(alerts)} alerts from {self.alert_file}")
            return alerts
        except FileNotFoundError:
            print(f"✗ Error: {self.alert_file} not found")
            return []
    
    def normalize_alert(self, raw_alert):
        """
        Convert vendor-specific alert format to standard schema.
        In production: handles Splunk, Microsoft Sentinel, AWS GuardDuty, etc.
        """
        normalized = {
            'alert_id': raw_alert.get('alert_id', 'unknown'),
            'timestamp': raw_alert.get('timestamp', datetime.utcnow().isoformat()),
            'alert_type': raw_alert.get('alert_type', 'unknown'),
            'description': raw_alert.get('description', ''),
            'raw_data': raw_alert
        }
        return normalized