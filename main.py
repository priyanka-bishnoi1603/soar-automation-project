import sys
import json
from src.alert_ingestion import AlertIngestion
from src.enrichment import AlertEnricher
from src.output import AlertOutput
from dotenv import load_dotenv

load_dotenv('config/.env')

def main():
    print("=" * 60)
    print("SOAR Automation: Alert Enrichment & Triage Pipeline")
    print("=" * 60)
    
    print("\n[1/3] Ingesting alerts...")
    ingestion = AlertIngestion('data/sample_alerts.json')
    raw_alerts = ingestion.load_alerts()
    
    if not raw_alerts:
        print("✗ No alerts to process. Exiting.")
        return
    
    print("\n[2/3] Enriching alerts with context...")
    enricher = AlertEnricher()
    enriched_alerts = []
    
    for raw_alert in raw_alerts:
        normalized = ingestion.normalize_alert(raw_alert)
        enriched = enricher.enrich_alert(normalized)
        enriched_alerts.append(enriched)
        
        print(f"  ✓ {enriched['alert_id']} → [{enriched['severity'].upper()}] {enriched['alert_type']}")
    
    print("\n[3/3] Routing alerts...")
    output = AlertOutput()
    results = []
    
    for enriched_alert in enriched_alerts:
        result = output.process_alert(enriched_alert)
        results.append(result)
    
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    total = len(results)
    escalated = sum(1 for r in results if r['slack_sent'])
    archived = sum(1 for r in results if r['archived'])
    
    print(f"Total alerts processed: {total}")
    print(f"Escalated (Slack + Ticket): {escalated}")
    print(f"Archived (low severity): {archived}")
    print("\n✓ Pipeline complete.\n")

if __name__ == '__main__':
    main()  