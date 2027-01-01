import os
import time
import json
import random
import psutil
import requests
from datetime import datetime, timezone
from groq import Groq
from dotenv import load_dotenv

load_dotenv()

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
THREAT_FEED_PATH = os.path.join(BASE_DIR, "threat_feed.jsonl")
PUBLIC_FOLDER = os.path.join(BASE_DIR, "public")
ANONYMIZED_FEED = os.path.join(PUBLIC_FOLDER, "anonymized_feed.json")
AI_REPORT_PATH = os.path.join(PUBLIC_FOLDER, "ai_report.json")

# Initialize Client
groq_client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

# ─────────────────────────────────────────────────────────────────────────────
# BASE AGENT
# ─────────────────────────────────────────────────────────────────────────────
class BaseAgent:
    def __init__(self, name):
        self.name = name

    def log_event(self, severity, message, metadata=None):
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": self.name,
            "severity": severity,
            "message": message,
            "metadata": metadata or {}
        }
        with open(THREAT_FEED_PATH, "a") as f:
            f.write(json.dumps(log_entry) + "\n")

# ─────────────────────────────────────────────────────────────────────────────
# ORCHESTRATION ENGINE
# ─────────────────────────────────────────────────────────────────────────────
def inject_random_logs():
    """Injects fresh synthetic logs to ensure dashboard is always active."""
    messages = ["Unauthorized access on port 22", "Malicious C2 heartbeat", "MTD Shuffling", "DNS Blacklist hit"]
    # Clearing file to prevent infinite growth during dev
    with open(THREAT_FEED_PATH, "w") as f:
        for _ in range(10):
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "agent": "Orchestrator",
                "severity": random.choice(["LOW", "MEDIUM", "HIGH"]),
                "message": random.choice(messages),
                "metadata": {"ip": f"10.0.0.{random.randint(1, 255)}"}
            }
            f.write(json.dumps(entry) + "\n")

def anonymize_and_export():
    os.makedirs(PUBLIC_FOLDER, exist_ok=True)
    events = []
    
    if os.path.exists(THREAT_FEED_PATH):
        with open(THREAT_FEED_PATH, "r") as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if "metadata" in e: e["metadata"]["ip"] = "xxx.xxx.xxx.xxx"
                    events.append(e)
                except: continue

    # Priority Sort
    weight = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    events.sort(key=lambda x: weight.get(x.get("severity", ""), 0), reverse=True)
    
    with open(ANONYMIZED_FEED, "w") as f:
        json.dump(events, f, indent=4)
    return events

def generate_ai_playbook(events):
    high_events = [e for e in events if e.get("severity") == "HIGH"]
    if not high_events:
        print("[SKIP] No HIGH severity events to analyze.")
        return

    prompt = f"""You are VESPER, an expert SOC AI analyst. 
    Analyze these critical events: {json.dumps(high_events)}
    
    Provide a playbook with these 5 markdown sections:
    ## Incident Summary
    ## Analysis & MITRE
    ## Eradication
    ## Recovery
    ## Post-Incident
    """
    
    try:
        response = groq_client.chat.completions.create(
            model="llama3-70b-8192",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3
        )
        with open(AI_REPORT_PATH, "w") as f:
            json.dump({"text": response.choices[0].message.content}, f, indent=4)
    except Exception as e:
        print(f"[ERROR] Groq failed: {e}")

if __name__ == "__main__":
    print("--- Running VESPER Orchestration Cycle ---")
    inject_random_logs()
    events = anonymize_and_export()
    generate_ai_playbook(events)
    print("--- Cycle complete ---")