import os
import time
import json
import random
import requests
from datetime import datetime
from groq import Groq
from dotenv import load_dotenv
from agents import NetworkMonitorAgent, ThreatIntelAgent, MTDAgent

# ── Load .env ─────────────────────────────────────────────────────────────────
load_dotenv()

# ── Paths (all absolute so no "wrong folder" bugs) ────────────────────────────
BASE_DIR         = os.path.dirname(os.path.abspath(__file__))
THREAT_FEED_PATH = os.path.join(BASE_DIR, "threat_feed.jsonl")
PUBLIC_FOLDER    = os.path.join(BASE_DIR, "public")
ANONYMIZED_FEED  = os.path.join(PUBLIC_FOLDER, "anonymized_feed.json")
AI_REPORT_PATH   = os.path.join(PUBLIC_FOLDER, "ai_report.json")

# ── Groq client ───────────────────────────────────────────────────────────────
GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
if not GROQ_API_KEY:
    raise EnvironmentError("GROQ_API_KEY not found. Check your .env file.")
groq_client = Groq(api_key=GROQ_API_KEY)


# ─────────────────────────────────────────────────────────────────────────────
# SYNTHETIC LOGS (dev only — comment out in production)
# ─────────────────────────────────────────────────────────────────────────────
def inject_random_logs():
    messages = [
        "Unauthorized access on port 22",
        "Malicious C2 heartbeat",
        "MTD Shuffling",
        "DNS Blacklist hit"
    ]
    with open(THREAT_FEED_PATH, "a") as f:
        for _ in range(10):
            entry = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "agent":     "Orchestrator",
                "severity":  random.choice(["LOW", "MEDIUM", "HIGH"]),
                "message":   random.choice(messages),
                "metadata":  {"ip": f"10.0.0.{random.randint(1, 255)}"}
            }
            f.write(json.dumps(entry) + "\n")
    print(f"[✓] Injected 10 synthetic logs → {THREAT_FEED_PATH}")


# ─────────────────────────────────────────────────────────────────────────────
# ANONYMIZE + EXPORT
# ─────────────────────────────────────────────────────────────────────────────
def anonymize_and_export():
    os.makedirs(PUBLIC_FOLDER, exist_ok=True)

    events = []
    with open(THREAT_FEED_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                if "metadata" in e and "ip" in e["metadata"]:
                    e["metadata"]["ip"] = "xxx.xxx.xxx.xxx"
                events.append(e)
            except json.JSONDecodeError:
                continue

    weight = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    events.sort(key=lambda x: weight.get(x.get("severity", ""), 0), reverse=True)

    with open(ANONYMIZED_FEED, "w") as f:
        json.dump(events, f, indent=4)

    print(f"[✓] Exported {len(events)} events → {ANONYMIZED_FEED}")
    return events


# ─────────────────────────────────────────────────────────────────────────────
# AI PLAYBOOK via Groq
# ─────────────────────────────────────────────────────────────────────────────
def generate_ai_playbook(events):
    if not events:
        print("[SKIP] No events — skipping AI playbook generation.")
        return

    summary_lines = []
    for ev in events[:20]:
        summary_lines.append(
            f"- [{ev.get('severity','?')}] {ev.get('agent','?')}: "
            f"{ev.get('message','')} | meta: {json.dumps(ev.get('metadata',{}))}"
        )
    summary = "\n".join(summary_lines)

    prompt = f"""You are VESPER, an expert SOC AI analyst. Based on the following threat log events, generate a structured incident response playbook with exactly these 5 sections using markdown headings:

## Incident Summary
## Analysis & MITRE
## Eradication
## Recovery
## Post-Incident

Events:
{summary}

Be concise, technical, and actionable."""

    try:
        response = groq_client.chat.completions.create(
            model="llama3-70b-8192",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=1500,
            temperature=0.3,
        )
        playbook_text = response.choices[0].message.content

        os.makedirs(PUBLIC_FOLDER, exist_ok=True)
        with open(AI_REPORT_PATH, "w") as f:
            json.dump({
                "text":         playbook_text,
                "generated_at": datetime.utcnow().isoformat() + "Z"
            }, f, indent=4)

        print(f"[✓] AI playbook written → {AI_REPORT_PATH}")

    except Exception as e:
        print(f"[ERROR] Groq playbook generation failed: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("--- Running VESPER Orchestration Cycle ---")

    # 1. Real agents — pass THREAT_FEED_PATH so they write to the right place
    NetworkMonitorAgent(THREAT_FEED_PATH).run()
    ThreatIntelAgent(THREAT_FEED_PATH).run()
    MTDAgent(THREAT_FEED_PATH).run()

    # 2. Synthetic logs (comment out in production)
    inject_random_logs()

    # 3. Anonymize + export
    events = anonymize_and_export()

    # 4. AI playbook
    generate_ai_playbook(events)

    print("--- Cycle complete ---")