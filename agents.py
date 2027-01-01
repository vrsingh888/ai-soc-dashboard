import json
import psutil
import requests
from datetime import datetime


# ─────────────────────────────────────────────────────────────────────────────
# BASE AGENT — path injected from orchestrator so logs always go to right place
# ─────────────────────────────────────────────────────────────────────────────
class BaseAgent:
    def __init__(self, name, threat_feed_path):
        self.name = name
        self.threat_feed_path = threat_feed_path

    def log_event(self, severity, message, metadata=None):
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "agent":     self.name,
            "severity":  severity,
            "message":   message,
            "metadata":  metadata or {}
        }
        with open(self.threat_feed_path, "a") as f:
            f.write(json.dumps(log_entry) + "\n")
        print(f"[{severity}] {self.name}: {message}")


# ─────────────────────────────────────────────────────────────────────────────
# AGENT 1 — Network Monitor
# ─────────────────────────────────────────────────────────────────────────────
class NetworkMonitorAgent(BaseAgent):
    def __init__(self, threat_feed_path):
        super().__init__("NetworkMonitorAgent", threat_feed_path)

    def run(self):
        connections      = psutil.net_connections(kind='inet')
        suspicious_ports = {4444, 5555, 9999}

        for conn in connections:
            if conn.status == 'ESTABLISHED' and conn.raddr:
                r_ip, r_port = conn.raddr.ip, conn.raddr.port
                if r_port in suspicious_ports:
                    self.log_event("HIGH",
                        f"Suspicious outbound connection detected to {r_ip}:{r_port}",
                        {"ip": r_ip, "port": r_port})
                elif r_port not in {80, 443, 53}:
                    self.log_event("LOW",
                        f"Outbound connection to non-standard port {r_ip}:{r_port}",
                        {"ip": r_ip, "port": r_port})


# ─────────────────────────────────────────────────────────────────────────────
# AGENT 2 — Threat Intel (URLhaus + Feodo)
# ─────────────────────────────────────────────────────────────────────────────
class ThreatIntelAgent(BaseAgent):
    def __init__(self, threat_feed_path):
        super().__init__("ThreatIntelAgent", threat_feed_path)

    def run(self):
        try:
            res = requests.get(
                "https://urlhaus.abuse.ch/downloads/json_recent/", timeout=5
            ).json()
            if res and "urls" in res:
                latest = list(res["urls"].values())[0][0]
                self.log_event("LOW",
                    f"Fetched latest URLhaus signature: {latest.get('url')}",
                    {"url": latest.get("url")})
        except Exception as e:
            print(f"[WARN] URLhaus fetch failed: {e}")

        try:
            res = requests.get(
                "https://feodo-tracker.abuse.ch/downloads/ipblocklist.json", timeout=5
            ).json()
            if res:
                latest_ip = res[0]
                self.log_event("LOW",
                    f"Fetched latest Feodo Botnet IP: {latest_ip.get('ip_address')}",
                    {"malicious_ip": latest_ip.get("ip_address")})
        except Exception as e:
            print(f"[WARN] Feodo fetch failed: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# AGENT 3 — Moving Target Defense
# ─────────────────────────────────────────────────────────────────────────────
class MTDAgent(BaseAgent):
    def __init__(self, threat_feed_path):
        super().__init__("MovingTargetDefenseAgent", threat_feed_path)

    def run(self):
        actions = [
            "Rotated mock SSH banner to 'OpenSSH_8.2p1 Ubuntu-4ubuntu0.5'",
            "Shuffled open testing ports"
        ]
        for action in actions:
            self.log_event("LOW", f"MTD Action Executed: {action}")