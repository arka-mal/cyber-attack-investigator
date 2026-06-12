import json
import os
from dataclasses import dataclass
from typing import Optional
from groq import Groq
from dotenv import load_dotenv

load_dotenv()

@dataclass
class Event:
    raw_log: str
    event_type: str        # failed_login, success_login, privileged_login, port_scan, data_exfil, unknown
    severity: str          # low, medium, high, critical
    source_ip: Optional[str]
    username: Optional[str]
    confidence: float

CLASSIFY_PROMPT = """You are a cybersecurity log classifier. Analyze the log line and return ONLY a JSON object with no explanation, no markdown, no code fences.

Classify into one of these event_type values:
- failed_login     : any failed authentication attempt
- success_login    : any successful login
- privileged_login : sudo, root, admin privilege use
- port_scan        : nmap or port scan activity
- data_exfil       : large data transfers, FTP/SCP outbound
- unknown          : anything else

Return this exact JSON structure:
{
  "event_type": "<one of the above>",
  "severity": "<low|medium|high|critical>",
  "source_ip": "<ip address or null>",
  "username": "<username or null>",
  "confidence": <0.0 to 1.0>
}

Log line: {log_line}"""


class LogClassifier:
    def __init__(self):
        self.client = Groq(api_key=os.getenv("GROQ_API_KEY"))
        self.model = "llama-3.3-70b-versatile"

    def classify(self, log_line: str) -> Event:
        prompt = CLASSIFY_PROMPT.replace("{log_line}", log_line.strip())

        raw = ""
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0,
                max_tokens=200,
            )
            raw = response.choices[0].message.content.strip()

            # Strip accidental markdown fences if any
            raw = raw.replace("```json", "").replace("```", "").strip()
            data = json.loads(raw)

            return Event(
                raw_log=log_line.strip(),
                event_type=data.get("event_type", "unknown"),
                severity=data.get("severity", "low"),
                source_ip=data.get("source_ip"),
                username=data.get("username"),
                confidence=float(data.get("confidence", 0.5)),
            )

        except Exception as e:
            print(f"           [DEBUG] Parse error: {e} | Raw response: {raw[:200]}")
            # Fallback: return unknown event on parse failure
            return Event(
                raw_log=log_line.strip(),
                event_type="unknown",
                severity="low",
                source_ip=None,
                username=None,
                confidence=0.0,
            )