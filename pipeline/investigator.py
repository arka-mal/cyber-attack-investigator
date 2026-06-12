from neural.classifier import LogClassifier, Event
from symbolic.rule_engine import RuleEngine, AttackRule
from output.timeline import build_timeline
from typing import List
from dataclasses import dataclass


@dataclass
class AttackReport:
    events: List[Event]
    triggered_rules: List[AttackRule]
    timeline: str


class CyberInvestigator:
    def __init__(self):
        print("[*] Loading Neural Classifier (Groq LLM)...")
        self.classifier = LogClassifier()

        print("[*] Loading Symbolic Rule Engine...")
        self.rule_engine = RuleEngine()

        print("[*] System ready.\n")

    def investigate(self, raw_logs: str) -> AttackReport:
        lines = [l for l in raw_logs.strip().split('\n') if l.strip()]

        print(f"[*] Classifying {len(lines)} log lines via LLM...")
        events = []
        for i, line in enumerate(lines, 1):
            print(f"    [{i}/{len(lines)}] Classifying: {line[:60]}...")
            event = self.classifier.classify(line)
            events.append(event)
            print(f"           → {event.event_type} ({event.severity}) conf={event.confidence:.0%}")

        print(f"\n[*] Running symbolic rule engine on {len(events)} events...")
        triggered_rules = self.rule_engine.evaluate(events)
        print(f"    → {len(triggered_rules)} rule(s) triggered.\n")

        timeline = build_timeline(events, triggered_rules)

        return AttackReport(
            events=events,
            triggered_rules=triggered_rules,
            timeline=timeline,
        )