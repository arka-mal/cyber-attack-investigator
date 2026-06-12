from dataclasses import dataclass
from typing import List, Callable
from neural.classifier import Event


@dataclass
class AttackRule:
    name: str
    stage: str
    severity: str
    mitre_id: str
    conditions: Callable[[List[Event]], bool]
    description: str


def count_type(events: List[Event], event_type: str) -> int:
    return sum(1 for e in events if e.event_type == event_type)

def has_type(events: List[Event], event_type: str) -> bool:
    return any(e.event_type == event_type for e in events)


RULES: List[AttackRule] = [

    AttackRule(
        name="reconnaissance",
        stage="Stage 1: Reconnaissance",
        severity="MEDIUM",
        mitre_id="T1046",
        description="Port scan detected — attacker is mapping the network",
        conditions=lambda events: has_type(events, "port_scan"),
    ),

    AttackRule(
        name="brute_force",
        stage="Stage 2: Brute Force Attack",
        severity="HIGH",
        mitre_id="T1110",
        description="Multiple failed logins followed by a successful login — brute force succeeded",
        conditions=lambda events: (
            count_type(events, "failed_login") >= 3
            and (has_type(events, "success_login") or has_type(events, "privileged_login"))
        ),
    ),

    AttackRule(
        name="privilege_escalation",
        stage="Stage 3: Privilege Escalation / Compromise",
        severity="CRITICAL",
        mitre_id="T1078",
        description="Privileged access obtained after suspicious login activity",
        conditions=lambda events: (
            has_type(events, "privileged_login")
            and (
                has_type(events, "success_login")
                or count_type(events, "failed_login") > 0
            )
        ),
    ),

    AttackRule(
        name="data_exfiltration",
        stage="Stage 4: Data Exfiltration",
        severity="CRITICAL",
        mitre_id="T1048",
        description="Large data transfer detected — attacker is exfiltrating data",
        conditions=lambda events: (
            has_type(events, "data_exfil")
            and (
                has_type(events, "privileged_login")
                or has_type(events, "success_login")
            )
        ),
    ),

]


class RuleEngine:
    def evaluate(self, events: List[Event]) -> List[AttackRule]:
        triggered = []
        for rule in RULES:
            if rule.conditions(events):
                triggered.append(rule)
        return triggered