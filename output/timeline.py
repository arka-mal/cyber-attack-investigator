from typing import List
from neural.classifier import Event
from symbolic.rule_engine import AttackRule
from colorama import Fore, Style, init

init(autoreset=True)

SEVERITY_COLORS = {
    "LOW":      Fore.GREEN,
    "MEDIUM":   Fore.YELLOW,
    "HIGH":     Fore.RED,
    "CRITICAL": Fore.MAGENTA,
}

EVENT_TYPE_COLORS = {
    "failed_login":     Fore.YELLOW,
    "success_login":    Fore.GREEN,
    "privileged_login": Fore.RED,
    "port_scan":        Fore.CYAN,
    "data_exfil":       Fore.MAGENTA,
    "unknown":          Fore.WHITE,
}


def build_timeline(events: List[Event], triggered_rules: List[AttackRule]) -> str:
    lines = []

    lines.append(Fore.CYAN + Style.BRIGHT + "\n" + "="*60)
    lines.append("       CYBER ATTACK INVESTIGATION REPORT")
    lines.append("="*60 + Style.RESET_ALL)

    # --- Classified Events Section ---
    lines.append(Fore.WHITE + Style.BRIGHT + f"\n[NEURAL LAYER] Classified {len(events)} Log Events:\n")
    for i, event in enumerate(events, 1):
        color = EVENT_TYPE_COLORS.get(event.event_type, Fore.WHITE)
        sev_color = SEVERITY_COLORS.get(event.severity.upper(), Fore.WHITE)
        lines.append(
            f"  {i:02d}. {color}{event.event_type.upper():<20}{Style.RESET_ALL}"
            f"  Severity: {sev_color}{event.severity.upper():<8}{Style.RESET_ALL}"
            f"  IP: {event.source_ip or 'N/A':<18}"
            f"  User: {event.username or 'N/A':<12}"
            f"  Confidence: {event.confidence:.0%}"
        )

    # --- Attack Timeline Section ---
    lines.append(Fore.WHITE + Style.BRIGHT + f"\n[SYMBOLIC LAYER] Attack Rules Triggered: {len(triggered_rules)}\n")

    if not triggered_rules:
        lines.append(Fore.GREEN + "  ✓ No known attack patterns detected in this log set.")
    else:
        for rule in triggered_rules:
            sev_color = SEVERITY_COLORS.get(rule.severity, Fore.WHITE)
            lines.append(
                f"  {sev_color}▶  {rule.stage}{Style.RESET_ALL}\n"
                f"     MITRE ATT&CK: {rule.mitre_id}\n"
                f"     Severity   : {sev_color}{rule.severity}{Style.RESET_ALL}\n"
                f"     Description: {rule.description}\n"
            )

    # --- Summary ---
    lines.append(Fore.CYAN + "="*60)
    if triggered_rules:
        max_sev = "CRITICAL" if any(r.severity == "CRITICAL" for r in triggered_rules) else \
                  "HIGH"     if any(r.severity == "HIGH"     for r in triggered_rules) else "MEDIUM"
        color = SEVERITY_COLORS[max_sev]
        lines.append(f"  OVERALL THREAT LEVEL: {color}{max_sev}{Style.RESET_ALL}")
        lines.append(f"  ATTACK STAGES DETECTED: {len(triggered_rules)}")
    else:
        lines.append(Fore.GREEN + "  OVERALL THREAT LEVEL: CLEAN")
    lines.append(Fore.CYAN + "="*60 + "\n" + Style.RESET_ALL)

    return "\n".join(lines)