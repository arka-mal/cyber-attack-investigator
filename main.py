import sys
from pipeline.investigator import CyberInvestigator

BANNER = """
╔══════════════════════════════════════════════════════════╗
║        CYBER ATTACK INVESTIGATION ASSISTANT              ║
║        Neuro-Symbolic AI  |  v1.0                        ║
╚══════════════════════════════════════════════════════════╝
"""

def main():
    print(BANNER)

    # Accept log file path as argument, or use default
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    else:
        log_file = "logs/sample_logs.txt"

    print(f"[*] Loading log file: {log_file}\n")
    try:
        with open(log_file, "r") as f:
            raw_logs = f.read()
    except FileNotFoundError:
        print(f"[ERROR] File not found: {log_file}")
        sys.exit(1)

    investigator = CyberInvestigator()
    report = investigator.investigate(raw_logs)

    print(report.timeline)


if __name__ == "__main__":
    main()