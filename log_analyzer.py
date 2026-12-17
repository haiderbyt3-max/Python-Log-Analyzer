
import re
import csv
import argparse
from pathlib import Path
from collections import Counter


class LogAnalyzer:

    def __init__(self, log_file):
        self.log_file = Path(log_file)
        self.logs = []
        self.level_counts = Counter()
        self.failed_logins = []
        self.suspicious_logs = []

    def read_logs(self):
        """Read log file safely."""

        if not self.log_file.exists():
            raise FileNotFoundError(
                f"Log file not found: {self.log_file}"
            )

        with self.log_file.open("r", encoding="utf-8", errors="replace") as file:
            self.logs = file.readlines()

        return self.logs

    def analyze_logs(self):
        """Analyze log entries."""

        self.level_counts.clear()
        self.failed_logins.clear()
        self.suspicious_logs.clear()

        for line_number, line in enumerate(self.logs, start=1):

            line = line.strip()

            if not line:
                continue

            # Detect log severity
            match = re.search(
                r"\b(INFO|WARNING|ERROR|CRITICAL|DEBUG)\b",
                line,
                re.IGNORECASE
            )

            if match:
                level = match.group(1).upper()
                self.level_counts[level] += 1
            else:
                level = "UNKNOWN"
                self.level_counts[level] += 1

            # Detect failed login messages
            if re.search(
                r"failed login|login failed|authentication failed",
                line,
                re.IGNORECASE
            ):
                self.failed_logins.append({
                    "line": line_number,
                    "message": line
                })

            # Detect potentially suspicious events
            if re.search(
                r"unauthorized|access denied|permission denied|"
                r"malware|intrusion detected",
                line,
                re.IGNORECASE
            ):
                self.suspicious_logs.append({
                    "line": line_number,
                    "message": line
                })

    def display_report(self):
        """Display analysis results."""

        print("\n" + "=" * 55)
        print("                 LOG ANALYZER")
        print("=" * 55)

        print(f"\nLog File       : {self.log_file}")
        print(f"Total Entries  : {len(self.logs)}")

        print("\n--- LOG LEVEL SUMMARY ---")

        for level, count in sorted(self.level_counts.items()):
            print(f"{level:<15}: {count}")

        print("\n--- FAILED LOGIN EVENTS ---")

        if self.failed_logins:
            for event in self.failed_logins:
                print(
                    f"Line {event['line']}: {event['message']}"
                )
        else:
            print("No failed login events found.")

        print("\n--- SUSPICIOUS EVENTS ---")

        if self.suspicious_logs:
            for event in self.suspicious_logs:
                print(
                    f"Line {event['line']}: {event['message']}"
                )
        else:
            print("No matching suspicious events found.")

        print("\n" + "=" * 55)

    def export_csv(self, output_file="analysis_report.csv"):
        """Export findings to CSV."""

        with open(
            output_file,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Event Type",
                "Line Number",
                "Message"
            ])

            for event in self.failed_logins:
                writer.writerow([
                    "Failed Login",
                    event["line"],
                    event["message"]
                ])

            for event in self.suspicious_logs:
                writer.writerow([
                    "Suspicious Event",
                    event["line"],
                    event["message"]
                ])

        print(f"\nCSV Report Saved: {output_file}")


def main():

    parser = argparse.ArgumentParser(
        description="Python System Log Analyzer"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample.log",
        help="Path to the log file"
    )

    args = parser.parse_args()

    try:
        analyzer = LogAnalyzer(args.logfile)

        analyzer.read_logs()
        analyzer.analyze_logs()
        analyzer.display_report()
        analyzer.export_csv()

    except FileNotFoundError as error:
        print(f"\nERROR: {error}")

    except PermissionError:
        print("\nERROR: Permission denied.")

    except OSError as error:
        print(f"\nFile error: {error}")


if __name__ == "__main__":
    main()
