import requests
import re
import csv
from datetime import datetime
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

def read_logs(file_path):
    try:
        with open(file_path, "r") as f:
            return f.readlines()
    except FileNotFoundError:
        print(Fore.RED + "⚠️  Log file not found.")
        return []

def analyze_logs(logs):
    events = []
    for line in logs:
        severity = "Low"
        color = Fore.WHITE
        country = "-"

        if "failed login" in line.lower():
            severity = "Medium"
            color = Fore.YELLOW
        if "unauthorized" in line.lower():
            severity = "High"
            color = Fore.RED

        match_ip = re.search(r"IP\s*=\s*([\d.]+)", line)
        ip = match_ip.group(1) if match_ip else "-"

        # 🆕  Geolocation lookup for unauthorized IPs
        if severity == "High" and ip != "-":
            try:
                r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,city,status", timeout=3)
                data = r.json()
                if data.get("status") == "success":
                    country = data.get("country", "Unknown")
                    city = data.get("city", "Unknown")
                else:
                    country = "Unknown"
                    city = "Unknown"
            except Exception as e:
                country = "Lookup failed"
                city = "-"

        events.append({
            "time": line.split(" ")[0],
            "event": line.strip(),
            "severity": severity,
            "ip": ip,
            "country": country,
            "color": color
        })
    return events
    
    

def report(events):
    print("\n🧾  Security Summary Report")
    print("=" * 45)

    for event in events:
        color = event['color']
        print(color + f"[{event['severity']}] {event['event']}")

    # Counters
    total_failed = sum(1 for e in events if e["severity"] == "Medium")
    total_high = sum(1 for e in events if e["severity"] == "High")

    print(Style.RESET_ALL + "\nSummary:")
    print(f"  ⚠️  Failed Logins (Medium): {total_failed}")
    print(f"  🚨 Unauthorized Attempts (High): {total_high}")
    print("=" * 45)
    print(f"Report generated on: {datetime.now()}\n")

def save_csv(events):
    with open("security_report.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["time", "event", "severity", "ip", "country"])
        writer.writeheader()
        for e in events:
            writer.writerow({
                "time": e["time"],
                "event": e["event"],
                "severity": e["severity"],
                "ip": e["ip"],
                "country": e["country"]
            })
    print(Fore.CYAN + "📁 Report saved as security_report.csv\n")
def main():
    logs = read_logs("sample_logs.txt")
    if logs:
        events = analyze_logs(logs)
        report(events)
        save_csv(events)

if __name__ == "__main__":
    main()