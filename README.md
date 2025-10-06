# 🧾 Security Log Analyzer  

A Python‑based cybersecurity tool that scans log files, identifies failed login attempts and unauthorized access from IP addresses, classifies each event by severity level, and exports both terminal and CSV reports.  

---

## ⚙️ Features
- ✅ Severity categorization (Low / Medium / High)  
- 🎨 Color‑coded console output using Colorama  
- 🧠 Optional IP geolocation lookup (via ip‑api.com)  
- 📁 CSV report generation for easy analysis  

---

## 🚀 How to Run

1. **Clone or download** this repository.  
2. Place your log data file as `sample_logs.txt` in the same directory.  
3. Run the analyzer:  
   ```bash
   python log_analyzer.py