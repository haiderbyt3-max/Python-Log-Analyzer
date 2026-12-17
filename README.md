# Python Log Analyzer

A Python-based Log Analyzer with a graphical user interface (GUI) for analyzing system logs and HTTP access logs. It helps identify suspicious activity, monitor HTTP requests, filter log entries, and generate reports.

## Features

### Log Analysis
- Analyze log files.
- Identify errors and warnings.
- Detect suspicious log activity.
- View log statistics.

### HTTP Access Log Analysis
- Analyze HTTP access logs.
- Identify HTTP status codes (200, 301, 400, 401, 403, 404, 500).
- Monitor client IP addresses.
- Analyze HTTP methods (GET, POST, PUT, DELETE).
- Identify frequently requested URLs.
- Filter HTTP traffic.

### GUI Dashboard
- Professional graphical interface built with PySide6.
- Dashboard with log statistics.
- HTTP traffic analysis.
- IP address information.
- Reports and settings sections.
- Search and filter functionality.

### Reports
- Export analysis results to CSV.
- View analyzed log entries.
- Generate useful security insights.

## Technologies Used

- Python 3
- PySide6
- Matplotlib
- Regular Expressions
- CSV
- File Handling

## Project Structure

```text
Log-Analyzer/
│
├── log_analyzer.py
├── http_analyzer.py
├── http_analyzer_gui.py
├── test_log_analyzer.py
├── sample.log
├── sample_access.log
├── requirements.txt
├── README.md
├── .gitignore
└── LICENSE
```

## Installation

Clone the repository:

```bash
https://github.com/haiderbyt3-max/Python-Log-Analyzer
```

Navigate to the project directory:

```bash
cd Log-Analyzer
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the GUI

```bash
python http_analyzer_gui.py
```

## Run Tests

```bash
python -m unittest test_log_analyzer -v
```

## Sample Log Format

```text
192.168.1.10 - - [17/Dec/2026:08:00:01] "GET / HTTP/1.1" 200 1200
192.168.1.11 - - [17/Dec/2026:08:00:02] "GET /login HTTP/1.1" 200 850
192.168.1.12 - - [17/Dec/2026:08:00:04] "GET /missing HTTP/1.1" 404 300
192.168.1.11 - - [17/Dec/2026:08:00:05] "POST /login HTTP/1.1" 401 400
```

## Project Purpose

This project was developed as a practical Python cybersecurity learning project to understand log analysis, HTTP traffic monitoring, error detection, and basic security monitoring concepts.

## Disclaimer

This tool is intended for educational and defensive security analysis. Only analyze log files that you own or are authorized to access.

## Author

**Haider Ali**

GitHub: [haiderbyt3-max](https://github.com/haiderbyt3-max)
