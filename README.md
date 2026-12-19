# Advanced Hybrid AttackSurface Mapper (ASM)

A Python-based web application for passive attack surface mapping, domain intelligence, asset inventory, and security assessment.

## Overview

Advanced Hybrid AttackSurface Mapper (ASM) is a web-based security assessment tool developed using Python and Flask. It helps users collect, organize, analyze, and visualize publicly available information about a domain's digital attack surface.

The application combines multiple analysis modules into a centralized dashboard to support asset visibility and preliminary security risk assessment.

## Features

- **Dashboard** — Displays an overview of collected assets and analysis activities.
- **DNS Analyzer** — Retrieves public DNS information, including domain records and IP addresses.
- **Asset Inventory** — Organizes discovered domain assets and related information.
- **Scan History** — Stores and displays previous analysis activities.
- **SSL Inspector** — Inspects SSL/TLS certificate information and validity.
- **Technology Detection** — Identifies publicly observable website technologies.
- **Passive Subdomain Discovery** — Collects subdomain information from passive sources.
- **Risk Analyzer** — Provides preliminary risk assessments based on defined rules.
- **Network Visualization** — Visualizes domain and IP address relationships.
- **Report Generator** — Generates analysis reports and supports CSV export.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application framework |
| SQLite | Local database |
| HTML5 | Web page structure |
| CSS3 | User interface styling |
| JavaScript | Interactive components |
| Cytoscape.js | Network visualization |

## Project Structure

```text
attack-surface-mapper/
├── core/
│   ├── __init__.py
│   └── database.py
├── data/
├── modules/
│   ├── __init__.py
│   ├── dns_analyzer.py
│   ├── domain_validator.py
│   ├── network_analyzer.py
│   ├── network_mapper.py
│   ├── risk_analyzer.py
│   ├── ssl_inspector.py
│   ├── subdomain_discovery.py
│   └── technology_detector.py
├── static/
│   ├── css/
│   └── js/
├── templates/
├── reports/
├── app.py
├── cli.py
├── config.py
├── requirements.txt
└── .gitignore
```

## Installation

### 1. Clone Repository

```bash
git clone https://github.com/erikbintang/attack-surface-mapper.git
```

### 2. Enter Project Directory

```bash
cd attack-surface-mapper
```

### 3. Create Virtual Environment

```bash
python -m venv venv
```

### 4. Activate Virtual Environment

Windows:

```bash
venv\Scripts\activate
```

Linux / macOS:

```bash
source venv/bin/activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run Application

```bash
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

## Security and Responsible Use

This project is intended for educational purposes, passive reconnaissance, and authorized security assessment.

- Only analyze domains and systems you own or have explicit permission to assess.
- Do not use the application to access systems without authorization.
- Protect sensitive information, credentials, and locally stored database files.
- Treat automated risk assessments as preliminary findings, not proof of vulnerabilities.

## Limitations

- Results depend on publicly available information and external data sources.
- Risk analysis is based on predefined rules.
- Technology detection may not identify every technology used by a website.
- This application is not a replacement for a professional security audit or comprehensive penetration test.

## Project Information

**Project Name:** Advanced Hybrid AttackSurface Mapper

**Version:** 1.0.0

**Language:** Python

**Framework:** Flask

**Developer:** Erik Bintang Bili

## License

No license has been assigned yet. All rights reserved unless otherwise specified.
