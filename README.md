PhishGuard — Phishing URL Detection System

Course: CYS 406 – Network Security

Project: Project 2

Project Overview

PhishGuard is a Python-based phishing URL detection system that uses 10 predefined security indicators to identify potentially suspicious URLs through weighted risk scoring.

Features

- Single URL analysis
- Rule-based phishing detection
- Risk scoring and classification
- Interactive risk visualization
- Bulk CSV analysis
- Statistical charts
- Downloadable analysis results
- URL input validation
- Detection methodology and system limitations

Technologies Used

- Python
- Streamlit
- Pandas
- Plotly

Project Files

- app.py — Interactive web application.
- detector.py — Phishing detection engine and risk scoring.
- requirements.txt — Required Python libraries.
- README.md — Project documentation.

Installation

1. Download or clone the repository.
2. Open Command Prompt inside the project folder.
3. Install the required libraries using:

   python -m pip install -r requirements.txt

4. Launch the application using:

   python -m streamlit run app.py

5. Open http://localhost:8501 in your browser.

Risk Classification

- Low Risk (0–24): Predicted Legitimate
- Medium Risk (25–49): Predicted Phishing
- High Risk (50–100): Predicted Phishing

Security and Privacy

PhishGuard analyzes URLs locally without visiting the target websites.

System Limitations

- URL-based analysis cannot guarantee website safety.
- Legitimate URLs may contain suspicious indicators.
- Phishing URLs may evade predefined detection rules.
- Website content and domain reputation are not inspected.
- Risk weights and classification thresholds require empirical validation.

Disclaimer

PhishGuard is developed for educational and network security research purposes. Risk scores are heuristic estimates, not probabilities or guarantees of website safety.
