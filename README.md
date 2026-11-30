\# PhishGuard — Phishing URL Detection System



\*\*Course:\*\* CYS 502 – Network Security  

\*\*Project:\*\* Project 2



\## Project Overview



PhishGuard is a Python-based phishing URL detection system that uses 10 predefined security indicators to identify potentially suspicious URLs through weighted risk scoring.



\## Features



\- Single URL analysis

\- Rule-based phishing detection

\- Risk scoring and classification

\- Interactive risk visualization

\- Bulk CSV analysis

\- Statistical charts

\- Downloadable analysis results

\- Invalid URL handling



\## Requirements



\- Python 3.14 (tested version)

\- Streamlit

\- Pandas

\- Plotly



\## Installation



Open Command Prompt inside the extracted PhishGuard folder and execute:



```cmd

python -m venv venv

venv\\Scripts\\activate

python -m pip install -r requirements.txt

```



\## Running the Application



```cmd

python -m streamlit run app.py

```



Open http://localhost:8501 in your browser.



\## Testing the Detection Engine



```cmd

python detector.py

```



\## Risk Classification



| Risk Score | Risk Level | Prediction |

|---|---|---|

| 0–24 | Low | Legitimate |

| 25–49 | Medium | Phishing |

| 50–100 | High | Phishing |



\## Project Files



\- `detector.py`: URL feature extraction and risk scoring.

\- `app.py`: Streamlit graphical user interface.

\- `requirements.txt`: Python dependencies.

\- `README.md`: Installation and usage instructions.



\## Functional Testing



Seven planned GUI checks were successfully completed, covering URL classification, invalid input handling, bulk analysis, CSV export, and methodology presentation.



\## Limitations



PhishGuard uses heuristic URL analysis rather than website content inspection or domain reputation services. Risk scores do not represent probabilities of phishing. Detection accuracy requires evaluation against a labeled dataset.



\## Disclaimer



This project is intended for educational and network security research purposes

