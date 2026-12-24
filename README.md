# Phishing Email Analysis and Detection Lab

## Overview

An offline cybersecurity training project for email header inspection, phishing indicator analysis, risk classification and SOC investigation.

## Dashboard Preview

<img width="1912" height="897" alt="Screenshot 2026-12-24 160525" src="https://github.com/user-attachments/assets/254cd5dd-9383-4aa5-886e-18a6ccfb51d8" />

## Features



\- SPF, DKIM and DMARC header inspection

\- Reply-To domain mismatch detection

\- URL and domain extraction

\- Heuristic risk scoring

\- Interactive Streamlit dashboard

\- CSV report generation

\- Automated regression testing



\## Architecture



Synthetic Emails -> Python Analyzer ->

Risk Classification -> Dashboard -> Report



\## Testing Results



| Sample | Score | Risk |

|---|---:|---|

| benign.eml | 0 | LOW |

| suspicious.eml | 100 | HIGH |

| unknown.eml | 0 | REVIEW |



Automated regression tests: 8/8 PASS.



\## Technologies



\- Python

\- PowerShell

\- Streamlit

\- Pandas

\- Altair

\- Git and GitHub



\## Installation



```bash

pip install -r requirements.txt

```



\## Run Analyzer



```bash

python analyzer.py

```



\## Run Dashboard



```bash

python -m streamlit run dashboard/app.py --server.address 127.0.0.1

```



\## Run Tests



```bash

python tests/test\_analyzer.py

```



\## Safety and Limitations



All samples are synthetic training emails.

Authentication headers are simulated and are not

independently verified. No URLs are visited.



Risk scores are heuristic and do not establish

confirmed phishing. Real-world accuracy is untested.



\## Author



Shailesh Ghangare

Cybersecurity Portfolio Project

