# Cybersecurity Log Analyzer

This project simulates a practical cybersecurity tool for IT and security operations.
It scans Windows Security Event Logs to detect suspicious login activity and account lockouts, helping analysts spot brute-force attempts or compromised accounts.

The script is written in PowerShell, a real-world language for IT automation and security monitoring.

## Features

- **Failed Login Detection**
Collects failed logon attempts (Event ID 4625) from Windows Security Logs.

- **Account Lockout Detection**
Tracks account lockouts (Event ID 4740) to flag repeated brute-force activity.

- **CSV Report Generation**
Saves flagged events to log_analysis_report.csv for further analysis in Excel or SIEM tools.

- **Console Summary**
Prints quick stats, including:

Total failed logins

Total account lockouts

Top 5 offender IPs

Top 5 targeted accounts

Demo Mode (Sample Data)
Runs with sample_events.csv when real logs aren’t available: .\log_analyzer.ps1 -SampleMode

## Project Structure
log_analyzer.ps1      # Main PowerShell script

sample_events.csv     # Demo dataset with failed logins/lockouts

log_analysis_report.csv # Generated report after running script

README.md             # Project documentation

## Technologies Used

PowerShell – Core scripting language for IT and cybersecurity automation
Windows Event Logs – Primary data source for security monitoring

## Why This Project

I created this project to demonstrate:

Using PowerShell for security automation

Parsing and analyzing Windows Security Event Logs

Producing actionable reports to support IT/cybersecurity workflows

Showcasing practical, real-world scripting skills for IT and SOC roles

This project highlights my ability to automate cybersecurity tasks, work with log data, and design tools that mirror real-world IT operations.
