# Revisión humana de los textos de respuesta del catálogo original

Generado por `tools/mitigations/build-review-table.mjs`. No editar a mano: cambia los datos y vuelve a generar.

Total de reglas originales: 23. Corregidas en esta ronda: 3. Pendientes de revisión humana: 20.

Qué revisar en cada texto: que la acción sea la que recomienda la técnica, que no contradiga la mitigación oficial de la lista y que se pueda ejecutar en el entorno del analista. Un texto aprobado se marca en `review` del archivo `catalog-crossref.json`.

## Resumen

| ID | Nombre | Estado | Técnicas | Observaciones |
|---|---|---|---|---|
| MS-SENT-001 | Microsoft Sentinel - Rare Process Execution on Linux Endpoint | Pendiente | T1059, T1204 | — |
| MS-SENT-002 | Microsoft Sentinel - Entra ID Sign-In From Tor Exit Node | Pendiente | T1078.004, T1090.003 | — |
| MS-SENT-003 | Microsoft Sentinel - Multiple Failed Logins Followed by Success (Anomalous Authentication) | Pendiente | T1110.003, T1078.004 | — |
| MS-SENT-004 | Microsoft Sentinel - Azure Key Vault Secret or Certificate Access Spike | Pendiente | T1555.006, T1528 | — |
| SPLK-ES-001 | Splunk ES - Detect Excessive Failed SSH Logins From External Source | Pendiente | T1110.001, T1021.004 | — |
| SPLK-ES-002 | Splunk ES - Windows Scheduled Task Created via Schtasks Utility | Pendiente | T1053.005 | — |
| SPLK-ES-003 | Splunk ES - Suspicious Outbound Connection to Rare Destination Domain | Pendiente | T1071.001, T1041 | — |
| SPLK-ES-004 | Splunk ES - LSASS Memory Access by Non-System Process | Corregido (pendiente de aprobación) | T1003.001 | — |
| QRADAR-001 | IBM QRadar - Multiple Authentication Failures Followed by Success | Pendiente | T1110, T1078 | — |
| QRADAR-002 | IBM QRadar - High Volume Outbound Traffic to External Destination | Pendiente | T1048, T1041 | — |
| QRADAR-003 | IBM QRadar - Firewall Policy or Security Group Modification Activity | Pendiente | T1562.004 (revocada) | T1562.004 revocada; reemplazada por T1686 |
| GSECOPS-001 | Google SecOps - Suspicious PowerShell Encoded Command Execution | Corregido (pendiente de aprobación) | T1059.001, T1027.010 | — |
| GSECOPS-002 | Google SecOps - Multiple Failed Logins Followed by Successful User Login | Pendiente | T1110, T1078 | — |
| GSECOPS-003 | Google SecOps - Outbound Connection to Rare External IP Across Environment | Pendiente | T1071, T1571 | — |
| ELAST-001 | Elastic Security - Suspicious Child Process of Office Application | Pendiente | T1204.002, T1059.001, T1059.003 | — |
| ELAST-002 | Elastic Security - Web Server High Error Rate Spike (Potential Scanning or Exploitation) | Pendiente | T1595.002, T1190 | — |
| ELAST-003 | Elastic Security - Linux Cron Job Modification or Creation | Pendiente | T1053.003 | — |
| EXB-001 | Exabeam - Anomalous Authentication After Multiple Failures (Rule Logic Reference) | Pendiente | T1110, T1078 | — |
| EXB-002 | Exabeam - Privilege Escalation / Admin Group Addition Alert Logic | Corregido (pendiente de aprobación) | T1098, T1078 | — |
| FSIEM-001 | FortiSIEM - Repeated Authentication Failures From Single Source | Pendiente | T1110.001 | — |
| FSIEM-002 | FortiSIEM - Firewall Configuration or Policy Change Detected | Pendiente | T1562.004 (revocada) | T1562.004 revocada; reemplazada por T1686 |
| ZSC-001 | Zscaler (SIEM Log Analysis) - High Volume Data Upload to Uncategorized or Personal Cloud Storage | Pendiente | T1567.002 | — |
| ZSC-002 | Zscaler (SIEM Log Analysis) - Repeated Blocked Access to Newly Registered Domains (NRD) | Pendiente | T1566.002, T1071.001 | — |

## Detalle por regla

### MS-SENT-001 · Microsoft Sentinel - Rare Process Execution on Linux Endpoint

- Estado: pendiente de revisión humana
- Técnica(s) original: T1059, T1204
- T1059 (Command and Scripting Interpreter, current): mitigaciones oficiales: M1021 Restrict Web-Based Content; M1026 Privileged Account Management; M1033 Limit Software Installation; M1038 Execution Prevention; M1040 Behavior Prevention on Endpoint; M1042 Disable or Remove Feature or Program; M1045 Code Signing; M1047 Audit; M1049 Antivirus/Antimalware
- T1204 (User Execution, current): mitigaciones oficiales: M1017 User Training; M1021 Restrict Web-Based Content; M1031 Network Intrusion Prevention; M1033 Limit Software Installation; M1038 Execution Prevention; M1040 Behavior Prevention on Endpoint

**Texto original:** Isolate suspicious hosts if unauthorized binaries or reverse-shell arguments are observed, revoke exposed credentials, and audit command history.

### MS-SENT-002 · Microsoft Sentinel - Entra ID Sign-In From Tor Exit Node

- Estado: pendiente de revisión humana
- Técnica(s) original: T1078.004, T1090.003
- T1078.004 (Cloud Accounts, current): mitigaciones oficiales: M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies
- T1090.003 (Multi-hop Proxy, current): mitigaciones oficiales: M1037 Filter Network Traffic

**Texto original:** Block sign-in via Conditional Access if unauthorized, force session revocation and password reset, and audit mailbox/app consent changes.

### MS-SENT-003 · Microsoft Sentinel - Multiple Failed Logins Followed by Success (Anomalous Authentication)

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110.003, T1078.004
- T1110.003 (Password Spraying, current): mitigaciones oficiales: M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies
- T1078.004 (Cloud Accounts, current): mitigaciones oficiales: M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies

**Texto original:** Reset user credentials, revoke active refresh tokens, enforce phishing-resistant MFA, and block malicious source IPs.

### MS-SENT-004 · Microsoft Sentinel - Azure Key Vault Secret or Certificate Access Spike

- Estado: pendiente de revisión humana
- Técnica(s) original: T1555.006, T1528
- T1555.006 (Cloud Secrets Management Stores, current): mitigaciones oficiales: M1026 Privileged Account Management
- T1528 (Steal Application Access Token, current): mitigaciones oficiales: M1017 User Training; M1018 User Account Management; M1021 Restrict Web-Based Content; M1047 Audit

**Texto original:** Rotate accessed secrets/keys/certificates if unauthorized, disable compromised service principal credentials, and review downstream cloud resource usage.

### SPLK-ES-001 · Splunk ES - Detect Excessive Failed SSH Logins From External Source

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110.001, T1021.004
- T1110.001 (Password Guessing, current): mitigaciones oficiales: M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies; M1051 Update Software
- T1021.004 (SSH, current): mitigaciones oficiales: M1018 User Account Management; M1032 Multi-factor Authentication; M1042 Disable or Remove Feature or Program

**Texto original:** Block offending source IPs at perimeter firewalls, enforce key-based authentication with fail2ban/rate limiting, and audit targeted accounts.

### SPLK-ES-002 · Splunk ES - Windows Scheduled Task Created via Schtasks Utility

- Estado: pendiente de revisión humana
- Técnica(s) original: T1053.005
- T1053.005 (Scheduled Task, current): mitigaciones oficiales: M1018 User Account Management; M1026 Privileged Account Management; M1028 Operating System Configuration; M1047 Audit

**Texto original:** Remove unauthorized scheduled tasks, inspect referenced scripts/binaries, and check the host for lateral movement or persistence artifacts.

### SPLK-ES-003 · Splunk ES - Suspicious Outbound Connection to Rare Destination Domain

- Estado: pendiente de revisión humana
- Técnica(s) original: T1071.001, T1041
- T1071.001 (Web Protocols, current): mitigaciones oficiales: M1031 Network Intrusion Prevention; M1037 Filter Network Traffic
- T1041 (Exfiltration Over C2 Channel, current): mitigaciones oficiales: M1031 Network Intrusion Prevention; M1057 Data Loss Prevention

**Texto original:** Block suspicious domains/IPs at proxy or firewall controls, scan source endpoints, and investigate potential data staging or C2 beaconing.

### SPLK-ES-004 · Splunk ES - LSASS Memory Access by Non-System Process

- Estado: corregido en esta ronda; falta aprobación humana
- Técnica(s) original: T1003.001
- T1003.001 (LSASS Memory, current): mitigaciones oficiales: M1017 User Training; M1025 Privileged Process Integrity; M1026 Privileged Account Management; M1027 Password Policies; M1028 Operating System Configuration; M1040 Behavior Prevention on Endpoint; M1043 Credential Access Protection

**Texto original:** Isolate the endpoint immediately, terminate unauthorized source processes, rotate exposed credentials/Kerberos tickets, and conduct credential compromise scoping.

**Texto actual:** Isolate the endpoint immediately, terminate unauthorized source processes, rotate exposed credentials, revoke Kerberos tickets and, if domain credentials were exposed, reset the krbtgt account following Microsoft guidance; then scope the credential compromise.

### QRADAR-001 · IBM QRadar - Multiple Authentication Failures Followed by Success

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110, T1078
- T1110 (Brute Force, current): mitigaciones oficiales: M1018 User Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies
- T1078 (Valid Accounts, current): mitigaciones oficiales: M1013 Application Developer Guidance; M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies

**Texto original:** Disable or reset the potentially compromised account, block abusive source IPs, and verify subsequent session activity.

### QRADAR-002 · IBM QRadar - High Volume Outbound Traffic to External Destination

- Estado: pendiente de revisión humana
- Técnica(s) original: T1048, T1041
- T1048 (Exfiltration Over Alternative Protocol, current): mitigaciones oficiales: M1018 User Account Management; M1022 Restrict File and Directory Permissions; M1030 Network Segmentation; M1031 Network Intrusion Prevention; M1037 Filter Network Traffic; M1057 Data Loss Prevention
- T1041 (Exfiltration Over C2 Channel, current): mitigaciones oficiales: M1031 Network Intrusion Prevention; M1057 Data Loss Prevention

**Texto original:** Throttle or block unauthorized external transfers at firewall/proxy gateways and investigate the source host for staging or exfiltration activity.

### QRADAR-003 · IBM QRadar - Firewall Policy or Security Group Modification Activity

- Estado: pendiente de revisión humana
- Técnica(s) original: T1562.004
- T1562.004 (Disable or Modify System Firewall, revoked, reemplazada por T1686): mitigaciones oficiales: ninguna en la lista oficial

**Texto original:** Revert unauthorized firewall changes immediately, audit administrative access on the device, and check for newly permitted inbound/outbound traffic.

### GSECOPS-001 · Google SecOps - Suspicious PowerShell Encoded Command Execution

- Estado: corregido en esta ronda; falta aprobación humana
- Técnica(s) original: T1059.001, T1027.010
- T1059.001 (PowerShell, current): mitigaciones oficiales: M1026 Privileged Account Management; M1038 Execution Prevention; M1042 Disable or Remove Feature or Program; M1045 Code Signing; M1049 Antivirus/Antimalware
- T1027.010 (Command Obfuscation, current): mitigaciones oficiales: M1040 Behavior Prevention on Endpoint; M1049 Antivirus/Antimalware

**Texto original:** Terminate malicious PowerShell processes, isolate compromised hosts if payload activity is confirmed, and remediate entry vectors.

**Texto actual:** Terminate malicious PowerShell processes, isolate compromised hosts if payload activity is confirmed, and close the entry vector (phishing link, exposed service or vulnerable application) that delivered the payload.

### GSECOPS-002 · Google SecOps - Multiple Failed Logins Followed by Successful User Login

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110, T1078
- T1110 (Brute Force, current): mitigaciones oficiales: M1018 User Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies
- T1078 (Valid Accounts, current): mitigaciones oficiales: M1013 Application Developer Guidance; M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies

**Texto original:** Reset credentials, revoke active sessions, verify MFA enrollment integrity, and inspect post-login actions.

### GSECOPS-003 · Google SecOps - Outbound Connection to Rare External IP Across Environment

- Estado: pendiente de revisión humana
- Técnica(s) original: T1071, T1571
- T1071 (Application Layer Protocol, current): mitigaciones oficiales: M1031 Network Intrusion Prevention; M1037 Filter Network Traffic
- T1571 (Non-Standard Port, current): mitigaciones oficiales: M1030 Network Segmentation; M1031 Network Intrusion Prevention

**Texto original:** Block suspicious destination IPs if malicious or unapproved, isolate affected hosts, and hunt for related C2 indicators.

### ELAST-001 · Elastic Security - Suspicious Child Process of Office Application

- Estado: pendiente de revisión humana
- Técnica(s) original: T1204.002, T1059.001, T1059.003
- T1204.002 (Malicious File, current): mitigaciones oficiales: M1017 User Training; M1038 Execution Prevention; M1040 Behavior Prevention on Endpoint
- T1059.001 (PowerShell, current): mitigaciones oficiales: M1026 Privileged Account Management; M1038 Execution Prevention; M1042 Disable or Remove Feature or Program; M1045 Code Signing; M1049 Antivirus/Antimalware
- T1059.003 (Windows Command Shell, current): mitigaciones oficiales: M1038 Execution Prevention

**Texto original:** Kill the spawned process tree, quarantine suspicious documents/attachments, isolate the host if post-exploitation occurs, and review email/web gateway logs.

### ELAST-002 · Elastic Security - Web Server High Error Rate Spike (Potential Scanning or Exploitation)

- Estado: pendiente de revisión humana
- Técnica(s) original: T1595.002, T1190
- T1595.002 (Vulnerability Scanning, current): mitigaciones oficiales: M1056 Pre-compromise
- T1190 (Exploit Public-Facing Application, current): mitigaciones oficiales: M1016 Vulnerability Scanning; M1026 Privileged Account Management; M1030 Network Segmentation; M1035 Limit Access to Resource Over Network; M1037 Filter Network Traffic; M1048 Application Isolation and Sandboxing; M1050 Exploit Protection; M1051 Update Software

**Texto original:** Rate-limit or block aggressive scanning source IPs at WAF/edge controls and patch any exposed endpoints identified in probes.

### ELAST-003 · Elastic Security - Linux Cron Job Modification or Creation

- Estado: pendiente de revisión humana
- Técnica(s) original: T1053.003
- T1053.003 (Cron, current): mitigaciones oficiales: M1018 User Account Management; M1047 Audit

**Texto original:** Remove unauthorized cron jobs, audit modified scripts/binaries, and check for additional persistence mechanisms on the host.

### EXB-001 · Exabeam - Anomalous Authentication After Multiple Failures (Rule Logic Reference)

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110, T1078
- T1110 (Brute Force, current): mitigaciones oficiales: M1018 User Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies
- T1078 (Valid Accounts, current): mitigaciones oficiales: M1013 Application Developer Guidance; M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies

**Texto original:** Reset user credentials, revoke active sessions, and verify whether anomalous lateral movement or data access followed.

### EXB-002 · Exabeam - Privilege Escalation / Admin Group Addition Alert Logic

- Estado: corregido en esta ronda; falta aprobación humana
- Técnica(s) original: T1098, T1078
- T1098 (Account Manipulation, current): mitigaciones oficiales: M1018 User Account Management; M1022 Restrict File and Directory Permissions; M1026 Privileged Account Management; M1028 Operating System Configuration; M1030 Network Segmentation; M1032 Multi-factor Authentication; M1042 Disable or Remove Feature or Program
- T1078 (Valid Accounts, current): mitigaciones oficiales: M1013 Application Developer Guidance; M1015 Active Directory Configuration; M1017 User Training; M1018 User Account Management; M1026 Privileged Account Management; M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies

**Texto original:** Remove unauthorized group memberships immediately, audit privileged actions taken by target_user, and review identity provider logs.

**Texto actual:** Remove unauthorized group memberships immediately, audit privileged actions taken by the affected account, and review identity provider logs.

### FSIEM-001 · FortiSIEM - Repeated Authentication Failures From Single Source

- Estado: pendiente de revisión humana
- Técnica(s) original: T1110.001
- T1110.001 (Password Guessing, current): mitigaciones oficiales: M1027 Password Policies; M1032 Multi-factor Authentication; M1036 Account Use Policies; M1051 Update Software

**Texto original:** Block malicious source IPs via FortiGate/firewall policy or NAC, unlock/reset affected accounts as needed, and review authentication logs.

### FSIEM-002 · FortiSIEM - Firewall Configuration or Policy Change Detected

- Estado: pendiente de revisión humana
- Técnica(s) original: T1562.004
- T1562.004 (Disable or Modify System Firewall, revoked, reemplazada por T1686): mitigaciones oficiales: ninguna en la lista oficial

**Texto original:** Roll back unauthorized rule changes, rotate device administrative credentials, and inspect traffic flows impacted by the change.

### ZSC-001 · Zscaler (SIEM Log Analysis) - High Volume Data Upload to Uncategorized or Personal Cloud Storage

- Estado: pendiente de revisión humana
- Técnica(s) original: T1567.002
- T1567.002 (Exfiltration to Cloud Storage, current): mitigaciones oficiales: M1021 Restrict Web-Based Content

**Texto original:** Enforce Zscaler URL/DLP policy blocks on unauthorized destinations, investigate potential sensitive data exposure, and notify data owners.

### ZSC-002 · Zscaler (SIEM Log Analysis) - Repeated Blocked Access to Newly Registered Domains (NRD)

- Estado: pendiente de revisión humana
- Técnica(s) original: T1566.002, T1071.001
- T1566.002 (Spearphishing Link, current): mitigaciones oficiales: M1017 User Training; M1018 User Account Management; M1021 Restrict Web-Based Content; M1047 Audit; M1054 Software Configuration
- T1071.001 (Web Protocols, current): mitigaciones oficiales: M1031 Network Intrusion Prevention; M1037 Filter Network Traffic

**Texto original:** Maintain block enforcement in Zscaler ZIA policy, scan endpoints for compromise indicators, and conduct targeted user awareness follow-up if needed.
