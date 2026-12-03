# Wazuh EDR Investigation Lab

A hands-on cybersecurity lab focused on Windows endpoint monitoring, security event collection, event correlation, and incident investigation using Wazuh.

## Project Overview

This project explores how a Security Operations Center (SOC) analyst can use Wazuh to monitor a Windows endpoint, identify relevant security events, correlate evidence, and assess potential security risks.

The lab is built with virtual machines in a controlled local environment. Experiments are performed using benign, reproducible actions to validate telemetry collection and investigation workflows.

## Objectives

- Deploy a Wazuh all-in-one server.
- Connect and monitor a Windows endpoint using the Wazuh agent.
- Validate File Integrity Monitoring (FIM).
- Collect and investigate Windows Security events.
- Enable process creation auditing and command-line logging.
- Correlate process activity with user sessions and assigned privileges.
- Distinguish observed events, security indicators, and confirmed compromise.

## Lab Environment

| Component | Configuration |
|---|---|
| SIEM / EDR | Wazuh 4.14.11 |
| Server | Ubuntu Server 24.04.5 LTS |
| Endpoint | Windows 10 Home 22H2 |
| Virtualization | Oracle VirtualBox 7.2.6 |
| Network | Isolated internal network + NAT |
| Endpoint agent | Wazuh Agent 4.14.11 |

### Network Architecture

- Wazuh Server: `192.168.50.10`
- Windows Endpoint: `192.168.50.20`
- Internal network: `wazuh-lab`

The internal network is used for communication between the endpoint and the Wazuh server. NAT provides external connectivity for updates and installation.

## Investigations and Experiments

### 1. File Integrity Monitoring (FIM)

A controlled test file was created and subsequently deleted from the Windows Startup directory.

**Results:**
- File creation detected by Wazuh (Rule ID 554).
- File deletion detected by Wazuh (Rule ID 553).
- File metadata and cryptographic hashes collected.
- Deletion event mapped to MITRE ATT&CK techniques by the Wazuh rule.

**Key finding:** Wazuh successfully detected both file creation and deletion in a monitored directory.

### 2. Windows Process Creation Auditing

Windows Process Creation auditing (Event ID 4688) was enabled, together with command-line capture.

A controlled PowerShell process was launched to validate event collection.

**Results:**
- Process creation event collected locally and indexed by Wazuh.
- Executable path, parent process, user identity, process identifiers, and command line were available.
- Event Record ID 42586 was used to locate the exact event in Wazuh.

**Key finding:** Process telemetry and command-line information were successfully collected and searchable.

### 3. User Session and Privilege Correlation

The process creation event was correlated with Windows logon and privilege events.

Events examined:
- **4624:** Successful logon.
- **4672:** Special privileges assigned to a new logon.
- **4688:** Process creation.

The investigation identified an elevated user session and privileges including `SeDebugPrivilege`.

**Security interpretation:** The assignment of sensitive privileges indicates capability and potential risk, but does not prove that those privileges were actually used or that the system was compromised.

## Security Assessment

The experiments confirmed that the Wazuh environment can collect and index relevant Windows endpoint telemetry.

An important investigation principle demonstrated in this project is the distinction between:

- **Event detection:** An activity was recorded.
- **Security indicator:** An observation may warrant further investigation.
- **Confirmed compromise:** Sufficient evidence establishes malicious activity or unauthorized access.

The controlled experiments did not demonstrate a compromise. All generated activity was intentional and benign.

## Documentation

Detailed investigation notes, observations, and results are available in the [`docs/`](docs/) directory.

- [Session Report — December 3, 2026](docs/session-2026-12-03.md)

## Current Status

- [x] Wazuh server deployed.
- [x] Windows endpoint registered and active.
- [x] Internal network connectivity validated.
- [x] FIM creation and deletion detection validated.
- [x] Windows process creation auditing enabled.
- [x] Command-line collection validated.
- [x] Initial user session and privilege correlation completed.
- [ ] Further investigation scenarios.
- [ ] Alert analysis and detection refinement.
- [ ] Incident response and containment workflow.
- [ ] Final investigation report and project review.

## Disclaimer

This project is an educational and defensive cybersecurity lab. All tests are conducted in an isolated environment using controlled, benign activities. No real malware or unauthorized systems are involved.
