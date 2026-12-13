# Wazuh EDR Investigation Lab

A hands-on cybersecurity lab focused on Windows endpoint monitoring, security event collection, detection engineering, event correlation, and incident investigation using Wazuh.

## Project Overview

This project explores how a Security Operations Center (SOC) analyst can use Wazuh to monitor a Windows endpoint, identify relevant security events, correlate evidence, develop detection rules, and assess potential security risks.

Wazuh is an open-source SIEM/XDR platform with endpoint monitoring and security event analysis capabilities. This lab focuses on these capabilities rather than treating Wazuh as a complete replacement for a traditional EDR solution.

The lab is built with virtual machines in a controlled local environment. Experiments are performed using benign, reproducible actions to validate telemetry collection, detection logic, and investigation workflows.

## Objectives

- Deploy a Wazuh all-in-one server.
- Connect and monitor a Windows endpoint using the Wazuh agent.
- Validate File Integrity Monitoring (FIM).
- Collect and investigate Windows Security events.
- Enable process creation auditing and command-line logging.
- Correlate process activity with user sessions and assigned privileges.
- Collect PowerShell Script Block Logging events (Event ID 4104).
- Correlate PowerShell script execution with process creation events (Event ID 4688).
- Collect Windows Task Scheduler Operational events.
- Develop and validate custom Wazuh detection rules.
- Investigate scheduled task creation, execution, and deletion.
- Distinguish observed events, security indicators, and confirmed compromise.
- Collect and investigate Windows Registry modification events (Event ID 4657).
- Audit Windows service installation through Security Event ID 4697 and System Event ID 7045.
- Correlate controlled service installation events with process creation telemetry (Event ID 4688).
- Assess Windows service security descriptors, executable permissions, registry permissions, and recovery configuration.
- Correlate logon, process creation, PowerShell, and Registry events to reconstruct controlled activity.
- Collect and investigate Windows Filtering Platform connection events (Event ID 5156).
- Validate focused network detection logic through positive and negative tests.

## Lab Environment

| Component | Configuration |
|---|---|
| Security Platform | Wazuh 4.14.11 (SIEM/XDR) |
| Server | Ubuntu Server 24.04.5 LTS |
| Endpoint | Windows 10 Home 22H2 |
| Virtualization | Oracle VirtualBox 7.2.6 |
| Network | Isolated internal network + NAT |
| Endpoint Agent | Wazuh Agent 4.14.11 |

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

Windows process creation events were correlated with logon and privilege events.

Events examined:

- **4624:** Successful logon.
- **4672:** Special privileges assigned to a new logon.
- **4688:** Process creation.

The investigation identified linked elevated and non-elevated user sessions and privileges including `SeDebugPrivilege`.

**Security interpretation:** The assignment of sensitive privileges indicates capability and potential risk, but does not prove that those privileges were actually used or that the system was compromised.

### 4. Scheduled Task Detection and Investigation

The Windows Task Scheduler Operational channel was enabled and configured for collection by the Wazuh agent.

Six custom Wazuh rules were created to detect scheduled task lifecycle events.

**Events and detection rules validated:**

| Windows Event ID | Activity | Wazuh Rule ID |
|---:|---|---:|
| 100 | Task instance started | 100101 |
| 102 | Task instance finished | 100102 |
| 107 | Time trigger condition | 100103 |
| 129 | Task process launched | 100104 |
| 200 | Task action started | 100105 |
| 201 | Task action completed | 100106 |

Existing Wazuh rules also detected:

- Event ID 106 — Task registration (Rule 67014).
- Event ID 141 — Task deletion (Rule 67015).

**Results:**

- Task Scheduler Operational events successfully collected and indexed.
- All six custom lifecycle rules validated against controlled benign tasks.
- Task registration, triggering, process launch, action execution, and completion detected.
- Successful task execution verified through return code `0`.
- Deletion of the remaining test tasks detected by Wazuh.
- Task inventory checked after cleanup; no test tasks remained.

**Security interpretation:** Task registration, time-based execution, and use of `cmd.exe` do not independently establish malicious intent. A successful return code indicates execution success, not benign behavior. Investigation requires additional context, including the full command line, task configuration, creator identity, process ancestry, and resulting artifacts.

**Detection limitation:** Native rules 67014 and 67015 generated alerts, but their descriptions displayed `Task Scheduler: .` because of a field interpolation mismatch. Detection itself was successful.

**Key finding:** Wazuh successfully collected and detected the main stages of the Windows Scheduled Task lifecycle using native and custom rules.

### 5. PowerShell Script Execution Investigation

PowerShell Script Block Logging was enabled and the Microsoft-Windows-PowerShell/Operational channel was configured for collection by the Wazuh agent.

A controlled PowerShell script was executed to validate Event ID 4104 collection and its correlation with Windows process creation telemetry.

**Detection rule:** Custom Wazuh rule 100107 was created to identify PowerShell Script Block Logging events. The rule generates low-level alerts (level 3) for investigation and telemetry validation.

**Results:**

- Three Event ID 4104 records were collected and matched the custom rule.
- Event Record ID 947 contained the controlled test script.
- Event Record ID 943 provided command-line context for the parent PowerShell process.
- Event Record ID 948 contained unrelated internal PowerShell content and was excluded from the primary test evidence.
- Windows Event ID 4688 was correlated with script execution using process identifiers, parent process information, command line, and timestamps.
- The process ID in Event 4104 (6780) matched the new process ID in Event 4688 (0x1a7c).


**Security interpretation:** The observed activity was a controlled and benign test. The elevated token information was treated as contextual evidence, not proof of privilege abuse. A level 3 alert does not independently establish malicious activity or compromise.

**Key finding:** PowerShell Script Block Logging collection and custom rule validation were successful. Manual correlation of Events 4104 and 4688 linked the recorded script content to the process that executed it.

### 6. Registry Modification Investigation

Windows Registry auditing was enabled for successful and failed operations, and a System Access Control List (SACL) was configured to audit successful `SetValue` operations on a controlled test key.

A test registry value was modified using PowerShell to validate Windows Security Event ID 4657 collection and Wazuh detection.

**Detection rule:** Custom Wazuh rule 100108 was created to identify successful Registry Value Modification events (Event ID 4657), generating level 5 alerts.

**Results:**

- Event ID 4657 was generated and collected by the Wazuh agent.
- The event identified the registry key, value name, operation, and old and new values.
- The event included the associated account, Logon ID, process name, and process ID.
- Custom rule 100108 successfully generated a Wazuh alert for the controlled modification.
- The process ID in EventData was distinguished from the System provider process ID.

**Security interpretation:** The test modification was intentional and benign. The account and process recorded in Event 4657 establish technical context, but do not independently prove which human initiated the action. Further correlation with process creation, PowerShell logging, and session events would be needed for stronger attribution.

**Key finding:** Windows Registry auditing and custom Wazuh detection were successfully validated using Event ID 4657.

### 7. Windows Service Installation Investigation

Windows Security auditing was enabled for service installation events (Event ID 4697). System Event ID 7045 was also collected to provide complementary service installation telemetry.

Two controlled Windows services were created with manual startup configuration. Neither service was started.

**Detection rules:** Native Wazuh rule 61138 detected Event ID 7045. Custom rule 100109 was created and validated to detect Security Event ID 4697.

**Results:**

- Windows generated Event IDs 4697 and 7045 for the first controlled service installation.
- Event ID 4697 provided the account, Logon ID, service name, binary path, and service account.
- Event ID 4688 provided process creation evidence linking `sc.exe` to its PowerShell creator process.
- Account, Logon ID, timestamp, and service image path supported correlation between Events 4697 and 4688.
- Custom rule 100109 successfully generated an alert for the second controlled service installation.

**Security interpretation:** Service installation is a potential persistence indicator, not proof of malicious activity. Event ID 7045 alone does not identify the installing account or process. Correlation with Security Event ID 4697 and process creation telemetry provides stronger investigative context. The controlled services remained stopped.

**Key finding:** Windows service installation auditing and native/custom Wazuh detection were successfully validated. The available evidence supported technical attribution of the controlled installation but did not establish malicious activity or compromise.

### 8. Windows Event Correlation Investigation

A controlled registry modification was investigated by correlating Windows logon, process creation, PowerShell Script Block Logging, and registry auditing events.

**Events examined:**

| Windows Event ID | Activity |
|---:|---|
| 4624 | Logon session context |
| 4688 | PowerShell process creation |
| 4104 | PowerShell script block execution |
| 4657 | Registry value modification |

**Detection rules:** Custom Wazuh rules 100107 and 100108 were used to detect the PowerShell and registry events.

**Results:**

- Event ID 4624 provided linked logon session context.
- Event ID 4688 identified the PowerShell process and its creator.
- Event ID 4104 recorded the controlled registry modification command.
- Event ID 4657 recorded the modified registry value, old and new data, process ID, and Logon ID.
- Process ID `0x1864` in Event IDs 4688 and 4657 matched decimal PID `6244` in the PowerShell event data.
- The Logon ID `0x27197` provided additional session correlation.
- Wazuh successfully generated alerts through custom rules 100107 and 100108.

**Security interpretation:** The matching process identifier, Logon ID, registry target, and unique test marker supported a consistent reconstruction of the controlled activity. These records provide technical process and session attribution, but do not establish the physical identity or intent of the person operating the endpoint.

**Key finding:** Windows logon, process creation, PowerShell script execution, and registry modification events were successfully correlated. Wazuh collection and custom alert generation were also validated.

### 9. Windows Network Connection Investigation

Windows Filtering Platform Event ID 5156 was investigated to monitor permitted network connections from the endpoint.

**Detection rule:** Custom Wazuh rule 100110, level 3, detects outbound TCP connections to destination port 22.

**Results:**

- Windows Filtering Platform Connection auditing was enabled.
- The Wazuh agent Security channel filter was corrected to allow Event ID 5156 collection.
- Raw event fields were inspected through temporary JSON archival.
- A controlled outbound TCP connection from `WIN10-LAB` to `192.168.50.10:22` generated an alert under rule 100110.
- A controlled outbound TCP connection to `192.168.50.10:80` generated Event ID 5156 but did not trigger rule 100110.
- Temporary JSON archival was disabled after validation.

**Security interpretation:** Event ID 5156 records a connection permitted by Windows Filtering Platform. The custom rule identifies outbound TCP connections to a commonly used SSH port; it does not establish application-layer SSH activity, successful authentication, malicious intent, or compromise.

**Key finding:** Windows network connection telemetry collection and focused Wazuh detection were successfully validated through positive and negative tests.

## Security Assessment

The experiments confirmed that the Wazuh environment can collect and index relevant Windows endpoint telemetry, detect selected endpoint activities, and support evidence-based investigation.

The privileged logon investigation assessed an alert as **Benign / Likely Expected Activity**. The detection was a true positive because the special privilege assignment was correctly recorded, but the available evidence did not establish malicious activity or privilege abuse.

The scheduled task exercise validated detection logic using controlled benign activity. It did not establish a malicious incident or demonstrate compromise.

The Registry modification exercise confirmed that a registry value change can be detected and investigated through Event ID 4657. The recorded account and process provide technical attribution context, not definitive human attribution.

The Windows service installation exercise validated the collection and correlation of Events 4697, 7045, and 4688. Service creation was treated as a potential persistence indicator, while the controlled test activity did not establish malicious behavior or compromise.

The service permissions investigation examined service security descriptors, executable file permissions, registry permissions, and recovery configuration. The findings provided configuration and access-control context; they did not independently establish exploitation or compromise.

The December 10 event correlation exercise demonstrated that logon, process creation, PowerShell script execution, and registry modification telemetry can be combined to reconstruct a controlled activity. The matching process and session identifiers strengthened technical attribution, while the investigation maintained the distinction between process attribution and human identity.

The December 11 network investigation validated collection of Windows Filtering Platform Event ID 5156 and a custom rule for outbound TCP connections to destination port 22. Positive and negative tests validated the configured detection logic. Event ID 5156 indicates that Windows Filtering Platform permitted a connection; it does not by itself prove successful TCP establishment, SSH activity, or malicious intent.

An important investigation principle demonstrated in this project is the distinction between:

- **Event detection:** An activity was recorded.
- **Security indicator:** An observation may warrant further investigation.
- **Confirmed compromise:** Sufficient evidence establishes malicious activity or unauthorized access.

The controlled experiments did not demonstrate a compromise. All generated test activity was intentional and benign.

## Documentation

Detailed investigation notes, observations, and results are available in the [`docs/`](docs/) directory.

- [Session Report — December 3, 2026](docs/session-2026-12-03.md)
- [Windows Privileged Logon Investigation — December 4, 2026](docs/investigation-2026-12-04.md)
- [Scheduled Task Detection and Investigation — December 5, 2026](docs/investigation-2026-12-05.md)
- [PowerShell Script Execution Investigation — December 6, 2026](docs/investigation-2026-12-06.md)
- [Registry Modification Investigation — December 7, 2026](docs/investigation-2026-12-07.md)
- [Windows Service Installation Investigation — December 8, 2026](docs/investigation-2026-12-08.md)
- [Windows Service Permissions Investigation — December 9, 2026](docs/investigation-2026-12-09.md)
- [Windows Event Correlation Investigation — December 10, 2026](docs/investigation-2026-12-10.md)
- [Windows Network Connection Investigation — December 11, 2026](docs/investigation-2026-12-11.md)

## Current Status

- [x] Wazuh server deployed.
- [x] Windows endpoint registered and active.
- [x] Internal network connectivity validated.
- [x] FIM creation and deletion detection validated.
- [x] Windows process creation auditing enabled.
- [x] Command-line collection validated.
- [x] User session and privilege correlation completed.
- [x] Privileged logon alert investigation completed.
- [x] Task Scheduler Operational log collection enabled.
- [x] Six custom Task Scheduler lifecycle rules created and validated.
- [x] Task registration and deletion detection validated.
- [x] Controlled scheduled task investigation completed.
- [x] PowerShell Script Block Logging collection validated.
- [x] Custom PowerShell detection rule 100107 validated.
- [x] PowerShell process and script block event correlation completed.
- [x] Windows Registry auditing configured and Event ID 4657 collection validated.
- [x] Custom Registry modification detection rule 100108 validated.
- [x] Registry modification investigation completed.
- [x] Investigation reports documented.
- [x] Windows service installation auditing validated through Event IDs 4697 and 7045.
- [x] Custom service installation detection rule 100109 validated.
- [x] Service installation and process creation event correlation completed.
- [x] Windows service permissions investigation completed.
- [x] Windows logon, process creation, PowerShell, and registry event correlation completed.
- [x] Wazuh event correlation alerts validated.
- [x] Windows Filtering Platform connection auditing and Event ID 5156 collection validated.
- [x] Custom outbound TCP SSH-port detection rule 100110 validated through positive and negative tests.
- [x] Windows network connection investigation completed.

## Future Work

The following activities are outside the scope of this project's completed version 1:

- Additional investigation scenarios and detection refinement may be explored in future iterations.
- Incident response, escalation, and containment workflows are reserved for Project 2 — SOC Lab.

## Disclaimer

This project is an educational and defensive cybersecurity lab. All tests are conducted in an isolated environment using controlled, benign activities. No real malware or unauthorized systems are involved.
