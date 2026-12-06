
# PowerShell Execution Investigation — 2026-12-06

## 1. Overview

This exercise focused on validating PowerShell Script Block Logging and process creation monitoring using Wazuh.

The objectives were to:

- Enable Windows PowerShell Script Block Logging.
- Configure Wazuh to collect PowerShell Operational events.
- Create a custom Wazuh rule for Script Block Logging events.
- Validate Windows process creation auditing through Event ID 4688.
- Correlate PowerShell script execution with process creation telemetry.
- Assess the available evidence and distinguish controlled administrative activity from potentially suspicious behavior.

This was a controlled detection engineering and investigation exercise. The test script was benign, and no malicious activity or security compromise was confirmed.

## 2. Lab Environment

| Component | Configuration |
|---|---|
| SIEM / EDR | Wazuh 4.14.11 |
| Wazuh Manager | Ubuntu Server 24.04.5 LTS |
| Windows Endpoint | Windows 10 Home 22H2 |
| Agent Name | WIN10-LAB |
| Agent ID | 001 |
| Wazuh Manager IP | 192.168.50.10 |
| Windows Endpoint IP | 192.168.50.20 |

The environment used an isolated VirtualBox internal network for communication between the Wazuh Manager and Windows endpoint.

## 3. Log Collection Configuration

### 3.1 PowerShell Operational Channel

The Windows PowerShell Operational channel was configured for collection by the Wazuh agent through the following entry in `ossec.conf`:

    <localfile>
      <location>Microsoft-Windows-PowerShell/Operational</location>
      <log_format>eventchannel</log_format>
    </localfile>

The Wazuh agent service was restarted after the configuration change and subsequently returned to Active status.

### 3.2 Script Block Logging

PowerShell Script Block Logging was enabled through the Windows registry policy:

`HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`

The DWORD value `EnableScriptBlockLogging` was set to `1`.

This configuration enables Windows to generate Event ID 4104 records containing PowerShell script block content.

### 3.3 Process Creation Auditing

Windows Security auditing for process creation was enabled, generating Security Event ID 4688.

The process creation event provided information including:

- New process ID and executable path.
- Parent process ID and executable path.
- Command line, when available and configured.
- Subject user context.

Command-line inclusion was also enabled through the Windows policy registry value:

`ProcessCreationIncludeCmdLine_Enabled`

This allowed the command line used in the controlled PowerShell execution to be recorded in the Security event.

## 4. Wazuh Detection Rule

A custom Wazuh rule was added to:

`/var/ossec/etc/rules/local_rules.xml`

    <!-- PowerShell Script Block Logging -->
    <rule id="100107" level="3">
      <if_sid>91802</if_sid>
      <description>PowerShell: Script Block Logging event - $(win.eventdata.scriptBlockText).</description>
      <group>windows,powershell,script_block,</group>
    </rule>

The rule uses native rule 91802 as its parent, matching PowerShell Script Block Logging events.

The Wazuh analysis configuration was validated using `wazuh-analysisd -t`, and the manager was restarted successfully.

The custom rule generated alerts for collected Event ID 4104 records.


## 5. Controlled Test Execution

A benign PowerShell script was created at:

`C:\Windows\Temp\wazuh-powershell-test.ps1`

The script contained:

    $marker = "WAZUH_POWERSHELL_LAB_20261206"
    Write-Output $marker

It was executed using:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\wazuh-powershell-test.ps1

The `-ExecutionPolicy Bypass` parameter applied only to this PowerShell process. No persistent execution policy change was made.

The script performed a simple variable assignment and output operation. It did not modify system configuration, establish persistence, or perform network activity.

## 6. Detection Validation Results

### 6.1 PowerShell Script Block Logging — Event ID 4104

Wazuh successfully collected PowerShell Operational events and generated three alerts matching custom rule 100107 during the test.

The following events were relevant to the controlled execution:

| Event Record ID | Process ID (decimal) | Observed Content | Significance |
|---:|---:|---|---|
| 943 | 6184 | PowerShell command line | Parent PowerShell process context |
| 947 | 6780 | Test script content | Direct evidence of script block execution |

Event Record ID 947 contained the following script block:

    $marker = "WAZUH_POWERSHELL_LAB_20261206"
    Write-Output $marker

Its metadata included:

- Event ID: 4104
- Script Block ID: `3452bd15-cc22-43e5-a997-a7722104043b`
- Process ID: 6780
- Script path: `C:\Windows\Temp\wazuh-powershell-test.ps1`
- Event Record ID: 947

The event was successfully matched by Wazuh custom rule 100107, level 3.

Another collected 4104 event, Record ID 948, contained `$global:?`. It was not part of the controlled test script and was excluded from the primary test evidence.

### 6.2 Process Creation — Event ID 4688

Windows Security Event ID 4688 recorded the creation of the PowerShell process responsible for executing the test script.

The relevant event contained:

| Field | Value |
|---|---|
| Event ID | 4688 |
| New Process ID | `0x1a7c` (6780) |
| New Process Name | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parent Process ID | `0x1828` (6184) |
| Parent Process Name | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Command Line | PowerShell execution with `-NoProfile`, `-ExecutionPolicy Bypass`, and the test script path |
| Subject User | `lab-user` |
| Wazuh Rule ID | 67027 |
| Wazuh Rule Level | 3 |

The event was successfully collected by Wazuh and generated an alert under native rule 67027, described as `A process was created.`

## 7. Event Correlation and Investigation

The central analytical task was to determine whether the PowerShell Script Block event and the process creation event referred to the same execution.

The correlation was established using the process identifiers:

| Evidence Source | Process ID | Interpretation |
|---|---:|---|
| Event 4104, Record ID 947 | 6780 | Process that generated the test script block |
| Event 4688, New Process ID | 6780 (`0x1a7c`) | Newly created PowerShell process |
| Event 4104, Record ID 943 | 6184 | Parent PowerShell process context |
| Event 4688, Parent Process ID | 6184 (`0x1828`) | Parent of the newly created process |

The matching process ID `6780` links the script block content to the PowerShell process created in Event 4688.

The parent process ID `6184` also matches the process ID reported in the other relevant 4104 event, providing additional context for the execution chain.

The events occurred within the same second:

- Event 4688 recorded the process creation at approximately 15:32:11 local time.
- Event 4104 Record ID 947 recorded the test script block at approximately 15:32:11 local time.

The correlation was not based on temporal proximity alone. The matching process identifiers and the command line recorded in Event 4688 provided stronger evidence linking the events.

The same process creation event was independently located in the Wazuh Dashboard using:

    data.win.system.eventID:4688 AND data.win.eventdata.newProcessId:0x1a7c

The search returned one matching event under rule 67027.

This confirmed that both PowerShell script content and process creation telemetry were available in Wazuh and could be correlated for this controlled execution.


## 8. Investigation and Analytical Considerations

The collected evidence supports the conclusion that the observed PowerShell activity was the controlled execution of the benign test script.

The investigation established the following:

- Event ID 4104 recorded the contents of the test script.
- Event ID 4688 recorded the creation of the PowerShell process and its command line.
- The process ID in Event 4104 matched the new process ID in Event 4688.
- The parent process ID in Event 4688 matched the process ID reported in another relevant Event 4104.
- The events were successfully collected and correlated through Wazuh.

The 4688 event also reported `TokenElevationType %%1937`, indicating an elevated token context. This is relevant execution context, but it does not independently demonstrate privilege abuse or malicious intent.

The Wazuh alerts were generated at level 3. These alerts provide visibility into process creation and PowerShell script block activity; their severity level does not automatically classify the activity as a security incident.

The investigation found no evidence in this controlled test of malicious execution, persistence, or system compromise.

Importantly, the conclusion is limited to the activity and evidence observed during this exercise. It should not be generalized to unrelated PowerShell executions on the endpoint.

## 9. Limitations and Observations

1. The exercise used a simple benign PowerShell script. It did not simulate malicious scripts, payload execution, persistence, or adversary techniques.
2. Script Block Logging provided visibility into the test script content, but this exercise did not validate detection coverage for all PowerShell execution methods or attack scenarios.
3. The custom rule 100107 was validated against the collected Event ID 4104 events. Its successful operation does not establish comprehensive detection coverage.
4. The process creation evidence depended on Windows Security Event ID 4688 and command-line auditing configuration.
5. Process IDs are useful correlation attributes, but they are not globally unique and may eventually be reused. Reliable investigations should also consider timestamps, process paths, parent-child relationships, user context, and other available identifiers.
6. The investigation correlated one controlled execution. It did not establish a general automated correlation rule linking all 4104 and 4688 events.
7. The test did not include comprehensive analysis of network connections, file modifications, registry activity, or other endpoint behavior.
8. Wazuh manager archives were not enabled (`logall=no`, `logall_json=no`). The investigation relied on indexed alerts available in the Wazuh environment rather than a complete archive of all received events.

## 10. Conclusion

The lab successfully collected PowerShell Script Block Logging events (4104) and Windows process creation events (4688).

The custom Wazuh rule 100107 generated alerts for the collected PowerShell events, while native rule 67027 detected process creation.

The investigation demonstrated that the script block content could be correlated with the process responsible for its execution by matching the process identifiers across the two event sources. The parent process relationship provided additional context for reconstructing the execution chain.

The controlled activity was benign, and no evidence of malicious execution or system compromise was identified.

This exercise validates PowerShell telemetry collection, custom Wazuh rule implementation, process creation monitoring, and manual event correlation. It does not demonstrate comprehensive detection coverage for PowerShell-based attacks.

A useful next improvement would be to develop automated correlation and enrichment for PowerShell script block events and process creation telemetry, adding further endpoint evidence where available.
