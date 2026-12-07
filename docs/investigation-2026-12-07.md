

# Registry Modification Investigation

**Date:** 2026-12-07
**Environment:** Wazuh 4.14.11 / Windows 10 22H2
**Endpoint:** WIN10-LAB
**Agent ID:** 001
**Investigation Type:** Windows Registry Auditing

## 1. Objective

The objective of this exercise was to validate the detection and investigation of Windows Registry value modifications using Windows Security auditing and Wazuh.

The exercise focused on collecting evidence that identifies:

- The account associated with the operation.
- The affected registry key and value.
- The previous and new values.
- The process associated with the modification.
- The ability of Wazuh to collect and generate an alert for the event.

All modifications were performed in a dedicated laboratory registry key using benign test data.

## 2. Scope and Test Environment

The test used:

- Wazuh Manager 4.14.11.
- Wazuh Agent 4.14.11.
- Windows 10 Home 22H2 endpoint.
- Windows Security Event Log.
- Registry auditing through Windows Advanced Audit Policy.
- A dedicated registry key created for this exercise.

Test registry key:

`HKLM\SOFTWARE\WazuhLab\RegistryAudit`

Test value:

`LabMarker`

The test did not modify a Windows persistence key or attempt to establish persistence.

## 3. Audit Configuration

Windows Registry auditing was enabled for success and failure events:

`auditpol /set /subcategory:"Registry" /success:enable /failure:enable`

A SACL audit entry was configured on the test registry key to audit successful `SetValue` operations.

The Wazuh agent was already configured to collect the Windows Security event channel.

The Security channel collection query did not exclude Event ID 4657.

## 4. Controlled Test Activity

A test registry value was created and subsequently modified.

The second modification used the following command:

`Set-ItemProperty -Path "HKLM:\SOFTWARE\WazuhLab\RegistryAudit" -Name "LabMarker" -Value "MODIFIED_AGAIN_20261207"`

The resulting value was verified locally.

No malicious activity was simulated.

## 5. Windows Event Evidence

Windows generated Security Event ID 4657.

**Event description:** A registry value was modified.

| Field | Observed value |
|---|---|
| Event ID | 4657 |
| Event Record ID | 57167 |
| Account | lab-user |
| Computer | WIN10-LAB |
| Logon ID | 0x258D4 |
| Registry key | `\REGISTRY\MACHINE\SOFTWARE\WazuhLab\RegistryAudit` |
| Registry value | `LabMarker` |
| Operation | Existing registry value modified |
| Old value | `MODIFIED_20261207` |
| New value | `MODIFIED_AGAIN_20261207` |
| Process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process ID | `0xc7c` (3196) |

The event directly provided the account associated with the operation, the registry object, the old and new values, and the process information.

### Process ID distinction

The event contained two different process ID fields:

- `EventData ProcessId`: `0xc7c`, the process associated with the registry modification.
- `System Execution ProcessID`: `4`, the process publishing the Windows event.

These fields represent different contexts and must not be confused during investigation.

## 6. Wazuh Detection

No native Windows Security rule for Event ID 4657 was found during the ruleset inspection.

A custom rule was created in:

`/var/ossec/etc/rules/local_rules.xml`

Custom rule:

    <rule id="100108" level="5">
      <if_sid>60103</if_sid>
      <field name="win.system.eventID">^4657$</field>
      <description>Windows Registry: Registry value modified</description>
      <group>windows,windows_security,registry,audit_success,</group>
    </rule>

Rule 60103 identifies successful Windows audit events and was used as the parent rule.

The configuration was validated with:

`sudo /var/ossec/bin/wazuh-analysisd -t`

The Wazuh Manager was restarted successfully after the rule was added.

### Alert evidence

Wazuh generated and indexed an alert with the following properties:

| Field | Value |
|---|---|
| Rule ID | 100108 |
| Rule level | 5 |
| Description | Windows Registry: Registry value modified |
| Agent | WIN10-LAB |
| Agent ID | 001 |
| Event ID | 4657 |
| Event Record ID | 57167 |
| Alert timestamp | 2026-12-07 15:14:53 -0300 |

The alert contained the account, registry key, value name, old and new values, process name, and process ID.

## 7. Evidence Correlation

The Windows Security event and the Wazuh alert were compared.

The following fields matched:

- Event ID: 4657.
- Event Record ID: 57167.
- Account: lab-user.
- Registry key and value name.
- Previous and new values.
- Process name and PID.
- Event timestamp.

This provides strong evidence that the Wazuh alert corresponds to the controlled registry modification recorded by Windows.

The test validated the collection, rule evaluation, and indexing pipeline for this event.

## 8. Investigation and Attribution Limitations

The event identifies the account associated with the operation and the process associated with the registry modification.

However, this information alone does not establish that the person assigned to the account personally typed or executed the command.

Further correlation could include:

- Security Event ID 4688 for process creation and parent process information.
- PowerShell Event ID 4104 for script block content.
- PowerShell Event ID 4103, when module logging is enabled.
- Security Event ID 4624 for logon session context.
- Process tree and session correlation.

Even with additional telemetry, attribution to a specific human operator requires caution. Accounts and sessions may be used remotely or by other processes.

The presence of PowerShell is not, by itself, evidence of malicious activity.

## 9. Conclusion

The exercise successfully validated Windows Registry modification auditing and Wazuh alert generation.

Windows generated Event ID 4657 containing relevant information about the account, registry object, previous and new values, and associated process.

The Wazuh agent collected the event, and the custom rule 100108 generated a level 5 alert that was successfully indexed.

The controlled activity was benign and performed exclusively for detection validation.

No evidence of malicious activity or system compromise was established.

The exercise demonstrates the importance of correlating Windows audit events with process and session telemetry while distinguishing account association from attribution to an individual.
