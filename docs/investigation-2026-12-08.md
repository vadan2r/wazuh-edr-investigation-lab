# Windows Service Installation Investigation

- **Date:** 2026-12-08
- **Environment:** Wazuh 4.14.11 / Windows 10 22H2
- **Endpoint:** WIN10-LAB
- **Agent ID:** 001
- **Investigation Type:** Windows Service Installation Auditing

## 1. Objective

The objective of this exercise was to validate the detection and investigation of Windows service installations using Windows Security auditing, Windows System event logging, and Wazuh.

The investigation focused on collecting evidence to identify:

- The account associated with service installation.
- The service name, binary path, start type, and service account.
- The process responsible for initiating the installation.
- The ability of Wazuh to detect service installation through Security and System events.
- The correlation between service installation and process creation events.

Service installation was treated as a potential persistence indicator, not as proof of malicious activity.

All service installations were controlled laboratory tests.

## 2. Scope and Test Environment

The test used:

- Wazuh Manager 4.14.11.
- Wazuh Agent 4.14.11.
- Windows 10 Home 22H2 endpoint.
- Windows Security and System event channels.
- Windows Advanced Audit Policy.
- Custom Wazuh detection rule 100109.

Two controlled test services were created:

- `WazuhLabSvc`
- `WazuhLabSvc2`

Both services were configured for manual startup and were not started during the exercise.

## 3. Audit Configuration

Windows Security System Extension auditing was initially disabled.

Success auditing was enabled with:

`auditpol /set /subcategory:"Security System Extension" /success:enable`

Process Creation auditing was already enabled, including command-line logging.

The Wazuh agent was configured to collect the Security and System event channels. Event ID 4697 was not excluded by the Security channel collection query.

## 4. Controlled Test Activity

The first test service was created using:

`sc.exe create WazuhLabSvc binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand DisplayName= "Wazuh Lab Test Service"`

Its description was configured separately.

A second service, `WazuhLabSvc2`, was created to validate the custom Wazuh detection rule after deployment:

`sc.exe create WazuhLabSvc2 binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand DisplayName= "Wazuh Lab Test Service 2"`

The second service was also configured for manual startup and remained stopped.

No service binary was executed as part of the test.

## 5. Windows Event Evidence

### 5.1 Security Event ID 4697

Windows generated Security Event ID 4697 when the first service was installed.

The event recorded:

| Field | Observed value |
|---|---|
| Event ID | 4697 |
| Account | lab-user |
| Computer | WIN10-LAB |
| Logon ID | 0x45B94 |
| Service Name | WazuhLabSvc |
| Service File Name | `C:\Windows\System32\cmd.exe /c exit 0` |
| Service Type | 0x10 |
| Start Type | 3 (Demand start) |
| Service Account | LocalSystem |

### 5.2 System Event ID 7045

Windows also generated System Event ID 7045 for the first service installation.

The event recorded the display name, binary path, service type, start type, and service account.

The 7045 event used the service display name (`Wazuh Lab Test Service`), whereas Event 4697 recorded the internal service name (`WazuhLabSvc`).

This field difference is important when searching and correlating events.

The event was recorded at approximately `2026-12-08 22:18:24` local time.

- Event Record ID: `4477`
- Service Display Name: `Wazuh Lab Test Service`
- Service File Name: `C:\Windows\System32\cmd.exe /c exit 0`
- Service Account: `LocalSystem`

## 6. Process Creation Evidence — Event ID 4688

Security Event ID 4688 was used to investigate the process responsible for initiating service creation.

At `2026-12-08 22:18:24` local time, Windows recorded:

| Field | Observed value |
|---|---|
| Event ID | 4688 |
| Account | lab-user |
| Logon ID | 0x45B94 |
| New Process | `C:\Windows\System32\sc.exe` |
| New Process ID | 0x14cc |
| Creator Process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Creator Process ID | 0x22a8 |
| Process Command Line | `sc.exe create WazuhLabSvc ...` |

Additional 4688 events recorded subsequent `sc.exe` commands for service description configuration and service configuration inspection.

The account and Logon ID matched those recorded in Event 4697.

This provides strong correlation between the service installation event and the process creation event.

## 7. Wazuh Detection

A native Wazuh rule detected System Event ID 7045:

| Field | Value |
|---|---|
| Rule ID | 61138 |
| Rule level | 5 |
| Description | New Windows Service Created |
| Event ID | 7045 |

No native Windows Security rule for Event ID 4697 was found during the ruleset inspection.

A custom rule was added to:

`/var/ossec/etc/rules/local_rules.xml`

Custom rule:

    <rule id="100109" level="5">
      <if_sid>60103</if_sid>
      <field name="win.system.eventID">^4697$</field>
      <description>Windows Service: New service installed</description>
      <group>windows,windows_security,service_creation,audit_success,</group>
    </rule>

The configuration was tested with:

`sudo /var/ossec/bin/wazuh-analysisd -t`

The Wazuh Manager restarted successfully.

### Alert validation

The second controlled service installation generated a Security Event ID 4697 alert in Wazuh and was recorded at approximately `2026-12-08 22:49:34` local time.

| Field | Value |
|---|---|
| Rule ID | 100109 |
| Rule level | 5 |
| Description | Windows Service: New service installed |
| Agent ID | 001 |
| Event ID | 4697 |
| Event Record ID | 69882 |
| Service Name | WazuhLabSvc2 |
| Account | lab-user |
| Service Account | LocalSystem |

The alert confirmed that the custom rule was loaded, matched the event, and was successfully indexed.

## 8. Evidence Correlation and Limitations

The first service installation was correlated across Windows Security Event IDs 4697 and 4688.

The following attributes supported the correlation:

- Account associated with the operation.
- Logon ID.
- Event timestamp.
- Service image path recorded in Event 4697, consistent with the binary path specified in the Event 4688 command line.
- PowerShell as the creator process of `sc.exe`.

The correlated evidence is consistent with `sc.exe create WazuhLabSvc` being initiated by PowerShell within the logon session associated with `lab-user`.

This does not independently establish the identity of the human operating the session.

Event ID 7045 confirms service installation but does not identify the installing process or account.

Event ID 4697 provides account and session information, while Event ID 4688 provides process creation details. Their correlation is therefore more informative than either event considered alone.

The service account (`LocalSystem`) must not be confused with the account associated with installation (`lab-user`).

The exercise did not establish malicious activity or compromise.

## 9. Conclusion

The exercise successfully validated Windows service installation auditing and Wazuh detection.

Windows generated Event IDs 4697 and 7045 for the controlled service installation. Event ID 4688 provided process creation evidence that linked to the Security event through matching account, Logon ID, timestamp, and consistency between the service image path and the binary path specified in the process command line.

The native Wazuh rule 61138 detected Event ID 7045. The custom rule 100109 successfully detected Event ID 4697 for the second controlled service installation.

The test services remained stopped. No evidence of malicious activity or system compromise was established.

Further investigation could examine service binary signatures and hashes, service configuration, recovery actions, and correlation with other persistence-related activity.
