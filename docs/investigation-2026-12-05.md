# Scheduled Task Detection and Investigation — 2026-12-05

## 1. Overview

This exercise focused on validating Windows Scheduled Task monitoring and detection using Wazuh.

The objectives were to:

- Enable collection of Windows Task Scheduler Operational events.
- Configure custom Wazuh rules for scheduled task execution lifecycle events.
- Create controlled benign scheduled tasks.
- Validate event collection, rule matching, and alert generation.
- Investigate the evidence available to assess scheduled task activity.

This was a controlled detection engineering and validation exercise. No malicious activity or security compromise was confirmed.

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

### 3.1 Task Scheduler Operational Channel

The Windows Task Scheduler Operational channel was initially disabled.

It was enabled using:

```powershell
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
```

The channel was subsequently configured for collection by the Wazuh agent through the following entry in `ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-TaskScheduler/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

The XML configuration was validated and the Wazuh agent service was restarted successfully.

The agent returned to Active status after the configuration change.

### 3.2 Windows Security Auditing

Windows auditing for Other Object Access Events was enabled for success and failure events:

```powershell
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

A Security Event ID 4698 was collected for the creation of the initial controlled test task through the Windows Security channel. This event was separate from the Task Scheduler Operational channel and provided task registration information, including the task XML, user context, and task action.

## 4. Wazuh Detection Rules

Six local Wazuh rules were added to:

`/var/ossec/etc/rules/local_rules.xml`

All six rules use level 3 and match the Windows Task Scheduler provider and their corresponding event IDs.

| Windows Event ID | Local Rule ID | Detection Description |
|---:|---:|---|
| 100 | 100101 | Task instance started |
| 102 | 100102 | Task instance finished |
| 107 | 100103 | Task triggered by time condition |
| 129 | 100104 | Task process launched |
| 200 | 100105 | Task action started |
| 201 | 100106 | Task action completed |

The existing Wazuh ruleset also detected task registration and deletion:

| Windows Event ID | Wazuh Rule ID | Detection Description |
|---:|---:|---|
| 106 | 67014 | Task registered |
| 141 | 67015 | Task deleted |

The Wazuh analysis configuration was validated using `wazuh-analysisd -t`, and the manager was restarted successfully.

## 5. Controlled Test Execution

Three benign scheduled tasks were created during the exercise:

- `Wazuh-Lab-ScheduledTask-Test`
- `Wazuh-Lab-ScheduledTask-Test-02`
- `Wazuh-Lab-ScheduledTask-Test-03`

The test actions used `cmd.exe` to execute simple echo commands.

Example:

```powershell
cmd.exe /c echo Wazuh Lab Test 03
```

The tasks were configured to run under the `lab-user` user context with a Limited run level.

Execution was verified using `Get-ScheduledTaskInfo`.

| Task | Last Run Result | Missed Runs |
|---|---:|---:|
| Initial test | 0 | 0 |
| Test-02 | 0 | 0 |
| Test-03 | 0 | 0 |

All three controlled tasks completed successfully. The return code of 0 indicates successful execution without a reported error.

## 6. Detection Validation Results

The third controlled task generated seven lifecycle events that were successfully collected and detected by Wazuh.

| Event ID | Activity | Wazuh Rule | Level |
|---:|---|---:|---:|
| 106 | Task registered | 67014 | 3 |
| 107 | Time trigger condition | 100103 | 3 |
| 129 | Process launched | 100104 | 3 |
| 100 | Task instance started | 100101 | 3 |
| 200 | Action started | 100105 | 3 |
| 201 | Action completed | 100106 | 3 |
| 102 | Task instance finished | 100102 | 3 |

The events contained the controlled task name and were associated with Windows agent ID 001.

Event ID 201 reported result code 0, confirming that the action completed successfully without a reported error.

### 6.1 Task Deletion Validation

After collecting the execution evidence, the remaining test tasks were removed.

Two Event ID 141 alerts were subsequently found in Wazuh:

| Task | Event ID | Wazuh Rule | Result |
|---|---:|---:|---|
| Wazuh-Lab-ScheduledTask-Test-02 | 141 | 67015 | Detected |
| Wazuh-Lab-ScheduledTask-Test-03 | 141 | 67015 | Detected |

Both events identified `WIN10-LAB\lab-user` as the user who deleted the task.

The Windows Scheduled Tasks inventory was checked afterward and no tasks matching the test prefix remained.

## 7. Investigation and Analytical Considerations

The exercise highlighted an important distinction between observable behavior and malicious intent.

The following events, even when observed together, are not sufficient by themselves to classify a scheduled task as malicious:

- A task was registered by a user.
- The task was triggered by a time-based condition.
- The task executed `cmd.exe`.
- The action completed with return code 0.

These events establish task registration and execution behavior, but do not independently establish malicious intent.

A return code of 0 indicates successful execution, not benign behavior. Likewise, `cmd.exe` is a legitimate Windows executable that can be used for both administrative and malicious purposes.

For an unknown scheduled task, additional evidence should be collected and correlated.

Relevant investigation areas include:

| Investigation Area | Evidence to Collect |
|---|---|
| Command execution | Full command line, arguments, scripts, and referenced files |
| Task ownership | Creator, modifier, user context, logon ID, and task principal |
| Task configuration | Task XML, trigger, action, run level, and execution settings |
| Process activity | Parent process, child processes, process command lines, and execution timeline |
| Resulting artifacts | Files created or modified, registry changes, and persistence mechanisms |
| Network activity | Outbound connections and related destination information |

Useful telemetry sources include:

- Windows Security logs, especially Events 4698, 4702, and 4688.
- Windows Task Scheduler Operational logs.
- EDR process telemetry.
- Sysmon process creation and network connection events, when configured.

Event correlation is essential. Temporal proximity alone does not prove that two events belong to the same process execution or activity chain.

## 8. Limitations and Observations

1. The Task Scheduler Operational channel was disabled during the first task creation. Enabling it later did not recover historical events.
2. Security Event ID 4698 provided task creation information, including task XML and user context, but did not independently establish the originating process.
3. Native Wazuh rules 67014 and 67015 generated alerts, but their descriptions appeared as `Task Scheduler: .`.
4. The native rules reference `win.eventdata.message`, whereas the collected message is available under `win.system.message`. This caused a description interpolation issue, not a failure to detect the events.
5. The six custom lifecycle rules were validated against controlled benign activity. This does not establish detection coverage for every possible scheduled task abuse technique.
6. The exercise did not simulate malicious persistence, payload execution, or adversary behavior.
7. Sysmon was not configured as part of this exercise, so process ancestry and additional endpoint telemetry were not comprehensively validated.

## 9. Conclusion

The lab successfully collected Windows Task Scheduler Operational events and generated Wazuh alerts for task registration, triggering, process launch, action execution, completion, and deletion.

All six custom lifecycle rules were validated, and the existing native rules detected task registration and deletion.

The controlled tasks executed successfully and were subsequently removed. The results demonstrate that the Wazuh environment can monitor and alert on important stages of the Windows Scheduled Task lifecycle.

This exercise validates endpoint telemetry collection, custom detection logic, and basic event correlation. It does not demonstrate a confirmed malicious incident or prove that the configured rules detect every form of scheduled task abuse.

The next improvement would be to enrich scheduled task investigations with process command-line telemetry, process ancestry, and additional endpoint evidence.
