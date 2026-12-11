# Windows Network Connection Investigation — 2026-12-11

## 1. Objective

Investigate Windows network connection telemetry using Windows Filtering Platform Security Event ID 5156 and implement a focused Wazuh detection for outbound TCP connections to SSH port 22.

## 2. Audit Configuration and Event Collection

The Windows audit subcategory `Filtering Platform Connection` initially had no auditing enabled.

Success auditing was enabled to collect permitted connection events.

The Wazuh agent Security channel query was also reviewed. Event ID 5156 was explicitly excluded by the existing query filter. That exclusion was removed while preserving the other exclusions.

The agent service was restarted, and subsequent Event ID 5156 records were successfully received by the Wazuh manager.

## 3. Event Analysis

Event ID 5156 indicates that the Windows Filtering Platform permitted a connection.

The relevant decoded fields included:

- `win.system.eventID`
- `win.eventdata.processID`
- `win.eventdata.application`
- `win.eventdata.direction`
- `win.eventdata.sourceAddress`
- `win.eventdata.sourcePort`
- `win.eventdata.destAddress`
- `win.eventdata.destPort`
- `win.eventdata.protocol`
- `win.eventdata.layerName`

The Windows event provider process ID (`win.system.processID`) was `4`. This is distinct from the application process ID in `win.eventdata.processID`.

## 4. Detection Rule

A custom Wazuh rule, ID `100110`, was created with level 3.

The rule requires all of the following conditions:

- Windows Security event ID: `5156`
- Direction: outbound (`%%14593`)
- Protocol: TCP (`6`)
- Destination port: `22`

The rule description includes the application, process ID, destination address, and destination port.

The rule configuration passed `wazuh-analysisd -t`, and the Wazuh manager restarted successfully.

## 5. Validation

### Positive test — outbound TCP to port 22

A connection test was generated from `WIN10-LAB` to the Wazuh manager at `192.168.50.10:22`.

- Test result: `TcpTestSucceeded: True`
- Event ID: `5156`
- Direction: outbound
- Protocol: TCP
- Source: `192.168.50.20:50237`
- Destination: `192.168.50.10:22`
- Process: `powershell.exe`
- Process ID: `9172` (`0x23D4`)

Wazuh generated an alert under custom rule `100110`, level 3.

### Negative test — outbound TCP to port 80

A second connection test was generated from `WIN10-LAB` to `192.168.50.10:80`.

- Test result: `TcpTestSucceeded: False`
- Event ID: `5156` was collected.
- Direction: outbound
- Protocol: TCP
- Source: `192.168.50.20:50238`
- Destination: `192.168.50.10:80`
- Process: `powershell.exe`
- Process ID: `9172`

No alert under rule `100110` was generated for this event.

This confirms that the rule matched the tested SSH destination port and did not match the tested port 80 event.

## 6. Assessment

The custom rule successfully detected the tested outbound TCP connection to destination port 22 and ignored the tested outbound TCP connection to port 80.

The positive test demonstrates that the event was collected, decoded, matched by the custom rule, and presented as a Wazuh alert.

The negative test demonstrates that the destination-port condition constrained the rule as intended.

## 7. Limitations

- Event ID 5156 records a connection permitted by Windows Filtering Platform. It does not, by itself, establish that the TCP connection completed successfully.
- The positive test's successful TCP result came from `Test-NetConnection`, not from Event ID 5156 alone.
- The negative test's failed TCP result does not contradict Event ID 5156: the filtering platform permitted the connection attempt, but the TCP connection was not established.
- A permitted connection does not prove successful application-layer authentication, data transfer, malicious intent, or compromise.
- The process ID provides a correlation point, not proof of the human operator's identity or intent.
- Only the tested combinations were validated. Other protocols, directions, and destination ports were not exhaustively tested.
- Destination port 22 is commonly associated with SSH, but Event ID 5156 identifies the network connection and port, not the application-layer protocol. The validation used `Test-NetConnection` and did not perform an SSH handshake or authentication.

## 8. Logging Configuration Cleanup

JSON archival (`logall_json`) was enabled temporarily to inspect the raw event structure.

After validation, `logall_json` was returned to `no`. `logall` remained `no`.

The manager configuration passed the analysis test and the Wazuh manager returned to the `active` state.
