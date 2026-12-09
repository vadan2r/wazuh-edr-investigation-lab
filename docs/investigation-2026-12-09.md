# Windows Service Permissions Investigation

**Date:** December 9, 2026
**Environment:** Windows 10 Home 22H2
**Endpoint:** WIN10-LAB
**Platform:** Wazuh 4.14.11
**Investigation type:** Windows service configuration and permissions review

## 1. Objective

The objective of this investigation was to examine selected Windows services and their related files, directories, service security descriptors, and registry permissions.

The review focused on identifying permission configurations that could allow standard users to modify service-related components or configuration, potentially enabling unauthorized service execution or persistence.

The investigation was limited to selected services and system components. It was not intended to provide a complete security assessment of all Windows services.

## 2. Scope

The following services were selected for focused examination:

- `WazuhSvc`
- `VBoxService`
- `edgeupdate`

Additional Windows components were examined to compare executable signatures and file permissions:

- `lsass.exe`
- `spoolsv.exe`
- `SearchIndexer.exe`
- `MpDefenderCoreService.exe`

The review included:

- Service configuration and executable paths.
- Service startup and execution accounts.
- Executable digital signatures.
- Executable and directory access control lists (ACLs).
- Service security descriptors (SDDL).
- Service recovery configuration.
- Registry permissions under `HKLM\SYSTEM\CurrentControlSet\Services`.

## 3. Service Inventory and Initial Triage

A Windows service inventory was generated using `Get-CimInstance Win32_Service` and exported to CSV.

The initial inventory contained 254 services:

| Attribute | Observed value |
|---|---:|
| Running | 98 |
| Stopped | 156 |
| Automatic startup | 60 |
| Manual startup | 187 |
| Disabled | 7 |

Initial triage included services configured to run under `LocalSystem`, services with automatic startup, and services with executable paths in potentially unusual locations.

No service executable path matching the investigated user-writable locations (`Users`, `AppData`, `Temp`, or `Downloads`) was identified during the initial path review.

A simplified unquoted service path check also returned no matches.

These checks were used as triage methods and should not be interpreted as exhaustive validation of every service path.

## 4. Executable Signatures and File Permissions

Digital signatures and file ACLs were examined for selected service executables.

The following executables had valid Authenticode signatures:

| Executable | Signature status | Signer |
|---|---|---|
| `wazuh-agent.exe` | Valid | Wazuh |
| `VBoxService.exe` | Valid | Oracle |
| `MicrosoftEdgeUpdate.exe` | Valid | Microsoft |
| `lsass.exe` | Valid | Microsoft Windows |
| `spoolsv.exe` | Valid | Microsoft Windows |
| `SearchIndexer.exe` | Valid | Microsoft Windows |
| `MpDefenderCoreService.exe` | Valid | Microsoft Windows Publisher |

The examined executable ACLs generally showed:

- `SYSTEM` and Administrators with elevated permissions.
- Standard users with read and execute permissions.
- TrustedInstaller ownership on selected Windows system binaries.
- No excessive standard-user write permissions identified in the examined executable files.

The corresponding directories were also inspected.

For the selected Wazuh, VirtualBox, Edge Update, and Windows Defender paths, standard-user permissions were consistent with read and execute access. No standard-user write permission was identified in the examined directory ACLs.

A valid digital signature establishes the publisher and integrity status reported by Authenticode. It does not independently establish that a service configuration is safe or that the service cannot be abused through another component.

## 5. Service Security Descriptors

The service security descriptors of `WazuhSvc`, `VBoxService`, and `edgeupdate` were examined using `sc.exe sdshow`.

The three services returned the same SDDL:

```text
D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
```

The examined descriptors showed:

- `SYSTEM` and Administrators with service management permissions.
- Interactive Users and Service logon Users with limited service query and related access rights.
- No common-user `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, or `WRITE_OWNER` permissions identified in these descriptors.

This reduces concern about direct service configuration changes through the examined service objects by ordinary users.

## 6. Service Recovery Configuration

The recovery configuration of the three selected services was examined using `sc.exe qfailure`.

No configured recovery actions were identified in the returned configurations.

This observation is not, by itself, an indicator of malicious activity. Recovery settings are operational configuration and may vary according to the service's intended purpose.

## 7. Registry Permissions

The registry keys associated with the selected services were examined:

```text
HKLM\SYSTEM\CurrentControlSet\Services\WazuhSvc
HKLM\SYSTEM\CurrentControlSet\Services\VBoxService
HKLM\SYSTEM\CurrentControlSet\Services\edgeupdate
```

The main keys showed the following relevant permissions:

- `BUILTIN\Users`: `ReadKey`
- `BUILTIN\Administrators`: `FullControl`
- `NT AUTHORITY\SYSTEM`: `FullControl`

Additional entries included `CREATOR OWNER` and application package identities with read permissions.

A recursive review of the enumerated subkeys did not identify access control entries assigned to:

- `BUILTIN\Users`
- `Authenticated Users`
- `Everyone`

with the query used during this investigation.

No write-related access control entries assigned to the queried standard-user groups were identified in the examined service registry keys and enumerated subkeys. This finding does not establish the absence of all possible effective write access through other identities, inherited permissions, or privilege relationships.

### Why registry permissions matter

The service's `ImagePath` registry value determines the executable path used when the service starts.

Therefore, protecting the original executable against modification does not, by itself, prevent service redirection if an unauthorized user can modify the service configuration.

The examined registry permissions did not reveal this condition for the selected services.

## 8. Findings

| Area | Result |
|---|---|
| Selected executable signatures | Valid signatures |
| Selected executable ACLs | No excessive standard-user write permissions identified |
| Selected directory ACLs | No standard-user write permissions identified |
| Service security descriptors | No common-user service configuration rights identified |
| Service recovery settings | No recovery actions configured in the examined services |
| Main service registry keys | Standard users had `ReadKey` |
| Enumerated service subkeys | No matching access control entries for the queried identities identified |
| Simplified unquoted path triage | No matches returned |

No suspicious permission configuration was identified within the examined scope.

## 9. Limitations

This investigation was a targeted review, not a comprehensive audit of the Windows service environment.

The following limitations apply:

- Only three services received focused service-object and registry permission reviews.
- Only selected executables and directories were examined.
- The recursive registry review covered enumerated subkeys and the identities specified in the query.
- The review did not establish every possible effective permission resulting from all parent, inherited, group, or privilege relationships.
- Service dependencies, DLL search behavior, service-specific configuration, and all possible persistence mechanisms were not comprehensively examined.
- Valid digital signatures do not independently establish the security of the complete service execution chain.

Consequently, the findings should not be generalized to all services or all components of the endpoint.

## 10. Conclusion

The examination of the selected Windows services and related components did not identify suspicious standard-user permissions that would allow direct modification of the reviewed service executables, directories, service objects, or registry configuration.

The observed permissions were generally consistent with the expected separation between standard users and privileged service-management identities.

**Assessment:** No suspicious permission configuration was identified within the examined scope.

This conclusion is limited to the specific services, files, directories, and registry locations reviewed during this investigation. It does not establish that the entire endpoint is free of service-related security weaknesses or persistence mechanisms.
