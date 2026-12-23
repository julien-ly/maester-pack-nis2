Points 6.7.2(e), 11.4.2(a) and 11.4.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities not use systems used for administration of the security policy implementation for other purposes (6.7.2(e)), only use system administration systems for system administration purposes, and not for any other operations (11.4.2(a)) and separate logically such systems from application software not used for system administrative purposes (11.4.2(b)).

The pack checks the Windows devices in `Nis2.AdminWorkstationGroupId`, including nested groups. The table flags devices that lack a usable device ID or operating system for investigation unless the reported system rules out Windows. Each must be enrolled in Intune. A Defender-only record (`msSense`) does not count as enrolment. Co-management requires confirmation that Intune manages Endpoint Protection. A missing or false value in Graph beta requires investigation.

The test checks the assignments that this connection can read. A user target, an exclusion mixing devices and users, a hidden or missing assignment group, an exclusion filter or only filtered inclusions can make an assignment uncertain. An uncertain setting needs investigation when it is the only evidence or can contradict an enabled setting. A device exclusion without a filter removes a device target. An exclusion filter takes precedence over an unfiltered assignment.

App Control must use built-in controls outside audit mode, an enforced XML base with `Enabled:UMCI` or an Endpoint protection profile that enforces `appLockerApplicationControl`. Audit mode alone fails. Readable bases restrict one another. A wildcard Allow (`FileName="*"` or `FilePath="*"`) or kernel-only policy cannot prove enforcement alone. A supplemental policy cannot enforce on its own and warrants investigation beside an enforced base. Unreadable XML, unrecognised `applicationcontrolv2_` settings and the older `applicationcontrol_policies_` template require investigation.

The test requires the firewall for domain, private and public networks and network protection in block mode. In legacy Endpoint protection profiles, `userDefined` and `notConfigured` express no network protection setting. Conflicting settings catalog policies fail the test, even alongside a legacy profile. A conflict on any one firewall profile is enough. A custom OMA-URI targeting Firewall, Defender’s `EnableNetworkProtection` or App Control requires investigation. Antivirus exclusions do not affect this check.

For legacy security profiles (`intents`) and ADMX profiles, the test reads settings only if the profile could reach a workstation. Unless a catalog conflict is established, a legacy setting calls for investigation of that control even if another policy enables it, disables it or sets audit mode. Empty and `notConfigured` intent values do not count. An unidentifiable setting or a rejected ADMX definition expansion (HTTP 400) leaves all three controls to review. The test recognises technical names and some English and French labels. With the English labels returned by default, readable ADMX settings outside the three protections are ignored, including Windows Update and Remote Desktop settings. If the combined request for intents and assignments returns HTTP 400, the test retries without expansion and reads assignments separately except where `isAssigned` is false.

The test needs Microsoft Intune Plan 1. The test is skipped until `Nis2.AdminWorkstationGroupId` names the group of administration workstations.

**What a pass supports.** Intune assigns the three controls to the evaluated workstations. This does not establish deployment, the permitted application list, firewall rules or actual workstation use.

**Interpretation.** The points ask that administration systems serve administration only and be separated logically from other application software. Application control limits what runs on the workstation, and the firewall and network protection limit what it reaches: reading these three settings as that use and that separation is ours, and they do not show which applications and sites the entity considers needed for administration.

**What a fail means.** At least one administration workstation is not enrolled in Intune, or is not reached by an enforced App Control for Business policy, by Windows Firewall on for all three networks, or by network protection in block mode. A fail can also come from two policies that set opposite values for the firewall or network protection, which Intune reports as a conflict and applies neither. Read the details under **What Maester found**.

#### Remediation action

Assign to the group of administration workstations an App Control for Business policy in enforced mode, a Windows Firewall policy that turns the firewall on for the domain, private and public networks, and a Microsoft Defender Antivirus policy with network protection in block mode, under Endpoint security in the Intune admin center; enrol any workstation that Intune does not manage.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 6.7.2 and 11.4.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Multiple App Control policies](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/deploy-multiple-appcontrol-policies)

<!--- Results --->
%TestResult%
