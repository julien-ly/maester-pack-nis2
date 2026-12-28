# Changelog

## 0.4.0

All parent IDs and Annex points are unchanged. As before, 70 of the 324 entries have a test.
The pack still requires Maester 3.0 or later. The manifest adds no services, Graph permissions or settings.

Five tests now recognise CIS Microsoft 365 v7 and v8. Missing, ambiguous or unsupported catalogue mappings
give `Skipped` before the test reads policies. Compare reports by parent ID. The titles of 1017 and 1051 have changed.

- **1006** uses CIS 5.2.2.2 on v7 and ASD.ISM-1504 on v8. Ordinary MFA still qualifies. An application
  exclusion filter with a rule disqualifies a policy on v8.
- **1012** reads Conditional Access directly on both editions. One policy can target all users or all 15
  reference roles. On Maester 3.0.0, an otherwise qualifying all-users policy changes from `Failed` to `Passed`.
- **1017** checks high user risk directly on both editions. A complete risk remediation policy now passes,
  as does a complete password change policy. An excluded app or an unknown grant can give `Investigate`,
  including on Maester 3.0.0.
  Both 1012 and 1017 name the selected policy or list the candidate policies and explain why each falls short.
- **1018** still uses CIS 5.2.2.5. V7 checks 15 roles. V8 checks the assignments Maester can read, including
  eligible assignments when licensing permits. See the README for role and group read permissions.
  An all-users policy alone cannot replace explicit targeting of
  tenant-wide built-in roles. App exclusions or unconfirmed holders can give `Investigate` on v8.
- **1051** keeps the installed CIS 8.6.1 verdict on v7. On v8 the pack checks Outlook destinations after
  Teams passes. Different addresses and Outlook copies to Microsoft are informational on v8. A Teams copy
  to Microsoft fails on both editions. The table shows each setting and its status. The pack masks
  reporting addresses in both actual and expected values.

We tested these changes with simulated responses on Maester 3.0.0, 3.1.0-rc04 and the source of 3.1.0-rc37
(`1469c0149`). We also ran 1006, 1012, 1017 and 1018 read-only on a live tenant. See Verification in the
README for the limits.

## 0.3.2

All parent IDs are unchanged. As before, 70 of the 324 entries have a test. The pack still requires Maester 3.0 or later.

- Require readable directory inventories, role assignments and review decisions. Missing accounts, hidden
  groups and uncertain Conditional Access coverage can prevent a pass. Group exclusions are counted
  separately.
- Evaluate Intune assignments, filters, App Control base and supplemental policies, device cleanup and
  pilot rings. Read ring targets through Graph beta. Allow five minutes for device sync clock differences.
- Check protected items, excluded disks and the shortest applicable retention. Require an exact redundancy
  setting. Include App Service slots and flag incomplete Azure network data. Keep resource IDs for paging.
- Count distinct enabled alerts with notifications, ignore unlinked custom malware policies and check the
  ORCA prerequisite on Maester 3.0. Read successful simulation runs, campaign targets and exclusions.
  Review adaptive retention scopes and excluded item classes.
- Check domain controllers against the forest inventory and exclude managed service accounts from the local
  computer check. Incomplete linked GPO reports prevent a pass. A clean SYSVOL scan needs investigation
  while AD-GPOREP-19 is still separate.
- Allow the emergency access exceptions and two directory synchronization roles in 1073. Resolve
  emergency accounts declared by user principal name. Other exclusions can still limit coverage.
- Keep the sync verdict if the cleanup rules cannot be read. Ignore unset network protection and
  unrelated Defender settings. Retry Intune intents by profile if the combined request returns HTTP 400.
  Request up to 999 members per page for update rings. Check the visibility of empty exclusion groups.
- Read settings in legacy Intune profiles that can reach a workstation. Flag incomplete device records.
  Recognise App Control in Endpoint protection profiles and flag older policy templates for review.
- Exclude reviews limited to service principals and use a culture-independent date in sign-in queries.
  Check restricted authentication strengths and active PIM assignments missing from the member list.
  A policy found only in Graph beta can call for investigation. Only v1.0 can establish coverage.
- On Maester 3.0, verify that an included ring meets the deadline in 1028. In 1049 check multiple
  diagnostic settings directly on both versions. Distinguish access denials from service errors.
- Check Azure Files vault retention separately from snapshots. Match tag values case-sensitively and
  allow `/` and `&`. Only a connected cross-environment peering counts as a direct link.
- Skip 1063 on HTTP 401 or 403 when reading runs. Report other request failures as errors. An unreadable
  run status or successful start time still calls for investigation if no other activity qualifies.
- Match native results by ID. Only a diagnostic entry starting with uppercase `ERROR:` followed by a space
  invalidates a pass. A failure keeps its verdict and shows a warning. Distinguish access denials from
  service errors and clarify what delegated checks read.
- Verified on simulated data with Maester 3.0.0 and 3.1.0-rc04. The revised AD checks still need
  real-domain validation.

**Tests whose verdict can change** (numbers after `MP.NIS2.`)

- Test-specific rules and prerequisites affect 1003, 1014–1015, 1020–1021, 1023, 1025, 1028, 1033,
  1039, 1044–1049, 1052–1053 and 1059–1076.
- Shared handling of native results, errors and diagnostics affects 1001–1035, 1037–1041, 1043,
  1049–1058 and 1074–1076.

## 0.3.1

All parent IDs are unchanged. As before, 70 of the 324 entries have a test. The pack still requires Maester 3.0 or later.

- 1023 uses the alert notification check when available and checks the same settings locally otherwise. 1033 checks
  malware quarantine locally on every version. **False pass fixed**. With no enabled anti-malware policy, the
  quarantine check now returns `Skipped`, including on Maester 3.0. Another failed check still fails the test.
- 1074 accepts the combined Group Policy check once Maester confirms the merge. 1076 checks computer accounts
  outside the domain controllers locally when the separate check is missing. Managed service accounts stay out.
- 1029 now covers legacy authentication and the device code flow on all versions. Its title and reading change.
  It no longer tests the MSOnline module. A failure confined to that module no longer affects the result.
- 1006, 1012, 1017, 1018 and 1051 require the expected CIS v7 benchmark version and function. If the ID now
  means something else in CIS v8, the test is skipped with a reason until its mapping is updated.
- 1002 follows the guest expiration function from 7.2.9 to 7.2.8. Clarified the scope of the legacy client,
  device, device code and mail authentication checks. Mixed results identify the checks performed by the pack.
- We verified the changes to Active Directory parent checks 1074 and 1076 with simulated data. Verification on a real domain is still pending.

## 0.3.0

The other twelve sections of the Annex join section 11, in two frameworks, with 49 tests on the Microsoft side, 20 of
them reading the tenant themselves; seven Active Directory tests, the whole of section 11 back, and texts that say from
the first lines what a result covers and how each test was verified: 70 of the 324 entries have a test.

- The frameworks list the 324 catalogue entries of the 13 sections: `eu-2024-2690` those of sections 3, 4, 6, 8, 9, 11
  and 12, and `eu-2024-2690-part2` those of sections 1, 2, 5, 7, 10 and 13, as Maester shows a framework in full on a
  coverage page only up to 300 entries. Azure, virtual networks included, is part of the Microsoft environment; the 11
  entries that lie outside it, such as the physical security of premises, carry the title Outside the Microsoft
  environment: evidenced outside this pack.
- Banner: one dot per catalogue entry (324), in 13 columns, one per section. Bright: the 70 entries with a test. Medium:
  the 55 Microsoft-side entries without a test. Faint: the 199 organisational entries and entries outside the Microsoft
  environment.
- `MP.NIS2.1022`, 3.2.1, 3.2.3(e): the unified audit log records user and admin activity across Microsoft 365, through
  `CIS.M365.3.1.1`. Partial, and an interpretation.
- `MP.NIS2.1023`, 3.2.2: alert policies of Microsoft Defender for Office 365 have notifications set, and the alerts of
  automated investigation are on, through `CISA.MS.EXO.16.1` and `ORCA.242`. Partial, and an interpretation.
- `MP.NIS2.1024`, 3.2.3(c): mailbox auditing is on, user mailboxes audit the recommended actions, and no account
  bypasses it, through `CIS.M365.6.1.1`, `CIS.M365.6.1.2` and `CIS.M365.6.1.3`. Partial, and an interpretation.
- `MP.NIS2.1025`, 3.2.4: notifications of the assignment and activation of highly privileged roles, and of high-risk
  users, go to recipients set in the tenant, through `CISA.MS.AAD.7.7`, `CISA.MS.AAD.7.8`, `CISA.MS.AAD.7.9` and
  `CISA.MS.AAD.2.2`. Partial, and an interpretation.
- `MP.NIS2.1026`, 3.5.2(a): zero-hour auto purge acts on phishing, malware and spam after delivery, and on threats in
  Teams messages, through `ORCA.120.1`, `ORCA.120.2`, `ORCA.120.3` and `CIS.M365.2.4.4`. Partial, and an interpretation.
- `MP.NIS2.1027`, 6.3.2(b): Microsoft Intune marks devices with no compliance policy as not compliant, through
  `CIS.M365.4.1`. Partial, and an interpretation.
- `MP.NIS2.1028`, 6.6.1(a): a Windows update ring installs quality updates within the number of days the entity sets,
  through `ASD.ISM-1695`. Partial, and an interpretation.
- `MP.NIS2.1029`, 6.7.2(f): legacy authentication, the device code flow and the MSOnline PowerShell module are blocked,
  through `CIS.M365.5.2.2.3`, `CIS.M365.5.2.2.12` and `MT.1185`. Partial, and an interpretation.
- `MP.NIS2.1030`, 6.7.2(f): SMTP AUTH is off and Direct Send submissions are rejected in Exchange Online, through
  `CIS.M365.6.5.4` and `CIS.M365.6.5.5`. Partial, and an interpretation.
- `MP.NIS2.1031`, 6.7.2(g): access needs a compliant or hybrid joined device, joining devices to Microsoft Entra ID is
  restricted, and security information is registered from a compliant device, through `CIS.M365.5.2.2.9`,
  `CIS.M365.5.1.4.1` and `CIS.M365.5.2.2.10`. Partial, and an interpretation.
- `MP.NIS2.1032`, 6.7.2(k): SPF, DKIM and DMARC are deployed for the accepted domains, through `CIS.M365.2.1.8`,
  `CIS.M365.2.1.9` and `CIS.M365.2.1.10`. Partial, and an interpretation.
- `MP.NIS2.1033`, 6.9.1: Exchange Online filters risky attachment types, only administrators release quarantined
  malware, and Safe Attachments covers SharePoint, OneDrive and Teams, through `CIS.M365.2.1.2`, `CISA.MS.EXO.10.2` and
  `CIS.M365.2.1.5`. Partial.
- `MP.NIS2.1034`, 6.9.1: files found infected in SharePoint and OneDrive cannot be downloaded, through `CIS.M365.7.3.1`.
  Partial.
- `MP.NIS2.1035`, 6.9.2: Intune turns on Defender Antivirus real-time, cloud and network protection, and attack surface
  reduction rules, through `MT.1153`, `MT.1150`, `MT.1165` and `MT.1178`. Partial, and an interpretation.
- `MP.NIS2.1037`, 9.2(a): an Intune policy for Windows sets BitLocker to full disk encryption, through `MT.1123`.
  Partial, and an interpretation.
- `MP.NIS2.1038`, 9.2(c): owners cannot recover the BitLocker keys of their own devices in self-service, through
  `CIS.M365.5.1.4.6`. Partial, and an interpretation.
- `MP.NIS2.1039`, 9.2(c): no app registration certificate is valid for longer than the number of days the entity sets,
  through `MT.1198`. Partial, and an interpretation.
- `MP.NIS2.1040`, 12.1.1, 12.1.2(a): a sensitivity label policy is published, through `CIS.M365.3.3.1`. Partial, and an
  interpretation.
- `MP.NIS2.1041`, 12.2.2(c): data loss prevention policies are on, for Microsoft Teams too, through `CIS.M365.3.2.1` and
  `CIS.M365.3.2.2`. Partial, and an interpretation.
- `MP.NIS2.1043`, 12.4.1: an Intune clean-up rule hides devices that stop checking in, through `MT.1053`. Partial, and
  an interpretation.
- `MP.NIS2.1049`, 3.2.5: a diagnostic setting exports the Microsoft Entra log categories that the entity names, through
  `CISA.MS.AAD.4.1`. Partial, and an interpretation.
- `MP.NIS2.1050`, 3.2.5: a diagnostic setting exports the audit logs of Microsoft Intune, through `MT.1100`. Partial,
  and an interpretation.
- `MP.NIS2.1051`, 3.3.1: users can report suspicious messages and chats to a mailbox of the organisation, through
  `CIS.M365.8.6.1`. Partial.
- `MP.NIS2.1052`, 4.2.2(d): soft delete protects the backup copies of every Recovery Services vault, through `MT.1065`.
  Partial, and an interpretation.
- `MP.NIS2.1053`, 6.7.2(f): SMBv1 is disabled on every domain controller that answers over PowerShell remoting, through
  `AD-DC-02`. Partial, and an interpretation.
- `MP.NIS2.1054`, 6.2.2(c): Azure DevOps limits what pipelines can reach and run, through `AZDO.1015`, `AZDO.1016`,
  `AZDO.1017`, `AZDO.1018`, `AZDO.1022`, `AZDO.1023` and `AZDO.1025`. Partial, and an interpretation.
- `MP.NIS2.1055`, 6.2.2(c): Azure DevOps restricts personal access tokens and SSH keys, through `AZDO.1031`,
  `AZDO.1032`, `AZDO.1033`, `AZDO.1035`, `AZDO.1036` and `AZDO.1037`. Partial, and an interpretation.
- `MP.NIS2.1056`, 6.2.2(d): Azure DevOps enrols every Git repository in secret, dependency and code scanning, through
  `AZDO.1039`, `AZDO.1040`, `AZDO.1041`, `AZDO.1042`, `AZDO.1043` and `AZDO.1044`. Partial, and an interpretation.
- `MP.NIS2.1057`, 6.2.2(c): the GitHub organisation limits who creates repositories and teams, and sets strict base
  permissions, through `CIS.GH.1.2.2`, `CIS.GH.1.3.2` and `CIS.GH.1.3.8`. Partial, and an interpretation.
- `MP.NIS2.1058`, 3.2.3(f), 3.2.5: Azure DevOps logs audit events and streams them out of the organisation, through
  `AZDO.1002` and `AZDO.1010`. Partial, and an interpretation.
- `MP.NIS2.1074`, 11.6.2(b): no Group Policy object holds a cpassword or a common default password in SYSVOL, through
  `AD-GPOREP-17` and `AD-GPOREP-19`. Partial, and an interpretation.
- `MP.NIS2.1075`, 11.3.2(b): the built-in Administrator account of the domain has no service principal name, through
  `AD-SPN-12`. Partial, and an interpretation.
- `MP.NIS2.1076`, 11.3.2(c): no account outside the domain controllers is trusted for unconstrained delegation, through
  `AD-DCOMP-02` and `AD-USER-29`. Partial, and an interpretation.
- `MP.NIS2.1044`, 6.10.2(c): no vulnerability rated Critical and published longer ago than the number of days the entity
  sets is open on onboarded devices, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an
  interpretation.
- `MP.NIS2.1045`, 8.1.3: an attack simulation completed within the number of days the entity sets, a test of this pack,
  as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1046`, 11.2.3: an access review ended with decisions within the number of days the entity sets, a test of
  this pack, as no check of Maester 3.0.0 reads this. Partial.
- `MP.NIS2.1047`, 11.3.2(d): successful sign-ins of the holders of highly privileged roles come only from the
  administration workstations the entity designates, a test of this pack, as no check of Maester 3.0.0 reads this.
  Partial, and an interpretation.
- `MP.NIS2.1048`, 12.4.1: every device that Intune manages synced within the number of days the entity sets, a test of
  this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1059`, 6.7.2(e), 11.4.2(a), 11.4.2(b): Microsoft Intune configures application control, the firewall and
  network protection on every administration workstation the entity designates, a test of this pack, as no check of
  Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1060`, 4.2.1, 4.2.2(b): every Azure virtual machine is protected by Azure Backup, when the entity backs them
  up with it, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation; the
  Microsoft 365 part of these points, mailboxes, OneDrive and sites, is not tested yet: Microsoft documents its Backup
  Storage APIs for registered backup applications, and in the lab Microsoft Graph refused the protection units with a
  403, delegated and app-only, with the service active.
- `MP.NIS2.1061`, 1.1.1(h), 12.2.2(b): Microsoft Purview retention policies keep each location the entity names for at
  least the period it sets, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an
  interpretation.
- `MP.NIS2.1062`, 1.1.1(f), 10.1.1: a Conditional Access policy requires users to accept the terms of use agreement that
  the entity names, with only the admitted exclusions, a test of this pack, as no check of Maester 3.0.0 reads this.
  Partial, and an interpretation.
- `MP.NIS2.1064`, 4.2.2(f): every Azure Backup policy in use configures a retention at least as long as the number of
  days the entity sets, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1065`, 6.6.1(b): the Windows update rings of Intune give quality updates to the pilot group the entity names
  before the other devices, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an
  interpretation.
- `MP.NIS2.1063`, 8.1.2(a), 10.1.2(a): attack simulation training ran a simulation automation, or assigned a training
  campaign to all users, within the number of days the entity sets, a test of this pack, as no check of Maester 3.0.0
  reads this. Partial, and an interpretation.
- `MP.NIS2.1066`, 6.7.2(h): every current member of the service provider group the entity names holds the membership for
  a set time, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1067`, 6.8.2(c): Azure resources with the tag the entity uses for critical systems have no public network
  access of their own, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1068`, 6.8.2(h): no virtual network peering and no Azure Backup vault links the production subscriptions the
  entity names with its development and test subscriptions, a test of this pack, as no check of Maester 3.0.0 reads
  this. Partial, and an interpretation.
- `MP.NIS2.1069`, 9.2(b): Azure storage accounts, SQL servers, web apps, Service Bus and Event Hubs namespaces refuse
  TLS versions older than the one the entity sets, a test of this pack, as no check of Maester 3.0.0 reads this.
  Partial, and an interpretation.
- `MP.NIS2.1070`, 11.3.3: an access review of privileged Microsoft Entra roles ended with decisions within the number of
  days the entity sets, a test of this pack, as no check of Maester 3.0.0 reads this. Partial.
- `MP.NIS2.1071`, 1.2.5: no user holds two Microsoft Entra roles that the entity declares incompatible, active or
  eligible, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1072`, 4.2.2(c): Azure backup vaults keep their copies with at least the storage redundancy the entity sets,
  a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an interpretation.
- `MP.NIS2.1073`, 11.6.2(a), 11.7.2: Conditional Access requires, for each class of assets the entity declares, at least
  the authentication strength it sets, a test of this pack, as no check of Maester 3.0.0 reads this. Partial, and an
  interpretation.
- Twenty settings for these tests: `Nis2.CriticalVulnerabilityDays` and `Nis2.DeviceSyncDays`, from 1 to 365 days,
  `Nis2.AttackSimulationIntervalDays`, `Nis2.AccessReviewIntervalDays`, `Nis2.PrivilegedAccessReviewDays` and
  `Nis2.AwarenessIntervalDays`, from 1 to 730 days, `Nis2.AdminWorkstationGroupId`, the object ID of a group of devices,
  `Nis2.BackupScopes`, the scopes backed up with Azure Backup, `Nis2.RetentionPeriods`, the retention period of each
  location, `Nis2.SecurityPolicyAgreementId`, the object ID of a terms of use agreement, `Nis2.BackupRetentionDays`,
  from 1 to 36500 days, `Nis2.UpdatePilotGroupId`, the object ID of the group that receives updates first,
  `Nis2.ServiceProviderGroupId`, the object ID of the group of service providers, `Nis2.CriticalResourceTag`, the tag of
  critical Azure resources, `Nis2.SubscriptionEnvironments`, the production and development and test subscriptions,
  `Nis2.MinimumTlsVersion`, the oldest TLS version accepted, 1.2 or 1.3, `Nis2.IncompatibleRoles`, the pairs of
  Microsoft Entra roles kept apart, `Nis2.BackupStorageRedundancy`, the least redundancy of backup vaults,
  `Nis2.AuthenticationStrengthByClass`, the authentication strength of each class of assets, and
  `Nis2.EntraLogCategories`, the Microsoft Entra log categories to keep, with five by default. `MP.NIS2.1045` and
  `MP.NIS2.1063` need AttackSimulation.Read.All, `MP.NIS2.1062` Agreement.Read.All and AgreementAcceptance.Read.All,
  `MP.NIS2.1047`, `MP.NIS2.1066` and `MP.NIS2.1071` PrivilegedEligibilitySchedule.Read.AzureADGroup, and `MP.NIS2.1066`
  PrivilegedAssignmentSchedule.Read.AzureADGroup: five permissions that Maester does not ask for by default.
- Two more settings without defaults: `Nis2.PatchInstallDays`, from 1 to 365 days, and
  `Nis2.AppCertificateValidityDays`, from 1 to 3650 days. The pack now also uses Security & Compliance PowerShell,
  Microsoft Teams, Azure, Azure DevOps and GitHub.
- `MP.NIS2.1019`, 11.6.2(c): password of the krbtgt account changed within the interval that `Nis2.KrbtgtRotationDays`
  declares, through `AD-KRBTGT-01`. Partial, and an interpretation: the check reads one credential of the domain, for
  one of the three cases that the point names.
- `MP.NIS2.1020`, 11.6.2(b): default domain password policy without reversible encryption, through `AD-PWDPOL-05`.
- `MP.NIS2.1021`, 11.5.4: no enabled computer account unused longer than `Nis2.ComputerInactiveDays` declares, through
  `AD-DCOMP-06`. It asks for investigation, never fails, and lists an enabled computer that has never logged on whatever
  the period.
- Two settings without defaults: `Nis2.KrbtgtRotationDays`, from 1 to 3650 days, and `Nis2.ComputerInactiveDays`, from
  14 to 365 days. The pack now uses Active Directory, which Maester connects only when `Connect-Maester -Service
  ActiveDirectory` names it; without it, Maester reports the Active Directory tests as Not run.
- Section 11 is back in full in `eu-2024-2690`, with its 41 catalogue entries. The 11 that only organisational measures
  can meet have no test and the title Organisational: evidenced outside this pack, which the report of Maester
  3.1.0-preview20 and later shows where an untested entry shows No Maester test yet; 11.1.2(c), mixed, is not tested
  yet. The names of the frameworks say Microsoft-side technical evidence.
- The README says from its first lines what the pack does not cover, what a result covers and against what each test was
  run. Each test page ends what a pass supports with what the run does not read, and the result text of each test says
  it too.
- Each test title in the README gives the strength of the link, direct or partial, and interpretation where the link is
  our reading of the point. The README gains the mapping rules, the entries without a test and what to show for them,
  the verification of each test, the mapping changes, where the data goes and what to keep from a run; the pages of nine
  tests say which portal export to keep.
- The repository checks the pack on every push, with `Test-MtPack` and the counts quoted in its texts, and each week on
  the latest preview of Maester. The form for a result that looks wrong asks for the tenant type and what the portal
  shows.

## 0.2.0

Twelve tests for eleven more points of section 11, and a framework limited to the Microsoft side of the section: with
the six tests of 0.1.x, 17 of the 29 Microsoft-side entries have a test.

- `MP.NIS2.1007`, 11.2.2(a): users cannot register applications unless a role allows it, through `CIS.M365.5.1.2.2`.
- `MP.NIS2.1008`, 11.2.2(a): user consent to applications turned off or limited to the low-risk or recommended
  policy, through `EIDSCA.AP08`. Skipped with Microsoft's default consent settings.
- `MP.NIS2.1009`, 11.2.2(c): approval to activate Global Administrator and Privileged Role Administrator, through
  `CIS.M365.5.3.4` and `CIS.M365.5.3.5`.
- `MP.NIS2.1010`, 11.2.2(c): admin consent workflow with notified reviewers, through `CISA.MS.AAD.5.3`.
- `MP.NIS2.1011`, 11.2.2(f) and 11.5.2(d): Microsoft 365 unified audit log turned on, through `CIS.M365.3.1.1`.
- `MP.NIS2.1012`, 11.3.2(a): multifactor authentication or an authentication strength for the administrative roles,
  through `CIS.M365.5.2.2.1`.
- `MP.NIS2.1013`, 11.4.1: compliant or hybrid joined device among the grant controls for the administrative roles,
  through `MT.1014`.
- `MP.NIS2.1014`, 11.4.2(c): multifactor authentication among the grant controls for Azure management, through
  `MT.1008`.
- `MP.NIS2.1015`, 11.5.3: sign-in blocked for shared mailboxes, through `CIS.M365.1.2.2`.
- `MP.NIS2.1016`, 11.6.1: legacy authentication blocked, through `CIS.M365.5.2.2.3`.
- `MP.NIS2.1017`, 11.6.2(c): multifactor authentication and password change for high user risk, through
  `CIS.M365.5.2.2.6`. A policy that requires risk remediation fails the check.
- `MP.NIS2.1018`, 11.6.3: phishing-resistant authentication for the administrative roles, through
  `CIS.M365.5.2.2.5`.
- The framework file keeps the 29 leaf entries of section 11 that a Microsoft environment can show, out of 41: an
  entry stays when it is technical on the Microsoft side or mixed. The 12 entries that only organisational measures
  can meet, all of 11.1 among them, are left out and are evidenced outside the pack.
- The banner shows the 29 entries of the framework, by sub-section.
- The Conditional Access tests follow the rule of `MP.NIS2.1006`: the users, groups and guest or external user types
  that a policy excludes, and an application filter, are not evaluated, and each test page says so.
- The pack now uses Exchange Online, for `MP.NIS2.1011` and `MP.NIS2.1015`. App-only, the app gets the Exchange
  Online roles View-Only Configuration and View-Only Recipients, with no Microsoft Entra role, as the README
  describes. All 18 tests were run app-only that way and gave the same results as delegated.
- The pages of the six tests of 0.1.x point to the result under What Maester found, where the report shows it. Those
  of `MP.NIS2.1003` and `MP.NIS2.1005` state more closely what a pass shows, and that of `MP.NIS2.1006` how its grant
  controls combine. The settings say that a test is skipped when it gets no value. No change to the checks that the
  tests run, to the helper or to the settings themselves.

## 0.1.1

- `Support.Tests` in the guide points to the issues of this repository instead of Maester's: the pack page showed
  Maester's open issues as this pack's. Problems with the logic of a check still go to Maester, as the README says.
- The 0.1.0 entries for `MP.NIS2.1003` and `MP.NIS2.1005` match the release notes of v0.1.0.
- No change to the tests or their results.

## 0.1.0

First release: six tests that report Maester checks as technical evidence for points of section 11 (access
control) of the Annex to Commission Implementing Regulation (EU) 2024/2690.

- `MP.NIS2.1001`, 11.3.2(c): privileged Microsoft Entra directory roles, through `CIS.M365.5.3.1`.
- `MP.NIS2.1002`, 11.2.2(d): guest access in scope and in duration, through `CISA.MS.AAD.8.1` and `CIS.M365.7.2.9`.
- `MP.NIS2.1003` (preview), 11.5.4: enabled accounts with no interactive sign-in attempt within the period set by
  `Nis2.InactiveDays`, through `DISA.V-270204`.
- `MP.NIS2.1004`, 11.6.2(d): smart lockout threshold, through `CIS.M365.5.2.3.8`.
- `MP.NIS2.1005` (preview), 11.6.2(e): idle session timeout of Microsoft 365 web apps, through `DISA.V-273867`.
- `MP.NIS2.1006`, 11.7.1: multifactor authentication for all users and all cloud apps, through
  `CIS.M365.5.2.2.2`.
- The framework file lists the 41 leaf entries of section 11.
- Settings `Nis2.InactiveDays`, `Nis2.LockoutThreshold` and `Nis2.IdleSessionMinutes`, with no default.
- Requires Maester 3.0 or later.
