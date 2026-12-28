# NIS2 Implementing Regulation (EU) 2024/2690, technical evidence

A [Maester Pack](https://maester.dev/docs/packs) that maps Maester checks to the 13 sections of the Annex to [Commission
Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj): its two framework files
list all 324 entries of these sections, and its tests read only what a Microsoft environment can show. The Annex sets
the technical and methodological requirements of the cybersecurity risk-management measures of Article 21(2) of
Directive (EU) 2022/2555 (NIS2).

**What this pack does not cover.** It does not cover the whole Regulation. Of the 324 entries of the 13 sections, 125
are ones a Microsoft environment can show, and 70 of those have a test. The organisational entries, such as policies,
reviews and records, and the entries that lie outside the Microsoft environment, such as premises and physical
equipment, have no test in the pack: an entity evidences them by other means. A run with no failure does not mean that
the Regulation, or even one of these sections, is met.

**What a result covers.** A result covers the Microsoft tenant that the run connects to and, for the Active Directory
tests, the domain that the run reads. Where an organisation also uses other identity providers, directories, tenants or
systems, and a person can hold several accounts, each of those perimeters has to be evidenced for the same points by
other means: a passing test here says nothing about them.

**Version 0.4.0.** Tests 1006, 1012, 1017, 1018 and 1051 now support CIS Microsoft 365 v7 and v8.
The same policy can give different results across editions. See [Maester 3.x and the CIS edition](#maester-3x-and-the-cis-edition)
and [Verification](#verification). Compare runs by parent ID. Tests 1017 and 1051 have new titles.
The minimum Maester version remains 3.0.

A native result must match the requested ID.
The pack checks each entry in a child's `Diagnostics` separately. Only the exact prefix `ERROR:` (uppercase, followed by a space)
changes `Passed` to `Error`. A failure remains a failure and includes a warning. Check the
service connection and roles if a required command is missing.

**Earlier versions.** Every test was run on 14 December 2026 against a live Microsoft 365 tenant used as a lab, delegated and app-only, and
the Active Directory tests against a lab domain on Windows Server, read over LDAPS with a domain account without
privilege, except `MP.NIS2.1053`, seen with a domain administrator account. App-only, the tests of Azure DevOps,
Microsoft Teams and SharePoint Online were skipped, without those connections. The [Verification](#verification) section
says which runs saw each test, what was seen besides a verdict, and what was read in the code only.

A result is technical evidence for the points its test names, in the scope its checks read. It is not an assessment and
never says that an organisation complies: whether a point applies to an entity, and is met, is decided outside Maester.
This pack is not made by the European Commission or ENISA.

## Who the Regulation applies to

The Regulation applies to the providers listed in its Article 1 that fall within the scope of NIS2: DNS service
providers, TLD name registries, cloud computing, data centre and content delivery network providers, managed
service providers, managed security service providers, providers of online market places, of online search
engines and of social networking services platforms, and trust service providers. Other NIS2 entities may use the
Annex as a voluntary reference: their obligations come from the national legislation that transposes the
Directive and from any other EU rules that apply to them.

## Install and run

```powershell
Install-MtPack julien-ly/maester-pack-nis2
Connect-Maester -Service Graph, ExchangeOnline, SecurityCompliance, SharePointOnline, Teams, Azure, ActiveDirectory, `
    AzureDevOps, GitHub -SharePointClientId '<client ID>' -ActiveDirectoryDomain '<domain>' `
    -ActiveDirectoryServer '<domain controller>' -AzureDevOpsOrganization '<organisation>' `
    -GitHubOrganization '<organisation>'
Invoke-Maester -Pack NIS2 -SkipBuiltIn
```

Maester holds a new release back for 72 hours by default. Until then, `Install-MtPack` installs the newest release
that is at least 72 hours old and names the newer one: `-Version <tag> -IncludeRecent` installs that one, and in a
console you confirm it by typing the pack code, `NIS2`. When no release is 72 hours old yet, it offers the newest and
asks for the code too.

`-SharePointClientId` is the client ID of the app registration that Maester uses for SharePoint Online: see [Connect to
SharePoint Online](https://maester.dev/docs/connect-maester#connect-to-sharepoint-online-optional). Exchange Online,
through the ExchangeOnlineManagement module, is needed for `MP.NIS2.1011`, `MP.NIS2.1015`, `MP.NIS2.1022` to
`MP.NIS2.1024`, `MP.NIS2.1026`, `MP.NIS2.1030`, `MP.NIS2.1032`, `MP.NIS2.1033` and `MP.NIS2.1051`, and Security &
Compliance PowerShell, through the same module, for `MP.NIS2.1023`, `MP.NIS2.1040`, `MP.NIS2.1041` and `MP.NIS2.1061`:
without them, and with Maester's service checks on, as they are by default, Maester skips these tests. Connect all the
services to the same tenant: `MP.NIS2.1015` matches the shared mailboxes of Exchange Online with their accounts in
Microsoft Graph. Active Directory is needed for `MP.NIS2.1019` to `MP.NIS2.1021`, `MP.NIS2.1053` and `MP.NIS2.1074` to
`MP.NIS2.1076`: Maester connects it only when `-Service` names it, with the domain and a domain controller, and
otherwise reports these tests as Not run (`OptInServiceNotConnected`), not as skipped; without Active Directory, leave
it out of `-Service`. Maester reads the domain over LDAPS, on port 636, or on Windows with StartTLS, on port 389; add
`-ActiveDirectoryCredential` when the session does not run as a domain account. `-SkipBuiltIn` runs this pack only.
Naming the pack with `-Pack` runs all its tests, the preview tests `MP.NIS2.1003` and `MP.NIS2.1005` included, without
`-IncludePreview`, and the run needs no more than Maester's default Microsoft Graph permissions, except
AttackSimulation.Read.All for `MP.NIS2.1045` and `MP.NIS2.1063`, which are skipped without it,
PrivilegedEligibilitySchedule.Read.AzureADGroup for `MP.NIS2.1047` and `MP.NIS2.1071` when a role-assignable group holds
one of the roles they read, Agreement.Read.All and AgreementAcceptance.Read.All for `MP.NIS2.1062`, which reports the
agreement and its acceptances as not read without them, and PrivilegedAssignmentSchedule.Read.AzureADGroup and
PrivilegedEligibilitySchedule.Read.AzureADGroup for `MP.NIS2.1066`, which is skipped without them. Connect-Maester does
not ask for these five: delegated, consent them once for the app that Maester signs in with, for example with
`Connect-MgGraph -Scopes ((Get-MtGraphScope) + 'AttackSimulation.Read.All')`, and Microsoft Entra ID includes them in
the tokens of later connections; app-only, give them to the app. A pack that runs without being named, with `-AllPacks`
or because the config turns it on with `"Enabled": true`, leaves its preview tests out unless their IDs are named or
`-IncludePreview` is set. With `-IncludePreview`, Maester also requires the Microsoft Graph permissions of its own
preview tests, which `Connect-Maester -IncludePreview` asks for.

Azure, through the Az.Accounts module, is needed for `MP.NIS2.1049`, `MP.NIS2.1050`, `MP.NIS2.1052`, `MP.NIS2.1060`,
`MP.NIS2.1064`, `MP.NIS2.1067` to `MP.NIS2.1069` and `MP.NIS2.1072`; Microsoft Teams, through the MicrosoftTeams module,
for `MP.NIS2.1051`; Azure DevOps, through the community ADOPS module, which Maester does not install, for `MP.NIS2.1054`
to `MP.NIS2.1056` and `MP.NIS2.1058`; and GitHub, through the Maester GitHub App or a token, for `MP.NIS2.1057`. In the
lab, Azure DevOps and GitHub were read with a token of an account that administers the organisation: the least privilege
these tests need is not established. Without them, Maester skips these tests; leave out of `-Service` the services that
the entity does not use, with their parameters. `MP.NIS2.1053` also reads each domain controller over PowerShell
remoting: run it from a machine that the domain controllers accept, such as a member of the domain.

In an interactive terminal, the live view of Maester 3.0.0 gets its counts wrong during a run of this pack: the
checks that the tests run through `Invoke-MtTest` take it over, so it lists them as running tests, and its total can
drop to 1 and end at 2 of 1. The summary at the end of the run and the report are right. With `-OutputMode Stream`,
Maester writes the summary without the live view.

## Settings

Points 11.6.2(d) and 11.6.2(e) leave a number and a period to the entity, and point 11.6.2(c) predefined intervals for
changing credentials. Point 11.5.4 asks that identities no longer needed be deactivated without delay, and the pack
looks for user accounts of Microsoft Entra ID and computer accounts of Active Directory left unused longer than a number
of days that you set. Point 6.6.1(a) asks that security patches be applied within a reasonable time, and point 9.2(c)
for key management that limits how long keys can be used: the pack reads Windows update rings and the certificates of
app registrations against periods that you set. Point 11.2.3 asks that access rights be reviewed at planned intervals,
which the entity sets. Points 6.10.2(c), 8.1.3 and 12.4.1 set no period: the days that you declare for them are your own
criteria for the indicators that tests of the pack read, not periods of the Regulation. Point 11.3.2(d) needs the list
of your administration workstations. The other settings name what the tests of the other sections cannot know: your
groups, tags, subscriptions, roles, locations and thresholds, each with the point it serves in the table below. Declare
your own values in the `GlobalSettings` of `maester-config.json`:

```
{
  "GlobalSettings": {
    "Nis2.InactiveDays": <days>,
    "Nis2.LockoutThreshold": <attempts>,
    "Nis2.IdleSessionMinutes": <minutes>,
    "Nis2.KrbtgtRotationDays": <days>,
    "Nis2.ComputerInactiveDays": <days>,
    "Nis2.PatchInstallDays": <days>,
    "Nis2.AppCertificateValidityDays": <days>,
    "Nis2.CriticalVulnerabilityDays": <days>,
    "Nis2.AttackSimulationIntervalDays": <days>,
    "Nis2.AccessReviewIntervalDays": <days>,
    "Nis2.AdminWorkstationGroupId": "<group object ID>",
    "Nis2.DeviceSyncDays": <days>,
    "Nis2.EntraLogCategories": [ "<category>" ],
    "Nis2.BackupScopes": [ "<scope>" ],
    "Nis2.RetentionPeriods": [ "<location>=<days>" ],
    "Nis2.SecurityPolicyAgreementId": "<agreement object ID>",
    "Nis2.BackupRetentionDays": <days>,
    "Nis2.UpdatePilotGroupId": "<group object ID>",
    "Nis2.AwarenessIntervalDays": <days>,
    "Nis2.ServiceProviderGroupId": "<group object ID>",
    "Nis2.CriticalResourceTag": "<tag name>=<tag value>",
    "Nis2.SubscriptionEnvironments": [ "<subscription ID>=Production", "<subscription ID>=NonProduction" ],
    "Nis2.MinimumTlsVersion": "<1.2 or 1.3>",
    "Nis2.PrivilegedAccessReviewDays": <days>,
    "Nis2.IncompatibleRoles": [ "<role template ID>|<role template ID>" ],
    "Nis2.BackupStorageRedundancy": "<ZoneRedundant or GeoRedundant>",
    "Nis2.AuthenticationStrengthByClass": [ "<application ID or group object ID>=<authentication strength ID>" ]
  }
}
```

| Setting | Point | What it holds | Passed to | Range |
| --- | --- | --- | --- | --- |
| `Nis2.InactiveDays` | 11.5.4 | Days without an interactive sign-in after which your policy deactivates an account. | `DISA.V-270204` as `MaximumInactiveDays` | 1 to 365 |
| `Nis2.LockoutThreshold` | 11.6.2(d) | Failed sign-ins after which your policy blocks a user. | `CIS.M365.5.2.3.8` as `MaximumLockoutThreshold` | 1 to 50 |
| `Nis2.IdleSessionMinutes` | 11.6.2(e) | Minutes of inactivity after which your policy ends a session. | `DISA.V-273867` as `MaximumIdleTimeoutMinutes` | 1 to 1440 |
| `Nis2.KrbtgtRotationDays` | 11.6.2(c) | Days after which your policy changes the password of the krbtgt account of the Active Directory domain. | `AD-KRBTGT-01` as `MaximumPasswordAgeDays` | 1 to 3650 |
| `Nis2.ComputerInactiveDays` | 11.5.4 | Days without a logon after which your policy deactivates a computer account of the Active Directory domain. | `AD-DCOMP-06` as `MaximumInactiveDays` | 14 to 365 |
| `Nis2.PatchInstallDays` | 6.6.1(a) | Days from the release of a quality update by which your policy has it installed on Windows workstations. | `ASD.ISM-1695` as `MaximumInstallDelayDays` | 1 to 365 |
| `Nis2.AppCertificateValidityDays` | 9.2(c) | Days of validity beyond which your key management policy does not allow a certificate of an app registration. | `MT.1198` as `MaximumValidityDays` | 1 to 3650 |
| `Nis2.EntraLogCategories` | 3.2.5 | Categories of Microsoft Entra logs that your logging policy keeps outside Microsoft Entra ID, such as AuditLogs and SignInLogs. | `MP.NIS2.1049` directly with two or more diagnostic settings, otherwise `CISA.MS.AAD.4.1` as `RequiredLogCategories` | List of category names; by default AuditLogs, SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs |
| `Nis2.CriticalVulnerabilityDays` | 6.10.2(c) | Days after its publication beyond which your policy counts a critical vulnerability still open on a device as not addressed. | Read by `MP.NIS2.1044` | 1 to 365 |
| `Nis2.AttackSimulationIntervalDays` | 8.1.3 | Days within which your awareness programme runs an attack simulation. | Read by `MP.NIS2.1045` | 1 to 730 |
| `Nis2.AccessReviewIntervalDays` | 11.2.3 | Days within which your access control policy has access rights reviewed. | Read by `MP.NIS2.1046` | 1 to 730 |
| `Nis2.AdminWorkstationGroupId` | 11.3.2(d), 6.7.2(e), 11.4.2(a), 11.4.2(b) | Object ID of the Microsoft Entra group whose device members are your administration workstations. | Read by `MP.NIS2.1047` and `MP.NIS2.1059` | Object ID of a group |
| `Nis2.DeviceSyncDays` | 12.4.1 | Days without a sync after which your inventory no longer counts a device managed by Intune as up to date. | Read by `MP.NIS2.1048` | 1 to 365 |
| `Nis2.BackupScopes` | 4.2.1, 4.2.2(b) | Scopes that your backup plan protects with Azure Backup: AzureVirtualMachines. | Read by `MP.NIS2.1060` | List of AzureVirtualMachines |
| `Nis2.RetentionPeriods` | 1.1.1(h), 12.2.2(b) | Minimum number of days that your documentation policy sets for each location, as Location=Days, the location among Exchange, SharePoint, OneDrive, Microsoft365Groups, TeamsChats and TeamsChannels, and the days from 1 to 36500. | Read by `MP.NIS2.1061` | List of Location=Days |
| `Nis2.SecurityPolicyAgreementId` | 1.1.1(f), 10.1.1 | Object ID of the Microsoft Entra terms of use agreement that presents your policy on the security of network and information systems. | Read by `MP.NIS2.1062` | Object ID of a terms of use agreement |
| `Nis2.BackupRetentionDays` | 4.2.2(f) | Minimum retention, in days, that your backup policies configure for their recovery points. | Read by `MP.NIS2.1064` | 1 to 36500 |
| `Nis2.UpdatePilotGroupId` | 6.6.1(b) | Object ID of the Microsoft Entra group whose devices test Windows quality updates before your other devices. | Read by `MP.NIS2.1065` | Object ID of a group |
| `Nis2.AwarenessIntervalDays` | 8.1.2(a), 10.1.2(a) | Days within which your awareness programme repeats its activities. | Read by `MP.NIS2.1063` | 1 to 730 |
| `Nis2.ServiceProviderGroupId` | 6.7.2(h) | Object ID of the Microsoft Entra group whose membership gives your service providers their access. | Read by `MP.NIS2.1066` | Object ID of a group |
| `Nis2.CriticalResourceTag` | 6.8.2(c) | Tag that marks your critical Azure resources, as Name=Value. | Read by `MP.NIS2.1067` | Tag, as Name=Value |
| `Nis2.SubscriptionEnvironments` | 6.8.2(h) | Your Azure subscriptions, each as SubscriptionId=Production or SubscriptionId=NonProduction, NonProduction standing for development and test. | Read by `MP.NIS2.1068` | List of SubscriptionId=Production or NonProduction |
| `Nis2.MinimumTlsVersion` | 9.2(b) | Minimum TLS setting your Azure services require, 1.2 or 1.3. | Read by `MP.NIS2.1069` | TLS version, 1.2 or 1.3 |
| `Nis2.PrivilegedAccessReviewDays` | 11.3.3 | Days within which your access control policy has the access rights of privileged accounts reviewed. | Read by `MP.NIS2.1070` | 1 to 730 |
| `Nis2.IncompatibleRoles` | 1.2.5 | Pairs of Microsoft Entra roles that your segregation of duties keeps apart, each as RoleTemplateId\|RoleTemplateId. | Read by `MP.NIS2.1071` | List of RoleTemplateId\|RoleTemplateId pairs |
| `Nis2.BackupStorageRedundancy` | 4.2.2(c) | Required storage redundancy your backup copies need, ZoneRedundant or GeoRedundant. | Read by `MP.NIS2.1072` | Redundancy, ZoneRedundant or GeoRedundant |
| `Nis2.AuthenticationStrengthByClass` | 11.6.2(a), 11.7.2 | For each class of assets, TargetId=AuthenticationStrengthId: the application ID or group object ID that stands for the class, and the authentication strength it needs. | Read by `MP.NIS2.1073` | List of TargetId=AuthenticationStrengthId |

The Regulation sets none of these values, so the pack has no defaults, except for `Nis2.EntraLogCategories`: a test that
gets no value is skipped, and its reason names the setting and the line to add. For the numeric settings, a value
outside the range ends the test in error, and a value that is not a whole number, such as a quoted number, stops the run
before any test; both messages name the setting. For the other settings, a value that the pattern of the setting refuses
ends the test in error, with the message of PowerShell, which names the parameter. `Nis2.AdminWorkstationGroupId` takes
the object ID of a group, in the form of a GUID, and `Nis2.EntraLogCategories` a list of Microsoft Entra log category
names. Without it, `MP.NIS2.1049` uses `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`,
`ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs`, the logs that point 3.2.3(b) and (d) name; a list in the
configuration replaces them.

`Nis2.ComputerInactiveDays` is separate from `Nis2.InactiveDays`, which counts the interactive sign-ins of Microsoft
Entra user accounts. It starts at 14 days because Microsoft documents that `lastLogonTimestamp` is updated only when its
value is 9 to 14 days older than the logon: below that, computers in use would be listed.

`MP.NIS2.1001`, `1047`, `1062` and `1073` also use Maester's `EmergencyAccessAccounts` setting. See
[Emergency access accounts](https://maester.dev/docs/configuration/emergency-access-accounts).

## How the pack works

- `tests/frameworks/eu-2024-2690.json` lists the 223 catalogue entries of sections 3, 4, 6, 8, 9, 11 and 12, and
  `tests/frameworks/eu-2024-2690-part2.json` the 101 of sections 1, 2, 5, 7, 10 and 13: Maester shows a framework in
  full on a coverage page only up to 300 entries. Tests exist only for entries that a Microsoft environment can show:
  technical on the Microsoft side, or mixed, part technical and part organisational or outside the tenant. Azure,
  virtual networks included, and the Active Directory domain are part of the Microsoft environment: an entry about them
  is technical or mixed, even where no test of the pack reads it yet. The 188 entries that only organisational measures
  can meet have no test and carry the `Title` `Organisational: evidenced outside this pack`; the 11 that lie outside the
  Microsoft environment, such as the protection of facilities against utility failures and the physical security of
  premises, carry `Outside the Microsoft environment: evidenced outside this pack`. An entity evidences both outside the
  pack. A catalogue entry is a point without sub-points or a lettered sub-point, such as `11.2.2(d)`; the roman
  subdivisions of a lettered sub-point, such as those of 9.2(c), are grouped under it, and a point that has sub-points
  is not listed itself, so it never shows up as untested beside them. Each entry has its `Id` and, in `Section`, the
  numbered Annex heading it sits under, such as `11.2 Management of access rights`, or `9 Cryptography` for section 9,
  which has no sub-sections; never the text of the point.
- `tests/suite.json` declares both frameworks. Each test names its point in `Control`, for example
  `eu-2024-2690:11.3.2(c)`, and gets it as its `Benchmark`. A test that names two points, `MP.NIS2.1011` (11.2.2(f) and
  11.5.2(d)), `MP.NIS2.1022` (3.2.1 and 3.2.3(e)) or `MP.NIS2.1040` (12.1.1 and 12.1.2(a)), gets the first as its
  `Benchmark`, and the report shows its result under both.
- The functions of Maester's built-in checks are not exported, so a pack cannot call them. A test of this pack runs the
  checks it relies on through the engine with `Invoke-MtTest -Id` (`helpers/Invoke-MtNis2BuiltInCheck.ps1`), passes them
  the values of the settings above, and reports their verdict under the points it names. When a test relies on several
  checks, all must pass, and the first rule that applies gives its result: a check failed, the test fails; a check ended
  in error, the test ends in error; a check did not reach a verdict, such as for a missing licence or connection, could
  not read what it needs because access was denied, or is missing from the installed Maester or does not take the
  setting passed to it, the test is skipped with a reason that names the check and the version of Maester, never failed;
  a check asks for investigation, so does the test; otherwise it passes. The result text, the skip reason or the error
  message gives the result of each check. The result text opens with what a pass supports and one sentence on what the
  run does not read, such as identities outside the Microsoft Entra tenant, devices that Microsoft Intune does not
  manage or, for the Active Directory tests, anything outside the domain except for the forest inventory in 1053.
- `MP.NIS2.1012`, `MP.NIS2.1017`, `MP.NIS2.1044` to `MP.NIS2.1048` and `MP.NIS2.1059` to `MP.NIS2.1073`
  read data through Maester's exported functions without running a built-in check.
- Each test takes the attributes of the checks it runs (product, severity, MITRE techniques, services, licences, preview
  status) and names only its points in `Control`; a test whose checks need different licences declares none, as the
  attribute accepts any one of a list, and each check is still skipped on its own licence, so a requirement that a check
  already maps to is not counted twice. One exception: `MP.NIS2.1002` declares Microsoft Graph only, so that a failure
  of `CISA.MS.AAD.8.1` still shows when SharePoint Online is not connected.
- Mapping rules. A test starts from the text of the point on EUR-Lex and names the point only when a pass is evidence
  for it, or for a stated part of it; a check that only deals with the same subject does not name it. It names the point
  that the check proves, prefers a check that reads the state of the tenant to one that reads a policy, gives no
  composite score, and says when the link is an interpretation. An entry that says what a policy or a plan must contain,
  such as 9.2, 12.2.2 or 12.3.2, is mixed when Microsoft settings apply that content. A test carries interpretation when
  what it reads stands in for what the point names: a setting for a result, a reference list for the decision of the
  entity, or a neighbouring measure. Its section says what stands in for what.
- Link strength. Each title under [Mapped checks](#mapped-checks) ends with one word: direct, when a pass is evidence
  for the point within the scope the checks read; partial, when it is evidence for the part of the point that the
  section names. Interpretation, after it, marks a link that is our reading of the point rather than what the point
  names, and the section says what the reading is. [Mapping changes](#mapping-changes) lists the changes, with their
  dates.

### Maester 3.x and the CIS edition

CIS v8 first shipped in the preview 3.1.0-rc36. Maester 3.0.0 uses CIS v7.

Tests 1006, 1012, 1017, 1018 and 1051 check the installed catalogue before reading policies. Each requires one
valid CIS entry with the expected ID, `cis-m365` framework, requirement, benchmark version (`7.0.0` or `8.0.0`)
and function. A missing, ambiguous or unsupported mapping gives `Skipped` with a reason. The module version
alone cannot identify the benchmark. On v8, 1006 also checks that the expected ASD test is available.

| Parent | CIS entry used to identify the edition | CIS v7 | CIS v8 |
| --- | --- | --- | --- |
| `MP.NIS2.1006` | 5.2.2.2 | CIS 5.2.2.2 | ASD.ISM-1504 |
| `MP.NIS2.1012` | 5.2.2.1 | Pack reads policies | Pack reads policies |
| `MP.NIS2.1017` | 5.2.2.6 | Pack reads policies | Pack reads policies |
| `MP.NIS2.1018` | 5.2.2.5 | CIS 5.2.2.5, 15 roles | CIS 5.2.2.5, readable assignments |
| `MP.NIS2.1051` | 8.6.1 | CIS 8.6.1, Teams and Outlook | CIS 8.6.1 for Teams, then the pack for Outlook |

For the four Conditional Access tests, one enabled policy must meet all the conditions. Several partial
policies cannot be combined. Only the two directory synchronisation roles may be excluded. Limits on
platforms, locations, devices, client types, risk or authentication flows disqualify the policy, except for
the user risk condition in 1017. Grant controls must apply together. User, group, guest and external user
exclusions do not decide these results. Review them separately, including emergency access accounts.

Maester 3.0.0 reads standalone policies. Maester 3.1.0-rc04 and the v8 build also read effective plan rules.
Disabled and report-only rules cannot qualify. If Maester warns that plans were unavailable, the result covers
only standalone policies. A denial of the entire policy inventory skips the test. A service error or an
inconsistent response gives `Error` unless a failure is already established.

On Maester 3.0.0, test 1028 checks for an inclusion within the update deadline before accepting a pass.
Test 1049 checks each category itself when there are two or more diagnostic settings, on both versions.
A source checkout of Maester `main` can report version 3.0.0 even with newer code. In that case, 1052
skips the vault check and 1028 still verifies ring assignments separately.

## Mapped checks

### MP.NIS2.1001 · 11.3.2(c) · partial

Runs [`CIS.M365.5.3.1`](https://maester.dev/docs/tests/CIS.M365.5.3.1).

**What the check evaluates.** The active assignments to privileged Microsoft Entra directory roles: users and
groups activate the role through Privileged Identity Management, a service principal's assignment has an end
date, and at most two emergency access accounts listed as users in `EmergencyAccessAccounts` keep a permanent
Global Administrator assignment.

**What a pass supports.** No privileged Microsoft Entra directory role is held through a standing assignment outside
these exceptions: the restriction part of the point, not that privileges are individualised. Identities and sign-ins
outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1002 · 11.2.2(d) · partial

Runs `CISA.MS.AAD.8.1` and the SharePoint guest expiration check. The pack looks for a single
`Test-MtCisSpoGuestAccessExpiry` under `CIS.M365.7.2.9` (v7) or `CIS.M365.7.2.8` (v8). Both checks must pass.

**What the checks evaluate.** Guests have limited or restricted access to Microsoft Entra directory objects; the
tenant-level guest expiry of SharePoint and OneDrive is on and set to 30 days, the shortest value the setting
accepts (30 to 730).

**What a pass supports.** By default, guest access is limited in scope in the directory, and in duration in SharePoint
and OneDrive. A guest with a directory role and a site with its own expiry setting are not read; access given before the
expiry was turned on gets no end date, a guest who is a site admin keeps access while they are one, and a guest can keep
access through a team or a security group. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts
in another identity provider or directory, are not read.

### MP.NIS2.1003 · 11.5.4 · partial

Runs [`DISA.V-270204`](https://maester.dev/docs/tests/DISA.V-270204), a preview check.

**What the check evaluates.** No enabled user account, member or guest, has gone longer than `Nis2.InactiveDays`
days without an interactive sign-in attempt, or has never signed in and was created longer ago. Emergency access
accounts are not left out.

The test is skipped if the query for enabled users returns no accounts or a user has no `accountEnabled` state.

**What a pass supports.** At the time of the run, no account left unused longer than the entity's period is still
enabled. Not when an account stopped being needed or how soon it was deactivated, nor the review, nor whether an account
still in use is still needed. The check reads the last interactive sign-in attempt, which a failed attempt also updates,
and does not flag an account with neither that date nor a creation date. Identities and sign-ins outside this Microsoft
Entra tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1004 · 11.6.2(d) · partial

Runs [`CIS.M365.5.2.3.8`](https://maester.dev/docs/tests/CIS.M365.5.2.3.8).

**What the check evaluates.** The lockout threshold of Microsoft Entra smart lockout, 10 when it is not set, is at
most `Nis2.LockoutThreshold`. The lockout duration is not checked.

**What a pass supports.** The smart lockout threshold is at most the entity's number of failed sign-ins; the lockout is
temporary, and the count before it can differ from the threshold (see the test page). Not the reset of credentials, and
not a lockout in a federation service or an on-premises directory. Identities and sign-ins outside this Microsoft Entra
tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1005 · 11.6.2(e) · partial

Runs [`DISA.V-273867`](https://maester.dev/docs/tests/DISA.V-273867), a preview check.

**What the check evaluates.** The idle session timeout of Microsoft 365 web apps is set and at most
`Nis2.IdleSessionMinutes` minutes, as the check reads it: the first timeout of the first activity-based timeout
policy.

**What a pass supports.** The timeout read is at most the entity's period: if it is the one for Microsoft 365 web apps,
their inactive sessions end after that period, in the cases the setting covers. Not desktop and mobile apps, nor other
systems. The timeout read can be the Azure portal's own (see the test page). Identities and sign-ins outside this
Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

The first timeout alone cannot establish that the policy is enabled or applies to Microsoft 365 web apps.

### MP.NIS2.1006 · 11.7.1 · partial

Runs [`CIS.M365.5.2.2.2`](https://maester.dev/docs/tests/CIS.M365.5.2.2.2) on CIS v7 and
[`ASD.ISM-1504`](https://maester.dev/docs/tests/ASD.ISM-1504) on v8. CIS 5.2.2.2 now requires
phishing-resistant methods. Ordinary multifactor authentication (MFA) still qualifies for 1006.

**What the check evaluates.** One enabled policy must target all users and all cloud apps and require MFA
or an authentication strength. Microsoft Rights Management Services is the only permitted named app exclusion.
V7 ignores application filters. On v8, an exclusion filter with a rule disqualifies the policy.

**What a pass supports.** The policy targets Microsoft Entra cloud sign-ins in this tenant. Review identity
exclusions, inclusion filters, custom strength methods and the protection appropriate to each asset's classification.

### MP.NIS2.1007 · 11.2.2(a) · partial

Runs [`CIS.M365.5.1.2.2`](https://maester.dev/docs/tests/CIS.M365.5.1.2.2).

**What the check evaluates.** Users cannot register applications (`allowedToCreateApps` of the default user
permissions); a role such as Application Developer gives the right back.

**What a pass supports.** The least privilege part of the point, for one right that member users have by default. Not
the separate setting for agent identity blueprints, nor who holds a role that allows registration. Identities and
sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1008 · 11.2.2(a) · partial, interpretation

Runs [`EIDSCA.AP08`](https://maester.dev/docs/tests/EIDSCA.AP08).

**What the check evaluates.** The app consent policies that let users consent on their own behalf are none, or only
`microsoft-user-default-low`, `microsoft-user-default-recommended` or both; the legacy policy fails. Any other policy,
such as the mail client policy that Microsoft enables by default, is left to a manual review, and the test is skipped.

**What a pass supports.** The least privilege part of the point, for the rights that users can give applications. Not
the grants given before, nor the consent that roles allow. The test page lists the settings seen to pass. Identities and
sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point asks that access rights be assigned on the principles of need-to-know, least privilege and
separation of duties; the check reads what users may let applications do on their behalf. Reading user consent to
applications as an assignment of access rights is ours.

### MP.NIS2.1009 · 11.2.2(c) · partial

Runs [`CIS.M365.5.3.4`](https://maester.dev/docs/tests/CIS.M365.5.3.4) and
[`CIS.M365.5.3.5`](https://maester.dev/docs/tests/CIS.M365.5.3.5); both must pass.

**What the checks evaluate.** Activating Global Administrator, and Privileged Role Administrator, through Privileged
Identity Management requires approval, with at least one approver, a user or a group, defined.

**What a pass supports.** Activating these two roles is authorised by designated approvers, users or groups whose
membership the checks do not read. The checks read the role settings, not past activations, and an active assignment
needs no activation: `MP.NIS2.1001` reads those. Identities and sign-ins outside this Microsoft Entra tenant, such as
accounts in another identity provider or directory, are not read.

### MP.NIS2.1010 · 11.2.2(c) · partial, interpretation

Runs [`CISA.MS.AAD.5.3`](https://maester.dev/docs/tests/CISA.MS.AAD.5.3).

**What the check evaluates.** The admin consent workflow is turned on, notifies its reviewers and has at least one
reviewer entry: a user, a group or a role.

**What a pass supports.** The consent to applications that users ask for goes to designated reviewers. Not who a group
or role entry covers, nor whether a reviewer holds a role that can grant it, nor what became of the requests. Identities
and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not
read.

**Interpretation.** The point asks that access to network and information systems be authorised by the relevant persons;
the check reads who reviews the requests of users for applications. Reading those requests as access to be authorised is
ours.

### MP.NIS2.1011 · 11.2.2(f), 11.5.2(d) · direct

Runs [`CIS.M365.3.1.1`](https://maester.dev/docs/tests/CIS.M365.3.1.1), through Exchange Online.

**What the check evaluates.** Microsoft 365 audit log search is on (`UnifiedAuditLogIngestionEnabled`).

**What a pass supports.** The unified audit log records user and admin activity, changes to Microsoft Entra users,
groups, roles and applications included. Microsoft Entra ID keeps its own audit log, for 7 or 30 days, whatever this
setting: a pass shows that Microsoft Purview also records the activity, for 180 days or more by default, unless a
retention policy sets less. Not the events themselves, retention policies, exports or reviews. Identities and sign-ins
outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1012 · 11.3.2(a) · partial

The pack reads Conditional Access policies directly on CIS v7 and v8.

**What the check evaluates.** One enabled policy must require MFA or an authentication strength across all
cloud apps. It can target **All users** or explicitly include all 15 [reference roles](tests/Test.MP.NIS2.1012.md),
including Global Reader. A named app exclusion disqualifies it, even for Microsoft Rights Management Services.
Excluding a role such as Global Administrator also disqualifies an all-users policy.

**What a pass supports.** The policy targets privileged accounts for authentication in this tenant.
The pack does not read actual role assignments, application filters, individual or group exclusions, guest
or external user exclusions, custom strength methods or identification and authorisation procedures.

### MP.NIS2.1013 · 11.4.1 · partial, interpretation

Runs [`MT.1014`](https://maester.dev/docs/tests/MT.1014).

**What the check evaluates.** An enabled Conditional Access policy has a compliant or Microsoft Entra hybrid joined
device among its grant controls, in all cloud apps, for all users or for 14 administrative directory roles. An
authentication strength, terms of use or a custom control offered as an alternative is not counted.

**What a pass supports.** The restriction part of the point: unless the policy offers an alternative that the check does
not count, these roles sign in from compliant or hybrid joined devices, which need not be dedicated to administration.
Not evaluated: the users, groups, guest or external user types and applications that the policy excludes, and its
conditions. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider
or directory, are not read.

**Interpretation.** The point names system administration systems; the check reads the devices that these roles must
sign in from. Reading those devices as the administration systems of the point is ours: an entity can use other systems
for administration.

### MP.NIS2.1014 · 11.4.2(c) · partial

Runs [`MT.1008`](https://maester.dev/docs/tests/MT.1008).

**What the check evaluates.** An enabled Conditional Access policy has multifactor authentication among its grant
controls, for all users or for 14 administrative directory roles, and targets the Windows Azure Service Management
API, the Microsoft Admin Portals or all cloud apps.

The pack first reads the Conditional Access policies. A refusal skips the test. Other errors stop the check.

**What a pass supports.** The authentication part of the point, for these administration systems; not encryption. Not
evaluated: the exclusions and conditions of the policy, and how its grant controls combine. Identities and sign-ins
outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

### MP.NIS2.1015 · 11.5.3 · partial, interpretation

Runs [`CIS.M365.1.2.2`](https://maester.dev/docs/tests/CIS.M365.1.2.2), through Exchange Online and Microsoft Graph.

**What the check evaluates.** No shared mailbox account that Microsoft Graph returns is enabled. Skipped when the
tenant has no shared mailbox. The pack asks for investigation when a mailbox has no matching account or
`accountEnabled` is missing or not a Boolean. Connect Exchange Online and Microsoft Graph to the same tenant.

An unavailable `Get-EXOMailbox` skips the test. Check the Exchange connection and roles.

**What a pass supports.** Shared mailboxes do not serve as accounts that several people sign in to. Not other shared
accounts, nor the approval process, documentation and risk assessment that the point asks for. Identities and sign-ins
outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** A shared mailbox whose account can sign in is read as an identity assigned to multiple persons,
which the point permits only with an approval process and documentation. The check reads shared mailboxes, not other
shared accounts.

### MP.NIS2.1016 · 11.6.1 · partial

Runs [`CIS.M365.5.2.2.3`](https://maester.dev/docs/tests/CIS.M365.5.2.2.3).

**What the check evaluates.** An enabled Conditional Access policy blocks Exchange ActiveSync and other legacy
clients for all users and all cloud apps.

**What a pass supports.** Sign-ins to Microsoft Entra ID by legacy authentication clients, which cannot do multifactor
authentication, are refused. User, group and guest exclusions do not decide the result. CIS v7 ignores application
exclusions. In v8 an excluded application or an exclusion filter with a rule disqualifies the policy.
Identities and sign-ins outside this Microsoft Entra tenant are not read.

### MP.NIS2.1017 · 11.6.2(c) · partial

The pack reads Conditional Access policies directly on CIS v7 and v8.

**What the check evaluates.** One enabled policy for all users and all cloud apps must include high user risk
and set sign-in frequency to **Every time**. Either of the following can pass.

- Require a password change together with MFA or an authentication strength.
- Require risk remediation with a built-in MFA, Passwordless MFA or Phishing-resistant MFA strength.
  Adding a separate MFA grant or password change to this same policy disqualifies it.

If no policy passes, an otherwise qualifying policy with a named app exclusion or an exclusion filter with
a rule gives `Investigate`. An unknown control that could change the result, such as `unknownFutureValue`
on Maester 3.0.0, also calls for review.

**What a pass supports.** The policy requires a change when high user risk points to a compromised password.
For risk unrelated to a password, remediation revokes sessions without changing a credential. It does not
support guests or external users. Risk remediation takes precedence over password change and a block takes
precedence over both. The test does not check effective access, completed changes, initial changes or changes
at predefined intervals.

### MP.NIS2.1018 · 11.6.3 · partial

Runs [`CIS.M365.5.2.2.5`](https://maester.dev/docs/tests/CIS.M365.5.2.2.5) on both editions.

**What the check evaluates.** One enabled policy must require a phishing-resistant authentication strength
across all cloud apps. V7 checks for a non-empty list limited to Windows Hello for Business, FIDO2 or multifactor
certificate-based authentication. V8 accepts the built-in Phishing-resistant MFA strength by ID and applies
the list check to custom strengths.

- **CIS v7** requires explicit inclusion of the 15 roles in `MP.NIS2.1012`. It rejects named app exclusions
  and ignores application filters. It does not read role assignments.
- **CIS v8** checks the directory role assignments Maester can read for users and groups. Tenant-wide built-in
  roles must be included explicitly. **All users** alone cannot replace that selection. For a custom or scoped
  role it can cover a holder, as can direct inclusion or a user's transitive membership of an included group.
  With no relevant assignments, the test is skipped. If every otherwise qualifying policy excludes an app
  by ID or by an exclusion filter with a rule, or leaves a holder unconfirmed, the result is `Investigate`.

**What a pass supports.** The policy requires a state-of-the-art method for the scope assessed. The test does
not establish effective protection of each person or evaluate the entity's risk assessment or asset classification.

### MP.NIS2.1019 · 11.6.2(c) · partial, interpretation

Runs [`AD-KRBTGT-01`](https://maester.dev/docs/tests/AD-KRBTGT-01), through Active Directory.

**What the check evaluates.** The password of the krbtgt account of the domain was set no longer ago than
`Nis2.KrbtgtRotationDays` days (`pwdLastSet`).

**What a pass supports.** A pass supports the rotation interval in point 11.6.2(c) for the domain krbtgt password.
Its recorded age is within the declared interval. An absent change date also causes failure. AD-KRBTGT-01 compares
the recorded age to Nis2.KrbtgtRotationDays. The use of local time for the current date and UTC for the last change
can affect the verdict close to the threshold.

**Interpretation.** The point names authentication credentials; the check reads the password from which the Key
Distribution Center of the domain derives the key of Kerberos tickets. Reading it as an authentication credential of the
point is ours, and it covers one of the three cases that the point names.

### MP.NIS2.1020 · 11.6.2(b) · partial

Runs [`AD-PWDPOL-05`](https://maester.dev/docs/tests/AD-PWDPOL-05), through Active Directory.

**What the check evaluates.** The default domain password policy does not store passwords using reversible encryption
(bit 0x10 of `pwdProperties` on the domain object).

**What a pass supports.** The confidentiality part of the point, for the passwords that this policy governs. Not
fine-grained password policies, which have their own setting, nor the option of each account, nor the process of
allocation, nor the advice to personnel. Only this Active Directory domain is read: other domains and forests, Microsoft
Entra ID and other directories are not.

The pack must read the domain object before AD-PWDPOL-05 can support a pass.

### MP.NIS2.1021 · 11.5.4 · partial

Runs [`AD-DCOMP-06`](https://maester.dev/docs/tests/AD-DCOMP-06), through Active Directory.

**What the check evaluates.** No enabled computer account has gone longer than `Nis2.ComputerInactiveDays` days without
a logon (`lastLogonTimestamp`), or has never logged on; otherwise it asks for investigation, never fails.

The test skips an empty inventory or a computer without an `Enabled` state.

**What a pass supports.** At the time of the run, no computer account left unused longer than the entity's period is
still enabled. Not the review, nor whether a computer still in use is still needed. An enabled computer that has never
logged on is listed whatever the period, and `lastLogonTimestamp` can be up to 14 days behind. Only this Active
Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.

### MP.NIS2.1022 · 3.2.1, 3.2.3(e) · partial, interpretation

Runs [`CIS.M365.3.1.1`](https://maester.dev/docs/tests/CIS.M365.3.1.1), through Exchange Online.

**What the check evaluates.** Microsoft 365 audit log search is on (`UnifiedAuditLogIngestionEnabled`), as for
`MP.NIS2.1011`.

**What a pass supports.** Microsoft Purview records user and admin activity across the Microsoft 365 services in the
unified audit log: a tool that logs activities, for 3.2.1, and the activities of administrators, for 3.2.3(e). Not the
procedures, the monitoring or the detection that 3.2.1 also asks for, nor who reviews the log, nor privileged access
outside Microsoft 365. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Points 3.2.1 and 3.2.3(e) ask for activities to be monitored and logged, privileged access and
administrative activity included. The check reads that the unified audit log is on: reading that setting as the logging
the points ask for is ours.

### MP.NIS2.1023 · 3.2.2 · partial, interpretation

Both checks must pass.

- The pack reads `Get-MtExo -Request ProtectionAlert` on every version. It requires six distinct expected
`ExchangeObjectId` values with `Disabled` false and `NotificationEnabled` true. The seventh policy, for
potentially malicious URL clicks, is required when Maester reports Plan 2. Duplicate rows cannot replace a
missing policy. With Maester 3.0, a missing `Get-AtpPolicyForO365` prevents a pass.
- [ORCA.242](https://maester.dev/docs/tests/ORCA.242) checks the system alerts returned for automated
investigation and response. It checks whether those alerts are enabled and ignores alerts that were not
returned.

A failed check takes precedence over an error, and an error takes precedence over a skipped check such as an
access denial. This test and `ORCA.242` declare `ATP_ENTERPRISE`. In Maester builds with fix #2951, `ORCA.242`
also skips when the Exchange Online session lacks `Get-AtpPolicyForO365`. Automated investigation and response
requires Plan 2. A pass does not establish that the tenant has that plan.

**What a pass supports.** The alert policies are set to notify and the automated investigation alerts evaluated
by ORCA are enabled. The checks do not confirm alert delivery, recipients, investigations, false-positive
handling or monitoring of other workloads. This is technical evidence for 3.2.2 within this Microsoft 365
tenant.

**Interpretation.** Point 3.2.2 asks for automated monitoring. We treat notification settings and enabled
triggers as evidence of how the organisation configures part of that monitoring.

**What a fail means.** The notification count differs from the expected count or ORCA found a disabled alert.
Read the results under **What Maester found**.

### MP.NIS2.1024 · 3.2.3(c) · partial, interpretation

Runs [`CIS.M365.6.1.1`](https://maester.dev/docs/tests/CIS.M365.6.1.1),
[`CIS.M365.6.1.2`](https://maester.dev/docs/tests/CIS.M365.6.1.2) and
[`CIS.M365.6.1.3`](https://maester.dev/docs/tests/CIS.M365.6.1.3), through Exchange Online; all must pass.

**What the checks evaluate.** `CIS.M365.6.1.1` passes when `AuditDisabled` is false, so that mailbox auditing is on by
default for every mailbox. `CIS.M365.6.1.2` reads every user mailbox and passes when auditing is on and the actions
audited for administrators, delegates and owners include the set that the CIS benchmark recommends, `MailItemsAccessed`
included. `CIS.M365.6.1.3` passes when no account bypasses mailbox audit logging.

**What a pass supports.** Access to user mailboxes, by their owners, delegates and administrators, is recorded for the
actions that the benchmark recommends. User mailboxes only: other mailboxes and access to other applications are not
read here. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 3.2.3(c) asks that logs include access to systems and applications. The checks read that
mailbox auditing is on and records the recommended actions: reading that setting as those logs, for mailboxes, is ours.

### MP.NIS2.1025 · 3.2.4 · partial, interpretation

Runs [`CISA.MS.AAD.7.7`](https://maester.dev/docs/tests/CISA.MS.AAD.7.7),
[`CISA.MS.AAD.7.8`](https://maester.dev/docs/tests/CISA.MS.AAD.7.8),
[`CISA.MS.AAD.7.9`](https://maester.dev/docs/tests/CISA.MS.AAD.7.9) and
[`CISA.MS.AAD.2.2`](https://maester.dev/docs/tests/CISA.MS.AAD.2.2), through Microsoft Graph; all must pass.

**What the checks evaluate.** Privileged Identity Management: `CISA.MS.AAD.7.7` passes when the role settings of every
highly privileged role send the notifications of eligible and active assignments to additional recipients;
`CISA.MS.AAD.7.8`, when those of Global Administrator send the notification of its activation to additional recipients;
`CISA.MS.AAD.7.9`, when those of the other highly privileged roles do. Microsoft Entra ID Protection: `CISA.MS.AAD.2.2`
reads its notification settings through a request that Microsoft does not document and passes when at least one
recipient is set for high-risk users.

An empty list of CISA highly privileged roles skips the test.

**What a pass supports.** Alarms are set for two kinds of events, changes to highly privileged roles and high-risk
users, with recipients set in the tenant. The checks read the settings, not that a notification is delivered; not alarm
thresholds over the logs, nor the review of the logs, nor the response to an alarm. Identities and sign-ins outside this
Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 3.2.4 asks for alarm thresholds and for alarms when they are exceeded. The checks read that
notifications go to recipients set in the tenant: reading these notifications as the alarms of the point is ours.

### MP.NIS2.1026 · 3.5.2(a) · partial, interpretation

Runs [`ORCA.120.1`](https://maester.dev/docs/tests/ORCA.120.1),
[`ORCA.120.2`](https://maester.dev/docs/tests/ORCA.120.2), [`ORCA.120.3`](https://maester.dev/docs/tests/ORCA.120.3) and
[`CIS.M365.2.4.4`](https://maester.dev/docs/tests/CIS.M365.2.4.4), through Exchange Online; all must pass.

**What the checks evaluate.** `ORCA.120.1`, `ORCA.120.2` and `ORCA.120.3` check zero-hour auto purge for phishing,
malware and spam. `CIS.M365.2.4.4` checks `ZapEnabled` in every Teams protection policy returned. An empty list passes
this check in Maester 3.0.0 and fails it in Maester 3.1.0-rc04. The latter also reports exclusions for review without
changing the verdict.

**What a pass supports.** Zero-hour auto purge is on in the returned policies. In Maester 3.0.0, check that Teams
actually returned a policy. `SpamAction` and `PhishSpamAction` can prevent action after delivery.

**Interpretation.** Point 3.5.2 describes the stages of the response procedures. The checks read a setting that contains
threats after delivery: reading that setting in place of the containment stage of the procedures is ours.

### MP.NIS2.1027 · 6.3.2(b) · partial, interpretation

Runs [`CIS.M365.4.1`](https://maester.dev/docs/tests/CIS.M365.4.1), through Microsoft Graph.

**What the check evaluates.** Microsoft Intune marks a device with no compliance policy assigned as not compliant
(`secureByDefault`). Only the Intune setting that this connection can read is evaluated.

**What a pass supports.** A device with no compliance policy assigned is marked not compliant, so Conditional Access
policies that require a compliant device deny it. The existence and assignment of compliance policies, their content and
what non-compliance blocks are not read, nor servers or networks. Devices that Microsoft Intune does not manage, and
systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks for processes and tools that enforce the secure configurations. The check reads one
setting that marks a device enrolled in Intune without a compliance policy as not compliant: reading that setting in
place of the processes and tools is ours.

### MP.NIS2.1028 · 6.6.1(a) · partial, interpretation

Runs [`ASD.ISM-1695`](https://maester.dev/docs/tests/ASD.ISM-1695), through Microsoft Graph.

**What the check evaluates.** At least one assigned Windows update ring of Microsoft Intune does not pause quality
updates, sets a deadline for them, and its deferral, deadline and grace period add up to no more than
`Nis2.PatchInstallDays` days. In Maester 3.0.0, `ASD.ISM-1695` can count a ring assigned only by exclusion.
If the check passes, the pack asks for investigation only when no unpaused ring with an inclusion and a
deadline meets the total time limit. Maester 3.1.0-rc04 requires an inclusion itself. The test only covers
rings that this connection can read.

**What a pass supports.** Windows workstations in that ring are set to install quality updates, security patches
included, within the entity's period. Not that devices installed them: the check reads the configuration of the ring,
not an installation history. Nor the other rings, nor devices updated by Windows Autopatch or another tool, nor other
operating systems and software. An assignment to an empty group still counts as an inclusion.
Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks that patches be applied within a reasonable time. The check reads the deferral,
deadline and grace period configured in the rings, not the updates installed: reading the configured period in place of
the patches applied is ours.

### MP.NIS2.1029 · 6.7.2(f) · partial, interpretation

Runs `CIS.M365.5.2.2.3` and `CIS.M365.5.2.2.12` through Microsoft Graph. Both must pass.

**What the checks evaluate.** An enabled Conditional Access policy must block Exchange ActiveSync and other
legacy clients together, as in `MP.NIS2.1016`. An enabled policy must also block the device code flow. The policies
target all users and all cloud apps. Exclusions of users, groups and guest types do not decide either verdict.

**What a pass supports.** Both sign-in paths are blocked in the scope evaluated. CIS v7 ignores application
exclusions. In v8 an excluded application or an exclusion filter with a rule disqualifies a legacy client policy.
For device code, the check asks for investigation if every otherwise suitable policy has an application exclusion.
Identities and sign-ins outside this Microsoft Entra tenant are not read.

**Interpretation.** The entity decides which connections it does not need. These two examples come from CIS.
An entity that needs the device code flow for some devices can fail this test and still meet the point.

### MP.NIS2.1030 · 6.7.2(f) · partial, interpretation

Runs [`CIS.M365.6.5.4`](https://maester.dev/docs/tests/CIS.M365.6.5.4) and
[`CIS.M365.6.5.5`](https://maester.dev/docs/tests/CIS.M365.6.5.5), through Exchange Online; both must pass.

**What the checks evaluate.** `CIS.M365.6.5.4` passes when SMTP AUTH is disabled in the transport configuration of the
organisation (`SmtpClientAuthenticationDisabled`), with basic authentication and OAuth alike. `CIS.M365.6.5.5` passes
when `RejectDirectSend` is true: Exchange Online then rejects unauthenticated messages whose envelope sender (`MAIL
FROM`) is in one of the accepted domains and that no eligible inbound connector matches.

**What a pass supports.** Two connections to Exchange Online are deactivated for the organisation: client submission
through SMTP AUTH, whatever the authentication, and Direct Send from the entity's own domains. A mailbox can still be
allowed SMTP AUTH on its own, which is not read; a message with an external envelope sender that shows an internal
address in its From header is not rejected by `RejectDirectSend`. Systems and services outside this Microsoft 365 tenant
are not read.

**Interpretation.** The point leaves to the entity which connections it does not need. The checks read two that a
reference baseline, the CIS benchmark, names: reading that list in place of the entity's decision is ours.

### MP.NIS2.1031 · 6.7.2(g) · partial, interpretation

Runs [`CIS.M365.5.2.2.9`](https://maester.dev/docs/tests/CIS.M365.5.2.2.9),
[`CIS.M365.5.1.4.1`](https://maester.dev/docs/tests/CIS.M365.5.1.4.1) and
[`CIS.M365.5.2.2.10`](https://maester.dev/docs/tests/CIS.M365.5.2.2.10), through Microsoft Graph; all must pass.

**What the checks evaluate.** `CIS.M365.5.2.2.9` and `CIS.M365.5.2.2.10` look for enabled Conditional Access
policies with the built-in compliant device control, optionally with hybrid join, for all users across cloud apps
and for registering security information. `CIS.M365.5.1.4.1` checks that only selected users or groups, or no one,
can join devices.

**What a pass supports.** Device join is restricted and the access and registration policies list device compliance,
optionally with hybrid join, under OR. The CIS v7 verdict does not cover authentication strengths, terms of use,
custom grants or application exclusions. CIS.M365.5.2.2.9 and CIS.M365.5.2.2.10 require OR even for a single
built-in grant. AND fails with compliantDevice alone. Hybrid join alone also fails. An alternative outside
builtInControls can permit access. User and group exclusions do not affect the verdict. For CIS v8, 5.2.2.9 asks for
investigation if every otherwise qualifying policy excludes applications by ID or by an exclusion filter. The checks
do not test network access.

**Interpretation.** The point asks that access come only from devices the entity authorises. The checks read
Conditional Access policies and the device join setting: reading the selected controls in place of the authorisation
of devices is ours.

### MP.NIS2.1032 · 6.7.2(k) · partial, interpretation

Runs [`CIS.M365.2.1.8`](https://maester.dev/docs/tests/CIS.M365.2.1.8),
[`CIS.M365.2.1.9`](https://maester.dev/docs/tests/CIS.M365.2.1.9) and
[`CIS.M365.2.1.10`](https://maester.dev/docs/tests/CIS.M365.2.1.10), through Exchange Online and DNS; all must pass.

**What the checks evaluate.** For sending domains in scope, the checks look for SPF with a hard or soft fail,
DKIM signing and a valid DMARC policy of quarantine or reject at 100 percent. Aggregate reports (`rua`) are required.
Forensic reports (`ruf`) are required in v7 and optional in v8. When Maester supports `ParkedDomains`, a listed
domain instead needs restrictive SPF, no DKIM records on the two selectors and DMARC reject. DNS resolution must
be available to establish those records.

**What a pass supports.** The checks cover the applicable mail authentication settings for the accepted domains
evaluated. SPF redirects and DMARC inheritance can cause queries for other DNS names. MTA-STS, DANE and DNSSEC
are outside this test.

**Interpretation.** The point asks for an implementation plan and for measures to accelerate deployment; the checks read
what is deployed. Reading the state of deployment as evidence for the plan is ours.

A failed DNS lookup can look like a missing record, particularly on a DKIM timeout. Check the resolver. A server
failure outside Windows can also produce an empty answer. Maester 3.1 has a fallback for some DMARC lookups.

### MP.NIS2.1033 · 6.9.1 · partial

Both built-in checks and the pack’s quarantine check must pass.

- [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2) passes when the common attachment types filter
of the default anti-malware policy is on and covers the file types of the CIS list.
- The pack uses `Get-MtExoThreatPolicyMalware` on all Maester versions. Every enabled anti-malware policy must
set `QuarantineTag` to `AdminOnlyAccessPolicy`. Default and preset policies use `IsEnabled`. Other policies
count only with an enabled rule linked by `MalwareFilterPolicy`. With no enabled policy the pack skips this
check. The required tag also limits release requests. Users cannot release malware themselves.
- [CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5) passes when Safe Attachments for SharePoint,
OneDrive and Microsoft Teams is on (`EnableATPForSPOTeamsODB`), Safe Documents is on (`EnableSafeDocs`) and
users cannot open a file that Safe Documents flags (`AllowSafeDocsOpen` false).

A failed check takes precedence over an error, and an error takes precedence over a skipped check such as an
access denial. With known licences, `CIS.M365.2.1.5` requires `ATP_ENTERPRISE` in Maester 3.0.0 and `SAFEDOCS`
in builds with fix #2839. A missing prerequisite skips that check. If licence information is unavailable,
Maester attempts the check.

**What a pass supports.** The default anti-malware policy filters risky attachments, the enabled malware
policies use AdminOnlyAccessPolicy for quarantine, and Safe Attachments and Safe Documents are on for
the workloads covered. Only the default policy is checked for attachment types. Devices are covered by
`MP.NIS2.1035`. This is technical evidence for 6.9.1 within this Microsoft 365 tenant.

**What a fail means.** At least one of these protections is missing. Read the results of the checks under **What
Maester found**.

### MP.NIS2.1034 · 6.9.1 · partial

Runs [`CIS.M365.7.3.1`](https://maester.dev/docs/tests/CIS.M365.7.3.1), through SharePoint Online.

**What the check evaluates.** The SharePoint Online tenant setting `DisallowInfectedFileDownload` is on, so that users
cannot download a file found to be infected.

**What a pass supports.** Files found malicious in SharePoint and OneDrive stay blocked for download. Their detection is
read by `MP.NIS2.1033`, through Safe Attachments. Systems and services outside this Microsoft 365 tenant are not read.

### MP.NIS2.1035 · 6.9.2 · partial, interpretation

Runs [`MT.1153`](https://maester.dev/docs/tests/MT.1153), [`MT.1150`](https://maester.dev/docs/tests/MT.1150),
[`MT.1165`](https://maester.dev/docs/tests/MT.1165) and [`MT.1178`](https://maester.dev/docs/tests/MT.1178), through
Microsoft Graph; all must pass.

**What the checks evaluate.** `MT.1153`, `MT.1150` and `MT.1165` read the Microsoft Defender Antivirus policies of
Intune and pass when real-time monitoring, cloud protection and network protection are on, network protection in
block or in audit mode, under the `DefenderEndpointComplianceLogic` and `DefenderEndpointPolicyFiltering` settings
of Maester, by default the effective policy among the assigned ones. `MT.1178` passes when every rule of the attack
surface reduction Standard Protection baseline of Microsoft is set to block or audit, the rules spread across
profiles counted together.

**What a pass supports.** A pass supports point 6.9.2 for the Intune policies that this connection can read. The
policies configure Defender real-time and cloud protection. Network protection and the Standard Protection attack
surface reduction rules use block or audit mode. Profiles can count without an assignment. MT.1153, MT.1150 and
MT.1165 combine assigned profiles by default. DefenderEndpointPolicyFiltering set to All includes unassigned
profiles. MT.1178 combines rules across all matching profiles, assigned or not. Audit mode records events without
blocking. The checks do not establish coverage of the same device, deployment or signature updates. A missing device
count can also result from a failed read.

**Interpretation.** Point 6.9.2 asks for measures that detect or prevent the use of malicious software. The checks
read the antivirus and attack surface reduction settings in Intune policies: reading these settings as the measures
in place is ours.

### MP.NIS2.1037 · 9.2(a) · partial, interpretation

Runs [`MT.1123`](https://maester.dev/docs/tests/MT.1123), through Microsoft Graph.

**What the check evaluates.** `MT.1123` reads the BitLocker encryption type selected for the Windows operating
system drive in Intune.

**What a pass supports.** At least one Intune policy that this connection can read, assigned or not, selects full
disk encryption as the BitLocker type for the operating system drive. Whether encryption is required does not affect
the verdict. MT.1123 displays RequireDeviceEncryption separately. It does not check the actual drive state or
startup authentication.

**Interpretation.** Point 9.2 says what the cryptography policy establishes. The check reads a configured measure of the
type that 9.2(a) names, for data at rest: reading that configuration in place of the policy is ours.

### MP.NIS2.1038 · 9.2(c) · partial, interpretation

Runs [`CIS.M365.5.1.4.6`](https://maester.dev/docs/tests/CIS.M365.5.1.4.6), through Microsoft Graph.

**What the check evaluates.** The authorization policy of Microsoft Entra ID does not let owners who are not
administrators recover the BitLocker keys of their own devices in self-service
(`allowedToReadBitlockerKeysForOwnedDevice` is false).

**What a pass supports.** Access to the BitLocker keys stored in Microsoft Entra ID is limited: owners cannot recover
them in self-service, and administrators with a role that allows it still can. One method of 9.2(c)(iv), for one kind of
key; not the other methods of 9.2(c). Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in
another identity provider or directory, are not read.

**Interpretation.** Point 9.2(c) says what the policy establishes on key management. The check shows one method in
force, for one kind of key: reading it as evidence for 9.2(c) is ours.

### MP.NIS2.1039 · 9.2(c) · partial, interpretation

Runs [`MT.1198`](https://maester.dev/docs/tests/MT.1198), through Microsoft Graph.

**What the check evaluates.** The test first reads the app registrations: with no certificate that has not expired, it
is skipped, since the check would pass with nothing to read. Otherwise `MT.1198` reads the certificates
(`keyCredentials`) of every app registration and lists those whose validity period is longer than
`Nis2.AppCertificateValidityDays` days. Expired certificates are not listed.

**What a pass supports.** Certificates of app registrations can be used only for a set period: one method of
9.2(c)(xii), for one kind of key. Not the certificates of enterprise applications, nor secrets, nor other keys.
Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory,
are not read.

**Interpretation.** Point 9.2(c) says what the policy establishes on key management. The check shows one method in
force, for one kind of key: reading it as evidence for 9.2(c) is ours.

### MP.NIS2.1040 · 12.1.1, 12.1.2(a) · partial, interpretation

Runs [`CIS.M365.3.3.1`](https://maester.dev/docs/tests/CIS.M365.3.3.1), through Security & Compliance PowerShell.

**What the check evaluates.** At least one sensitivity label policy is published (`PublishedSensitivityLabel`). The
check reads that the policy exists, not to whom it publishes labels.

**What a pass supports.** Classification levels for information are laid down in Microsoft Purview and a label policy
publishes them. Information in Microsoft 365 only, not other assets; not who receives the labels, whether they match the
classification levels of the entity, nor whether content is labelled. Systems and services outside this Microsoft 365
tenant are not read.

**Interpretation.** The point asks for classification levels of all assets. The check reads that a sensitivity label
policy is published: reading published labels in place of the entity's classification levels is ours.

### MP.NIS2.1041 · 12.2.2(c) · partial, interpretation

Runs [`CIS.M365.3.2.1`](https://maester.dev/docs/tests/CIS.M365.3.2.1) and
[`CIS.M365.3.2.2`](https://maester.dev/docs/tests/CIS.M365.3.2.2), through Security & Compliance PowerShell; both must
pass.

**What the checks evaluate.** Both checks require an enabled data loss prevention policy. `CIS.M365.3.2.2` looks
for Teams coverage for all accounts without administrative unit scope.

- Maester 3.0.0 excludes Copilot policies and does not read rules. A policy with a Teams exception cannot satisfy
  `CIS.M365.3.2.2`.
- In Maester 3.1.0-rc04, `CIS.M365.3.2.1` requires an Exchange, SharePoint, OneDrive or Teams location.
  `CIS.M365.3.2.2` requires an enabled rule in the Teams policy. If the only policies meeting these conditions have
  Teams exceptions, the check returns `Investigate`. A qualifying policy without exceptions takes precedence.

**What a pass supports.** Data loss prevention policies are on, including for Teams. Neither version verifies
whether a transfer is blocked.

**Interpretation.** Point 12.2.2(c) calls for secure transfers according to the type of asset. We treat these
policy settings as partial evidence for transfers within Microsoft 365.

### MP.NIS2.1043 · 12.4.1 · partial, interpretation

Runs [`MT.1053`](https://maester.dev/docs/tests/MT.1053), through Microsoft Graph.

**What the check evaluates.** A device clean-up rule is set in Intune: devices that have not checked in for the
number of days it sets are hidden from the device list (`deviceInactivityBeforeRetirementInDays` is above zero). The
check accepts any number of days.

**What a pass supports.** At least one Intune cleanup rule that this connection can read sets an inactivity period.
A rule for a single platform can suffice. MT.1053 does not check that every platform has a rule or that cleanup
covers the entire inventory.

**Interpretation.** The point asks for a complete, accurate and up-to-date inventory of assets. The check shows one
rule that keeps one inventory up to date: reading it as evidence for 12.4.1 is ours.

### MP.NIS2.1049 · 3.2.5 · partial, interpretation

Reads the tenant's available categories and Microsoft Entra diagnostic settings through Azure Resource Manager.

**What the test evaluates.** Each category in `Nis2.EntraLogCategories` must be enabled in at least one setting.
The defaults are `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and
`ManagedIdentitySignInLogs`. The test skips an empty category list or a requested category the tenant does
not offer. With zero or one setting it runs [CISA.MS.AAD.4.1](https://maester.dev/docs/tests/CISA.MS.AAD.4.1).
With two or more it reads the enabled flags itself on both versions. Maester 3.0.0 can count a category
disabled in every setting as enabled. An HTTP 401 or 403 during the pack's reads skips the test. Other
request failures end it in error. Only settings this connection can read are evaluated.

**What a pass supports.** The diagnostic settings cover the specified Microsoft Entra log categories. The destination,
how long it keeps the logs and who can change them are not read. Logs of services other than Microsoft Entra ID, and
what the destination does with the logs it receives, are not read.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads their export settings: reading the export as evidence that they are kept and backed up is ours.

### MP.NIS2.1050 · 3.2.5 · partial, interpretation

Runs [`MT.1100`](https://maester.dev/docs/tests/MT.1100), through Azure Resource Manager.

**What the check evaluates.** `MT.1100` looks for an enabled `AuditLogs` category in Microsoft Intune diagnostic
settings.

**What a pass supports.** At least one Intune diagnostic setting that this connection can read enables AuditLogs.
The destination type does not affect the verdict. MT.1100 labels Log Analytics, storage accounts and event hubs.
Another destination may appear as Unknown. A category group alone does not count as an explicit AuditLogs entry.
Actual receipt is outside this check.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads their export settings: reading the export as evidence that they are kept and backed up is ours.

### MP.NIS2.1051 · 3.3.1 · partial

Runs [`CIS.M365.8.6.1`](https://maester.dev/docs/tests/CIS.M365.8.6.1) through Microsoft Teams and
Exchange Online. On v8 the pack also checks Outlook.

**What the check evaluates.** The Global Teams messaging policy must allow reporting and the submission
policy must enable custom destinations. Sending Teams reports to Microsoft fails on every build.

- **Maester 3.0.0, CIS v7** checks the Outlook switches and addresses for junk, legitimate mail and phishing.
  It does not read the Teams address, compare destinations or check Outlook copies to Microsoft.
- **Maester 3.1.0-rc04, CIS v7** requires a single shared address for all four report types and no copies to Microsoft.
- **CIS v8** requires at least one non-blank Teams address. After Teams passes, the pack reads the same
  cached submission policy. It requires a custom destination enabled with at least one non-blank address
  for each Outlook category. Different addresses, multiple Teams addresses and Outlook copies to Microsoft
  are informational. The pack omits the addresses from its result.

**What a pass supports.** The settings cover employee reporting in Teams and Outlook. The test does not check
mailbox ownership, routing, delivery or reporting channels for suppliers and customers.

### MP.NIS2.1052 · 4.2.2(d) · partial, interpretation

Runs [`MT.1065`](https://maester.dev/docs/tests/MT.1065), through Azure Resource Graph and Azure Resource Manager.

**What the check evaluates.** On Maester earlier than 3.1.0, the test is skipped and says why: there `MT.1065` reads
`enhancedSecurityState`, fails a vault whose soft delete is `AlwaysON` and ignores a vault it cannot read. Pull request
[#2828](https://github.com/maester365/maester/pull/2828) changed it to `softDeleteFeatureState` for Maester 3.1.0; a
preview of 3.1.0 before preview13 is skipped too. From Maester 3.1.0, the test first lists the Recovery Services vaults
through Azure Resource Graph: with none, it is skipped, since the check would pass with nothing to read. Otherwise
`MT.1065` reads the backup configuration of each vault and passes when soft delete is `Enabled` or `AlwaysON` on all of
them; a vault whose configuration cannot be read is not counted as protected.

**What a pass supports.** Backup copies held in Recovery Services vaults cannot be removed at once: a deleted copy is
kept for a retention period and can be recovered. Who can reach the copies, immutability, multi-user authorisation and
backups outside Azure Backup are not read. Azure subscriptions that the signed-in identity cannot read, and systems
outside this Microsoft environment, are not read.
The result covers only the Azure resources this connection can read. With Reader on one resource group, even a
visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test.
Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(d) asks for access controls to backup copies. Soft delete protects them from deletion,
whoever deletes them: reading it as one of those controls is ours.

### MP.NIS2.1053 · 6.7.2(f) · partial, interpretation

**What the check evaluates.** [AD-DC-02](https://maester.dev/docs/tests/AD-DC-02) reads `EnableSMB1Protocol` on
`MSFT_SmbServerConfiguration` through PowerShell remoting. The pack compares the responses with the list of
domain controllers in the forest. A short name identifies a controller only if it is unique in that inventory.

The account used by `Connect-Maester` needs WinRM access to the PowerShell endpoint and permission to read the
SMB configuration on each controller. From a computer outside the domain, check the HTTPS listener or the
applicable WinRM `TrustedHosts` entry. If a session fails, check name resolution, network access, firewall
rules and the permissions of the account.

**What a pass supports.** Every controller listed in the forest returned a readable setting and had SMBv1
disabled. This supports point 6.7.2(f) for the SMB server on those controllers. Member servers, workstations
and SMB clients are outside this check.

An enabled SMBv1 server fails the test. If none is enabled among the responses but a controller is missing,
investigate that controller. The test skips if no configuration is returned or if the inventory is unavailable
and there is no evidence of an enabled server.

**Interpretation.** The point leaves to the entity which connections and services it does not need. The check
reads one that the guidance of Microsoft names: reading it in place of the entity's decision is ours.

**What a fail means.** SMBv1 is enabled on at least one domain controller. Read the results of the check under
**What Maester found**.

### MP.NIS2.1054 · 6.2.2(c) · partial, interpretation

Runs [`AZDO.1015`](https://maester.dev/docs/tests/AZDO.1015), [`AZDO.1016`](https://maester.dev/docs/tests/AZDO.1016),
[`AZDO.1017`](https://maester.dev/docs/tests/AZDO.1017), [`AZDO.1018`](https://maester.dev/docs/tests/AZDO.1018),
[`AZDO.1022`](https://maester.dev/docs/tests/AZDO.1022), [`AZDO.1023`](https://maester.dev/docs/tests/AZDO.1023) and
[`AZDO.1025`](https://maester.dev/docs/tests/AZDO.1025), through Azure DevOps; all must pass.

**What the checks evaluate.** The checks read the pipeline settings of the Azure DevOps organisation. `AZDO.1015` passes
when only variables marked settable at queue time can be set; `AZDO.1016` and `AZDO.1017` when the job authorization
scope of non-release and of classic release pipelines is limited to the current project; `AZDO.1018` when YAML pipelines
reach only the repositories they reference; `AZDO.1022` when pull requests from forked GitHub repositories use the forkProtectionEnabled setting; `AZDO.1023` when Marketplace tasks are disabled; and `AZDO.1025` when the arguments of shell tasks
are validated.

**What a pass supports.** Security requirements on one part of the development environment, the pipelines of the
organisation, are applied: a run reaches only its project and the repositories it names, takes no arbitrary variables,
runs no Marketplace task and validates shell arguments. Project-level settings, agents, service connections and other
development tools are not read. Azure DevOps organisations other than the one Maester connects to, and development
platforms outside Microsoft, are not read.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments.
The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is
ours.

Only forkProtectionEnabled determines AZDO.1022. It displays the settings for secrets, job scope and comments
without testing their individual values.

### MP.NIS2.1055 · 6.2.2(c) · partial, interpretation

Runs [`AZDO.1031`](https://maester.dev/docs/tests/AZDO.1031), [`AZDO.1032`](https://maester.dev/docs/tests/AZDO.1032),
[`AZDO.1033`](https://maester.dev/docs/tests/AZDO.1033), [`AZDO.1035`](https://maester.dev/docs/tests/AZDO.1035),
[`AZDO.1036`](https://maester.dev/docs/tests/AZDO.1036) and [`AZDO.1037`](https://maester.dev/docs/tests/AZDO.1037),
through Azure DevOps; all must pass.

**What the checks evaluate.** `AZDO.1031` and `AZDO.1037` read the security policies of the Azure DevOps organisation
and pass when the expiration of SSH keys is validated and the creation of personal access tokens is restricted.
`AZDO.1032`, `AZDO.1033`, `AZDO.1035` and `AZDO.1036` read the Azure DevOps policies of the Microsoft Entra tenant and
pass when global and full-scope tokens are restricted, their lifespan is limited and leaked tokens are revoked
automatically. Seen in the lab, with the Azure DevOps Administrator role: for a policy that had never been set in the
tenant, Azure DevOps returned nothing, and `AZDO.1032`, `AZDO.1033`, `AZDO.1035` and `AZDO.1036` were skipped with a
message about permissions; once its policy was set, `AZDO.1032` gave a verdict, on and off. Deduced, not seen: the other
three give a verdict once their policy is set.

**What a pass supports.** Security requirements on the credentials of the development environment are applied: personal
access tokens are restricted, limited in time and in scope, revoked when leaked, and SSH keys expire. `AZDO.1035`
reports the maximum lifespan that is set and `AZDO.1037` the users and groups exempted, without judging them; the tokens
already issued are not read. Azure DevOps organisations other than the one Maester connects to, and development
platforms outside Microsoft, are not read.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments.
The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is
ours.

### MP.NIS2.1056 · 6.2.2(d) · partial, interpretation

Runs [`AZDO.1039`](https://maester.dev/docs/tests/AZDO.1039), [`AZDO.1040`](https://maester.dev/docs/tests/AZDO.1040),
[`AZDO.1041`](https://maester.dev/docs/tests/AZDO.1041), [`AZDO.1042`](https://maester.dev/docs/tests/AZDO.1042),
[`AZDO.1043`](https://maester.dev/docs/tests/AZDO.1043) and [`AZDO.1044`](https://maester.dev/docs/tests/AZDO.1044),
through Azure DevOps; all must pass.

**What the checks evaluate.** The checks read the Advanced Security settings of the Azure DevOps organisation.
`AZDO.1039` and `AZDO.1042` pass when new repositories are enrolled in Secret Protection and Code Security
automatically, `AZDO.1040` and `AZDO.1043` when every existing Git repository is enrolled in them, `AZDO.1041` when push
protection blocks secrets, and `AZDO.1044` when dependency scanning and CodeQL alerts are on. They are skipped when the
organisation uses the bundled Advanced Security plan, or when there is no repository to read.

**What a pass supports.** Scanning is enabled for secrets, dependencies and code. Disabling Marketplace tasks
can prevent default scans. The checks do not confirm execution or remediation.

**Interpretation.** Point 6.2.2(d) asks for security testing processes. The checks read that scanning tools are on:
reading them as those processes is ours.

### MP.NIS2.1057 · 6.2.2(c) · partial, interpretation

Runs [`CIS.GH.1.2.2`](https://maester.dev/docs/tests/CIS.GH.1.2.2),
[`CIS.GH.1.3.2`](https://maester.dev/docs/tests/CIS.GH.1.3.2) and
[`CIS.GH.1.3.8`](https://maester.dev/docs/tests/CIS.GH.1.3.8), through GitHub; all must pass.

**What the checks evaluate.** The checks read the settings of the GitHub organisation. `CIS.GH.1.2.2` passes when
members cannot create public or private repositories, `CIS.GH.1.3.2` when members cannot create teams, and
`CIS.GH.1.3.8` when the base permission of members on repositories is strict.

**What a pass supports.** Members cannot create public or private repositories or teams and start with strict
permissions. Internal repository creation does not affect the verdict.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments.
The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is
ours.

### MP.NIS2.1058 · 3.2.3(f), 3.2.5 · partial, interpretation

Runs [`AZDO.1002`](https://maester.dev/docs/tests/AZDO.1002) and
[`AZDO.1010`](https://maester.dev/docs/tests/AZDO.1010), through Azure DevOps; both must pass.

**What the checks evaluate.** `AZDO.1002` reads the security policies of the Azure DevOps organisation and passes when
audit events are logged. `AZDO.1010` passes when at least one audit stream sends them out of the organisation; it is
skipped with a service principal. In Maester 3.0.0, `AZDO.1010` is skipped, not failed, when the organisation has no
audit stream, so the part of 3.2.5 can give no fail. Should `AZDO.1010` leave Maester (pull request
[#2491](https://github.com/maester365/maester/pull/2491)), the test is skipped and its reason names the installed
version.

**What a pass supports.** Changes to the configuration of the Azure DevOps organisation, its policies, permissions and
pipelines, are logged, and the log leaves the organisation for a destination where it can be kept longer. The
destination, how long it keeps the events and backup files are not read. With no audit stream, `AZDO.1010` is skipped
rather than failed in Maester 3.0.0. Azure DevOps organisations other than the one Maester connects to, and development
platforms outside Microsoft, are not read.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The checks read that the audit log
exists and is sent elsewhere: reading the stream as evidence that it is kept and backed up is ours.

### MP.NIS2.1074 · 11.6.2(b) · partial, interpretation

With separate checks, as in Maester 3.0.0, a readable scan with no finding requires investigation because
file read errors can be omitted. If a secret is reported, the test runs
[AD-GPOREP-17](https://maester.dev/docs/tests/AD-GPOREP-17) for `cpassword` and `AD-GPOREP-19` for listed
default passwords. When the installed catalogue confirms the merger, as in 3.1.0-rc04, it runs `AD-GPOREP-17`
alone for both. If the pack cannot confirm coverage, it skips the test and flags any finding already visible
in the reports.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error
when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check
in the reason.

**What the checks evaluate.** Maester scans XML files for nonempty `cpassword` attributes and checks selected
XML fields and registry values in `GptTmpl.inf` security templates for common default passwords. The pack skips
an empty or incomplete scan with no finding. A finding in a readable file still counts when another file could
not be scanned.

**What a pass supports.** The scan found neither of these two kinds of exposed secrets in the files it checked.
It does not cover arbitrary clear-text passwords, scripts, files that cannot be parsed or secrets outside this
domain's SYSVOL. A pass provides technical evidence for 11.6.2(b) within this scope.

**Interpretation.** Point 11.6.2(b) asks for a process that keeps secret authentication information
confidential. The checks read one place where that confidentiality is known to fail: reading their absence as
part of that process is ours.

**What a fail means.** At least one Group Policy object holds a `cpassword` attribute, or one of the common
default passwords, in its SYSVOL files. Read the results of the checks under **What Maester found**.

Maester 3.0 can omit SYSVOL file read errors. Verify the files before concluding that no password was found. A
reported secret still fails. A linked GPO without a report prevents a pass. Orphan SYSVOL folders with no
directory object are outside the inventory.

### MP.NIS2.1075 · 11.3.2(b) · partial, interpretation

The pack reads the domain and looks for the built-in Administrator account (RID 500). If it cannot find that
account it skips the test. AD-SPN-12 checks for registered service principal names. A failure reports the
account and the number of names read.

**What a pass supports.** No SPN was read for that account. The test does not identify services without a
registered SPN or assess other administrators.

### MP.NIS2.1076 · 11.3.2(c) · partial, interpretation

The test checks the user accounts and computer accounts of this Active Directory domain. Both checks must pass.

- For computers, the pack checks the cached computer inventory itself. It excludes managed service account
classes and identifies a domain controller by matching its `serverReference` to the computer's distinguished
name. Only a controller without a reference is matched by DNS name.
- For users, [AD-USER-29](https://maester.dev/docs/tests/AD-USER-29) checks `TrustedForDelegation`. Protocol
transition (`TrustedToAuthForDelegation`) alone does not fail the test.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error
when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check
in the reason.

**What the checks evaluate.** A user account or a computer outside the domain controllers with
`TrustedForDelegation` set fails the test, even when another inventory is missing. An empty inventory cannot
support a pass. If the pack cannot verify a computer's class, identity or delegation flag, the local check
reports an error unless another account already proves the failure.

**What a pass supports.** None of the user and computer accounts assessed outside the domain controllers is
trusted for unconstrained delegation. The test does not request the separate `ServiceAccounts` inventory. If a
user delegation flag is missing or not Boolean, check `userAccountControl`. Without a confirmed failure the test
skips. The test covers neither constrained nor resource-based delegation, other administration privileges, other
domains or systems outside the domain.

**Interpretation.** Point 11.3.2(c) asks that administration privileges be restricted. Unconstrained delegation
lets an account act with the privileges of any user who connects to it: reading its absence as one of those
restrictions is ours.

**What a fail means.** At least one computer other than a domain controller, or one user account, is trusted for
unconstrained delegation. Read the results of the checks under **What Maester found**.

### MP.NIS2.1044 · 6.10.2(c) · partial, interpretation

The test reads Microsoft Defender Vulnerability Management through advanced hunting in Microsoft Graph, with queries of
its own.

**What the test evaluates.** The test first counts the devices that Defender Vulnerability Management has assessed, from
`DeviceTvmSoftwareInventory`. Where advanced hunting cannot resolve that table, it counts the devices with at least one
vulnerability instead, and says so. It then lists the vulnerabilities that Microsoft rates Critical and that are open on
a device (`DeviceTvmSoftwareVulnerabilities`), with their publication date from `DeviceTvmSoftwareVulnerabilitiesKB`. It
fails when one was published more than `Nis2.CriticalVulnerabilityDays` days ago, asks for investigation when only
vulnerabilities without a publication date stand in the way, and passes otherwise. The query always returns a summary
row: without it, as when Microsoft Graph throttles the query, the test is skipped. It counts from the publication of the
vulnerability, the only date that advanced hunting gives, not from when the vulnerability appeared on the device.

**What a pass supports.** On the devices that Microsoft Defender assesses, no vulnerability rated Critical by Microsoft
and published longer ago than the entity's period is open. Not the vulnerabilities that the entity itself rates critical
to its operations, nor software that Defender does not assess. Devices not onboarded to Microsoft Defender for Endpoint,
and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point names the vulnerabilities that the entity identifies as critical to its operations, and
asks that they be addressed without undue delay. The test reads the severity that Microsoft gives, and the time since
publication: reading these in place of the entity's own rating and delay is ours.

A documented permission or role denial from the hunting API also skips the test if Maester has dropped the HTTP
status.

### MP.NIS2.1045 · 8.1.3 · partial, interpretation

The test reads the attack simulations of Microsoft Defender for Office 365 through Microsoft Graph.

**What the test evaluates.** The test lists the simulations of Attack simulation training and passes when at least one
has the status `succeeded` and a completion date within the last `Nis2.AttackSimulationIntervalDays` days. A simulation
that is running, scheduled, canceled or failed does not count. Reading the simulations needs the Microsoft Graph
permission AttackSimulation.Read.All, which Connect-Maester does not ask for: without it, the test is skipped.

**What a pass supports.** The entity tested how its users react to a simulated attack within its period. Not what the
simulation showed, nor the rest of the awareness programme, nor training outside Microsoft Defender for Office 365.
Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** The point asks that the awareness programme be tested for effectiveness. The test reads that a
simulated attack completed: reading a simulation in place of a test of the effectiveness of the programme is ours.

### MP.NIS2.1046 · 11.2.3 · partial

The test reads the access reviews of Microsoft Entra ID Governance through Microsoft Graph.

**What the test evaluates.** The test lists the access review definitions and their instances. For each instance that
ended, with the status Completed, Applying or Applied (a review that was stopped or reached its end keeps its decisions
while Microsoft Entra ID applies them), it reads the decisions, and passes when a review instance ended with decisions:
at least one Approve or Deny, made within the last `Nis2.AccessReviewIntervalDays` days, by the date of the decision
(`reviewedDateTime`), not the planned end of the review. Not reviewed and Don't know do not count. It fails when no
review exists, or none ended with a decision in that period.

A default decision can count even when no reviewer responded. Reviews limited to service principals do not count.
A recent decision in `AutoReviewing` or `AutoReviewed` calls for investigation if no other instance qualifies.

**What a pass supports.** Access rights in Microsoft Entra ID were reviewed within the entity's period, and the review
keeps its decisions. Not what each review covers, nor whether every right was reviewed, nor the changes made after it.
Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory,
are not read.

### MP.NIS2.1047 · 11.3.2(d) · partial, interpretation

The test reads role assignments, the device members of a group and sign-in logs through Microsoft Graph.

**What the test evaluates.** The test lists the users who hold one of the highly privileged roles of the CISA baseline,
the roles that `MP.NIS2.1025` reads, active or eligible, directly or through a role-assignable group, eligible members
of the group included. It reads their successful interactive sign-ins of the last 7 days and the devices of the group in
`Nis2.AdminWorkstationGroupId`, nested groups included. It fails when a successful sign-in came from a device outside
the group. It asks for investigation when the only obstacle is sign-ins without a device ID, as from an InPrivate window
or a client that sends no device identity, or an incomplete list of holders. It passes otherwise. Limits:
Microsoft Graph v1.0 gives interactive sign-ins only; the 7 days are the depth of observation, not a period of the
Regulation; an eligible account counts even when it did not activate the role; roles and the group are read as they are
at the time of the run, sign-ins over the last 7 days. Emergency access accounts, from Maester's
`EmergencyAccessAccounts` setting, are read like the others and marked in the table.

The pack reads active users of eligible groups, including nested users. A missing principal, a group that cannot be
found or a further level of eligibility leaves the list incomplete. User IDs suffice when Graph omits principal
names. A missing emergency group is reported separately. Access denied skips the test. A service error stops it.

**What a pass supports.** For the highly privileged roles read, the current holders made successful interactive sign-ins in the last seven days only from the workstations that the
entity designates. Not what else the workstations are used for, nor their configuration, nor the other roles, nor
service principals. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity
provider or directory, are not read.

**Interpretation.** The point asks that administration accounts connect only to administration systems. The test reads
the device each successful sign-in came from, against the group that the entity declares: reading the device of a
sign-in in place of the systems the account connects to is ours. Point 11.4.2(a), the use of the administration systems
for administration only, is not read: a pass says nothing about what else the workstations are used for.

### MP.NIS2.1048 · 12.4.1 · partial, interpretation

The test reads the devices that Microsoft Intune manages through Microsoft Graph.

**What the test evaluates.** This pack checks the last sync (`lastSyncDateTime`) of Intune devices that this
connection can read. A missing date, a sync older than `Nis2.DeviceSyncDays` or a timestamp more than five minutes
ahead fails. The test counts Defender-only records (`msSense`) separately. It skips if there are no other devices.
It also reports the platform and threshold of each visible cleanup rule from Microsoft Graph beta. These rules can
hide inactive devices from Intune reports. Their effect on the Graph inventory is unverified. If this secondary read
fails, a note reports the missing rules and the sync verdict stands.

**What a pass supports.** Each evaluated device has a recent sync. Hardware and software inventory details can be
older. The test does not check completeness, accuracy or assets outside Intune.

**Interpretation.** The point asks for an accurate and up-to-date inventory. The test reads how recently each device
synced with Intune: reading the freshness of the sync in place of the accuracy of the inventory is ours.

### MP.NIS2.1059 · 6.7.2(e), 11.4.2(a), 11.4.2(b) · partial, interpretation

The test reads the device members of a group, their Microsoft Intune enrolment, their group memberships and the Intune
configuration policies assigned to them through Microsoft Graph.

**What the test evaluates.** The pack checks the Windows devices in `Nis2.AdminWorkstationGroupId`, including
nested groups. The table flags devices that lack a usable device ID or operating system for investigation unless
the reported system rules out Windows. Each must be enrolled in Intune. A Defender-only record (`msSense`) does
not count as enrolment. Co-management requires confirmation that Intune manages Endpoint Protection. A missing
or false value in Graph beta requires investigation.

The test checks the assignments that this connection can read. A user target, an exclusion mixing devices and
users, a hidden or missing assignment group, an exclusion filter or only filtered inclusions can make an
assignment uncertain. An uncertain setting needs investigation when it is the only evidence or can contradict an
enabled setting. A device exclusion without a filter removes a device target. An exclusion filter takes
precedence over an unfiltered assignment.

App Control must use built-in controls outside audit mode, an enforced XML base with `Enabled:UMCI` or an
Endpoint protection profile that enforces `appLockerApplicationControl`. Audit mode alone fails. Readable bases
restrict one another. A wildcard Allow (`FileName="*"` or `FilePath="*"`) or kernel-only policy cannot prove
enforcement alone. A supplemental policy cannot enforce on its own and warrants investigation beside an enforced
base. Unreadable XML, unrecognised `applicationcontrolv2_` settings and the older `applicationcontrol_policies_`
template require investigation.

The test requires the firewall for domain, private and public networks and network protection in block mode.
In legacy Endpoint protection profiles, `userDefined` and `notConfigured` express no network protection
setting. Conflicting settings catalog policies fail the test, even alongside a legacy profile. A conflict on
any one firewall profile is enough. A custom OMA-URI targeting Firewall, Defender’s `EnableNetworkProtection`
or App Control requires investigation. Antivirus exclusions do not affect this check.

For legacy security profiles (`intents`) and ADMX profiles, the test reads settings only if the profile could
reach a workstation. Unless a catalog conflict is established, a legacy setting calls for investigation of
that control even if another policy enables it, disables it or sets audit mode. Empty and `notConfigured`
intent values do not count. An unidentifiable setting or a rejected ADMX definition expansion (HTTP 400)
leaves all three controls to review. The test recognises technical names and some English and French labels.
With the English labels returned by default, readable ADMX settings outside the three protections are
ignored, including Windows Update and Remote Desktop settings. If the combined request for intents and
assignments returns HTTP 400, the test retries without expansion and reads assignments separately except
where `isAssigned` is false.

**What a pass supports.** Intune assigns the three controls to the evaluated workstations. This does not establish
deployment, the permitted application list, firewall rules or actual workstation use.

**Interpretation.** The points ask that administration systems serve administration only and be separated logically from
other application software. Application control limits what runs on the workstation, and the firewall and network
protection limit what it reaches: reading these three settings as that use and that separation is ours, and they do not
show which applications and sites the entity considers needed for administration.

### MP.NIS2.1060 · 4.2.1, 4.2.2(b) · partial, interpretation

The test reads the virtual machines and the Azure Backup items of the Recovery Services vaults through Azure Resource
Graph.

**What the test evaluates.** When Nis2.BackupScopes includes AzureVirtualMachines, Azure Resource Graph supplies
virtual machines and their Recovery Services backup items. A machine passes with an active Protected item whose last
backup is Completed, CompletedWithWarnings or Healthy, without reported disk selection. A nonempty exclusion list or
any inclusion list leaves coverage to check. A stopped, paused or suspended item never overrides an active one. No
item, stopped protection alone, a protection error or a failed backup fails the test. Pending setup, unknown states
and selective backups require investigation if no failure is found. The table shows lastBackupTime for up to 50
active items without judging age. Other backup tools, Backup vaults and Microsoft 365 data are outside this check.

**What a pass supports.** A pass supports points 4.2.1 and 4.2.2(b) for the VMs in Nis2.BackupScopes. Each has a
protected item with a completed backup and no reported disk exclusion. No age threshold is declared. The result
covers only the Azure resources this connection can read. With Reader on one resource group, even a visible
subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other
errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(b) asks for assurance that backup copies are complete. The test reads that each Azure
virtual machine is under protection with a completed backup: reading that coverage as completeness is ours, and it says
nothing of their accuracy.

### MP.NIS2.1061 · 1.1.1(h), 12.2.2(b) · partial, interpretation

The test reads the retention policies of Microsoft Purview and their rules through Security & Compliance PowerShell.

**What the test evaluates.** The entity declares in `Nis2.RetentionPeriods` the locations that its documentation policy
covers and the minimum number of days it sets for each. For each location, the test looks for a retention policy that is
enabled, enforced and distributed, applies to the whole location with no exception, and has a rule without a query
(`ContentMatchQuery`) that keeps content, alone or before deleting it, for at least that number of days or without
limit. It fails when no policy does so. It asks for investigation when the only candidates apply to part of the
location, through specific locations, exceptions, adaptive scopes, a rule with a query, or, for Microsoft 365 groups,
`Applications` that do not name both Exchange and SharePoint (empty `Applications` is the default, which Microsoft
documents as both), which the test cannot compare with the documentation the entity means, or when their distribution
has not succeeded. It also reports whether a rule deletes content at the end of its period. A location declared twice
skips the test; a value that the setting's pattern refuses ends the test in error before it runs. Rules that publish or
apply retention labels are not read.

**What a pass supports.** For the locations that the entity declares, a Microsoft Purview retention policy keeps the
whole content of each location at least as long as the entity sets. Which documents the entity counts as documentation,
retention labels, and content outside Microsoft 365 are not read. Systems and services outside this Microsoft 365 tenant
are not read.

**Interpretation.** Point 1.1.1(h) asks the policy to set which documentation is kept and for how long, and point
12.2.2(b) to lay down rules for storage and irretrievable deletion. The test reads that Microsoft Purview applies a
period to whole locations: reading that setting as the application of the entity's periods is ours, and the deletion
column is reported, not judged.

A matching rule with excluded item classes or a content query supplies partial evidence. An adaptive scope needs
review even with an empty static target list. Check Microsoft365Groups for group-connected sites excluded from
the SharePoint location.

### MP.NIS2.1062 · 1.1.1(f), 10.1.1 · partial, interpretation

The test reads the terms of use agreement, the Conditional Access policies and, where the connection allows it, the
acceptances of the agreement through Microsoft Graph.

**What the test evaluates.** The entity declares in `Nis2.SecurityPolicyAgreementId` the terms of use agreement that
presents its policy on the security of network and information systems. The test reads the Conditional Access policies
that grant access only with that agreement. It passes when one of them is enabled, applies to all users and all
resources, has no condition that narrows it, such as platforms, locations, client apps, risk levels, a device filter or
an application filter, and requires the agreement together with any other control, so that no other control can stand in
for it; an exclusion is accepted only for the emergency access accounts and groups of Maester's `EmergencyAccessAccounts` setting,
an account declared by its user principal name being resolved to its object ID (a name that matches no user, or a
refused read of it, skips the test), and for the two directory synchronization role IDs recognized by
Maester. Only a policy visible in Graph v1.0 can prove the requirement. Before reporting that no enabled
policy requires the agreement, the test checks Graph beta. An additional enabled policy naming the agreement
calls for investigation. If users must accept the terms on each device, Microsoft requires you to exclude
Microsoft Intune Enrollment. That exclusion narrows the resources covered and calls for investigation. A
policy in report-only mode cannot meet the requirement. The test also asks for investigation when the only
policies that require it exclude other users, groups,
roles or guests, narrow the sign-ins they apply to, or offer the agreement as one choice among other controls. The pass
names the exclusions it admitted. It reports, without judging them, the number of users who accepted the agreement,
whether users must accept it again and whether acceptances expire (`termsExpiration`), when the connection can read
them. The test is skipped when the agreement is not found. Reading the agreement and its acceptances needs
Agreement.Read.All and AgreementAcceptance.Read.All. Microsoft's pages for these two requests list no application
permission, although its permissions reference lists both as application permissions; in the lab, an app that held both
read the agreement and the list of its acceptances. Without them, delegated or app-only, the agreement and its
acceptances are reported as not read, and the verdict comes from the policies alone.

The result counts excluded emergency users and groups separately. A value of `none` on insider risk or transfer methods does not limit sign-ins.

**What a pass supports.** The users who sign in to the tenant, guests included, have to accept the agreement that the
entity declares before reaching any resource, except emergency access accounts, groups and directory synchronization roles when the policy excludes them. What the agreement says, whether it presents the whole policy, and the
employees, suppliers and service providers who never sign in to the tenant are not read. Identities and sign-ins outside
this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 1.1.1(f) asks that the policy be communicated to and acknowledged by relevant employees and
interested external parties, and point 10.1.1 that employees, suppliers and service providers understand and commit to
their security responsibilities. The test reads that Conditional Access makes acceptance of the agreement a condition of
every sign-in: reading that acceptance as the acknowledgement and the commitment is ours, and it does not show that the
people understand their responsibilities.

### MP.NIS2.1064 · 4.2.2(f) · partial, interpretation

The test reads the backup policies of the Recovery Services vaults through Azure Resource Graph.

**What the test evaluates.** Azure Resource Graph identifies policies in use from protected items, excluding
ProtectionStopped, ProtectionPaused and BackupsSuspended. Compare the shortest daily, weekly, monthly or yearly
retention with Nis2.BackupRetentionDays. Each year or group of 12 months counts as 365 days, each remaining month as
30 days and each week as seven days. The test fails for any shorter schedule. Otherwise a missing policy ID, an
unreadable policy or an unreadable duration (shown as ?) requires investigation. Policies without items do not
count. VM workloads such as SQL Server use full backup schedules only. Actual recovery point dates, instant restore
snapshots and archive storage remain outside this check.
For Azure Files, the test uses `vaultRetentionPolicy.vaultRetention` when `retentionPolicy` is null.
It does not assess snapshot retention.

**What a pass supports.** A pass supports point 4.2.2(f) for the Recovery Services policies in use. Every schedule
assessed meets Nis2.BackupRetentionDays. Only full backups count for workloads inside VMs. The test excludes Backup
vaults and other backup tools. The result covers only the Azure resources this connection can read. With Reader on
one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors
401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(f) asks that backup plans include retention periods based on business and regulatory
requirements. The test reads the retention set in Azure Backup against the period the entity declares: reading that
setting as the period of the plan is ours, and the requirements behind the period remain the entity's.

### MP.NIS2.1065 · 6.6.1(b) · partial, interpretation

The test reads the group, and the Windows update rings of Microsoft Intune with their assignments, through Microsoft
Graph.

**What the test evaluates.** The pack reads Intune update rings and assignment filters through Microsoft Graph beta.
It compares the longest quality update deferral among rings assigned to `Nis2.UpdatePilotGroupId` with the shortest
deferral of all other assigned rings that this connection can read. A ring targeting both the pilot and another
group counts only as a pilot ring. Pilot rings must defer for fewer days. The test compares users and devices across
included and excluded groups, including nested groups. It requests up to 999 members per page without
filtering by type and follows subsequent pages. It counts only users and devices. A paused pilot ring, an
assignment filter, an included group with no visible user or device, a missing assignment group, a member
without an ID or type, or a possible overlap requires investigation. If an excluded group returns no members,
the test checks its visibility. Hidden membership requires investigation. An empty exclusion group with no
hidden membership is allowed. Feature deferrals and pauses outside the pilot are displayed only. The test
fails if an assigned pilot or comparison ring is missing, a pilot ring excludes the pilot
group or one of its members, or the longest pilot deferral reaches or exceeds the shortest other deferral.

**What a pass supports.** The configured deferral schedules quality updates for the pilot before the other rings.
Devices without a ring, expedited updates that bypass deferrals, settings catalog policies, Autopatch, delivery and
actual testing are outside this check.

**Interpretation.** Point 6.6.1(b) asks that security patches be tested before they reach production systems. The
shorter deferral gives the pilot a head start in the ring configuration. This alone cannot establish that the entity
tested a patch.

### MP.NIS2.1063 · 8.1.2(a), 10.1.2(a) · partial, interpretation

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the simulation automations of
Attack simulation training through Microsoft Graph v1.0, and its training campaigns through Microsoft Graph
beta, the only version that has them. The test passes on either of two readings. A simulation automation counts
when its status is `running`, the latest `succeeded` start in `simulationAutomations/{id}/runs` lies within the
interval and the next run is scheduled no more than that interval after it. For a current or completed campaign
launched in that period the pack reads `includedAccountTarget` and `excludedAccountTarget` separately. Only
`includeAll` with an empty address book exclusion counts. An unknown run status, an unreadable start time for a
successful run or an unknown campaign target calls for investigation if no other activity qualifies. If the
`runs` request fails, HTTP 401 or 403 skips the test and any other error ends it in `Error`. Reading runs
requires `AttackSimulation.Read.All`, which `Connect-Maester` does not request. If the beta campaign list
returns HTTP 400 or 404, the test uses the automations alone and asks for investigation when none counts. It
fails when no automation and no campaign counts. It reads that a campaign was assigned to all users, not that
every user completed it.

Attack simulation training needs Microsoft Defender for Office 365 Plan 2. The Regulation sets no value: the
test reads `Nis2.AwarenessIntervalDays`, from 1 to 730, and is skipped when it gets no value.

**What a pass supports.** Attack simulation training completed a successful simulation run within the period
that the entity declares, with its next run within the declared interval from that success, or assigned a
training campaign to all its users in that period. Who an automation reaches, which users completed a training,
whether new employees are covered, what users learn, and awareness activities outside Microsoft Defender for
Office 365 are not read. This is technical evidence for 8.1.2(a) and 10.1.2(a), within that scope. Systems and
services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 8.1.2(a) asks for an awareness programme scheduled over time, repeated, that covers
new employees, and point 10.1.2(a) for mechanisms that make everyone understand and follow the cyber hygiene
practices. The test reads a recurring simulation automation or a campaign for all users: reading that setting as
the programme and the mechanisms is ours, and it does not show that new employees are reached or that anyone
follows the practices.

**What a fail means.** No running simulation automation ran within the declared period with its next run due
within it, and no training campaign was assigned to all users and launched in that period. Read the details
under **What Maester found**.

### MP.NIS2.1066 · 6.7.2(h) · partial, interpretation

The test reads the members of the group, its Privileged Identity Management assignments for groups, and the access
packages of entitlement management that give the group, with their assignments, through Microsoft Graph.

**What the test evaluates.** The entity declares in `Nis2.ServiceProviderGroupId` the group whose membership gives its
service providers their access. The test reads current group members, nested groups included, and,
for each, how the membership is held. A membership counts as time-bound when Privileged Identity Management for groups
shows it activated from an eligible assignment, or assigned with an end date, or when an access package that gives the
group with the Member role was delivered to the user with an expiration. The test lists the access packages, then reads
each one by its ID with its resource roles and scopes, as Microsoft documents it; a package that gives the group with
the Owner role is not counted. A permanent PIM assignment fails even when an expiring access package also grants
membership. A non-user or an unexplained membership calls for investigation. The test also lists active PIM
membership assignments whose principals are missing from the member list. An assignment without an end date
fails unless it is an activation. An activation or an assignment with an end date needs investigation when
the member is missing. The test skips a group with no visible member and no active or eligible PIM
membership. A refusal to read assignments or packages (401 or 403) skips the test and names the missing
permission. If Graph answers 400 with `Resource type not supported for onboarding`, the test judges the group
on access packages alone. Any other read failure ends the test in error.
Eligible members, who must request activation, are reported. Whether a member requested the access is not read.  Access given outside the group, such as direct role or application assignments, is not
read.

Only packages visible to the caller are read. The table puts proven permanent assignments first.

**What a pass supports.** The service providers who hold the group now hold it for a set time, through an activation, an
end date or an expiring access package. Whether each request was approved, what the group gives access to, and service
provider accounts outside the group are not read. Identities and sign-ins outside this Microsoft Entra tenant, such as
accounts in another identity provider or directory, are not read.

**Interpretation.** Point 6.7.2(h) asks that service providers connect only after an authorisation request and for a set
time period. The test reads that the group membership that gives their access ends: reading that bounded membership as
an authorised, time-limited connection is ours, and an assignment with an end date set by an administrator shows a set
period, not a request.

### MP.NIS2.1067 · 6.8.2(c) · partial, interpretation

The test reads, through Azure Resource Graph, the Azure resources that carry the tag, their public network access and
firewall settings, their private endpoints, and the public IP addresses of the network interfaces of virtual machines.

**What the test evaluates.** Nis2.CriticalResourceTag identifies critical Azure resources by `Name=Value`.
The value is case-sensitive and may contain `/` or `&`. Azure
Resource Graph supplies their public network settings. Disabled passes and a default rule allowing all networks
fails. Other settings, including selected networks and security perimeters, need investigation. For a virtual
machine, compare every interface it names with the interfaces and IP configurations returned. A public IP address
fails the test. Missing interfaces or incomplete configurations require investigation. Private endpoints are
counted. The test excludes indirect exposure through gateways, public load balancers, Front Door, Bastion and NAT
rules, as well as security groups, firewall address ranges and perimeter rules.

**What a pass supports.** A pass supports point 6.8.2(c) for resources tagged with Nis2.CriticalResourceTag. None
shows public network access of its own. It does not cover untagged resources or systems outside Azure. The result
covers only the Azure resources this connection can read. With Reader on one resource group, even a visible
subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other
errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 6.8.2(c) asks that critical systems be kept in secured zones. The test reads that tagged
resources have no public network access of their own: reading that as a secured zone is ours, and it does not show how
the zone is separated inside the network.

### MP.NIS2.1068 · 6.8.2(h) · partial, interpretation

The test reads, through Azure Resource Graph, the virtual networks and their peerings, and the items that Recovery
Services vaults back up.

**What the test evaluates.** Nis2.SubscriptionEnvironments labels each subscription Production or NonProduction.
Azure Resource Graph supplies subscriptions, virtual networks, peerings, network managers and Recovery Services
backup items. A direct peering between the two environments fails only in state `Connected`. Any other
or missing state requires investigation. A vault linking the two environments fails. A shared hub peered with
both or any visible Virtual Network Manager requires investigation. Managed connectivity can exist without a
conventional peering. The test includes visible links through undeclared subscriptions. It skips declarations that
conflict or name an unreadable subscription. It excludes VPNs, Virtual WAN hubs, private endpoints, network security
groups, firewalls and Data Protection Backup vaults.

**What a pass supports.** A pass supports point 6.8.2(h). No visible peering or Recovery Services vault links
production with development or test in Nis2.SubscriptionEnvironments. Connections through other mechanisms remain
outside the test. The result covers only the Azure resources this connection can read. With Reader on one resource
group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403
skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 6.8.2(h) asks that production systems be separated from development and testing systems,
backups included. The test reads that declared subscriptions share no peering and no backup vault: reading the absence
of these links as separation is ours, and it says nothing of other paths between them.

### MP.NIS2.1069 · 9.2(b) · partial, interpretation

The test reads, through Azure Resource Graph, the minimum TLS version of storage accounts, Azure SQL servers, Service
Bus and Event Hubs namespaces, and the configuration of App Service web apps.

**What the test evaluates.** Azure Resource Graph supplies minimum TLS settings for Storage, SQL servers, Service
Bus, Event Hubs, web apps and their deployment slots. Each slot has its own setting. A lower setting needs raising
even if the service has retired the protocol. When Nis2.MinimumTlsVersion is 1.3, a value of 1.2 for Storage or SQL
requires investigation. Storage cannot enforce 1.3 and the Azure SQL service pages do not list 1.3 as a minimum. A
missing or unreadable value also requires investigation. This test excludes HTTP, SCM settings, cipher suites,
custom domains, clients and other services.

**What a pass supports.** A pass supports point 9.2(b). Each minimum TLS setting read meets Nis2.MinimumTlsVersion.
No connection is attempted to check negotiated versions. The result covers only the Azure resources this connection
can read. With Reader on one resource group, even a visible subscription can return only part of its inventory.
Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in
Error.

**Interpretation.** Point 9.2(b) asks that the policy on cryptography establish the protocols to be adopted. The test
reads that a minimum TLS version is enforced on Azure services: reading that setting as the protocol the policy adopts
is ours, and it does not read the policy itself.

### MP.NIS2.1070 · 11.3.3 · partial

The test reads the access reviews of Microsoft Entra ID Governance through Microsoft Graph, and keeps those whose scope
is the assignments of Microsoft Entra roles, as Privileged Identity Management creates them.

**What the test evaluates.** The test lists the access review definitions whose scope reads the assignments of Microsoft
Entra roles (`roleManagement/directory/`), and keeps those that cover all roles or at least one privileged role, the
same set as `MP.NIS2.1047` (`Get-MtRole -CisaHighlyPrivilegedRoles`). For each instance that ended, with the status
Completed, Applying or Applied (a review that was stopped or reached its end keeps its decisions while Microsoft Entra
ID applies them), it reads the decisions, and passes when such a review ended with decisions: at least one Approve or
Deny decision on a privileged role, made within the last `Nis2.PrivilegedAccessReviewDays` days, by the date of the decision (`reviewedDateTime`). Not
reviewed and Don't know do not count. It fails when no review covers all roles or a privileged role, or none ended with
a decision in that period. A review covers all roles only when its query names no role definition; when it names one in
a form the test does not read, the review asks for investigation if its decisions fall in the period. The roles each
review names are listed. Reviews of role-assignable groups, of Azure roles and of accounts outside Microsoft Entra ID
are not read.

A default decision can count even when no reviewer responded. Reviews limited to service principals do not count.
A recent decision in `AutoReviewing` or `AutoReviewed` calls for investigation if no other instance qualifies. A
review limited to eligibility may count and is marked as such. For mixed or all roles, a decision must name a
privileged role in `resource`. An unreadable role calls for investigation if no recent decision qualifies.

**What a pass supports.** At least one privileged Microsoft Entra role assignment was reviewed within the entity's period,
and the review keeps its decisions. Not whether every privileged role was in a review, nor the changes made after it.
Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory,
are not read.

### MP.NIS2.1071 · 1.2.5 · partial, interpretation

The test reads the active and eligible assignments of the Microsoft Entra roles in `Nis2.IncompatibleRoles` through
Microsoft Graph, and the members of the role-assignable groups that hold them, eligible members included.

**What the test evaluates.** The entity declares in `Nis2.IncompatibleRoles` the pairs of Microsoft Entra roles that its
segregation of duties keeps apart. The test first resolves each declared ID against the role definitions of the tenant,
by template ID or by ID, and is skipped with the ID when one is unknown, rather than reading a role that nobody can
hold. It then reads who holds each role of the pairs, active or eligible, directly or through a role-assignable group,
eligible members of the group included and owners not, at any scope. It fails when one user holds both roles of a
declared pair, whatever the scope or the path. It asks for investigation when a principal or group could not be found. It passes otherwise. Service principals are listed
when they hold a role, but a pair is judged on users only. Roles outside the pairs, Azure roles and the roles of other
applications are not read.

Active users of an eligible group count as holders. A further level of eligibility calls for investigation if no
conflict was found. Access denied skips the test. A service error stops it.

**What a pass supports.** No user holds two Microsoft Entra roles that the entity declares incompatible, as roles stand
at the time of the run. Which duties conflict, duties outside Microsoft Entra roles, and the history of assignments are
not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or
directory, are not read.

**Interpretation.** Point 1.2.5 asks that conflicting duties and areas of responsibility be segregated. The test reads
that the role pairs the entity declares are never held by one user: reading the declared pairs as the conflicting duties
is the entity's, and reading their separation in Microsoft Entra roles as segregation of duties is ours.

### MP.NIS2.1072 · 4.2.2(c) · partial, interpretation

The test reads, through Azure Resource Graph, the storage redundancy of Recovery Services vaults and of Backup vaults.

**What the test evaluates.** Azure Resource Graph supplies Recovery Services vaults, Backup vaults, protected items,
backup instances and their policies. The test lists empty vaults without assessing them and skips when none has a
visible item. Managed disk snapshots remain outside vault storage. File shares require a vault retention policy and
Data Protection instances a VaultStore rule to establish vaulted protection. If only operational copies are visible
or the tier is unclear, investigate. With at least one identified vaulted backup, the vault must match
Nis2.BackupStorageRedundancy exactly. ZoneRedundant spreads copies across zones. GeoRedundant adds a copy in a
second region. Neither substitutes for the other. An unreadable redundancy requires investigation.

**What a pass supports.** A pass supports point 4.2.2(c) for vaults with identified vaulted backups. Their storage
setting matches Nis2.BackupStorageRedundancy. This says nothing about operational copies or other backup tools. The
result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible
subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other
errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(c) asks that backup copies be kept in secure locations far enough from the main site to
escape a disaster there. The test reads the storage redundancy of the vaults: reading zone or geo redundancy as that
distance is ours, and it does not show that the copies sit outside the network of the system.

### MP.NIS2.1073 · 11.6.2(a), 11.7.2 · partial, interpretation

The test reads, through Microsoft Graph, the Conditional Access policies and the authentication strength policies of
Microsoft Entra ID.

**What the test evaluates.** The entity declares in `Nis2.AuthenticationStrengthByClass`, for each class of assets, a
target that stands for it, the application ID of an application or the object ID of a group, and the authentication
strength that the class needs. The test first checks that each declared strength exists and resolves each target: a
strength or a target that matches nothing in the tenant is skipped with the value named, and so is a target the test may
not read. For a group, a policy counts when it includes the group, or all users, and does not exclude the group; it
covers the group only when it includes all resources and excludes none, and a policy limited to some resources asks for
investigation. For an application, a policy counts when it includes the application, or all applications, does not
exclude it, and includes all users; a policy that targets only some users, or that excludes the Office365 or
MicrosoftAdminPortals group of apps, which may contain the application, asks for investigation. The policy must be
enabled and require an authentication strength; with the OR operator, only when the strength is its only grant control.
A strength must allow only method combinations that the declared strength allows. If the declared strength
restricts authenticators (`combinationConfigurations`), a different strength with compatible methods needs
investigation. The test does not compare the permitted models, enumerate apps in a suite or evaluate session
controls. A target covered only by a report-only policy needs investigation. Only Graph v1.0 can prove
coverage. Before failing any target, the test looks for additional enabled policies that require an
authentication strength in Graph beta. It lists these policies for targets that would otherwise fail and asks
for investigation. The table names each target by the display name of its application or group.

The policy may exclude accounts and groups listed in `EmergencyAccessAccounts` and the two directory
synchronization roles recognized by Maester. An account given by user principal name is resolved to its object ID.
A missing account or denied lookup skips the test. Excluding the declared target itself leaves it uncovered.

Other user, group, role or guest exclusions, or conditions that limit sign-ins by risk, location, platform,
client, flow or filter, call for investigation unless another policy fully covers the target. Coverage only through a
parent group (read with `transitiveMemberOf`), `Office365` or `MicrosoftAdminPortals` is also inconclusive.

**What a pass supports.** For each class of assets the entity declares, Conditional Access requires at least the
authentication strength it sets, subject to the admitted exclusions. Asset classification, group membership and access that
does not go through Microsoft Entra ID are not read. Identities and sign-ins outside this Microsoft Entra tenant, such
as accounts in another identity provider or directory, are not read.

**Interpretation.** Points 11.6.2(a) and 11.7.2 ask that the strength of authentication be appropriate to the
classification of the asset. The test reads the strength that Conditional Access requires for the targets the entity
names: the classification and the mapping of targets to classes are the entity's, and reading a required strength as
appropriate to the class is ours.

Reading a result:

- A pass supports what the checks assert, within the scope they evaluate.
- A fail is a deviation from the configuration a check expects, which can be stricter than the point, or different
  from it. The Regulation sets no duration for 11.2.2(d). A guest expiry of 60 days fails the guest expiration
  check, which expects 30 days, and still limits access in time.
- `MP.NIS2.1017` can pass a high user risk policy that requires risk remediation on both CIS editions.
  An otherwise qualifying policy with an excluded app calls for investigation if no other policy passes.
  `MP.NIS2.1021` asks for investigation, never fails.
- A skip is not a pass. `MP.NIS2.1008` is skipped with Microsoft's default consent settings, `MP.NIS2.1015` when the
  tenant has no shared mailbox, `MP.NIS2.1025` when the run cannot read the settings of Microsoft Entra ID Protection,
  `MP.NIS2.1032` for some unavailable DNS lookups (see the limits above), `MP.NIS2.1039` when no app registration has a certificate that
  has not expired, and the tests of the pack's own in the cases that [Verification](#verification) lists.
- Without a connection to Active Directory, Maester reports `MP.NIS2.1019` to `MP.NIS2.1021`, `MP.NIS2.1053` and
  `MP.NIS2.1074` to `MP.NIS2.1076` as Not run (`OptInServiceNotConnected`): neither skipped nor failed.
- Points 6.7.2(k), 9.2, 11.3.2, 11.5.3, 11.5.4 and 12.2.2 describe what a plan, a policy, an approval process or a
  review must provide or establish. A check shows how the tenant is configured, not the plan, the policy, the process or
  the review.

## Entries without a test

The 254 entries that no test checks, why, and what an entity can show for them, section by section. Organisational: only
a policy, a process or a record can meet the point, and the framework gives the entry the title Organisational:
evidenced outside this pack. Outside the Microsoft environment: the point concerns premises or equipment that no
Microsoft service reads, and the framework gives the entry the title Outside the Microsoft environment: evidenced
outside this pack. Technical: a check could read the point in the Microsoft environment, and none does yet. Mixed: part
of the point is organisational or lies outside the tenant, and Microsoft settings, Azure included, apply the rest. Test
in progress: a check of Maester reads the point, in preview or changed by a pull request to Maester that is not merged
yet, and the pack wraps it once it leaves preview or the pull request is merged.

### Section 1: Policy on the security of network and information systems

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 1.1.1(a) | The policy sets out the entity's approach to managing the security of its network and information systems. | Organisational: evidenced outside this pack. | The approved security policy. |
| 1.1.1(b) | The policy fits and complements the entity's business strategy and objectives. | Organisational: evidenced outside this pack. | The security policy and the business strategy it refers to. |
| 1.1.1(c) | The policy sets out network and information security objectives. | Organisational: evidenced outside this pack. | The objectives in the security policy. |
| 1.1.1(d) | The policy includes a commitment to continual improvement. | Organisational: evidenced outside this pack. | The commitment in the security policy. |
| 1.1.1(e) | The policy includes a commitment to provide the resources needed, staff, budget, processes, tools and technologies included. | Organisational: evidenced outside this pack. | The commitment in the security policy and the budget that follows it. |
| 1.1.1(g) | The policy lays down roles and responsibilities, as point 1.2 sets out. | Organisational: evidenced outside this pack. | The roles and responsibilities in the security policy. |
| 1.1.1(i) | The policy lists the topic-specific policies. | Organisational: evidenced outside this pack. | The list of topic-specific policies. |
| 1.1.1(j) | The policy lays down indicators and measures to monitor its implementation and the maturity level of network and information security. | Organisational: evidenced outside this pack. | The indicators and their latest values. |
| 1.1.1(k) | The policy gives the date of its formal approval by the management bodies. | Organisational: evidenced outside this pack. | The approval record with its date. |
| 1.1.2 | The policy reviewed and, where appropriate, updated by the management bodies at least once a year and after significant incidents or changes, with the result documented. | Organisational: evidenced outside this pack. | The review records of the policy, with their dates. |
| 1.2.1 | Responsibilities and authorities for network and information system security laid down, assigned to roles and communicated to the management bodies. | Organisational: evidenced outside this pack. | The roles, who holds them, and the communication to the management bodies. |
| 1.2.2 | All personnel and third parties required to apply network and information system security in line with the policies and procedures. | Organisational: evidenced outside this pack. | The clauses and instructions that require it. |
| 1.2.3 | At least one person reports directly to the management bodies on network and information system security. | Organisational: evidenced outside this pack. | The reporting line and the reports. |
| 1.2.4 | Network and information system security covered by dedicated roles or by duties added to existing roles, depending on the entity's size. | Organisational: evidenced outside this pack. | The role descriptions. |
| 1.2.6 | Roles, responsibilities and authorities reviewed and, where appropriate, updated by the management bodies at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the roles. |

### Section 2: Risk management policy

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 2.1.1 | An appropriate risk management framework, established and maintained, to identify and address risks to network and information systems: risk assessments performed and documented, and a risk treatment plan based on their results, carried out and monitored; the results of the assessments and the residual risks accepted by the management bodies, or by persons who are accountable for risks and have the authority to manage them, provided the management bodies receive adequate reporting. | Organisational: evidenced outside this pack. | The risk management framework, the risk assessments and the treatment plan, with their acceptance. |
| 2.1.2(a) | The risk management process follows a risk management methodology. | Organisational: evidenced outside this pack. | The methodology. |
| 2.1.2(b) | The process sets the risk tolerance level in line with the entity's risk appetite. | Organisational: evidenced outside this pack. | The risk tolerance level and the risk appetite it follows. |
| 2.1.2(c) | The process sets and maintains risk criteria. | Organisational: evidenced outside this pack. | The risk criteria. |
| 2.1.2(d) | The process identifies and documents risks, those from third parties and single points of failure included. | Organisational: evidenced outside this pack. | The risk register. |
| 2.1.2(e) | The process analyses risks, with threat, likelihood, impact and level, taking cyber threat intelligence and vulnerabilities into account. | Organisational: evidenced outside this pack. | The risk analyses. |
| 2.1.2(f) | The process evaluates the identified risks against the risk criteria. | Organisational: evidenced outside this pack. | The risk evaluations. |
| 2.1.2(g) | The process identifies and prioritises risk treatment options and measures. | Organisational: evidenced outside this pack. | The treatment options and their priorities. |
| 2.1.2(h) | The process monitors the implementation of the risk treatment measures continuously. | Mixed, not tested yet. Governance rules of Microsoft Defender for Cloud give each recommendation an owner and a due date and track its remediation, for the risks it assesses in Azure and connected clouds; other treatment measures are not in it, and no check of Maester 3.0.0 reads it. | The monitoring records of the treatment measures. |
| 2.1.2(i) | The process names who implements each risk treatment measure, and when. | Mixed, not tested yet. Governance rules of Microsoft Defender for Cloud name an owner and a due date for each recommendation they cover; the treatment plan as a whole is not in them, and no check of Maester 3.0.0 reads it. | The owners and deadlines in the treatment plan. |
| 2.1.2(j) | The process documents the chosen measures in a risk treatment plan, and why residual risks are accepted. | Organisational: evidenced outside this pack. | The risk treatment plan and the acceptance of residual risks. |
| 2.1.3 | Treatment options chosen in view of the risk assessment, the effectiveness assessment, cost and benefit, asset classification and the business impact analysis. | Organisational: evidenced outside this pack. | The treatment decisions and what they rest on. |
| 2.1.4 | Risk assessment results and the risk treatment plan reviewed and, where appropriate, updated at planned intervals, at least once a year, and after significant changes or incidents. | Organisational: evidenced outside this pack. | The review records, with their dates. |
| 2.2.1 | Compliance with the security policies, rules and standards reviewed regularly, with the management bodies informed by regular reporting. | Organisational: evidenced outside this pack. | The compliance reviews and the reports to the management bodies. |
| 2.2.2 | A compliance reporting system that gives the management bodies an informed view of the management of risks. | Organisational: evidenced outside this pack. | The compliance reports. |
| 2.2.3 | Compliance monitoring at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The compliance monitoring schedule and records. |
| 2.3.1 | An independent review of the approach to network and information system security and of its implementation, people, processes and technologies included. | Organisational: evidenced outside this pack. | The independent review reports. |
| 2.3.2 | Processes for independent reviews by people with appropriate audit competence; staff who review are outside the line of authority of the area reviewed, or, where the size of the entity does not allow it, alternative measures ensure impartiality. | Organisational: evidenced outside this pack. | The review process and the reviewers' independence. |
| 2.3.3 | Results of the independent reviews reported to the management bodies, with corrective actions taken or residual risk accepted. | Organisational: evidenced outside this pack. | The review reports to the management bodies and the corrective actions. |
| 2.3.4 | Independent reviews at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The schedule and records of the reviews. |

### Section 3: Incident handling

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 3.1.1 | An incident handling policy with the roles, responsibilities and procedures to detect, analyse, contain, respond to, recover from, document and report incidents. | Organisational: evidenced outside this pack. | The incident handling policy, with its approval and its date. |
| 3.1.2(a) | The policy includes a categorisation system for incidents. | Organisational: evidenced outside this pack. | The incident categories of the policy. |
| 3.1.2(b) | The policy includes communication plans, for escalation and reporting too. | Organisational: evidenced outside this pack. | The communication and escalation plans. |
| 3.1.2(c) | The policy assigns the roles to detect and respond to incidents to competent employees. | Organisational: evidenced outside this pack. | The roles of the policy and who holds them. |
| 3.1.2(d) | The policy includes the documents used in detection and response, such as manuals, escalation charts, contact lists and templates. | Organisational: evidenced outside this pack. | The response manuals, escalation charts, contact lists and templates. |
| 3.1.3 | Roles, responsibilities and procedures tested, reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The test and review records of the policy, with their dates. |
| 3.2.3(a) | Logs include relevant outbound and inbound network traffic. | Mixed, test in progress. `MT.1187`, in preview in Maester 3.0.0, reads whether Global Secure Access forwards the traffic of Microsoft 365, which its traffic logs then record: the pack wraps it once it leaves preview. | The logs of firewalls, network equipment and the network events of Defender for Endpoint. |
| 3.2.3(b) | Logs include the creation, change or deletion of users and the extension of permissions. | Technical, not tested yet. Microsoft Entra ID records these changes in its audit log whatever the configuration, so no setting can be checked; how long the log is kept is 3.2.5. | Exports of the Microsoft Entra audit log for user and permission changes. |
| 3.2.3(d) | Logs include authentication-related events. | Technical, not tested yet. Microsoft Entra ID records sign-ins in its sign-in logs whatever the configuration, so no setting can be checked. | Exports of the Microsoft Entra sign-in logs. |
| 3.2.3(g) | Logs include event logs and the logs of security tools, such as antivirus, intrusion detection systems or firewalls. | Mixed, not tested yet. Microsoft Defender keeps its own alerts and events; other security tools are outside the tenant, and no check maps to this entry yet. | The logs of the security tools and where they are kept. |
| 3.2.3(h) | Logs include the use of system resources and their performance. | Mixed, not tested yet. Azure Monitor records the use and performance of Azure resources. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; systems outside Microsoft services are not read, and no check maps to this entry. | The monitoring of the entity's systems, Azure Monitor included. |
| 3.2.3(i) | Logs include physical access to facilities. | Mixed, not tested yet. The physical badging connector of Microsoft Purview imports the badge events of an access control system; the access control system that records them is outside Microsoft services, and no check of Maester 3.0.0 reads it. | The logs of physical access control. |
| 3.2.3(j) | Logs include access to and use of network equipment and devices. | Mixed, not tested yet. Diagnostic settings keep the logs of the network equipment of Azure, such as Azure Firewall and VPN gateways, and Microsoft Sentinel can collect those of other network devices over syslog; equipment outside Azure is not read, and no check of Maester 3.0.0 reads it. | The logs of the network equipment. |
| 3.2.3(k) | Logs include the activation, stopping and pausing of the various logs. | Technical, not tested yet. No check of Maester 3.0.0 reads who turned a log on or off. | Audit log entries for changes to the audit configuration. |
| 3.2.3(l) | Logs include environmental events. | Mixed, not tested yet. Azure IoT Central keeps the events of the environmental sensors an entity connects; the sensors are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The logs of environmental monitoring. |
| 3.2.6 | To the extent feasible, synchronised time sources on all systems so that logs can be correlated, a list of the logged assets, redundant monitoring and logging systems, and their availability monitored independently of the systems they monitor. | Mixed, not tested yet. The clock of Microsoft's online services is not set by the entity, and no check of Maester 3.0.0 reads the time source of the domain controllers; the list of logged assets, the redundancy and the independent monitoring are the entity's. | The time configuration of the domain controllers and other systems, the list of logged assets and the monitoring of the logging systems. |
| 3.2.7 | The procedures and the list of logged assets reviewed and updated at regular intervals and after significant incidents. | Organisational: evidenced outside this pack. | The review records of the logging procedures and of the list of logged assets. |
| 3.3.2 | The reporting mechanism communicated to suppliers and customers, and employees trained to use it. | Organisational: evidenced outside this pack. | Communications to suppliers and customers, and training records. |
| 3.4.1 | Suspicious events assessed to determine whether they are incidents, and of what nature and severity. | Organisational: evidenced outside this pack. | Assessment records. |
| 3.4.2(a) | The assessment based on predefined criteria and a triage. | Organisational: evidenced outside this pack. | The criteria and the triage rules. |
| 3.4.2(b) | Recurring incidents assessed every quarter. | Organisational: evidenced outside this pack. | Quarterly assessment records. |
| 3.4.2(c) | The appropriate logs reviewed for event assessment and classification. | Organisational: evidenced outside this pack. | Assessment records that cite the logs reviewed. |
| 3.4.2(d) | A process for log correlation and analysis. | Organisational: evidenced outside this pack. | The correlation process and the tools it uses. |
| 3.4.2(e) | Events reassessed and reclassified when new information becomes available. | Organisational: evidenced outside this pack. | Reclassification records. |
| 3.5.1 | Incidents responded to under documented procedures and in a timely manner. | Organisational: evidenced outside this pack. | The response procedures and the incident records. |
| 3.5.2(b) | The response procedures include eradication. | Mixed, not tested yet. The procedures are the entity's; automated investigation and response of Microsoft Defender carries out part of the eradication, and no check of Maester 3.0.0 is mapped to it. | The eradication steps of the procedures, and their records. |
| 3.5.2(c) | The response procedures include recovery. | Organisational: evidenced outside this pack. | The recovery steps of the procedures, and their records. |
| 3.5.3(a) | Communication plans and procedures with the CSIRTs or the competent authorities. | Organisational: evidenced outside this pack. | The communication plans with CSIRTs and authorities. |
| 3.5.3(b) | Communication among staff and with stakeholders outside the entity. | Organisational: evidenced outside this pack. | The internal and external communication plans. |
| 3.5.4 | Response activities logged and evidence recorded. | Mixed, not tested yet. The logging of response activities is the entity's; the incidents and the action centre of Microsoft Defender keep a record of the actions taken there, and no check of Maester 3.0.0 reads them. | The incident logs and the evidence kept. |
| 3.5.5 | Response procedures tested at planned intervals. | Organisational: evidenced outside this pack. | The test records of the response procedures. |
| 3.6.1 | Post-incident reviews after recovery, which identify root causes and lessons learned. | Organisational: evidenced outside this pack. | Post-incident review reports. |
| 3.6.2 | Post-incident reviews used to improve security, risk treatment and incident handling. | Organisational: evidenced outside this pack. | The improvements decided after the reviews. |
| 3.6.3 | A review at planned intervals of whether incidents led to post-incident reviews. | Organisational: evidenced outside this pack. | The records of these reviews. |

### Section 4: Business continuity and crisis management

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 4.1.1 | A business continuity and disaster recovery plan, laid down and maintained. | Organisational: evidenced outside this pack. | The plan, with its approval and its date. |
| 4.1.2(a) | The plan sets its purpose, scope and audience. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(b) | The plan sets roles and responsibilities. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(c) | The plan sets key contacts and communication channels. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(d) | The plan sets the conditions for its activation and deactivation. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(e) | The plan sets the order of recovery for operations. | Mixed, not tested yet. The plan is the entity's; recovery plans of Azure Site Recovery set the order in which machines fail over, and no check of Maester 3.0.0 reads them. | The business continuity and disaster recovery plan. |
| 4.1.2(f) | The plan sets recovery plans for specific operations, with recovery objectives. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(g) | The plan sets the required resources, backups and redundancies included. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.2(h) | The plan sets how activities are restored and resumed from temporary measures. | Organisational: evidenced outside this pack. | The business continuity and disaster recovery plan. |
| 4.1.3 | A business impact analysis of severe disruptions. | Organisational: evidenced outside this pack. | The business impact analysis. |
| 4.1.4 | The plans tested, reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The test and review records of the plans. |
| 4.2.2(a) | Backup copies set up for recovery times. | Organisational: evidenced outside this pack. | The backup plan. |
| 4.2.2(e) | Restoring data from backup copies. | Organisational: evidenced outside this pack. | The restore procedures. |
| 4.2.3 | Regular integrity checks on the backup copies. | Organisational: evidenced outside this pack. | The records of integrity checks. |
| 4.2.4(a) | Redundancy of network and information systems. | Mixed, not tested yet. Availability zones and zone-redundant or geo-redundant options of Azure services provide redundancy for the systems hosted there; systems outside Azure are not read, and no check of Maester 3.0.0 reads it. | The redundancy plan. |
| 4.2.4(b) | Redundancy of assets, facilities, equipment and supplies included. | Organisational: evidenced outside this pack. | The redundancy plan. |
| 4.2.4(c) | Redundancy of personnel with the necessary responsibility, authority and competence. | Organisational: evidenced outside this pack. | The redundancy plan. |
| 4.2.4(d) | Redundancy of communication channels. | Organisational: evidenced outside this pack. | The redundancy plan. |
| 4.2.5 | Monitoring and adjustment of resources informed by the backup and redundancy requirements. | Organisational: evidenced outside this pack. | The capacity reviews. |
| 4.2.6 | Regular tests of the recovery of backup copies and redundancies. | Organisational: evidenced outside this pack. | The recovery test records. |
| 4.3.1 | A process for crisis management. | Organisational: evidenced outside this pack. | The crisis management process. |
| 4.3.2(a) | The process sets roles and responsibilities, suppliers and service providers included. | Organisational: evidenced outside this pack. | The crisis management plan. |
| 4.3.2(b) | The process sets communication with the competent authorities. | Organisational: evidenced outside this pack. | The crisis management plan. |
| 4.3.2(c) | The process keeps network and information systems secure in a crisis. | Organisational: evidenced outside this pack. | The crisis management plan. |
| 4.3.3 | A process to manage and use information from the CSIRTs or the competent authorities. | Organisational: evidenced outside this pack. | The process and its records. |
| 4.3.4 | The crisis management plan tested, reviewed and updated on a regular basis. | Organisational: evidenced outside this pack. | The test and review records of the plan. |

### Section 5: Supply chain security

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 5.1.1 | A supply chain security policy that governs relations with direct suppliers and service providers, with the entity's role in the supply chain identified and communicated to them. | Mixed, not tested yet. The cross-tenant access settings of Microsoft Entra ID set, partner by partner, what the users of a supplier or service provider may reach; the policy itself is not in them, and no check of Maester 3.0.0 reads it. | The supply chain security policy. |
| 5.1.2(a) | Supplier selection criteria include the suppliers' cybersecurity practices, secure development included. | Organisational: evidenced outside this pack. | The selection criteria and the supplier assessments. |
| 5.1.2(b) | The criteria include the suppliers' ability to meet the entity's cybersecurity specifications. | Organisational: evidenced outside this pack. | The selection criteria and the supplier assessments. |
| 5.1.2(c) | The criteria include the quality and resilience of ICT products and services and the security measures built into them, with their risks and classification level. | Organisational: evidenced outside this pack. | The selection criteria and the supplier assessments. |
| 5.1.2(d) | The criteria include the ability to diversify sources of supply and limit vendor lock-in, where applicable. | Organisational: evidenced outside this pack. | The selection criteria. |
| 5.1.3 | The results of coordinated security risk assessments of critical supply chains taken into account, where applicable. | Organisational: evidenced outside this pack. | The assessments considered and how the policy reflects them. |
| 5.1.4(a) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, specify cybersecurity requirements for them, those on acquisition in point 6.1 included. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(b) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, specify requirements of awareness, skills and training, and where appropriate certification, for their employees. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(c) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, specify requirements of background checks of their employees. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(d) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, oblige them to notify the entity, without undue delay, of incidents that present a risk to its network and information systems. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(e) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, give the right to audit or to receive audit reports. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(f) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, oblige them to handle vulnerabilities that present a risk to the network and information systems of the entity. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(g) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, set requirements on subcontracting and, where the entity allows it, cybersecurity requirements for subcontractors in line with point (a). | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.4(h) | Based on the supply chain security policy and the risk assessment, contracts with suppliers and service providers, where appropriate through service level agreements, set their obligations at the end of the contract, such as the retrieval and disposal of the information they obtained in their tasks. | Organisational: evidenced outside this pack. | The contract clauses. |
| 5.1.5 | The selection criteria and coordinated assessments taken into account when selecting new suppliers and in procurement. | Organisational: evidenced outside this pack. | The selection and procurement records. |
| 5.1.6 | The supply chain policy reviewed, and changes in suppliers' cybersecurity practices monitored, evaluated and acted on, at planned intervals and after significant changes or incidents. | Organisational: evidenced outside this pack. | The review records and supplier evaluations. |
| 5.1.7(a) | Reports on the implementation of service level agreements monitored regularly, where applicable. | Organisational: evidenced outside this pack. | The service level reports and their reviews. |
| 5.1.7(b) | Incidents related to suppliers' ICT products and services reviewed. | Organisational: evidenced outside this pack. | The incident reviews. |
| 5.1.7(c) | The need for unscheduled reviews assessed, and the findings documented. | Organisational: evidenced outside this pack. | The review findings. |
| 5.1.7(d) | The risks of changes to suppliers' ICT products and services analysed, with mitigating measures taken in time where appropriate. | Organisational: evidenced outside this pack. | The change risk analyses and the measures taken. |
| 5.2(a) | The registry of direct suppliers and service providers gives a contact point for each. | Organisational: evidenced outside this pack. | The supplier registry. |
| 5.2(b) | The registry lists the ICT products, services and processes each supplier provides. | Organisational: evidenced outside this pack. | The supplier registry. |

### Section 6: Security in network and information systems acquisition, development and maintenance

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 6.1.1 | Processes to manage the risks of acquiring ICT services or ICT products. | Organisational: evidenced outside this pack. | The acquisition process. |
| 6.1.2(a) | The processes include security requirements for what is acquired. | Organisational: evidenced outside this pack. | The acquisition requirements. |
| 6.1.2(b) | The processes include requirements on security updates over the lifetime of what is acquired. | Organisational: evidenced outside this pack. | The acquisition requirements and contracts. |
| 6.1.2(c) | The processes include information on the hardware and software components used. | Organisational: evidenced outside this pack. | The supplier documentation. |
| 6.1.2(d) | The processes include information on the cybersecurity functions and their secure configuration. | Organisational: evidenced outside this pack. | The supplier documentation. |
| 6.1.2(e) | The processes include assurance that what is acquired meets the security requirements. | Organisational: evidenced outside this pack. | The supplier assurances. |
| 6.1.2(f) | The processes include methods to validate that what is delivered meets the security requirements. | Organisational: evidenced outside this pack. | The validation records. |
| 6.1.3 | The processes reviewed and updated at planned intervals and after significant incidents. | Organisational: evidenced outside this pack. | The review records of the processes. |
| 6.2.1 | Rules for the secure development of network and information systems, laid down before developing. | Organisational: evidenced outside this pack. | The secure development rules. |
| 6.2.2(a) | Security requirements analysed at the specification and design phases. | Organisational: evidenced outside this pack. | The specification and design records. |
| 6.2.2(b) | Secure engineering and secure coding principles applied. | Organisational: evidenced outside this pack. | The engineering and coding standards. |
| 6.2.2(e) | Security test data selected, protected and managed. | Organisational: evidenced outside this pack. | The test data rules. |
| 6.2.2(f) | Test data sanitised and anonymised. | Organisational: evidenced outside this pack. | The test data rules and records. |
| 6.2.3 | When development is outsourced, the policies and procedures of points 5 and 6.1 applied too. | Organisational: evidenced outside this pack. | The contracts and the supplier's development rules. |
| 6.2.4 | The secure development rules reviewed and updated at planned intervals. | Organisational: evidenced outside this pack. | The review records of the rules. |
| 6.3.1 | Configurations, security configurations included, established, documented, implemented and monitored. | Mixed, test in progress. `MT.1268`, in preview in the main branch of Maester, after 3.0.0, reads whether devices comply with the security baseline that Microsoft Intune assigns to them: the pack wraps it once it leaves preview. | Configuration baselines and the reports that compare the tenant with them. |
| 6.3.2(a) | Secure configurations laid down and ensured for hardware, software, services and networks. | Mixed, test in progress. `MT.1266` and `MT.1264`, in preview in the main branch of Maester, after 3.0.0, read the secure score of Microsoft Defender for Cloud against a target, and the completion of Microsoft Secure Score improvement actions: the pack wraps them once they leave preview. | The secure configuration baselines. |
| 6.3.3 | Configurations reviewed and updated at planned intervals or after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the configurations. |
| 6.4.1 | Change management procedures to control changes of network and information systems. | Organisational: evidenced outside this pack. | The change management procedures. |
| 6.4.2 | The procedures applied to releases, modifications and emergency changes. | Organisational: evidenced outside this pack. | The change records. |
| 6.4.3 | Emergency changes outside the regular procedures documented. | Organisational: evidenced outside this pack. | The records of emergency changes. |
| 6.4.4 | The procedures reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the procedures. |
| 6.5.1 | A policy and procedures for security testing. | Organisational: evidenced outside this pack. | The security testing policy. |
| 6.5.2(a) | The need, scope, frequency and type of security tests set from the risk assessment. | Organisational: evidenced outside this pack. | The test plan. |
| 6.5.2(b) | Security tests carried out under a documented methodology. | Organisational: evidenced outside this pack. | The test methodology and reports. |
| 6.5.2(c) | The type, scope, time and results of the tests documented. | Organisational: evidenced outside this pack. | The test reports. |
| 6.5.2(d) | Mitigating actions applied after critical findings. | Organisational: evidenced outside this pack. | The remediation records. |
| 6.5.3 | The security testing policies reviewed and updated at planned intervals. | Organisational: evidenced outside this pack. | The review records of the policies. |
| 6.6.1(c) | Security patches from trusted sources, checked for integrity. | Mixed, not tested yet. Windows Update delivers signed updates that Windows checks before installing them, and the update rings of Microsoft Intune set where Windows workstations get them; other sources and software are the entity's, and no check of Maester 3.0.0 is mapped to it. | The patch sources and integrity checks. |
| 6.6.1(d) | Additional measures and accepted residual risks when a patch is not available or not applied. | Organisational: evidenced outside this pack. | The risk acceptance records. |
| 6.6.2 | Patches not applied when their disadvantages outweigh their benefits, with the reasons documented. | Organisational: evidenced outside this pack. | The documented exceptions. |
| 6.7.1 | Measures to protect network and information systems from cyber threats. | Mixed, not tested yet. A general point: the tests of 6.7.2 read some of these measures in the tenant; the rest lies in the entity's networks and documents. | The network security measures. |
| 6.7.2(a) | The network architecture documented, in a comprehensible and up-to-date manner. | Organisational: evidenced outside this pack. | The network architecture documentation. |
| 6.7.2(b) | Controls that protect internal network domains from unauthorised access. | Mixed, not tested yet. Network security groups and Azure Firewall protect virtual networks in Azure. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The firewall and network access control configurations, those of Azure included. |
| 6.7.2(c) | Controls that prevent access and network communication not required for operations. | Mixed, test in progress. `MT.1193`, in preview in Maester 3.0.0, reads whether the application segments of Microsoft Entra Private Access avoid broad or risky destinations: the pack wraps it once it leaves preview. | The network filtering rules, those of Azure included. |
| 6.7.2(d) | Controls for remote access, by service providers included. | Mixed, test in progress. `MT.1188`, in preview in Maester 3.0.0, reads whether the applications of Microsoft Entra Private Access fall under a Conditional Access policy that requires multifactor authentication: the pack wraps it once it leaves preview. | The remote access policies and the partner relationships. |
| 6.7.2(i) | Communication between distinct systems only through trusted, isolated channels. | Mixed, test in progress. `AD-DC-04` in Maester 3.0.0 reads a setting that SMB2 and later ignore; pull request [#2958](https://github.com/maester365/maester/pull/2958), now merged, makes it read `RequireSecuritySignature` from Maester 3.1.0, and the pack will wrap it once that version is released. No check of Maester 3.0.0 reads TLS on Exchange connectors. | The TLS settings of connectors and the network isolation. |
| 6.7.2(j) | An implementation plan for the transition to latest-generation network layer protocols. | Mixed, not tested yet. The plan is the entity's; Azure virtual networks that run IPv6 and accepted domains of Exchange Online that receive mail over IPv6 show part of its deployment, and no check of Maester 3.0.0 reads them. | The transition plan. |
| 6.7.2(l) | Best practices for DNS security and Internet routing security. | Mixed, not tested yet. No check of Maester 3.0.0 reads DNSSEC on the accepted domains, and routing is outside the tenant. | The DNS configuration and the routing practices. |
| 6.7.3 | The measures reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the measures. |
| 6.8.1 | Systems segmented into networks or zones from the risk assessment, and from third-party systems. | Mixed, not tested yet. Virtual networks and subnets segment systems in Azure. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The network segmentation design. |
| 6.8.2(a) | Segmentation that considers the functional, logical and physical relationships, location included, between trustworthy systems and services. | Organisational: evidenced outside this pack. | The network segmentation design. |
| 6.8.2(b) | Access to a network or zone granted from an assessment of its security requirements. | Mixed, not tested yet. The assessment is the entity's; the rules of network security groups and Azure Firewall apply its outcome in Azure. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet. | The network segmentation design and the access rules. |
| 6.8.2(d) | A demilitarised zone for secure communication to and from the entity's networks. | Mixed, not tested yet. In Azure, a perimeter virtual network with Azure Firewall or Application Gateway plays this part. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The network segmentation design. |
| 6.8.2(e) | Access and communication between and within zones limited to what operations or safety need. | Mixed, not tested yet. Network security groups and Azure Firewall limit traffic between and within virtual networks in Azure. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The network filtering rules, those of Azure included. |
| 6.8.2(f) | A dedicated administration network, separated from the operational network. | Mixed, not tested yet. In Azure, a management subnet and Azure Bastion separate administration from the operational network. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The network segmentation design. |
| 6.8.2(g) | Network administration channels segregated from other traffic. | Mixed, not tested yet. In Azure, Azure Bastion and just-in-time VM access keep administration channels apart. Azure is part of the Microsoft environment, as is the Active Directory domain, and no test of the pack reads this yet; networks outside Azure are not read. | The network segmentation design. |
| 6.8.3 | The segmentation reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the segmentation. |
| 6.10.1 | Information about technical vulnerabilities obtained, the exposure to them evaluated, and appropriate measures taken to manage them. | Mixed, test in progress. `MT.1272`, in preview in the main branch of Maester, after 3.0.0, reads whether Microsoft Defender for Cloud reports an active attack path: the pack wraps it once it leaves preview. | The vulnerability reports and the remediation records. |
| 6.10.2(a) | Information about vulnerabilities monitored through appropriate channels. | Organisational: evidenced outside this pack. | The advisories followed and the records. |
| 6.10.2(b) | Vulnerability scans at planned intervals, with evidence of their results. | Mixed, not tested yet. Microsoft Defender Vulnerability Management assesses onboarded devices, and no check of Maester 3.0.0 reads how many it covers. | The scan reports. |
| 6.10.2(d) | Vulnerability handling consistent with change, patch, risk and incident management. | Organisational: evidenced outside this pack. | The vulnerability handling procedure. |
| 6.10.2(e) | A procedure for disclosing vulnerabilities under the national coordinated disclosure policy. | Organisational: evidenced outside this pack. | The disclosure procedure. |
| 6.10.3 | When the potential impact of a vulnerability justifies it, a mitigation plan laid down and implemented; otherwise the reasons why it needs no remediation, documented. | Organisational: evidenced outside this pack. | The mitigation plans and the documented decisions. |
| 6.10.4 | The channels for vulnerability information reviewed and updated at planned intervals. | Organisational: evidenced outside this pack. | The review records of the channels. |

### Section 7: Policies and procedures to assess the effectiveness of cybersecurity risk-management measures

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 7.1 | A policy and procedures to assess whether the cybersecurity risk-management measures are effectively implemented and maintained. | Organisational: evidenced outside this pack. | The effectiveness assessment policy and procedures. |
| 7.2(a) | Taking into account the risk assessment and past significant incidents, the policy determines which measures are monitored and measured, processes and controls included. | Organisational: evidenced outside this pack. | The list of monitored measures. |
| 7.2(b) | Taking into account the risk assessment and past significant incidents, the policy determines the methods for monitoring, measurement, analysis and evaluation. | Organisational: evidenced outside this pack. | The methods. |
| 7.2(c) | Taking into account the risk assessment and past significant incidents, the policy determines when monitoring and measuring take place. | Organisational: evidenced outside this pack. | The schedule. |
| 7.2(d) | Taking into account the risk assessment and past significant incidents, the policy determines who monitors and measures the effectiveness of the measures. | Organisational: evidenced outside this pack. | The responsibilities. |
| 7.2(e) | Taking into account the risk assessment and past significant incidents, the policy determines when the results are analysed and evaluated. | Organisational: evidenced outside this pack. | The schedule. |
| 7.2(f) | Taking into account the risk assessment and past significant incidents, the policy determines who analyses and evaluates the results. | Organisational: evidenced outside this pack. | The responsibilities. |
| 7.3 | The policy and procedures reviewed and, where appropriate, updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records. |

### Section 8: Basic cyber hygiene practices and security training

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 8.1.1 | Employees, management included, and suppliers aware of risks and applying cyber hygiene practices. | Organisational: evidenced outside this pack. | The awareness records. |
| 8.1.2(b) | The programme in line with the security policy and procedures. | Organisational: evidenced outside this pack. | The awareness programme. |
| 8.1.2(c) | The programme covers threats, measures, contact points and cyber hygiene practices. | Organisational: evidenced outside this pack. | The awareness programme. |
| 8.2.1 | Employees whose roles need security skills identified and regularly trained. | Organisational: evidenced outside this pack. | The list of those roles and the training records. |
| 8.2.2 | A training programme in line with the security policy and procedures. | Organisational: evidenced outside this pack. | The training programme. |
| 8.2.3(a) | Training on the secure configuration and operation of the systems, mobile devices included. | Organisational: evidenced outside this pack. | The training content. |
| 8.2.3(b) | Briefings on known cyber threats. | Organisational: evidenced outside this pack. | The training content. |
| 8.2.3(c) | Training on how to behave when security-relevant events occur. | Organisational: evidenced outside this pack. | The training content. |
| 8.2.4 | Training for staff who move to roles that need security skills. | Organisational: evidenced outside this pack. | The training records. |
| 8.2.5 | The programme updated and run periodically. | Organisational: evidenced outside this pack. | The programme history. |

### Section 9: Cryptography

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 9.1 | A policy and procedures related to cryptography. | Organisational: evidenced outside this pack. | The cryptography policy. |
| 9.3 | The policy and procedures reviewed and updated at planned intervals, with the state of the art. | Organisational: evidenced outside this pack. | The review records of the policy. |

### Section 10: Human resources security

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 10.1.2(b) | Mechanisms so that users with administrative or privileged access know and act within their roles, responsibilities and authorities. | Mixed, not tested yet. The mechanisms are the entity's; Privileged Identity Management can require a justification, a ticket number or an approval when a role is activated, and no check maps to this entry yet. | The briefings of privileged users and the activation settings of their roles. |
| 10.1.2(c) | Mechanisms so that members of the management bodies understand and act within their role, responsibilities and authorities for security. | Organisational: evidenced outside this pack. | The management briefings and training records. |
| 10.1.2(d) | Mechanisms to hire personnel qualified for their roles, such as reference checks, vetting, certification checks or written tests. | Organisational: evidenced outside this pack. | The hiring procedures and records. |
| 10.1.3 | The assignment of personnel to the roles of point 1.2, and the human resources committed to them, reviewed at planned intervals and at least once a year, and updated where necessary. | Organisational: evidenced outside this pack. | The review records of role assignments. |
| 10.2.1 | Background verification of employees, and of suppliers' staff where applicable, to the extent feasible and where the role needs it. | Organisational: evidenced outside this pack. | The verification records. |
| 10.2.2(a) | Criteria setting which roles, responsibilities and authorities only persons with a verified background may exercise. | Organisational: evidenced outside this pack. | The criteria. |
| 10.2.2(b) | Verification done before those persons start, in proportion to laws, ethics, business needs, asset classification, the systems accessed and the risks. | Organisational: evidenced outside this pack. | The verification records with their dates. |
| 10.2.3 | The background verification policy reviewed and, where appropriate, updated at planned intervals, and updated where necessary. | Organisational: evidenced outside this pack. | The review records. |
| 10.3.1 | Security responsibilities and duties that remain valid after termination or change of employment contractually defined and enforced. | Organisational: evidenced outside this pack. | The contract clauses and their enforcement. |
| 10.3.2 | The individual's terms of employment, contract or agreement include the duties still valid after termination, such as confidentiality. | Organisational: evidenced outside this pack. | The employment terms. |
| 10.4.1 | A disciplinary process for violations of security policies, established, communicated and maintained, with legal, statutory, contractual and business requirements considered. | Organisational: evidenced outside this pack. | The disciplinary process and its communication. |
| 10.4.2 | The disciplinary process reviewed and, where appropriate, updated at planned intervals, and when legal changes or significant changes to operations or risks call for it. | Organisational: evidenced outside this pack. | The review records. |

### Section 11: Access control

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 11.1.1 | Logical and physical access control policies for access to network and information systems, established, documented and implemented. | Organisational: evidenced outside this pack. | The access control policy, logical and physical, with its approval and its date. |
| 11.1.2(a) | The policies address access by persons, including staff, visitors and external entities such as suppliers and service providers. | Organisational: evidenced outside this pack. | The parts of the policy on staff, visitors, suppliers and service providers. |
| 11.1.2(b) | The policies address access by network and information systems. | Organisational: evidenced outside this pack. | The part of the policy on access by systems, such as service accounts and workload identities. |
| 11.1.2(c) | The policies ensure that access is only granted to users that have been adequately authenticated. | Mixed, not tested yet. The policy is the entity's; Microsoft Entra ID authenticates every user, and Conditional Access applies the authentication requirements that the tests of 11.6 and 11.7 read. | The rule of the policy that access requires authentication, the authentication requirements it sets, and the Conditional Access policies that apply them. |
| 11.1.3 | The policies reviewed and, where appropriate, updated at planned intervals and when significant incidents or changes occur. | Organisational: evidenced outside this pack. | The review history of the policy, with its dates, what triggered each review and the changes made. |
| 11.2.1 | Access rights provided, modified, removed and documented in accordance with the access control policy. | Organisational: evidenced outside this pack. | The process for requesting and approving access, and its records. |
| 11.2.2(b) | Access rights modified on termination or change of employment. | Technical, test in progress. `MT.1112`, in preview in Maester 3.0.0, reads whether privileged accounts stay enabled when the primary account linked to them is disabled: the pack wraps it once it leaves preview. | Records of leavers and movers with the access removed or changed, such as the history of a lifecycle workflow. |
| 11.2.2(e) | A register of access rights granted. | Organisational: evidenced outside this pack. | The register of access rights, or the reports kept as one, with their date. |
| 11.3.1 | Policies for the management of privileged accounts and system administration accounts, as part of the access control policy. | Organisational: evidenced outside this pack. | The policy for privileged and administration accounts. |
| 11.5.1 | The full life cycle of identities of network and information systems and their users managed. | Organisational: evidenced outside this pack. | The identity life cycle process, from creation to deletion, and its records. |
| 11.5.2(a) | Unique identities for network and information systems and their users. | Organisational: evidenced outside this pack. | The rules that give each person and each system an identity of its own. |
| 11.5.2(b) | The identity of users linked to a single person. | Organisational: evidenced outside this pack. | The rule that a user account belongs to one person, and the records that link accounts to people. |
| 11.5.2(c) | Oversight of the identities of network and information systems. | Technical, test in progress. `MT.1204` and `MT.1205`, in preview in Maester 3.0.0, read the agent identities of Microsoft Entra ID, and pass when there is none, which pull request [#2959](https://github.com/maester365/maester/pull/2959) turns into a skip: the pack wraps them once they leave preview. | An inventory of service principals, managed identities and agent identities, each with an owner or a sponsor. |
| 11.6.2(f) | Separate credentials to access privileged or administration accounts. | Technical, test in progress. `MT.1111`, in preview in Maester 3.0.0, reads whether highly privileged users are linked to a primary identity in Microsoft Defender, which keeps their administration account apart: the pack wraps it once it leaves preview. | Administration accounts separate from daily accounts, each with its own authentication methods. |
| 11.6.4 | Authentication procedures and technologies reviewed at planned intervals. | Organisational: evidenced outside this pack. | The review history of the authentication procedures and technologies. |

### Section 12: Asset management

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 12.1.2(b) | Every asset associated with a classification level. | Mixed, not tested yet. Default or mandatory labelling would show part of it for information, and no check of Maester 3.0.0 reads it. | The labelling policies and the asset register. |
| 12.1.2(c) | Availability requirements aligned with the business continuity objectives. | Organisational: evidenced outside this pack. | The classification scheme and the plan. |
| 12.1.3 | Periodic reviews of the classification levels. | Organisational: evidenced outside this pack. | The review records of the classification. |
| 12.2.1 | A policy for handling assets, information included. | Organisational: evidenced outside this pack. | The asset handling policy. |
| 12.2.2(a) | The policy covers the whole life cycle of assets. | Organisational: evidenced outside this pack. | The asset handling policy. |
| 12.2.3 | The policy reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the policy. |
| 12.3.1 | A removable media policy, communicated to employees and third parties. | Organisational: evidenced outside this pack. | The removable media policy. |
| 12.3.2(a) | A technical prohibition of removable media, unless there is an organisational reason to use them. | Mixed, not tested yet. No check of Maester 3.0.0 reads device control of removable storage in Microsoft Intune or Defender for Endpoint. | The device control policies. |
| 12.3.2(b) | Self-execution of removable media disabled, and media scanned for malicious code before use. | Mixed, not tested yet. `MT.1154` reads whether full scans of Microsoft Defender Antivirus include removable drives, not a scan before use, and no check of Maester 3.0.0 reads self-execution. | The device control and antivirus policies for removable media. |
| 12.3.2(c) | Measures to control and protect portable storage devices in transit and in storage. | Mixed, not tested yet. The measures are the entity's; BitLocker To Go and device control policies of Microsoft Intune or Defender for Endpoint apply part of them, and no check of Maester 3.0.0 reads them. | The removable media policy. |
| 12.3.2(d) | Cryptographic protection of data on removable media, where appropriate. | Mixed, not tested yet. No check of Maester 3.0.0 is mapped to it yet: `MT.1123` reads full disk encryption settings, and has not been read for removable drives. | The BitLocker To Go policies. |
| 12.3.3 | The policy reviewed and updated at planned intervals and after significant incidents or changes. | Organisational: evidenced outside this pack. | The review records of the policy. |
| 12.4.2(a) | The inventory lists the operations and services. | Organisational: evidenced outside this pack. | The asset inventory. |
| 12.4.2(b) | The inventory lists the systems and other assets that support operations. | Mixed, not tested yet. The inventory is the entity's; Microsoft Intune, the device inventory of Microsoft Defender and Azure Resource Graph list part of these systems, and `MP.NIS2.1048` reads whether the devices of Intune are up to date, under 12.4.1. | The asset inventory. |
| 12.4.3 | The inventory reviewed and updated regularly, with the history of changes. | Organisational: evidenced outside this pack. | The inventory change history. |
| 12.5 | Procedures so that assets in the custody of personnel are deposited, returned or deleted when employment ends, and documented; where that is not possible, the assets can no longer access the network and information systems. | Mixed, not tested yet. The tasks of a lifecycle workflow for leavers, and the retire and wipe actions of Microsoft Intune, could show part of it, and no check of Maester 3.0.0 reads them. | The leaver records, asset returns and the device actions taken. |

### Section 13: Environmental and physical security

| Entry | What the point asks | Why no test | What an entity can show |
| --- | --- | --- | --- |
| 13.1.1 | Loss, damage, compromise or interruption caused by the failure of supporting utilities prevented. | Outside the Microsoft environment: evidenced outside this pack. | The protection measures of the premises against utility failures. |
| 13.1.2(a) | Where appropriate, facilities protected from power failures and other utility disruptions, such as telecommunications, water, gas, sewage, ventilation and air conditioning. | Outside the Microsoft environment: evidenced outside this pack. | The protection equipment and its maintenance records. |
| 13.1.2(b) | Where appropriate, redundancy in utility services considered. | Mixed, not tested yet. For the link to Microsoft cloud services, ExpressRoute offers redundant circuits and peering locations; the other utilities are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The redundancy assessment. |
| 13.1.2(c) | Where appropriate, electricity and telecommunications utilities that carry data or supply systems protected against interception and damage. | Mixed, not tested yet. For the link to Microsoft cloud services, ExpressRoute can encrypt the traffic with MACsec on ExpressRoute Direct or with IPsec; cabling and other utilities are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The protection of the cabling. |
| 13.1.2(d) | Where appropriate, those utility services monitored, with events outside the thresholds of point 13.2.2(b) reported. | Mixed, not tested yet. Azure Monitor alerts on the metrics of ExpressRoute circuits report events on the link to Microsoft cloud services; the other utilities are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The monitoring and alert records. |
| 13.1.2(e) | Where appropriate, contracts for emergency supply, such as fuel for emergency power. | Outside the Microsoft environment: evidenced outside this pack. | The emergency supply contracts. |
| 13.1.2(f) | Where appropriate, the supply of the systems, electricity, temperature and humidity control, telecommunications and Internet connection included, kept effective, monitored, maintained and tested. | Mixed, not tested yet. ExpressRoute and the Connection Monitor of Azure Network Watcher keep the link to Microsoft cloud services monitored and tested; electricity, temperature and humidity are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The maintenance and test records. |
| 13.1.3 | The protection measures of supporting utilities tested, reviewed and, where appropriate, updated regularly or after significant incidents or significant changes to operations or risks. | Outside the Microsoft environment: evidenced outside this pack. | The test and review records. |
| 13.2.1 | Consequences of physical and environmental threats, such as natural disasters, prevented or reduced, based on the risk assessment. | Outside the Microsoft environment: evidenced outside this pack. | The protection measures and the risk assessment they follow. |
| 13.2.2(a) | Where appropriate, protection measures against physical and environmental threats designed and implemented. | Outside the Microsoft environment: evidenced outside this pack. | The protection measures. |
| 13.2.2(b) | Where appropriate, minimum and maximum control thresholds for physical and environmental threats set. | Mixed, not tested yet. Rules of Azure IoT Central can set thresholds on the readings of the environmental sensors an entity connects; the sensors are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The thresholds. |
| 13.2.2(c) | Where appropriate, environmental parameters monitored, with events outside the thresholds reported. | Mixed, not tested yet. Rules of Azure IoT Central can monitor the readings of the environmental sensors an entity connects and report those outside the thresholds; the sensors are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The monitoring and alert records. |
| 13.2.3 | The protection measures against physical and environmental threats tested, reviewed and, where appropriate, updated regularly or after significant incidents or significant changes to operations or risks. | Outside the Microsoft environment: evidenced outside this pack. | The test and review records. |
| 13.3.1 | Unauthorised physical access, damage and interference to the systems prevented and monitored. | Mixed, not tested yet. The physical badging connector of Microsoft Purview imports the badge events of an access control system, which Insider Risk Management can use to monitor physical access; the access controls themselves are outside Microsoft services, and no check of Maester 3.0.0 reads it. | The physical access controls and their logs. |
| 13.3.2(a) | Security perimeters, based on the risk assessment, protect the areas where systems and associated assets are located. | Outside the Microsoft environment: evidenced outside this pack. | The perimeter plan. |
| 13.3.2(b) | Those areas protected by entry controls and access points. | Outside the Microsoft environment: evidenced outside this pack. | The entry control records. |
| 13.3.2(c) | Physical security for offices, rooms and facilities designed and implemented. | Outside the Microsoft environment: evidenced outside this pack. | The physical security measures. |
| 13.3.2(d) | Premises monitored continuously for unauthorised physical access. | Mixed, not tested yet. The physical badging connector of Microsoft Purview imports the badge events of an access control system into Insider Risk Management; the monitoring equipment is outside Microsoft services, and no check of Maester 3.0.0 reads it. | The monitoring records. |
| 13.3.3 | Physical access control measures tested, reviewed and, where appropriate, updated regularly or after significant incidents or significant changes to operations or risks. | Outside the Microsoft environment: evidenced outside this pack. | The test and review records. |

## Verification

### Pack 0.4.0 · Offline and live checks

We tested 1006, 1012, 1017, 1018 and 1051 with simulated responses on Maester 3.0.0 and 3.1.0-rc04 (CIS v7)
and the source of 3.1.0-rc37, commit `1469c0149` (CIS v8).

On 28 December 2026, we also ran four of these tests on a live Microsoft 365 tenant used as a lab, read-only
and with delegated access. We ran 1012 and 1017 on Maester 3.0.0 and 3.1.0-rc37, and 1006 and 1018 on
3.1.0-rc37 only. The verdicts and reasons matched the policies we read separately. One tenant shows a single
outcome per test: the other outcomes, and 1051, were tested only with simulated responses.
The dated runs below describe earlier versions.

### 22 December 2026 · Pack 0.3.2

We tested the 0.3.2 changes with simulated responses on Maester 3.0.0 and 3.1.0-rc04.
The delegated run on 22 December used an earlier build of 0.3.2.

We ran the pack in read-only mode with delegated access on Maester 3.0.0 and PowerShell 7.7.0. We signed in to
Microsoft Graph, Exchange Online, Microsoft Purview, Microsoft Teams, SharePoint Online and Azure.
Active Directory, Azure DevOps and GitHub were outside the scope of this run.

After the first run, we renamed the Azure Resource Graph alias `kind` to `backupType` in the protected items
query and updated the code that reads it. We added an offline check for reserved aliases. We then submitted
each distinct Azure query separately and reran tests 1072, 1026, 1040 and 1051. This time we used
`Connect-Maester` without limiting the commands imported from Exchange Online and Purview. We also called
`Get-CsTenant` separately. The follow-up did not require SharePoint Online.

On 23 December, we reran test 1051 with Teams and Exchange Online, after fixing our test script.

Four cases still lack live examples from the joint NIS2 and ReCyF checks. These are an Intune `intents`
profile with its assignments, an Intune device cleanup rule, a simulation automation `runs` entry and
a member who joined a PIM-managed group through an access package.

On 23 December, we reran 13 of the tests changed since that run, with Maester 3.0.0. The ADMX catalog
returned English labels by default and a French label when requested. Graph accepted the assignment queries
for legacy profiles and returned member types with `$select=id`. We also verified that the authentication
strength response included `combinationConfigurations`. Azure accepted the query that reads `peeringState`.
The profile-specific requests for `intents` settings and ADMX `definitionValues` with `$expand=definition`,
and the evaluation of individual peering states, were tested only with simulated responses.

### Earlier versions

The tests were run against a live Microsoft 365 tenant used as a lab: a small tenant with Microsoft 365 Business Premium
and a Microsoft 365 E5 trial, so with Microsoft Entra ID P2, hybrid through Microsoft Entra Connect. The Active
Directory tests were run against a lab Active Directory domain on Windows Server, read over LDAPS, with a domain account
that is a member of Domain Users only, except for `MP.NIS2.1053`. Maester 3.0.0, PowerShell 7.7.1.

Every test was run on 14 December 2026 in two runs of the whole pack, before and after the corrections of that day: one
delegated, with the account of the lab administrator, and one app-only, with a certificate and the permissions listed
under [Permissions](#permissions), and Azure read through a service principal that had the Reader role on the lab
subscription only. After the corrections, the settings held values chosen for the lab, so that each test reaches its
paths, and further runs gave a wrong value to `MP.NIS2.1049`, `MP.NIS2.1068`, `MP.NIS2.1071` and `MP.NIS2.1073`. Then
`MP.NIS2.1060`, narrowed to Azure, was run again in both modes, and `MP.NIS2.1066` app-only. `MP.NIS2.1054` and
`MP.NIS2.1057`, unchanged by the corrections, were not run again. On 15 December, after a review of the changes, the
tests it changed were run again, delegated and app-only, `MP.NIS2.1076` with the domain account without privilege, and
`MP.NIS2.1073` with a strength that does not exist. The tests of Azure DevOps were skipped app-only, without a
connection to Azure DevOps, and Microsoft Teams was connected delegated only. The Active Directory tests were run with a
domain account that is a member of Domain Users only; `MP.NIS2.1053`, which opens a WinRM session on each domain
controller, was also run with a domain administrator account. `MP.NIS2.1001` to `MP.NIS2.1018` were also run for 0.1.x
and 0.2.0, up to 12 December, when the delegated runs of `MP.NIS2.1007` to `MP.NIS2.1018` changed a real setting or
created the object that a check reads and restored the tenant afterwards. The tests added in 0.3.0 were first run on 13
December, one by one; the objects that the lab created for them were deleted afterwards.

A verdict is a pass, a fail or an investigate. Every test gave a verdict in at least one run, except `MP.NIS2.1060`,
only skipped. For `MP.NIS2.1052`, `MP.NIS2.1062` and `MP.NIS2.1068`, the verdicts were seen before the corrections of 14
December only: the code of this release was only skipped in the lab, and its verdicts were read in the code. For each
test, the verdicts that no run showed were read in the code, as were the paths of the last column. Which verdict the lab
gives today is not published here: it describes the lab, not the pack. The table gives the runs, what was seen besides a
verdict, and what was read in the code only.

| Test | Runs | Seen besides a verdict | Read in the code only |
| --- | --- | --- | --- |
| `MP.NIS2.1001` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections |  |  |
| `MP.NIS2.1002` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Skip without SharePoint Online, app-only. Delegated with SharePoint Online, after the corrections, the SharePoint admin address given explicitly |  |
| `MP.NIS2.1003` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections |  | Skip without `Nis2.InactiveDays` |
| `MP.NIS2.1004` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, with a declared number above and below the threshold of the tenant | Skip without `Nis2.LockoutThreshold` |
| `MP.NIS2.1005` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections |  | Skip without `Nis2.IdleSessionMinutes` |
| `MP.NIS2.1006` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections |  |  |
| `MP.NIS2.1007` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1008` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Skip with Microsoft's default consent settings |  |
| `MP.NIS2.1009` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1010` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Error once, delegated: Microsoft Graph throttled the requests of its check (429); a verdict on the next run |  |
| `MP.NIS2.1011` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Skip without Exchange Online |  |
| `MP.NIS2.1012` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1013` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1014` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1015` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections; app-only also on 12 December, with a shared mailbox created for the run and deleted after it | Skip with no shared mailbox; skip without Exchange Online; error app-only with View-Only Configuration alone |  |
| `MP.NIS2.1016` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1017` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored; a policy that requires risk remediation also fails |  |
| `MP.NIS2.1018` | Up to 12 December, for 0.1.x and 0.2.0; delegated and app-only on 14 December, before and after the corrections | Both verdicts, delegated, with the setting changed and restored |  |
| `MP.NIS2.1019` | Domain account without privilege, 13 and 14 December, before and after the corrections | Skip without `Nis2.KrbtgtRotationDays`; Not run without an Active Directory connection; both verdicts, the second with a declared interval of one day, on 13 December | Skip when the domain has no krbtgt account |
| `MP.NIS2.1020` | Domain account without privilege, 13 and 14 December, before and after the corrections | Not run without an Active Directory connection | Skip when `pwdProperties` cannot be read |
| `MP.NIS2.1021` | Domain account without privilege, 13 and 14 December, before and after the corrections | Not run without an Active Directory connection; skip without `Nis2.ComputerInactiveDays`; error with a value outside 14 to 365; investigate for its check with a threshold of one day, below the range of the setting, on 13 December |  |
| `MP.NIS2.1022` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1023` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1024` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1025` | Delegated and app-only, 13 and 14 December, before and after the corrections | `CISA.MS.AAD.2.2` Not run app-only, access denied to the settings of Identity Protection | Skip when the settings of Identity Protection cannot be read and the other checks pass |
| `MP.NIS2.1026` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1027` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1028` | Delegated and app-only, 13 and 14 December, before and after the corrections |  | Skip without `Nis2.PatchInstallDays` |
| `MP.NIS2.1029` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1030` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1031` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1032` | Delegated and app-only, 13 and 14 December, before and after the corrections |  | Skip without DNS lookups |
| `MP.NIS2.1033` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1034` | Delegated and app-only, 13 and 14 December, before and after the corrections | Skip app-only without SharePoint Online, which needs Sites.FullControl.All app-only. Delegated with SharePoint Online, after the corrections, the SharePoint admin address given explicitly |  |
| `MP.NIS2.1035` | Delegated and app-only, 13 and 14 December, before and after the corrections | Three of its checks skipped, with no Defender Antivirus policy assigned |  |
| `MP.NIS2.1037` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1038` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1039` | Delegated and app-only, 13 and 14 December, before and after the corrections |  | Skip without `Nis2.AppCertificateValidityDays`, or with no certificate that has not expired |
| `MP.NIS2.1040` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1041` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1043` | Delegated and app-only, 13 and 14 December, before and after the corrections |  |  |
| `MP.NIS2.1044` | Delegated and app-only, 13 and 14 December, before and after the corrections | Both verdicts, with 30 and 7 days | Investigate; skip without `Nis2.CriticalVulnerabilityDays`, without the licence or the permission, when advanced hunting cannot resolve a table, gives no summary row, or has assessed no device |
| `MP.NIS2.1045` | Delegated and app-only, 13 and 14 December, before and after the corrections; app-only again on 15 December, after the attack simulation of the lab had completed | Both verdicts, before and after the attack simulation of the lab completed | Skip without `Nis2.AttackSimulationIntervalDays`, without the licence, or without AttackSimulation.Read.All |
| `MP.NIS2.1046` | Delegated and app-only, 13 and 14 December, before and after the corrections | Both verdicts, the second with no access review | Skip without `Nis2.AccessReviewIntervalDays`, without the licence or without the permission |
| `MP.NIS2.1047` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Skip without `Nis2.AdminWorkstationGroupId`, when the group is not found, or when it has no readable device; holders read through a role-assignable group, eligible members included | Skip without the licence or the permission, when no user holds the roles, or when none signed in successfully during the 7 days |
| `MP.NIS2.1048` | Delegated and app-only, 13 and 14 December, before and after the corrections | Both verdicts, with 30 and 7 days | Skip without `Nis2.DeviceSyncDays`, without the licence or without the permission, or when Intune manages no device |
| `MP.NIS2.1049` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Both verdicts delegated, with Azure signed in as a user, before and after the diagnostic setting was created; skip app-only with a service principal that has Reader on the subscription only, as the diagnostic settings of Microsoft Entra ID are at the tenant level; skip with a category the tenant does not offer; on 15 December, skip app-only with a service principal that has no Azure role, the categories of the tenant answering 403 |  |
| `MP.NIS2.1050` | Delegated and app-only, 13 and 14 December, before and after the corrections | Both verdicts delegated, with Azure signed in as a user, before and after the diagnostic setting was created; skip app-only with a service principal that has Reader on the subscription only, as the diagnostic settings of Intune are at the tenant level | Skip without an Intune licence |
| `MP.NIS2.1051` | Delegated, 14 December, with Microsoft Teams and Exchange Online connected; skipped app-only, without a Microsoft Teams connection | Skip app-only without a Microsoft Teams connection |  |
| `MP.NIS2.1052` | Delegated and app-only, 13 and 14 December, before and after the corrections, with a service principal that has Reader on the subscription app-only; delegated again on 15 December, after the review of the delta | Skip on Maester 3.0.0, both modes, after the corrections | Every verdict, which needs Maester 3.1.0 or later, or a preview from 3.1.0-preview13, not run in the lab; skip without an Azure connection, or with no Recovery Services vault |
| `MP.NIS2.1053` | Domain administrator account and domain account without privilege, 14 December | Skip with the domain account without privilege, which may not open the WinRM session | Not run without an Active Directory connection; skip when no domain controller returns its SMB configuration |
| `MP.NIS2.1054` | Delegated, 13 and 14 December, before the corrections; skipped app-only, without a connection to Azure DevOps |  | Skip when the pipeline settings cannot be read |
| `MP.NIS2.1055` | Delegated, 13 and 14 December, before and after the corrections; skipped app-only, without a connection to Azure DevOps | With the Azure DevOps Administrator role, `AZDO.1032` gave both verdicts; `AZDO.1033`, `AZDO.1035` and `AZDO.1036` gave none, as Azure DevOps returns nothing for a tenant policy that was never set | The four tenant policies are skipped without the Azure DevOps Administrator role |
| `MP.NIS2.1056` | Delegated, 13 and 14 December, before and after the corrections; skipped app-only, without a connection to Azure DevOps |  | Skip with the bundled Advanced Security plan, or with no repository |
| `MP.NIS2.1057` | Delegated and app-only, 13 and 14 December, with the same GitHub token |  | Skip without a GitHub connection |
| `MP.NIS2.1058` | Delegated, 13 and 14 December, before and after the corrections; skipped app-only, without a connection to Azure DevOps | `AZDO.1010` skipped, with no audit stream |  |
| `MP.NIS2.1059` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Both verdicts app-only, as the assigned profiles changed; skip when the group was deleted | Investigate; skip without `Nis2.AdminWorkstationGroupId`, without the licence or the permission, or with no readable or no Windows device; the policy of App Control for Business read as XML, and one that cannot be read as XML asking for investigation |
| `MP.NIS2.1060` | Delegated and app-only, 13 and 14 December, before and after the corrections, and both modes again after the Microsoft 365 part was removed; delegated again on 15 December, after the review of the delta | Before the change, skip in both modes: Microsoft 365 Backup was first not active, then active with no backup policy, and Microsoft Graph refused the protection units with a 403 in both modes. After the change, skip in both modes, as the lab subscription had no virtual machine. The path of the virtual machines was seen on 13 December, with the previous logic: a machine without a backup item, a machine protected before its first backup had completed, then the same machine after that backup, with the status read as `Completed` | Every verdict and skip of the current logic, read in the code and simulated |
| `MP.NIS2.1061` | Delegated and app-only, 13 and 14 December, before and after the corrections; app-only again after a role group holding View-Only Retention Management was given to the app; delegated and app-only again on 15 December, after the review of the delta | Skip app-only without a role that reads retention | Investigate; skip without `Nis2.RetentionPeriods`, with a location declared twice, or without Security & Compliance PowerShell; error with a value that the pattern of the setting refuses; for Microsoft 365 groups, an empty `Applications` read as Exchange and SharePoint, the default that Microsoft documents |
| `MP.NIS2.1062` | App-only, 13 December; delegated and app-only, 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Every verdict and a skip when the agreement is not found, app-only on 13 December; skip without `Nis2.SecurityPolicyAgreementId` on 14 December, as the lab agreement was deleted after the runs of 13 December | Skip without the licence or the permission, or with an emergency access account whose user principal name matches no user or cannot be resolved without User.Read.All |
| `MP.NIS2.1063` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta |  | Investigate; skip without `Nis2.AwarenessIntervalDays`, without the licence, or without AttackSimulation.Read.All. The training campaigns are read through Microsoft Graph beta; an address book exclusion with no address does not count as an exclusion |
| `MP.NIS2.1064` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated again on 15 December, after the review of the delta | Both verdicts delegated, with Azure signed in as a user, on 13 December; skip on 14 December, as the lab backup item was deleted | Investigate; skip without `Nis2.BackupRetentionDays`, or without a connection to Azure |
| `MP.NIS2.1065` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Skip when the group is not found, app-only on 13 December; skip without `Nis2.UpdatePilotGroupId` on 14 December, before the corrections | Investigate; skip without the licence or the permission |
| `MP.NIS2.1066` | App-only, 13 December; delegated and app-only, 14 December, before and after the corrections, and app-only again after the change for a group that Privileged Identity Management does not manage; delegated and app-only again on 15 December, after the review of the delta | Both verdicts, and investigate without the permissions for Privileged Identity Management for groups and entitlement management, app-only on 13 December; after the corrections, skip delegated without those permissions; before the change, skip app-only for a group that Privileged Identity Management does not manage (400, `Resource type not supported for onboarding`), and after it, a verdict for that group | Skip when the group is not found, when it has no member and no eligible member, or with another error of Privileged Identity Management; investigate when an end date cannot be read; the path of an access package that gives the group, read in the code and simulated, the form of its role seen in the lab on the Owner role of a group; the path of a member activated in Privileged Identity Management was not seen |
| `MP.NIS2.1067` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated again on 15 December, after the review of the delta | Every verdict and a skip with no tagged resource, delegated with Azure signed in as a user, on 13 December | Skip without `Nis2.CriticalResourceTag`, or without a connection to Azure |
| `MP.NIS2.1068` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Before the corrections, a verdict with a second subscription ID that does not exist, declared as the other kind; the current code skips that case. After them, skip with one kind only, and skip with a declared subscription that this connection cannot read | Every verdict; skip without a connection to Azure, with a subscription declared as both kinds, or when the declared subscriptions have no virtual network and no backup item |
| `MP.NIS2.1069` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated again on 15 December, after the review of the delta | Both verdicts, with 1.2 and 1.3, on 13 December. Storage accounts only were seen | Investigate; skip without `Nis2.MinimumTlsVersion`, without a connection to Azure, or when no resource of these types can be read |
| `MP.NIS2.1070` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Both verdicts app-only, the second with no review of role assignments, on 13 December | Skip without `Nis2.PrivilegedAccessReviewDays`, without the licence or without the permission; investigate when a review with recent decisions names its roles in a form the test does not read |
| `MP.NIS2.1071` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | Both verdicts app-only, the second with a test assignment of both roles of a pair, one of them through a role-assignable group, on 13 December; skip with a role that is not defined in the tenant, after the corrections | Investigate; skip without `Nis2.IncompatibleRoles` or without the permission |
| `MP.NIS2.1072` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated again on 15 December, after the review of the delta | Recovery Services vaults only | Investigate; skip without `Nis2.BackupStorageRedundancy`, without a connection to Azure, or when no vault can be read; the path of a Backup vault |
| `MP.NIS2.1073` | Delegated and app-only, 13 and 14 December, before and after the corrections; delegated and app-only again on 15 December, after the review of the delta | After the corrections, a verdict for a group target; skip with a target that matches nothing in the tenant; skip with a declared strength that does not exist, on 15 December | Investigate; skip without `Nis2.AuthenticationStrengthByClass`, with a declared strength that does not exist, when a target cannot be read, without the licence or without the permission |
| `MP.NIS2.1074` | Domain account without privilege, 13 and 14 December, before and after the corrections | SYSVOL read over SMB with the domain account | Not run without an Active Directory connection; skip when no Group Policy object is read, or when the SYSVOL files of one cannot be read and no file read holds a secret |
| `MP.NIS2.1075` | Domain account without privilege, 13 and 14 December, before and after the corrections |  | Not run without an Active Directory connection; skip when the built-in Administrator account is not read |
| `MP.NIS2.1076` | Domain account without privilege, 13 and 14 December, before and after the corrections; again on 15 December, after the review of the delta |  | Not run without an Active Directory connection; skip when the computer accounts, the domain controllers or the user accounts are not read and no account read shows a delegation |

Not seen for any test: a skip for a missing licence. This tenant has the licences. App-only, Maester reads them with
LicenseAssignment.Read.All, which `Uses.GraphScopes` lists.

Not run yet: Business Premium or E3 alone, without Microsoft Entra ID P2, where tests are skipped for their licence; a
cloud-only tenant; a large tenant, for paging and throttling; an Active Directory forest with several domains, and a
domain with computers that no longer log on. A result from one of them helps: the form for a result that looks wrong
asks for the tenant type.

The repository checks every push: `Test-MtPack` must find the pack valid, with a Low risk, and the counts quoted in the
manifest, the guide and this README must match the files. Each week, `Test-MtPack` also runs on the latest preview of
Maester, without blocking: a problem shows as a warning in the run.

## Mapping changes

Changes to the points that the tests name, to the entries of the framework, and to the strength of the link. Earlier
versions: see [CHANGELOG.md](CHANGELOG.md).

| Date | Version | Test | Point | Change |
| --- | --- | --- | --- | --- |
| 15 December 2026 | 0.3.0 | Framework | 11.1.1 to 11.6.4, 12 entries | Back, without a test: 11 with the title Organisational: evidenced outside this pack, and 11.1.2(c), mixed. The framework lists the whole section again, so that a report shows every entry and says which ones the pack leaves to other evidence; 0.2.0 had left them out. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1019` | 11.6.2(c) | Added, partial, interpretation: runs `AD-KRBTGT-01`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1020` | 11.6.2(b) | Added, partial: runs `AD-PWDPOL-05`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1021` | 11.5.4 | Added, partial: runs `AD-DCOMP-06`, for computer accounts, beside `MP.NIS2.1003` for user accounts. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1001` to `MP.NIS2.1018` | Unchanged | Link strength added to each title: direct for `MP.NIS2.1011`, partial for the others; interpretation for `MP.NIS2.1008`, `MP.NIS2.1010`, `MP.NIS2.1013` and `MP.NIS2.1015`. |
| 15 December 2026 | 0.3.0 | Framework | Sections 3, 4, 6, 8, 9 and 12, 182 entries | Added, the whole catalogue of each section, with the same rules as section 11: organisational entries and entries outside the Microsoft environment carry a title and have no test. |
| 15 December 2026 | 0.3.0 | Framework | Sections 1, 2, 5, 7, 10 and 13, 101 entries | Added, in the second framework, `eu-2024-2690-part2`, the whole catalogue of each section, with the same rules. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1022` | 3.2.1, 3.2.3(e) | Added, partial, interpretation: runs `CIS.M365.3.1.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1023` | 3.2.2 | Added, partial, interpretation: runs `CISA.MS.EXO.16.1` and `ORCA.242`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1024` | 3.2.3(c) | Added, partial, interpretation: runs `CIS.M365.6.1.1`, `CIS.M365.6.1.2` and `CIS.M365.6.1.3`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1025` | 3.2.4 | Added, partial, interpretation: runs `CISA.MS.AAD.7.7`, `CISA.MS.AAD.7.8`, `CISA.MS.AAD.7.9` and `CISA.MS.AAD.2.2`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1026` | 3.5.2(a) | Added, partial, interpretation: runs `ORCA.120.1`, `ORCA.120.2`, `ORCA.120.3` and `CIS.M365.2.4.4`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1027` | 6.3.2(b) | Added, partial, interpretation: runs `CIS.M365.4.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1028` | 6.6.1(a) | Added, partial, interpretation: runs `ASD.ISM-1695`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1029` | 6.7.2(f) | Added, partial, interpretation: runs `CIS.M365.5.2.2.3`, `CIS.M365.5.2.2.12` and `MT.1185`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1030` | 6.7.2(f) | Added, partial, interpretation: runs `CIS.M365.6.5.4` and `CIS.M365.6.5.5`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1031` | 6.7.2(g) | Added, partial, interpretation: runs `CIS.M365.5.2.2.9`, `CIS.M365.5.1.4.1` and `CIS.M365.5.2.2.10`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1032` | 6.7.2(k) | Added, partial, interpretation: runs `CIS.M365.2.1.8`, `CIS.M365.2.1.9` and `CIS.M365.2.1.10`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1033` | 6.9.1 | Added, partial: runs `CIS.M365.2.1.2`, `CISA.MS.EXO.10.2` and `CIS.M365.2.1.5`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1034` | 6.9.1 | Added, partial: runs `CIS.M365.7.3.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1035` | 6.9.2 | Added, partial, interpretation: runs `MT.1153`, `MT.1150`, `MT.1165` and `MT.1178`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1037` | 9.2(a) | Added, partial, interpretation: runs `MT.1123`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1038` | 9.2(c) | Added, partial, interpretation: runs `CIS.M365.5.1.4.6`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1039` | 9.2(c) | Added, partial, interpretation: runs `MT.1198`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1040` | 12.1.1, 12.1.2(a) | Added, partial, interpretation: runs `CIS.M365.3.3.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1041` | 12.2.2(c) | Added, partial, interpretation: runs `CIS.M365.3.2.1` and `CIS.M365.3.2.2`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1043` | 12.4.1 | Added, partial, interpretation: runs `MT.1053`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1049` | 3.2.5 | Added, partial, interpretation: runs `CISA.MS.AAD.4.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1050` | 3.2.5 | Added, partial, interpretation: runs `MT.1100`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1051` | 3.3.1 | Added, partial: runs `CIS.M365.8.6.1`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1052` | 4.2.2(d) | Added, partial, interpretation: runs `MT.1065`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1053` | 6.7.2(f) | Added, partial, interpretation: runs `AD-DC-02`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1054` | 6.2.2(c) | Added, partial, interpretation: runs `AZDO.1015`, `AZDO.1016`, `AZDO.1017`, `AZDO.1018`, `AZDO.1022`, `AZDO.1023` and `AZDO.1025`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1055` | 6.2.2(c) | Added, partial, interpretation: runs `AZDO.1031`, `AZDO.1032`, `AZDO.1033`, `AZDO.1035`, `AZDO.1036` and `AZDO.1037`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1056` | 6.2.2(d) | Added, partial, interpretation: runs `AZDO.1039`, `AZDO.1040`, `AZDO.1041`, `AZDO.1042`, `AZDO.1043` and `AZDO.1044`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1057` | 6.2.2(c) | Added, partial, interpretation: runs `CIS.GH.1.2.2`, `CIS.GH.1.3.2` and `CIS.GH.1.3.8`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1058` | 3.2.3(f), 3.2.5 | Added, partial, interpretation: runs `AZDO.1002` and `AZDO.1010`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1074` | 11.6.2(b) | Added, partial, interpretation: runs `AD-GPOREP-17` and `AD-GPOREP-19`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1075` | 11.3.2(b) | Added, partial, interpretation: runs `AD-SPN-12`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1076` | 11.3.2(c) | Added, partial, interpretation: runs `AD-DCOMP-02` and `AD-USER-29`. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1044` | 6.10.2(c) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1045` | 8.1.3 | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1046` | 11.2.3 | Added, partial: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1047` | 11.3.2(d) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1048` | 12.4.1 | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1059` | 6.7.2(e), 11.4.2(a), 11.4.2(b) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1060` | 4.2.1, 4.2.2(b) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this; the Microsoft 365 part of these points, mailboxes, OneDrive and sites, is not tested yet: Microsoft documents its Backup Storage APIs for registered backup applications, and in the lab Microsoft Graph refused the protection units with a 403, delegated and app-only, with the service active. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1061` | 1.1.1(h), 12.2.2(b) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1062` | 1.1.1(f), 10.1.1 | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1064` | 4.2.2(f) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1065` | 6.6.1(b) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1063` | 8.1.2(a), 10.1.2(a) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1066` | 6.7.2(h) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1067` | 6.8.2(c) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1068` | 6.8.2(h) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1069` | 9.2(b) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1070` | 11.3.3 | Added, partial: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1071` | 1.2.5 | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1072` | 4.2.2(c) | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |
| 15 December 2026 | 0.3.0 | `MP.NIS2.1073` | 11.6.2(a), 11.7.2 | Added, partial, interpretation: a test of this pack, as no check of Maester 3.0.0 reads this. |

## Permissions

The pack only reads. The tables list the Microsoft Graph application permissions each test uses.
The earlier app-only runs of the section 11 tests used an app with no Microsoft Entra role.
The checks added in 0.4.0 use permissions already in `Uses.GraphScopes`.

| Test | Check | Microsoft Graph permissions | Licence |
| --- | --- | --- | --- |
| `MP.NIS2.1001` | `CIS.M365.5.3.1` | RoleManagement.Read.Directory, RoleAssignmentSchedule.Read.Directory; User.Read.All and GroupMember.Read.All for the accounts and groups in `EmergencyAccessAccounts` | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1002` | `CISA.MS.AAD.8.1` | Policy.Read.All | |
| `MP.NIS2.1002` | `CIS.M365.7.2.9` (v7) or `7.2.8` (v8) | None: it reads SharePoint Online through PnP PowerShell. App-only, Maester connects SharePoint Online with a certificate and the SharePoint application permission Sites.FullControl.All. | |
| `MP.NIS2.1003` | `DISA.V-270204` | User.Read.All, AuditLog.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1004` | `CIS.M365.5.2.3.8` | GroupSettings.Read.All | |
| `MP.NIS2.1005` | `DISA.V-273867` | Policy.Read.All | |
| `MP.NIS2.1006` | `CIS.M365.5.2.2.2` (v7) or `ASD.ISM-1504` (v8) | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1007` | `CIS.M365.5.1.2.2` | Policy.Read.All | |
| `MP.NIS2.1008` | `EIDSCA.AP08` | Policy.Read.All | |
| `MP.NIS2.1009` | `CIS.M365.5.3.4`, `CIS.M365.5.3.5` | RoleManagement.Read.Directory, or the narrower RoleManagementPolicy.Read.Directory | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1010` | `CISA.MS.AAD.5.3` | Policy.Read.All | |
| `MP.NIS2.1011` | `CIS.M365.3.1.1` | None: it reads Exchange Online. | |
| `MP.NIS2.1012` | Pack reads Conditional Access policies | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1013` | `MT.1014` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1014` | `MT.1008` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1015` | `CIS.M365.1.2.2` | User.Read.All, for the accounts of the shared mailboxes that it lists in Exchange Online | |
| `MP.NIS2.1016` | `CIS.M365.5.2.2.3` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1017` | Pack reads Conditional Access policies | Policy.Read.All | Microsoft Entra ID P2 |
| `MP.NIS2.1018` | `CIS.M365.5.2.2.5` (v7) | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1018` | `CIS.M365.5.2.2.5` (v8) | Policy.Read.All, LicenseAssignment.Read.All for `subscribedSkus`, RoleManagement.Read.Directory for role definitions and assignments, GroupMember.Read.All for transitive membership when needed | Microsoft Entra ID P1. P2 or Governance for eligible assignments |

For 1006, 1012, 1017 and 1018, Policy.Read.All covers the Graph beta Conditional Access inventory.
To read policy plans and rules in delegated mode the caller also needs a supported role such as Conditional
Access Administrator or a suitable custom role. Check the run for a warning if only standalone policies were read.

For 1018 on CIS v8, RoleManagement.Read.Directory covers both `roleAssignmentScheduleInstances` and
`roleEligibilityScheduleInstances` in Privileged Identity Management (PIM). Without Entra ID P2 or Governance,
or if PIM reports `AadPremiumLicenseRequired`, Maester falls back to active `roleAssignments` only and says so.
Other general access denials skip the test. An unreadable group can leave a holder unconfirmed.

App-only, `MP.NIS2.1003` reads sign-in activity with User.Read.All and AuditLog.Read.All. Microsoft documents that
this read needs Directory.Read.All to get the tenant's licence information when it is not cached, and that without
it the error "Neither tenant is B2C or tenant doesn't have premium license" can occur intermittently: add
Directory.Read.All if the test ends in that error. See
[the troubleshooting article](https://learn.microsoft.com/troubleshoot/entra/entra-id/users-groups-entra-apis/b2c-or-tenant-premium-license-sign-in-activities).

`MP.NIS2.1011` and `MP.NIS2.1015` read Exchange Online. App-only, give the app the `Exchange.ManageAsApp` application
permission. Then, in Exchange Online PowerShell, register its service principal and give it two read-only Exchange
roles, with no Microsoft Entra role:

```powershell
New-ServicePrincipal -AppId <app id> -ObjectId <object ID of the enterprise application> -DisplayName '<name>'
New-ManagementRoleAssignment -Role 'View-Only Configuration' -App '<name>'
New-ManagementRoleAssignment -Role 'View-Only Recipients' -App '<name>'
```

`-ObjectId` takes the object ID of the enterprise application, not that of the app registration. Tested with
View-Only Configuration and View-Only Recipients. A 401 response from `Get-EXOMailbox` skips `MP.NIS2.1015`.

In place of the two Exchange roles, Global Reader also works, as [Connect Maester,
advanced](https://maester.dev/docs/connect-maester/connect-maester-advanced) describes, with two effects: it gives the
app Microsoft Graph reads beyond those of `Uses.GraphScopes`, and a permanent assignment lists the app itself in the
details of `MP.NIS2.1001`.

The Active Directory tests read the domain with the account that `Connect-Maester -Service ActiveDirectory` binds with;
app-only does not apply. Each test declares the read it needs in its `Permission` attribute, as its check does:
`ActiveDirectory:Ldap:user:ReadProperty` for `MP.NIS2.1019`, `ActiveDirectory:Ldap:domainDNS.pwdProperties:ReadProperty`
for `MP.NIS2.1020` and `ActiveDirectory:Ldap:computer:ReadProperty` for `MP.NIS2.1021`; `MP.NIS2.1053` and
`MP.NIS2.1074` to `MP.NIS2.1076` declare those of the checks they run, including the WinRM session of `MP.NIS2.1053` and
the SYSVOL read of `MP.NIS2.1074`. In the lab, a domain account that is a member of Domain Users only read
`MP.NIS2.1019` to `MP.NIS2.1021` and `MP.NIS2.1074` to `MP.NIS2.1076`. `MP.NIS2.1074` also opens an SMB connection, on
port 445, to the SYSVOL share of the domain controller with that account, to read the files of the Group Policy objects.
`MP.NIS2.1053` opens a WinRM session on each domain controller with that account: the account without privilege was
refused, so it was seen with a domain administrator account. From a computer outside the domain, the domain controller
has to be in the WinRM TrustedHosts list of that computer, or reachable over WinRM with HTTPS.

The tests added in 0.3.0 were run app-only on 14 December 2026. The app had the Microsoft Graph application permissions
of `Uses.GraphScopes` except Agreement.Read.All and AgreementAcceptance.Read.All, which `MP.NIS2.1062` used in its runs
of 13 December and which were removed afterwards; the two Exchange roles above, for Exchange Online; membership of the
Security Reader role group, for Security & Compliance PowerShell, connected with Connect-IPPSSession and a certificate,
and of a custom role group that holds View-Only Retention Management only, for `MP.NIS2.1061`: Security & Compliance
PowerShell gives roles to an app only through a role group; and, for Azure, the Reader role on the lab subscription,
given to its service principal. With these, the tests below gave the same result app-only as delegated, except:
`MP.NIS2.1034` and the SharePoint part of `MP.NIS2.1002`, skipped without SharePoint Online; `MP.NIS2.1049` and
`MP.NIS2.1050`, skipped, as the diagnostic settings of Microsoft Entra ID and Intune sit at the tenant level of Azure,
outside the subscription; `CISA.MS.AAD.2.2` in `MP.NIS2.1025`, Not run with access denied; the tests of Azure DevOps and
`MP.NIS2.1051`, skipped app-only without a connection to Azure DevOps or Microsoft Teams; and, the other way round,
`MP.NIS2.1066`, skipped delegated without the two permissions of Privileged Identity Management for groups. The
Microsoft Graph permissions below were read in the code of each check, and were enough for these runs; where a row names
a narrower permission or says that Microsoft does not document one, that comes from Microsoft's documentation. The
others have not each been checked against it.

| Test | Check | Microsoft Graph permissions | Licence |
| --- | --- | --- | --- |
| `MP.NIS2.1022` | `CIS.M365.3.1.1` | None: it reads Exchange Online. |  |
| `MP.NIS2.1023` | Local notifications | LicenseAssignment.Read.All, to read the licences of the tenant (`subscribedSkus`) and know whether Plan 2 is there; the alert policies are read through Security & Compliance PowerShell. | Microsoft Defender for Office 365 Plan 1 |
| `MP.NIS2.1023` | `ORCA.242` | None: it reads Exchange Online and Security & Compliance PowerShell. | Microsoft Defender for Office 365 Plan 1; automated investigation and response, which the alerts start, needs Plan 2 |
| `MP.NIS2.1024` | `CIS.M365.6.1.1` | None: it reads Exchange Online. |  |
| `MP.NIS2.1024` | `CIS.M365.6.1.2` | None: it reads Exchange Online. |  |
| `MP.NIS2.1024` | `CIS.M365.6.1.3` | None: it reads Exchange Online. |  |
| `MP.NIS2.1025` | `CISA.MS.AAD.7.7` | RoleManagement.Read.Directory, or the narrower RoleManagementPolicy.Read.Directory | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1025` | `CISA.MS.AAD.7.8`, `CISA.MS.AAD.7.9` | RoleManagement.Read.Directory, or the narrower RoleManagementPolicy.Read.Directory; LicenseAssignment.Read.All, to read the licences of the tenant (`subscribedSkus`) | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1025` | `CISA.MS.AAD.2.2` | Not documented by Microsoft for the request it makes (`identityProtection/settings/notifications`); the check cites IdentityRiskEvent.Read.All in a comment. | Microsoft Entra ID P2 |
| `MP.NIS2.1026` | `ORCA.120.1`, `ORCA.120.2`, `ORCA.120.3` | None: it reads Exchange Online. |  |
| `MP.NIS2.1026` | `CIS.M365.2.4.4` | None: it reads Exchange Online. | Microsoft Defender for Office 365 Plan 2 |
| `MP.NIS2.1027` | `CIS.M365.4.1` | DeviceManagementConfiguration.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1028` | `ASD.ISM-1695` and the pack’s own reading of ring assignments on Maester 3.0 | DeviceManagementConfiguration.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1029` | `CIS.M365.5.2.2.3`, `CIS.M365.5.2.2.12` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1030` | `CIS.M365.6.5.4`, `CIS.M365.6.5.5` | None: it reads Exchange Online. |  |
| `MP.NIS2.1031` | `CIS.M365.5.2.2.9`, `CIS.M365.5.2.2.10` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1031` | `CIS.M365.5.1.4.1` | Policy.Read.DeviceConfiguration |  |
| `MP.NIS2.1032` | `CIS.M365.2.1.8`, `CIS.M365.2.1.9`, `CIS.M365.2.1.10` | None: they read Exchange Online and public DNS records. |  |
| `MP.NIS2.1033` | `CIS.M365.2.1.2`, local quarantine | None: it reads Exchange Online. |  |
| `MP.NIS2.1033` | `CIS.M365.2.1.5` | None: it reads Exchange Online. | Microsoft Defender for Office 365 Plan 1 for the check; Safe Documents needs Microsoft 365 A5, E5 or G5, or Microsoft Defender Suite, which have the Office 365 SafeDocs service plan |
| `MP.NIS2.1034` | `CIS.M365.7.3.1` | None: it reads SharePoint Online through PnP PowerShell. App-only, Maester connects SharePoint Online with a certificate and the SharePoint application permission Sites.FullControl.All. |  |
| `MP.NIS2.1035` | `MT.1153`, `MT.1150`, `MT.1165` | DeviceManagementConfiguration.Read.All, and DeviceManagementManagedDevices.Read.All for the effective policy among the assigned ones |  |
| `MP.NIS2.1035` | `MT.1178` | DeviceManagementConfiguration.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1037` | `MT.1123` | DeviceManagementConfiguration.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1038` | `CIS.M365.5.1.4.6` | Policy.Read.All |  |
| `MP.NIS2.1039` | `MT.1198` | Application.Read.All |  |
| `MP.NIS2.1040` | `CIS.M365.3.3.1` | None: it reads Security & Compliance PowerShell. |  |
| `MP.NIS2.1041` | `CIS.M365.3.2.1`, `CIS.M365.3.2.2` | None: it reads Security & Compliance PowerShell. |  |
| `MP.NIS2.1043` | `MT.1053` | DeviceManagementManagedDevices.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1049` | `CISA.MS.AAD.4.1` for zero or one setting, otherwise the pack | None in Microsoft Graph: the test and its check read the diagnostic settings of Microsoft Entra ID and their categories through Azure Resource Manager (operations `microsoft.aadiam/diagnosticSettings/read` and `microsoft.aadiam/diagnosticSettingsCategories/read`), at the tenant level of Azure. Reader on a subscription does not give them; the smallest role that does was not established | Microsoft Entra ID P1 |
| `MP.NIS2.1050` | `MT.1100` | None in Microsoft Graph: it reads the diagnostic settings of Microsoft Intune through Azure Resource Manager (operation `Microsoft.Intune/diagnosticSettings/read`), at the tenant level of Azure. Reader on a subscription does not give it; the smallest role that does was not established | Microsoft Intune Plan 1 |
| `MP.NIS2.1051` | `CIS.M365.8.6.1`, plus Outlook on v8 | No Graph policy query. Read access to `Get-CsTeamsMessagingPolicy` (Global) and `Get-ReportSubmissionPolicy` in Exchange Online. [Teams PowerShell app-only authentication](https://learn.microsoft.com/microsoftteams/teams-powershell-application-authentication) also requires Organization.Read.All and a suitable Microsoft Entra role. | Maester 3.0.0 declares none. With licence checks enabled and known licences, 3.1.0-rc04 and CIS v8 require `ATP_ENTERPRISE` or `DEFENDER_XDR`. |
| `MP.NIS2.1052` | `MT.1065` | None in Microsoft Graph: it reads Azure, so Maester must connect to Azure with an identity that can read the vaults, such as Reader on their subscriptions |  |
| `MP.NIS2.1053` | `AD-DC-02` | None in Microsoft Graph: it reads Active Directory, and the SMB configuration of each domain controller over PowerShell remoting, which the domain controllers must accept from the machine that runs Maester |  |
| `MP.NIS2.1054` | `AZDO.1015 to AZDO.1025` | None in Microsoft Graph: it reads the settings of the Azure DevOps organisation, through the ADOPS module, as a member of the organisation; the lab ran with an account that administers the organisation, and the least privilege these reads need is not established |  |
| `MP.NIS2.1055` | `AZDO.1031`, `AZDO.1037` | None in Microsoft Graph: it reads the settings of the Azure DevOps organisation, through the ADOPS module, as a member of the organisation; the lab ran with an account that administers the organisation, and the least privilege these reads need is not established |  |
| `MP.NIS2.1055` | `AZDO.1032`, `AZDO.1033`, `AZDO.1035`, `AZDO.1036` | None in Microsoft Graph: it reads the Azure DevOps policies of the Microsoft Entra tenant, which need the Azure DevOps Administrator role in Microsoft Entra ID; with a service principal, the check is skipped; a policy that was never set in the tenant gives no verdict, even with the role |  |
| `MP.NIS2.1056` | `AZDO.1039 to AZDO.1044` | None in Microsoft Graph: it reads the settings of the Azure DevOps organisation, through the ADOPS module, as a member of the organisation, with the right to read Advanced Security settings; the lab ran with an account that administers the organisation, and the least privilege these reads need is not established |  |
| `MP.NIS2.1057` | `CIS.GH.1.2.2`, `CIS.GH.1.3.2`, `CIS.GH.1.3.8` | None in Microsoft Graph: it reads the GitHub organisation, through the Maester GitHub App or a token that can read it; the lab ran with an account that administers the organisation, and the least privilege these reads need is not established |  |
| `MP.NIS2.1058` | `AZDO.1002`, `AZDO.1010` | None in Microsoft Graph: it reads the settings of the Azure DevOps organisation, through the ADOPS module, as a member of the organisation; the audit stream needs a user, not a service principal; the lab ran with an account that administers the organisation, and the least privilege these reads need is not established |  |
| `MP.NIS2.1074` | `AD-GPOREP-17` and, before the merger, `AD-GPOREP-19` | None in Microsoft Graph: they read the Group Policy objects in Active Directory and their files in SYSVOL, which every authenticated user of the domain can read by default |  |
| `MP.NIS2.1075` | `AD-SPN-12` | None in Microsoft Graph: it reads the domain and its user accounts in Active Directory |  |
| `MP.NIS2.1076` | `AD-USER-29` and local computer check | None in Microsoft Graph: they read the computer and user accounts and the domain controllers in Active Directory |  |
| `MP.NIS2.1044` | Its own queries | ThreatHunting.Read.All | Microsoft Defender for Endpoint Plan 2, or Defender Vulnerability Management |
| `MP.NIS2.1045` | Its own request | AttackSimulation.Read.All, which Connect-Maester does not ask for: delegated, consent it once for the app that Maester signs in with, such as with `Connect-MgGraph -Scopes ((Get-MtGraphScope) + 'AttackSimulation.Read.All')`; app-only, give it to the app | Microsoft Defender for Office 365 Plan 2 |
| `MP.NIS2.1046` | Its own requests | AccessReview.Read.All; delegated, Microsoft also asks for a role such as Security Reader | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1047` | Its own requests | AuditLog.Read.All, RoleManagement.Read.Directory, which covers the active and the eligible role assignments, GroupMember.Read.All and Device.Read.All; PrivilegedEligibilitySchedule.Read.AzureADGroup for the eligible members of role-assignable groups, which Connect-Maester does not ask for: a refusal skips the test and names this permission | Microsoft Entra ID P1 |
| `MP.NIS2.1048` | Its own request | DeviceManagementManagedDevices.Read.All | Microsoft Intune Plan 1 |
| `MP.NIS2.1059` | Its own requests | DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All, Device.Read.All and GroupMember.Read.All; the configuration policies, their settings and the profiles of older types are read through Microsoft Graph beta | Microsoft Intune Plan 1 |
| `MP.NIS2.1060` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the subscriptions |  |
| `MP.NIS2.1061` | Its own requests | None in Microsoft Graph: it reads retention policies through Security & Compliance PowerShell, with a role such as View-Only Retention Management |  |
| `MP.NIS2.1062` | Its own requests | Policy.Read.All, and User.Read.All to resolve an emergency access account declared by its user principal name. Agreement.Read.All and AgreementAcceptance.Read.All, which Connect-Maester does not ask for, and, delegated, a role such as Security Reader; without them, the agreement and the acceptances are reported as not read, and the result comes from the policies alone | Microsoft Entra ID P1 |
| `MP.NIS2.1064` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the subscriptions |  |
| `MP.NIS2.1065` | Its own requests | DeviceManagementConfiguration.Read.All, and GroupMember.Read.All for the group and its members (`groups/{id}/transitiveMembers`) | Microsoft Intune Plan 1 |
| `MP.NIS2.1063` | Its own requests | AttackSimulation.Read.All, which Connect-Maester does not ask for: delegated, consent it once for the app that Maester signs in with; app-only, give it to the app. The training campaigns are read through Microsoft Graph beta, which Microsoft may change | Microsoft Defender for Office 365 Plan 2 |
| `MP.NIS2.1066` | Its own requests | GroupMember.Read.All, EntitlementManagement.Read.All, PrivilegedEligibilitySchedule.Read.AzureADGroup and PrivilegedAssignmentSchedule.Read.AzureADGroup; the last two are not asked for by Connect-Maester; without one of the permissions, the test is skipped with the permission named | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1067` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the subscriptions |  |
| `MP.NIS2.1068` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the declared subscriptions |  |
| `MP.NIS2.1069` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the subscriptions |  |
| `MP.NIS2.1070` | Its own requests | AccessReview.Read.All and RoleManagement.Read.Directory (role definitions); delegated, Microsoft also asks for a role such as Security Reader | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1071` | Its own requests | RoleManagement.Read.Directory, GroupMember.Read.All |  |
| `MP.NIS2.1071` | Eligible members of groups | PrivilegedEligibilitySchedule.Read.AzureADGroup | Microsoft Entra ID P2 |
| `MP.NIS2.1072` | Its own requests | None in Microsoft Graph: it reads Azure Resource Graph with the Reader role on the subscriptions |  |
| `MP.NIS2.1073` | Its own requests | Policy.Read.All; Application.Read.All for the service principals (`servicePrincipals`) and GroupMember.Read.All for the groups (`groups`) named in `Nis2.AuthenticationStrengthByClass`, plus User.Read.All to resolve an emergency access account declared by user principal name | Microsoft Entra ID P1 |

## Where the data goes

The scripts of the pack declare no destination: `Uses.Network` in `maester-pack.json` is empty, and `Test-MtPack`
refuses a pack whose scripts send a web request to a host that list does not name. The checks of Maester that
`MP.NIS2.1032` runs query the DNS resolver of the machine for the records of the accepted domains. The Active Directory
tests read the domain over LDAPS or StartTLS; `MP.NIS2.1053` also opens a WinRM session to each domain controller, and
`MP.NIS2.1074` an SMB connection, on port 445, to the SYSVOL share, with the account that Maester binds with.

Maester itself sends usage events at each run, unless told not to: a random installation ID, the Maester and PowerShell
versions, the platform and the CI system if any, a hash of the tenant ID, when the run started and how long it took, its
outcome, the result counts, the public packs installed, and each public or built-in pack that ran, with its source,
version and test count. In Maester 3.0.0, the start of a run also sends the event that PostHog has always received,
which carries the tenant ID itself; the code of Maester says that it stays until PostHog is retired. `Install-MtPack`
sends the source and commit of a pack from a public repository. `Invoke-Maester -DisableTelemetry` turns this off for a
run; the environment variable `MAESTER_DISABLE_TELEMETRY`, set to anything but `0` or `false`, turns it off for every
command.

Results hold names of accounts, groups, policies and roles from the tenant: treat the report as internal. To pass a
report on, `Invoke-Maester -RedactUserIdentity HtmlOnly` replaces the display names, user principal names and object IDs
of users with stable IDs in the HTML report and keeps the real ones in the JSON results, for follow-up; `AllOutputs`
replaces them in every output. Names of policies and roles stay. The tests added in 0.3.0 also show names of attack
simulations, access reviews, devices, Azure resources and vaults, domain controllers, Group Policy objects, and Azure
DevOps and GitHub organisations and repositories, which `-RedactUserIdentity` does not replace.

## What to keep from a run

For evidence, keep each run's outputs together: the HTML report and the JSON results that `-OutputFolder` writes, and
the `maester-packs.lock.json` of the install, which records the commit and the digest of the pack. The JSON results
record when the run took place, the Maester version and the version of each pack that ran. Never keep or pass on a
`.raw.json` file. Where a portal export shows what a check does not read, the test page says so under What to keep.

## In the report

With Maester 3.0, the rows of this pack carry their point in `Control` and `Benchmark`, but a framework that a pack
declares has no entry in the result's `Frameworks` list. In a run of this pack only, the report builds a page from the
rows instead: `eu-2024-2690`, with only the points the tests map to. Its counts are per point: a point is Met when at
least one of its tests passes and none fails, even if another is skipped or ends in error, and Not met when one fails.
They are not an assessment of the points. In a run with Maester's own tests, the report has no page for it.
[maester365/maester#2916](https://github.com/maester365/maester/pull/2916), merged on 10 December 2026, is in the
previews of Maester 3.1.0 from 3.1.0-preview20: with it, the report shows a page for each of the two frameworks, with
the 223 and 101 entries of each, grouped by sub-section, including those that no test checks. Seen with 3.1.0-preview24
when the framework listed section 11 only: the 23 entries without a test, organisational ones included, were counted and
filtered as No test, and the 12 organisational entries showed Organisational: evidenced outside this pack.

## Support

Open an issue in this repository for a mapping or for the pack, and in
[maester365/maester](https://github.com/maester365/maester/issues) for the logic of a check. Mask tenant names and
IDs in what you share, and never attach a `.raw.json` file. To report a security issue in the pack, see
[SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). The two framework files hold the point numbers and the headings of the Regulation, taken from EUR-Lex:
see their `Note`.
