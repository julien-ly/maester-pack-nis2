# NIS2 Implementing Regulation (EU) 2024/2690, technical evidence

A [Maester Pack](https://maester.dev/docs/packs) that maps Maester checks to section 11 (access control) of the Annex
to [Commission Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj), on the
Microsoft side: the entries of the section that a Microsoft environment can show. The Annex sets the technical and
methodological requirements of the cybersecurity risk-management measures of Article 21(2) of Directive (EU)
2022/2555 (NIS2).

Of the 29 entries of section 11 that a Microsoft environment can show, 17 have a test in 0.2.0. Later versions are
planned to test more of them, then to cover other sections of the Annex, again on the Microsoft side.

A result is technical evidence for the points its test names, in the scope its checks read. It is not an assessment
and never says that an organisation complies: whether a point applies to an entity, and is met, is decided outside
Maester. The entries of section 11 that only organisational measures can meet, such as policies, reviews and records,
are outside this pack: an entity evidences them by other means. This pack is not made by the European Commission or
ENISA.

**Validation.** Checked with `Test-MtPack` (valid, Low risk) and run against a lab tenant with Maester 3.0.0,
delegated with Maester's default permissions. All 18 tests were also run app-only, with the permissions listed below
and the View-Only Configuration and View-Only Recipients roles in Exchange Online, and gave the same results as the
delegated run. In the same tenant, every check that 0.2.0 adds was seen to pass, and all but `EIDSCA.AP08`,
`CIS.M365.1.2.2` and `CIS.M365.3.1.1` were seen to fail; for these three, the failing case was read in the code.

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
Connect-Maester -Service Graph, ExchangeOnline, SharePointOnline -SharePointClientId '<client ID>'
Invoke-Maester -Pack NIS2 -SkipBuiltIn
```

Maester holds a new release back for 72 hours by default. Until then, `Install-MtPack` installs the newest release
that is at least 72 hours old and names the newer one: `-Version <tag> -IncludeRecent` installs that one, and in a
console you confirm it by typing the pack code, `NIS2`. When no release is 72 hours old yet, it offers the newest and
asks for the code too.

`-SharePointClientId` is the client ID of the app registration that Maester uses for SharePoint Online: see [Connect
to SharePoint Online](https://maester.dev/docs/connect-maester#connect-to-sharepoint-online-optional). Exchange
Online, through the ExchangeOnlineManagement module, is needed for `MP.NIS2.1011` and `MP.NIS2.1015`: without it, and
with Maester's service checks on, as they are by default, Maester skips them. Connect all the services to the same
tenant: `MP.NIS2.1015` matches the shared mailboxes of Exchange Online with their accounts in Microsoft Graph.
`-SkipBuiltIn` runs this pack only. Naming the pack with `-Pack` runs all its tests, the preview tests `MP.NIS2.1003`
and `MP.NIS2.1005` included, without `-IncludePreview`, and the run needs no more than Maester's default Microsoft
Graph permissions. A pack that runs without being named, with `-AllPacks` or because the config turns it on with
`"Enabled": true`, leaves its preview tests out unless their IDs are named or `-IncludePreview` is set. With
`-IncludePreview`, Maester also requires the Microsoft Graph permissions of its own preview tests, which
`Connect-Maester -IncludePreview` asks for.

In an interactive terminal, the live view of Maester 3.0.0 gets its counts wrong during a run of this pack: the
checks that the tests run through `Invoke-MtTest` take it over, so it lists them as running tests, and its total can
drop to 1 and end at 2 of 1. The summary at the end of the run and the report are right. With `-OutputMode Stream`,
Maester writes the summary without the live view.

## Settings

Points 11.6.2(d) and 11.6.2(e) leave a number and a period to the entity. Point 11.5.4 asks that identities no longer
needed be deactivated without delay, and the pack looks for accounts left unused longer than a number of days that
you set. Declare your own values in the `GlobalSettings` of `maester-config.json`:

```
{
  "GlobalSettings": {
    "Nis2.InactiveDays": <days>,
    "Nis2.LockoutThreshold": <attempts>,
    "Nis2.IdleSessionMinutes": <minutes>
  }
}
```

| Setting | Point | What it holds | Passed to | Range |
| --- | --- | --- | --- | --- |
| `Nis2.InactiveDays` | 11.5.4 | Days without an interactive sign-in after which your policy deactivates an account. | `DISA.V-270204` as `MaximumInactiveDays` | 1 to 365 |
| `Nis2.LockoutThreshold` | 11.6.2(d) | Failed sign-ins after which your policy blocks a user. | `CIS.M365.5.2.3.8` as `MaximumLockoutThreshold` | 1 to 50 |
| `Nis2.IdleSessionMinutes` | 11.6.2(e) | Minutes of inactivity after which your policy ends a session. | `DISA.V-273867` as `MaximumIdleTimeoutMinutes` | 1 to 1440 |

The Regulation sets none of these values, so the pack has no defaults: a test that gets no value is skipped, and
its reason names the setting and the line to add. A value outside the range ends the test in error, and a value
that is not a whole number, such as a quoted number, stops the run before any test; both messages name the
setting.

`MP.NIS2.1001` also depends on Maester's own `EmergencyAccessAccounts` setting: see
[Emergency access accounts](https://maester.dev/docs/configuration/emergency-access-accounts).

## How the pack works

- `tests/frameworks/eu-2024-2690.json` lists the leaf entries of section 11 that a Microsoft environment can show: 29
  of its 41. An entry is kept when it is technical on the Microsoft side, or mixed, part technical and part
  organisational; it is left out when only organisational measures, or measures outside the tenant such as network or
  physical ones, can meet it. The 12 entries left out, all of 11.1 (access control policy) among them, are evidenced
  outside the pack. A leaf entry is a point without sub-points or a lettered sub-point, such as `11.2.2(d)`; a point
  that has sub-points is not listed itself, so it never shows up as untested beside them. Each entry has its `Id`
  and, in `Section`, the numbered Annex heading it sits under, such as `11.2 Management of access rights`; never the
  text of the point.
- `tests/suite.json` declares that framework. Each test names its point in `Control`, for example
  `eu-2024-2690:11.3.2(c)`, and gets it as its `Benchmark`. `MP.NIS2.1011` names two points, 11.2.2(f) and
  11.5.2(d): its `Benchmark` is the first, and the report shows its result under both.
- The functions of Maester's built-in checks are not exported, so a pack cannot call them. A test of this pack runs
  the checks it relies on through the engine with `Invoke-MtTest -Id` (`helpers/Invoke-MtNis2BuiltInCheck.ps1`),
  passes them the values of the settings above, and reports their verdict under the points it names. When a test
  relies on two checks, both must pass, and the first rule that applies gives its result: a check failed, the test
  fails; a check ended in error, or is missing from the installed Maester, the test ends in error; a check did not
  reach a verdict, such as for a missing licence or connection, the test is skipped, never failed; a check asks for
  investigation, so does the test; otherwise it passes. The result text, the skip reason or the error message gives
  the result of each check.
- Each test takes the attributes of the checks it runs (product, severity, MITRE techniques, services, licences,
  preview status) and names only its points in `Control`, so a requirement that a check already maps to is not
  counted twice. One exception: `MP.NIS2.1002` declares Microsoft Graph only, so that a failure of
  `CISA.MS.AAD.8.1` still shows when SharePoint Online is not connected.

## Mapped checks

### MP.NIS2.1001 · 11.3.2(c)

Runs [`CIS.M365.5.3.1`](https://maester.dev/docs/tests/CIS.M365.5.3.1).

**What the check evaluates.** The active assignments to privileged Microsoft Entra directory roles: users and
groups activate the role through Privileged Identity Management, a service principal's assignment has an end
date, and at most two emergency access accounts listed as users in `EmergencyAccessAccounts` keep a permanent
Global Administrator assignment.

**What a pass supports.** No privileged Microsoft Entra directory role is held through a standing assignment
outside these exceptions: the restriction part of the point, not that privileges are individualised.

### MP.NIS2.1002 · 11.2.2(d)

Runs [`CISA.MS.AAD.8.1`](https://maester.dev/docs/tests/CISA.MS.AAD.8.1) and
[`CIS.M365.7.2.9`](https://maester.dev/docs/tests/CIS.M365.7.2.9); both must pass.

**What the checks evaluate.** Guests have limited or restricted access to Microsoft Entra directory objects; the
tenant-level guest expiry of SharePoint and OneDrive is on and set to 30 days, the shortest value the setting
accepts (30 to 730).

**What a pass supports.** By default, guest access is limited in scope in the directory, and in duration in
SharePoint and OneDrive. A guest with a directory role and a site with its own expiry setting are not read; access
given before the expiry was turned on gets no end date, a guest who is a site admin keeps access while they are
one, and a guest can keep access through a team or a security group.

### MP.NIS2.1003 · 11.5.4

Runs [`DISA.V-270204`](https://maester.dev/docs/tests/DISA.V-270204), a preview check.

**What the check evaluates.** No enabled user account, member or guest, has gone longer than `Nis2.InactiveDays`
days without an interactive sign-in attempt, or has never signed in and was created longer ago. Emergency access
accounts are not left out.

**What a pass supports.** At the time of the run, no account left unused longer than the entity's period is still
enabled. Not when an account stopped being needed or how soon it was deactivated, nor the review, nor whether an
account still in use is still needed. The check reads the last interactive sign-in attempt, which a failed attempt
also updates, and does not flag an account with neither that date nor a creation date.

### MP.NIS2.1004 · 11.6.2(d)

Runs [`CIS.M365.5.2.3.8`](https://maester.dev/docs/tests/CIS.M365.5.2.3.8).

**What the check evaluates.** The lockout threshold of Microsoft Entra smart lockout, 10 when it is not set, is at
most `Nis2.LockoutThreshold`. The lockout duration is not checked.

**What a pass supports.** The smart lockout threshold is at most the entity's number of failed sign-ins; the
lockout is temporary, and the count before it can differ from the threshold (see the test page). Not the reset of
credentials, and not a lockout in a federation service or an on-premises directory.

### MP.NIS2.1005 · 11.6.2(e)

Runs [`DISA.V-273867`](https://maester.dev/docs/tests/DISA.V-273867), a preview check.

**What the check evaluates.** The idle session timeout of Microsoft 365 web apps is set and at most
`Nis2.IdleSessionMinutes` minutes, as the check reads it: the first timeout of the first activity-based timeout
policy.

**What a pass supports.** The timeout read is at most the entity's period: if it is the one for Microsoft 365 web
apps, their inactive sessions end after that period, in the cases the setting covers. Not desktop and mobile apps,
nor other systems. The timeout read can be the Azure portal's own (see the test page).

### MP.NIS2.1006 · 11.7.1

Runs [`CIS.M365.5.2.2.2`](https://maester.dev/docs/tests/CIS.M365.5.2.2.2).

**What the check evaluates.** An enabled Conditional Access policy requires multifactor authentication, or an
authentication strength, for all users and all cloud apps, with no condition that narrows it.

**What a pass supports.** Sign-ins to Microsoft Entra cloud apps require multifactor authentication, or an
authentication strength. Not evaluated: the users, groups and guest or external user types that a policy
excludes, an application filter, and the methods a custom authentication strength allows.

### MP.NIS2.1007 · 11.2.2(a)

Runs [`CIS.M365.5.1.2.2`](https://maester.dev/docs/tests/CIS.M365.5.1.2.2).

**What the check evaluates.** Users cannot register applications (`allowedToCreateApps` of the default user
permissions); a role such as Application Developer gives the right back.

**What a pass supports.** The least privilege part of the point, for one right that member users have by default. Not
the separate setting for agent identity blueprints, nor who holds a role that allows registration.

### MP.NIS2.1008 · 11.2.2(a)

Runs [`EIDSCA.AP08`](https://maester.dev/docs/tests/EIDSCA.AP08).

**What the check evaluates.** The app consent policies that let users consent on their own behalf are none, or only
`microsoft-user-default-low`, `microsoft-user-default-recommended` or both; the legacy policy fails. Any other policy,
such as the mail client policy that Microsoft enables by default, is left to a manual review, and the test is skipped.

**What a pass supports.** The least privilege part of the point, for the rights that users can give applications.
Not the grants given before, nor the consent that roles allow. The test page lists the settings seen to pass.

### MP.NIS2.1009 · 11.2.2(c)

Runs [`CIS.M365.5.3.4`](https://maester.dev/docs/tests/CIS.M365.5.3.4) and
[`CIS.M365.5.3.5`](https://maester.dev/docs/tests/CIS.M365.5.3.5); both must pass.

**What the checks evaluate.** Activating Global Administrator, and Privileged Role Administrator, through Privileged
Identity Management requires approval, with at least one approver, a user or a group, defined.

**What a pass supports.** Activating these two roles is authorised by designated approvers, users or groups whose
membership the checks do not read. The checks read the role settings, not past activations, and an active assignment
needs no activation: `MP.NIS2.1001` reads those.

### MP.NIS2.1010 · 11.2.2(c)

Runs [`CISA.MS.AAD.5.3`](https://maester.dev/docs/tests/CISA.MS.AAD.5.3).

**What the check evaluates.** The admin consent workflow is turned on, notifies its reviewers and has at least one
reviewer entry: a user, a group or a role.

**What a pass supports.** The consent to applications that users ask for goes to designated reviewers. Not who a
group or role entry covers, nor whether a reviewer holds a role that can grant it, nor what became of the requests.

### MP.NIS2.1011 · 11.2.2(f), 11.5.2(d)

Runs [`CIS.M365.3.1.1`](https://maester.dev/docs/tests/CIS.M365.3.1.1), through Exchange Online.

**What the check evaluates.** Microsoft 365 audit log search is on (`UnifiedAuditLogIngestionEnabled`).

**What a pass supports.** The unified audit log records user and admin activity, changes to Microsoft Entra users,
groups, roles and applications included. Microsoft Entra ID keeps its own audit log, for 7 or 30 days, whatever this
setting: a pass shows that Microsoft Purview also records the activity, for 180 days or more by default, unless a
retention policy sets less. Not the events themselves, retention policies, exports or reviews.

### MP.NIS2.1012 · 11.3.2(a)

Runs [`CIS.M365.5.2.2.1`](https://maester.dev/docs/tests/CIS.M365.5.2.2.1).

**What the check evaluates.** An enabled Conditional Access policy requires multifactor authentication, or an
authentication strength, for 15 administrative directory roles, Global Reader included, in all cloud apps, with no
excluded application and no condition that narrows it. A policy for all users does not count.

**What a pass supports.** The authentication part of the point, for these roles. Not evaluated: the users, groups and
guest or external user types that the policy excludes, an application filter, and the methods a custom authentication
strength allows.

### MP.NIS2.1013 · 11.4.1

Runs [`MT.1014`](https://maester.dev/docs/tests/MT.1014).

**What the check evaluates.** An enabled Conditional Access policy has a compliant or Microsoft Entra hybrid joined
device among its grant controls, in all cloud apps, for all users or for 14 administrative directory roles. An
authentication strength, terms of use or a custom control offered as an alternative is not counted.

**What a pass supports.** The restriction part of the point: unless the policy offers an alternative that the check
does not count, these roles sign in from compliant or hybrid joined devices, which need not be dedicated to
administration. Not evaluated: the users, groups, guest or external user types and applications that the policy
excludes, and its conditions.

### MP.NIS2.1014 · 11.4.2(c)

Runs [`MT.1008`](https://maester.dev/docs/tests/MT.1008).

**What the check evaluates.** An enabled Conditional Access policy has multifactor authentication among its grant
controls, for all users or for 14 administrative directory roles, and targets the Windows Azure Service Management
API, the Microsoft Admin Portals or all cloud apps.

**What a pass supports.** The authentication part of the point, for these administration systems; not encryption.
Not evaluated: the exclusions and conditions of the policy, and how its grant controls combine.

### MP.NIS2.1015 · 11.5.3

Runs [`CIS.M365.1.2.2`](https://maester.dev/docs/tests/CIS.M365.1.2.2), through Exchange Online and Microsoft Graph.

**What the check evaluates.** No shared mailbox account that Microsoft Graph returns is enabled. Skipped when the
tenant has no shared mailbox. An account that Graph does not return is not counted: connect Exchange Online and
Microsoft Graph to the same tenant.

**What a pass supports.** Shared mailboxes do not serve as accounts that several people sign in to. Not other shared
accounts, nor the approval process, documentation and risk assessment that the point asks for.

### MP.NIS2.1016 · 11.6.1

Runs [`CIS.M365.5.2.2.3`](https://maester.dev/docs/tests/CIS.M365.5.2.2.3).

**What the check evaluates.** An enabled Conditional Access policy blocks Exchange ActiveSync and other legacy
clients for all users and all cloud apps.

**What a pass supports.** Sign-ins to Microsoft Entra ID by legacy authentication clients, which cannot do
multifactor authentication, are refused. Not evaluated: the users, groups, guest or external user types and
applications that the policy excludes.

### MP.NIS2.1017 · 11.6.2(c)

Runs [`CIS.M365.5.2.2.6`](https://maester.dev/docs/tests/CIS.M365.5.2.2.6).

**What the check evaluates.** An enabled Conditional Access policy requires multifactor authentication and a password
change, with a sign-in frequency of every time, for all users and all cloud apps at high user risk. A policy that
requires risk remediation instead, which Microsoft recommends, fails the check.

**What a pass supports.** The change of credentials upon suspicion of compromise, for passwords of Microsoft Entra
accounts. Not the initial change nor the change at predefined intervals. Not evaluated: the users, groups, guest or
external user types and applications that the policy excludes, nor other policies for the same users, which can take
precedence.

### MP.NIS2.1018 · 11.6.3

Runs [`CIS.M365.5.2.2.5`](https://maester.dev/docs/tests/CIS.M365.5.2.2.5).

**What the check evaluates.** An enabled Conditional Access policy requires, for the 15 administrative roles of
`MP.NIS2.1012` in all cloud apps, an authentication strength that allows only Windows Hello for Business or platform
credential, passkeys (FIDO2) or certificate-based multifactor authentication.

**What a pass supports.** State-of-the-art authentication methods for these roles; which other accounts need them
follows from the entity's risk assessment. Not evaluated: the users, groups and guest or external user types that the
policy excludes, and an application filter.

Reading a result:

- A pass supports what the checks assert, within the scope they evaluate.
- A fail is a deviation from the configuration a check expects, which can be stricter than the point, or different
  from it. The Regulation sets no duration for 11.2.2(d): a guest expiry turned on and left at 60 days fails
  `CIS.M365.7.2.9`, which expects 30 days, and still limits guest access to SharePoint and OneDrive in time. A user
  risk policy that requires risk remediation, as Microsoft recommends, fails `CIS.M365.5.2.2.6`, which expects a
  password change.
- A skip is not a pass. `MP.NIS2.1008` is skipped with Microsoft's default consent settings, and `MP.NIS2.1015` when
  the tenant has no shared mailbox.
- Points 11.3.2, 11.5.3 and 11.5.4 describe what a policy, an approval process or a review must provide. A check
  shows how the tenant is configured, not the policy, the process or the review.

## Permissions

The pack only reads. For an app that runs Maester unattended, these are the Microsoft Graph application
permissions of each test. The seven listed in `Uses.GraphScopes` of `maester-pack.json` come from Microsoft's
documentation of each request and were tested app-only, with no Microsoft Entra role on the app:

| Test | Check | Microsoft Graph permissions | Licence |
| --- | --- | --- | --- |
| `MP.NIS2.1001` | `CIS.M365.5.3.1` | RoleManagement.Read.Directory, RoleAssignmentSchedule.Read.Directory; User.Read.All and GroupMember.Read.All for the accounts and groups in `EmergencyAccessAccounts` | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1002` | `CISA.MS.AAD.8.1` | Policy.Read.All | |
| `MP.NIS2.1002` | `CIS.M365.7.2.9` | None: it reads SharePoint Online through PnP PowerShell. App-only, Maester connects SharePoint Online with a certificate and the SharePoint application permission Sites.FullControl.All. | |
| `MP.NIS2.1003` | `DISA.V-270204` | User.Read.All, AuditLog.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1004` | `CIS.M365.5.2.3.8` | GroupSettings.Read.All | |
| `MP.NIS2.1005` | `DISA.V-273867` | Policy.Read.All | |
| `MP.NIS2.1006` | `CIS.M365.5.2.2.2` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1007` | `CIS.M365.5.1.2.2` | Policy.Read.All | |
| `MP.NIS2.1008` | `EIDSCA.AP08` | Policy.Read.All | |
| `MP.NIS2.1009` | `CIS.M365.5.3.4`, `CIS.M365.5.3.5` | RoleManagement.Read.Directory, or the narrower RoleManagementPolicy.Read.Directory | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1010` | `CISA.MS.AAD.5.3` | Policy.Read.All | |
| `MP.NIS2.1011` | `CIS.M365.3.1.1` | None: it reads Exchange Online. | |
| `MP.NIS2.1012` | `CIS.M365.5.2.2.1` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1013` | `MT.1014` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1014` | `MT.1008` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1015` | `CIS.M365.1.2.2` | User.Read.All, for the accounts of the shared mailboxes that it lists in Exchange Online | |
| `MP.NIS2.1016` | `CIS.M365.5.2.2.3` | Policy.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1017` | `CIS.M365.5.2.2.6` | Policy.Read.All | Microsoft Entra ID P2 |
| `MP.NIS2.1018` | `CIS.M365.5.2.2.5` | Policy.Read.All | Microsoft Entra ID P1 |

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
View-Only Configuration and View-Only Recipients. With View-Only Configuration alone, `MP.NIS2.1015` ends in error,
because `Get-EXOMailbox` returns 401.

In place of the two Exchange roles, Global Reader also works, as [Connect Maester,
advanced](https://maester.dev/docs/connect-maester/connect-maester-advanced) describes, with two effects: it gives the
app Microsoft Graph reads that the seven permissions do not, such as the tenant's licences, and a permanent assignment
lists the app itself in the details of `MP.NIS2.1001`.

## In the report

With Maester 3.0, the rows of this pack carry their point in `Control` and `Benchmark`, but a framework that a pack
declares has no entry in the result's `Frameworks` list. In a run of this pack only, the report builds a page from
the rows instead: `eu-2024-2690`, with only the points the tests map to. Its counts are per point: a point is Met
when at least one of its tests passes and none fails, even if another is skipped or ends in error, and Not met when
one fails. They are not an assessment of the points. In a run with Maester's own tests, the report has no page for
it. [maester365/maester#2916](https://github.com/maester365/maester/pull/2916), merged on 10 December 2026, is in the
previews of Maester 3.1.0 from 3.1.0-preview20: with it, the report shows a page with the 29 entries of the
framework, grouped by sub-section, including those that no test checks yet. The organisational entries of section 11
are not in the framework, so the report does not list them as untested.

## Support

Open an issue in this repository for a mapping or for the pack, and in
[maester365/maester](https://github.com/maester365/maester/issues) for the logic of a check. Mask tenant names and
IDs in what you share, and never attach a `.raw.json` file. To report a security issue in the pack, see
[SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). The framework file holds the point numbers and the headings of the Regulation, taken from EUR-Lex:
see its `Note`.
