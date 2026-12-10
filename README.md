# NIS2 Implementing Regulation (EU) 2024/2690, technical evidence

A [Maester Pack](https://maester.dev/docs/packs) that maps Maester checks to section 11 (access control) of the
Annex to [Commission Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj).
The Annex sets the technical and methodological requirements of the cybersecurity risk-management measures of
Article 21(2) of Directive (EU) 2022/2555 (NIS2).

A result is technical evidence for one point, in the scope the check reads. It is not an assessment and never says
that an organisation complies: several points describe policies, procedures or systems that a tenant does not show,
and whether a point applies to an entity, and is met, is decided outside Maester. This pack is not made by the
European Commission or ENISA.

**Validation.** Checked with `Test-MtPack` (valid, Low risk) and run against a lab tenant with Maester 3.0.0,
delegated with Maester's default permissions and app-only with the permissions listed below.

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
Connect-Maester -Service Graph, SharePointOnline -SharePointClientId '<client ID>'
Invoke-Maester -Pack NIS2 -SkipBuiltIn
```

`-SharePointClientId` is the client ID of the app registration that Maester uses for SharePoint Online: see
[Connect to SharePoint Online](https://maester.dev/docs/connect-maester#connect-to-sharepoint-online-optional).
`-SkipBuiltIn` runs this pack only. Naming the pack with `-Pack` runs all its tests, the preview tests
`MP.NIS2.1003` and `MP.NIS2.1005` included, without `-IncludePreview`, and the run needs no more than Maester's
default Microsoft Graph permissions. A pack that runs without being named, with `-AllPacks` or because the config
turns it on with `"Enabled": true`, leaves its preview tests out unless their IDs are named or `-IncludePreview`
is set. With `-IncludePreview`, Maester also requires the Microsoft Graph permissions of its own preview tests,
which `Connect-Maester -IncludePreview` asks for.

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

- `tests/frameworks/eu-2024-2690.json` lists the 41 leaf entries of section 11: the 15 points without sub-points
  and the 26 lettered sub-points, such as `11.2.2(d)`. A point that has sub-points is not listed itself, so it never
  shows up as untested beside them. Each entry has its `Id` and, in `Section`, the numbered Annex heading it sits
  under, such as `11.2 Management of access rights`; never the text of the point.
- `tests/suite.json` declares that framework. Each test names its point in `Control`, for example
  `eu-2024-2690:11.3.2(c)`, and gets it as its `Benchmark`.
- The functions of Maester's built-in checks are not exported, so a pack cannot call them. A test of this pack runs
  the checks it relies on through the engine with `Invoke-MtTest -Id` (`helpers/Invoke-MtNis2BuiltInCheck.ps1`),
  passes them the values of the settings above, and reports their verdict under its point. When a test relies on
  two checks, both must pass, and the first rule that applies gives its result: a check failed, the test fails; a
  check ended in error, or is missing from the installed Maester, the test ends in error; a check did not reach a
  verdict, such as for a missing licence or connection, the test is skipped, never failed; a check asks for
  investigation, so does the test; otherwise it passes. The result text, the skip reason or the error message
  gives the result of each check.
- Each test takes the attributes of the checks it runs (product, severity, MITRE techniques, services, licences,
  preview status) and names only its point in `Control`, so a requirement that a check already maps to is not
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

**What a pass supports.** Accounts that are no longer used are deactivated within the entity's period. Not the
review, nor whether an account still in use is still needed. The check reads the last interactive sign-in
attempt, which a failed attempt also updates, and does not flag an account with neither that date nor a creation
date.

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

**What a pass supports.** Inactive sessions of Microsoft 365 web apps end after the entity's period, in the cases
the setting covers. Not desktop and mobile apps, nor other systems. The timeout read can be the Azure portal's own
(see the test page).

### MP.NIS2.1006 · 11.7.1

Runs [`CIS.M365.5.2.2.2`](https://maester.dev/docs/tests/CIS.M365.5.2.2.2).

**What the check evaluates.** An enabled Conditional Access policy requires multifactor authentication, or an
authentication strength, for all users and all cloud apps, with no condition that narrows it.

**What a pass supports.** Sign-ins to Microsoft Entra cloud apps require multifactor authentication, or an
authentication strength. Not evaluated: the users, groups and guest or external user types that a policy
excludes, an application filter, and the methods a custom authentication strength allows.

Reading a result:

- A pass supports what the checks assert, within the scope they evaluate.
- A fail is a deviation from the configuration a check expects, which can be stricter than the point. The
  Regulation sets no duration for 11.2.2(d): a guest expiry turned on and left at 60 days fails `CIS.M365.7.2.9`,
  which expects 30 days, and still limits guest access to SharePoint and OneDrive in time.
- Points 11.3.2 and 11.5.4 describe what a policy or a review must provide. A check shows how the tenant is
  configured, not the policy or the review.

## Permissions

The pack only reads. For an app that runs Maester unattended, these are the Microsoft Graph application
permissions the pack was tested with, also listed in `Uses.GraphScopes` of `maester-pack.json`:

| Test | Check | Microsoft Graph permissions | Licence |
| --- | --- | --- | --- |
| `MP.NIS2.1001` | `CIS.M365.5.3.1` | RoleManagement.Read.Directory, RoleAssignmentSchedule.Read.Directory; User.Read.All and GroupMember.Read.All for the accounts and groups in `EmergencyAccessAccounts` | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `MP.NIS2.1002` | `CISA.MS.AAD.8.1` | Policy.Read.All | |
| `MP.NIS2.1002` | `CIS.M365.7.2.9` | None: it reads SharePoint Online through PnP PowerShell. App-only, Maester connects SharePoint Online with a certificate and the SharePoint application permission Sites.FullControl.All. | |
| `MP.NIS2.1003` | `DISA.V-270204` | User.Read.All, AuditLog.Read.All | Microsoft Entra ID P1 |
| `MP.NIS2.1004` | `CIS.M365.5.2.3.8` | GroupSettings.Read.All | |
| `MP.NIS2.1005` | `DISA.V-273867` | Policy.Read.All | |
| `MP.NIS2.1006` | `CIS.M365.5.2.2.2` | Policy.Read.All | Microsoft Entra ID P1 |

App-only, `MP.NIS2.1003` reads sign-in activity with User.Read.All and AuditLog.Read.All. Microsoft documents that
this read needs Directory.Read.All to get the tenant's licence information when it is not cached, and that without
it the error "Neither tenant is B2C or tenant doesn't have premium license" can occur intermittently: add
Directory.Read.All if the test ends in that error. See
[the troubleshooting article](https://learn.microsoft.com/troubleshoot/entra/entra-id/users-groups-entra-apis/b2c-or-tenant-premium-license-sign-in-activities).

## In the report

With Maester 3.0, the rows of this pack carry their point in `Control` and `Benchmark`, but a framework that a pack
declares has no entry in the result's `Frameworks` list. In a run of this pack only, the report builds a page from
the rows instead: `eu-2024-2690`, with only the points the tests map to. Its Met and Not met counts are test
results, not an assessment of the points. In a run with Maester's own tests, the report has no page for it. Once
[maester365/maester#2916](https://github.com/maester365/maester/pull/2916) is merged and released, the report shows a
page with the 41 entries of section 11, grouped by sub-section, including those that no test checks.

## Support

Open an issue in this repository for a mapping or for the pack, and in
[maester365/maester](https://github.com/maester365/maester/issues) for the logic of a check. Mask tenant names and
IDs in what you share, and never attach a `.raw.json` file. To report a security issue in the pack, see
[SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). The framework file holds the point numbers and the headings of the Regulation, taken from EUR-Lex:
see its `Note`.
