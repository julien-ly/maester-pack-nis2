Point 11.6.2(e) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities terminate inactive sessions after a predefined period of inactivity.

This test runs the built-in check [DISA.V-273867](https://maester.dev/docs/tests/DISA.V-273867) with the number of minutes that the `Nis2.IdleSessionMinutes` setting declares, and reports its verdict. That check reads the idle session timeout of Microsoft 365 web apps, set in the Microsoft 365 admin center, and passes when it is set and at most that number of minutes. In Maester 3.0.0, it takes the first timeout of the first activity-based timeout policy that Microsoft Graph returns: it does not check that this policy is the active one, nor that the timeout is the one for all apps rather than the Azure portal's own, which can be set separately.

The Regulation sets no period, so the pack has no default: the test is skipped when it gets no value. Declare the setting, from 1 to 1440 minutes, in the `GlobalSettings` of `maester-config.json`:

```
"GlobalSettings": { "Nis2.IdleSessionMinutes": <minutes> }
```

DISA.V-273867 is a preview check in Maester, so this test is a preview test too: it runs when the pack is named with `-Pack`, when its ID is named, or with `-IncludePreview`.

**What a pass supports.** The timeout that the check reads is at most the declared period: if it is the one that applies to Microsoft 365 web apps, which the check does not verify, they sign users out after at most that period of inactivity. This is technical evidence for 11.6.2(e) in that scope only. Microsoft's article *Idle session timeout for Microsoft 365* lists the web apps it covers, says that it does not affect desktop and mobile apps, and lists three cases where users are not signed out: single sign-on from the account the device is joined with, a sign-in where they selected *Stay signed in*, and a managed device, compliant or joined to a domain, with a supported browser such as Microsoft Edge, or Google Chrome with the Microsoft Single Sign On extension. It adds that the timeout isn't supported when third-party cookies are disabled in the browser. Other systems keep their own sessions. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No idle session timeout is set, or the one the check reads is longer than the declared period. Read the check's own result under **What Maester found**.

The first reported timeout may belong to the Azure portal. The check does not verify isOrganizationDefault or ApplicationId.

#### Remediation action

Turn on the idle session timeout with the declared period or a shorter one: see the remediation of [DISA.V-273867](https://maester.dev/docs/tests/DISA.V-273867) and [Idle session timeout for Microsoft 365](https://learn.microsoft.com/microsoft-365/admin/manage/idle-session-timeout-web-apps). Microsoft Graph documents five minutes as the shortest timeout: a declared period under five minutes can't be met with this setting.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
