Point 11.5.4 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities regularly review the identities for network and information systems and their users and, if no longer needed, deactivate them without delay.

This test runs the built-in check [DISA.V-270204](https://maester.dev/docs/tests/DISA.V-270204) with the number of days that the `Nis2.InactiveDays` setting declares, and reports its verdict. That check reads the enabled user accounts of Microsoft Entra ID, members and guests, and fails when one has had no interactive sign-in for that number of days, or has never signed in and was created longer ago. Reading sign-in activity needs Microsoft Entra ID P1.

The Regulation sets no period, so the pack has no default: the test is skipped when it gets no value. Declare the setting, from 1 to 365 days, in the `GlobalSettings` of `maester-config.json`:

```
"GlobalSettings": { "Nis2.InactiveDays": <days> }
```

DISA.V-270204 is a preview check in Maester, so this test is a preview test too: it runs when the pack is named with `-Pack`, when its ID is named, or with `-IncludePreview`.

The test is skipped when the query for enabled users returns no accounts or a user has no `accountEnabled` state.

**What a pass supports.** No enabled Microsoft Entra user account has gone longer than the declared period without an interactive sign-in attempt, counted from its creation when it has none: at the time of the run, no account left unused for longer is still enabled. The check does not show when an account stopped being needed, nor how soon it was deactivated. This is technical evidence for the deactivation part of 11.5.4, for Microsoft Entra user accounts only. It does not show the review, nor that an account still in use is still needed, and it does not read workload identities. The check reads `lastSignInDateTime`, which Microsoft Graph documents as the last interactive sign-in attempt, successful or not: an unused account that someone keeps trying to sign in to looks active. An account with neither a sign-in attempt nor a creation date recorded is not flagged either: Microsoft Graph documents that the creation date is empty when it couldn't be determined. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** At least one enabled account has gone longer than the declared period without an interactive sign-in attempt. An account that signs in only non-interactively counts as inactive. Emergency access accounts are not left out either: as the check's page says, keep them enabled, expect them in the list and document the exception. Read the check's own result under **What Maester found**.

#### Remediation action

Disable the accounts the check lists, or document why one must stay enabled. See the remediation of [DISA.V-270204](https://maester.dev/docs/tests/DISA.V-270204).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.5.4](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [signInActivity resource type (Microsoft Graph)](https://learn.microsoft.com/graph/api/resources/signinactivity)

<!--- Results --->
%TestResult%
