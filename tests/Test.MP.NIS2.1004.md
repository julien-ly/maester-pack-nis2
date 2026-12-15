Point 11.6.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities require the reset of authentication credentials and the blocking of users after a predefined number of unsuccessful log-in attempts.

This test runs the built-in check [CIS.M365.5.2.3.8](https://maester.dev/docs/tests/CIS.M365.5.2.3.8) with the number of failed sign-ins that the `Nis2.LockoutThreshold` setting declares, and reports its verdict. That check reads the lockout threshold of Microsoft Entra smart lockout, 10 when the tenant has not set one, and passes when it is at most that number. The test turns off the check's condition on the lockout duration, which the Regulation does not ask for.

The Regulation sets no number, so the pack has no default: the test is skipped when it gets no value. Declare the setting, from 1 to 50, in the `GlobalSettings` of `maester-config.json`:

```
"GlobalSettings": { "Nis2.LockoutThreshold": <attempts> }
```

**What a pass supports.** The smart lockout threshold is at most the declared number of failed sign-ins. This is technical evidence for the blocking part of 11.6.2(d), for Microsoft Entra sign-ins only. Microsoft's article *Protect user accounts from attacks with Microsoft Entra smart lockout* says that the number of failed sign-ins before a lockout varies slightly from the threshold, that entering one of the last three wrong passwords again doesn't add to the count, except with pass-through authentication, and that familiar and unfamiliar locations have separate counters. Smart lockout locks for a duration, one minute by default and longer when the failures go on, and lets the user sign in again afterwards or after a self-service password reset: it does not require a reset of credentials, the other part of the point. A lockout in a federation service or in an on-premises directory is not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** The smart lockout threshold is above the declared number. A tenant that never changed it has the default of 10, so a declared number below 10 fails until the threshold is lowered, which needs Microsoft Entra ID P1. Read the check's own result under **What Maester found**.

#### Remediation action

Set the lockout threshold to the declared number or lower: see the remediation of [CIS.M365.5.2.3.8](https://maester.dev/docs/tests/CIS.M365.5.2.3.8) and [Microsoft Entra smart lockout](https://learn.microsoft.com/entra/identity/authentication/howto-password-smart-lockout).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
