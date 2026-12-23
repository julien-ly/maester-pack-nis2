Point 3.2.4 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities review logs for unusual or unwanted trends, lay down alarm thresholds where appropriate, and trigger an alarm, automatically where appropriate, when they are exceeded.

This test runs four built-in checks and requires all of them:

- [CISA.MS.AAD.7.7](https://maester.dev/docs/tests/CISA.MS.AAD.7.7) passes when the role settings of every highly privileged role are configured to send the notifications of eligible and active assignments to additional recipients;
- [CISA.MS.AAD.7.8](https://maester.dev/docs/tests/CISA.MS.AAD.7.8) passes when the role settings of Global Administrator are configured to send the notification of its activation to additional recipients;
- [CISA.MS.AAD.7.9](https://maester.dev/docs/tests/CISA.MS.AAD.7.9) passes when the role settings of the other highly privileged roles do the same;
- [CISA.MS.AAD.2.2](https://maester.dev/docs/tests/CISA.MS.AAD.2.2) reads the notification settings of Microsoft Entra ID Protection through a request that Microsoft does not document (`identityProtection/settings/notifications`, beta) and passes when at least one recipient is set for high-risk users.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Privileged Identity Management needs Microsoft Entra ID P2 or Microsoft Entra ID Governance; Microsoft Entra ID Protection needs Microsoft Entra ID P2. When the run cannot read the settings of Identity Protection, `CISA.MS.AAD.2.2` does not reach a verdict and the test is skipped with the reason.

An empty list of CISA highly privileged roles skips the test. The test checks notification settings. It cannot confirm delivery.

**What a pass supports.** Alarms are set for two kinds of events, changes to highly privileged roles and high-risk users, with recipients set in the tenant. The checks read the settings, not that a notification is delivered; not alarm thresholds over the logs, nor the review of the logs, nor the response to an alarm. This is technical evidence for 3.2.4, within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 3.2.4 asks for alarm thresholds and for alarms when they are exceeded. The checks read that notifications go to recipients set in the tenant: reading these notifications as the alarms of the point is ours.

**What a fail means.** At least one of these events has no recipient set. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.7.7](https://maester.dev/docs/tests/CISA.MS.AAD.7.7), [CISA.MS.AAD.7.8](https://maester.dev/docs/tests/CISA.MS.AAD.7.8), [CISA.MS.AAD.7.9](https://maester.dev/docs/tests/CISA.MS.AAD.7.9) and [CISA.MS.AAD.2.2](https://maester.dev/docs/tests/CISA.MS.AAD.2.2).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.4](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CISA.MS.AAD.7.7 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.7.7)
- [CISA.MS.AAD.7.8 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.7.8)
- [CISA.MS.AAD.7.9 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.7.9)
- [CISA.MS.AAD.2.2 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.2.2)

<!--- Results --->
%TestResult%
