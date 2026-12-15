Point 3.2.2 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities automate monitoring to the extent feasible, and carry it out continuously or at periodic intervals.

This test runs two built-in checks and requires all of them:

- [CISA.MS.EXO.16.1](https://maester.dev/docs/tests/CISA.MS.EXO.16.1) reads the alert policies and passes when the six that the CISA baseline names, seven with Microsoft Defender for Office 365 Plan 2, have their notification setting on (`NotificationEnabled`);
- [ORCA.242](https://maester.dev/docs/tests/ORCA.242) passes when the protection alerts that start automated investigation and response are on.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Both checks declare Microsoft Defender for Office 365 Plan 1, which Maester checks before running them. Automated investigation and response, which the alerts of `ORCA.242` start, needs Plan 2.

**What a pass supports.** Part of the monitoring of email threats is automated: these alert policies are set to notify, and the alerts that start automated investigation are on. The check reads the notification setting, not that alerts are raised or delivered, nor who receives them, nor how false positives are kept down, nor other workloads. This is technical evidence for 3.2.2, within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 3.2.2 asks that monitoring be automated. The checks read that alert policies send notifications and that automated investigation is on: reading these settings as automated monitoring is ours.

**What a fail means.** At least one of these alert policies is not set to notify, or an alert of automated investigation is off. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.EXO.16.1](https://maester.dev/docs/tests/CISA.MS.EXO.16.1) and [ORCA.242](https://maester.dev/docs/tests/ORCA.242).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CISA.MS.EXO.16.1 on maester.dev](https://maester.dev/docs/tests/CISA.MS.EXO.16.1)
- [ORCA.242 on maester.dev](https://maester.dev/docs/tests/ORCA.242)

<!--- Results --->
%TestResult%
