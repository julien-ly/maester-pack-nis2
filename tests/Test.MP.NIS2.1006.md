This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 11.7.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure that users are authenticated by multiple authentication factors or continuous authentication mechanisms for accessing the relevant entities' network and information systems, where appropriate, in accordance with the classification of the asset to be accessed.

This test runs the built-in check [CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2) and reports its verdict. That check reads the Conditional Access policies and passes when an enabled policy requires multifactor authentication, or an authentication strength, for all users and all cloud apps, with:

- no condition that narrows it: platforms, locations, device filter, client app types, risk levels or authentication flows;
- no excluded role other than the two directory synchronisation roles;
- no application in the exclusion list other than Microsoft Rights Management Services;
- when it has more than one grant control, all of them required together, not offered as alternatives.

Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Sign-ins to Microsoft Entra cloud apps require multifactor authentication, or an authentication strength, for the users that the policy does not exclude, which goes beyond the "where appropriate" of 11.7.1. This is technical evidence for 11.7.1 for those sign-ins only. The check accepts any authentication strength: Microsoft documents that a strength does not always grant the multifactor authentication claim, and its `requirementsSatisfied` property says whether it does, so check the strength of the policy that passes. Nor does the check read the users, groups and guest or external user types that a policy excludes, or an application filter that leaves applications out, and an excluded group can hold any number of accounts: keep a record of who is excluded and why, such as emergency access accounts. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets all the conditions above. A tenant that requires multifactor authentication in another way, such as one policy per group of apps, fails the check and can still meet the point. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

The policy may exclude Microsoft Rights Management Services. Other user exclusions and the strength of custom methods remain outside the verdict.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.7.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
