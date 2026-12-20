This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 11.3.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the policies for privileged accounts and system administration accounts establish strong identification, authentication such as multi-factor authentication, and authorisation procedures for these accounts.

This test runs the built-in check [CIS.M365.5.2.2.1](https://maester.dev/docs/tests/CIS.M365.5.2.2.1) and reports its verdict. That check reads the Conditional Access policies and passes when an enabled policy requires multifactor authentication, or an authentication strength, in all cloud apps for every one of these 15 directory roles: Application Administrator, Authentication Administrator, Billing Administrator, Cloud Application Administrator, Conditional Access Administrator, Exchange Administrator, Global Administrator, Global Reader, Helpdesk Administrator, Password Administrator, Privileged Authentication Administrator, Privileged Role Administrator, Security Administrator, SharePoint Administrator and User Administrator. The policy must have:

- no application in its exclusion list;
- no excluded role other than the two directory synchronisation roles;
- no condition that narrows it: platforms, locations, device filter, client app types, risk levels or authentication flows;
- when it has more than one grant control, all of them required together, not offered as alternatives.

A policy that applies only to risky sign-ins or risky users is not counted. Conditional Access needs Microsoft Entra ID P1.

**Roles, not all users.** The check requires the 15 roles in the policy itself: a policy for all users does not count, by design of the check. Microsoft's article and template for requiring multifactor authentication for administrators list 14 of these roles, without Global Reader, so a policy that follows them as they are fails the check. A policy that requires multifactor authentication for all users is read by `MP.NIS2.1006`, in the same report.

**What a pass supports.** Accounts that hold these roles must sign in with multifactor authentication, or an authentication strength, to every cloud app, unless the policy excludes them. This is technical evidence for the authentication part of 11.3.2(a), for these Microsoft Entra roles only. Not evaluated:

- the users, groups and guest or external user types that the policy excludes: an excluded group can hold any number of administrators, so keep a record of who is excluded and why, such as emergency access accounts;
- an application filter, which can leave applications out of a policy for all cloud apps;
- the methods an authentication strength allows: Microsoft documents that a strength does not always grant the multifactor authentication claim, and its `requirementsSatisfied` property says whether it does;
- roles other than these 15. Microsoft documents that Conditional Access policies are enforced for built-in roles, and not for roles scoped to an administrative unit nor for custom roles.

Nor does a pass show the identification and authorisation procedures that the point also asks for. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets all the conditions above, for instance because it leaves out Global Reader or targets all users. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.1](https://maester.dev/docs/tests/CIS.M365.5.2.2.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Require multifactor authentication for administrators (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/policy-old-require-mfa-admin)

<!--- Results --->
%TestResult%
