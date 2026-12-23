Points 11.6.2(a) and 11.7.2 of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities ensure that the strength of authentication is appropriate to the classification of the asset to be accessed.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads, through Microsoft Graph, the Conditional Access policies and the authentication strength policies of Microsoft Entra ID. The entity declares in `Nis2.AuthenticationStrengthByClass`, for each class of assets, a target that stands for it, the application ID of an application or the object ID of a group, and the authentication strength that the class needs. The test first checks that each declared strength exists and resolves each target: a strength or a target that matches nothing in the tenant is skipped with the value named, and so is a target the test may not read. For a group, a policy counts when it includes the group, or all users, and does not exclude the group; it covers the group only when it includes all resources and excludes none, and a policy limited to some resources asks for investigation. For an application, a policy counts when it includes the application, or all applications, does not exclude it, and includes all users; a policy that targets only some users, or that excludes the Office365 or MicrosoftAdminPortals group of apps, which may contain the application, asks for investigation. The policy must be enabled and require an authentication strength; with the OR operator, only when the strength is its only grant control. A strength counts when every method combination it allows is allowed by the declared strength, so that a stricter strength, such as phishing-resistant multifactor authentication for multifactor authentication, also counts. A target passes when such a policy exists, and fails when none does. It asks for investigation when the only policy that would cover it is in report-only mode. The table names each target by the display name of its application or group.

The policy may exclude users and groups listed in `EmergencyAccessAccounts` and the two directory synchronization roles (`d29b2b05-8046-44ba-8758-1e26182fcf32` and `a92aed5d-d78a-4d16-b381-09adb37eb3b0`). An account declared by user principal name is resolved to its object ID. A missing account or denied lookup skips the test. The lookup requires `User.Read.All`. Excluding the declared target itself still leaves that target uncovered.

If no other policy is sufficient, other exclusions of users, groups, roles or guests, or limits on sign-ins by risk, location, platform, client, authentication flow or filter, call for investigation. The same applies to coverage only through a parent group, `Office365` or `MicrosoftAdminPortals`. If the declared strength restricts authenticators (`combinationConfigurations`), a different strength with compatible methods needs investigation. The test does not compare the permitted models, enumerate apps in a suite or evaluate session controls. Only Graph v1.0 can prove coverage. Before failing any target, the test looks for additional enabled policies that require an authentication strength in Graph beta. It lists these policies for targets that would otherwise fail and asks for investigation.

Conditional Access needs Microsoft Entra ID P1. The test reads `Nis2.AuthenticationStrengthByClass`, a list of `TargetId=AuthenticationStrengthId` values, where the target is the application ID of an application or the object ID of a group that stands for a class of assets, and is skipped until it names at least one.

**What a pass supports.** For each class of assets the entity declares, Conditional Access requires at least the authentication strength it sets, subject to the admitted exclusions. How the entity classifies its assets, the users the policies cover, and access that does not go through Microsoft Entra ID are not read. This is technical evidence for 11.6.2(a) and 11.7.2, within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Points 11.6.2(a) and 11.7.2 ask that the strength of authentication be appropriate to the classification of the asset. The test reads the strength that Conditional Access requires for the targets the entity names: the classification and the mapping of targets to classes are the entity's, and reading a required strength as appropriate to the class is ours.

**What a fail means.** At least one declared target is covered by no enabled Conditional Access policy that requires at least the declared authentication strength. Read the details under **What Maester found**.

#### Remediation action

For each class of assets, create a Conditional Access policy that targets its applications or groups and requires, as a grant control, the authentication strength the class needs, then turn it on after a report-only period.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 11.6.2 and 11.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
