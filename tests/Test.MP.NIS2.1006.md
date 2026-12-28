Point 11.7.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure that users are authenticated by multiple authentication factors or continuous authentication mechanisms for accessing the relevant entities' network and information systems, where appropriate, in accordance with the classification of the asset to be accessed.

The test looks for one enabled Conditional Access policy targeting **All users** and **All cloud apps**. It must require multifactor authentication (MFA) or an authentication strength. If there are several grant controls, all must apply together. The test needs Microsoft Entra ID P1.

**Which check runs?** With CIS Microsoft 365 v7, the pack runs [CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2). With v8 it runs [ASD.ISM-1504](https://maester.dev/docs/tests/ASD.ISM-1504) because CIS 5.2.2.2 now requires phishing-resistant methods. Ordinary MFA still qualifies for this test. If the pack cannot confirm the catalogue entries, it skips the test.

Microsoft Rights Management Services is the only permitted named app exclusion. CIS v7 ignores application filters. With v8, an exclusion filter with a rule disqualifies the policy. An inclusion filter falls outside that check. Only the two directory synchronisation roles may be excluded. Conditions on platforms, locations, devices, client types, risk or authentication flows must leave the scope unrestricted.

**What a pass supports.** The policy targets cloud sign-ins in this Microsoft Entra tenant. The check does not evaluate exclusions of users, groups, guests or external users. It accepts a strength by ID without checking its methods or whether it satisfies the MFA claim. Review the strength's `requirementsSatisfied` property, exceptions such as emergency access accounts, and the protection appropriate to each asset's classification. Continuous authentication is outside this test.

**What a fail means.** No single policy in the available inventory meets the criteria. Separate policies for different apps can still provide protection. If Maester warns that it could not read policy plans, the result covers standalone policies only.

**What to keep.** Export sign-in logs as JSON from **Entra ID > Monitoring & health > Sign-in logs**. They show which policies applied to each sign-in and include report-only results.

#### Remediation action

Review the policy's target users, resources, exclusions and grant controls in Microsoft Entra. Test the scope in report-only mode and verify emergency access before enabling it. Check that the selected strength requires the factors your organisation expects.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.7.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
