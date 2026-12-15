Point 9.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in their cryptography policy their approach to key management, including how keys are stored and how authorised users obtain access to them.

This test runs one built-in check, [CIS.M365.5.1.4.6](https://maester.dev/docs/tests/CIS.M365.5.1.4.6), which passes when the authorization policy of Microsoft Entra ID does not let owners who are not administrators recover the BitLocker keys of their own devices in self-service (`allowedToReadBitlockerKeysForOwnedDevice`).

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** Access to the BitLocker keys stored in Microsoft Entra ID is limited: owners cannot recover them in self-service, and administrators with a role that allows it still can. One method of 9.2(c)(iv), for one kind of key; not the other methods of 9.2(c). This is technical evidence for 9.2(c), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 9.2(c) says what the policy establishes on key management. The check shows one method in force, for one kind of key: reading it as evidence for 9.2(c) is ours.

**What a fail means.** Owners can recover the BitLocker keys of their own devices in self-service. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.1.4.6](https://maester.dev/docs/tests/CIS.M365.5.1.4.6).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.5.1.4.6 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.1.4.6)

<!--- Results --->
%TestResult%
