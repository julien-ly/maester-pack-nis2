Point 9.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in their cryptography policy their approach to key management, including activation and deactivation dates, so that keys can only be used for a set period.

This test runs one built-in check, [MT.1198](https://maester.dev/docs/tests/MT.1198), which reads the certificates (`keyCredentials`) of every app registration and lists those whose validity period is longer than `Nis2.AppCertificateValidityDays` days; expired certificates are not listed, and the pack skips the test if there are no certificates.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does. The Regulation sets no value: the test passes the value of `Nis2.AppCertificateValidityDays` to the check as `MaximumValidityDays`, from 1 to 3650, and is skipped when it gets no value.

**What a pass supports.** Certificates of app registrations can be used only for a set period: one method of 9.2(c)(xii), for one kind of key. Not the certificates of enterprise applications, nor secrets, nor other keys. This is technical evidence for 9.2(c), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 9.2(c) says what the policy establishes on key management. The check shows one method in force, for one kind of key: reading it as evidence for 9.2(c) is ours.

**What a fail means.** At least one app registration has a certificate valid for longer than the declared number of days. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1198](https://maester.dev/docs/tests/MT.1198).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1198 on maester.dev](https://maester.dev/docs/tests/MT.1198)

<!--- Results --->
%TestResult%
