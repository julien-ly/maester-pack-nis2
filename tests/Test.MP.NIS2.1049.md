Point 3.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and back up logs for a predefined period and protect them from unauthorised access or changes.

This test reads Microsoft Entra log categories and diagnostic settings through Azure Resource Manager. With zero or one setting, it runs [CISA.MS.AAD.4.1](https://maester.dev/docs/tests/CISA.MS.AAD.4.1) with the requested categories. With two or more, it evaluates the settings directly on both versions. Maester 3.0.0 can count a category disabled in every setting as enabled. Maester 3.1.0-rc04 corrects this.

**What the test evaluates.** Each category in `Nis2.EntraLogCategories` must be enabled in at least one setting. The default covers the events named in point 3.2.3(b) and (d) through `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs`.

The test skips an empty list of available categories or a category the tenant does not offer. HTTP 401 and 403 skip the test. Other failures of the pack's Azure reads, including throttling and timeouts, end it in Error.

**What a pass supports.** An export is configured for each requested category in the settings this connection can read. The destination, delivery, retention and access controls are outside the test. This is technical evidence for point 3.2.5 within that scope.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads that they are sent elsewhere: reading the export as evidence that they are kept and backed up is ours.

**What a fail means.** At least one of the declared categories is enabled in no diagnostic setting. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.4.1](https://maester.dev/docs/tests/CISA.MS.AAD.4.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CISA.MS.AAD.4.1 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.4.1)

<!--- Results --->
%TestResult%
