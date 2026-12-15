Point 3.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and back up logs for a predefined period and protect them from unauthorised access or changes.

This test runs one built-in check, [CISA.MS.AAD.4.1](https://maester.dev/docs/tests/CISA.MS.AAD.4.1), which reads the diagnostic settings of Microsoft Entra ID (`microsoft.aadiam/diagnosticSettings`) and passes when every category in `Nis2.EntraLogCategories`, or by default the five that point 3.2.3 names, is enabled in at least one of them.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does. The test passes the list in `Nis2.EntraLogCategories` to the check as `RequiredLogCategories`. Without it, it passes `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs`: the logs that point 3.2.3 names: changes to users and permissions in AuditLogs (3.2.3(b)), and authentication events, interactive and non-interactive, of users, service principals and managed identities (3.2.3(d)).

**What the check evaluates.** The test reads the categories that the tenant offers (`microsoft.aadiam/diagnosticSettingsCategories`) and is skipped, with the category named, when one declared in `Nis2.EntraLogCategories` is not among them, since `CISA.MS.AAD.4.1` would ignore it. Otherwise it passes the declared categories, or by default `AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs`, to `CISA.MS.AAD.4.1`, which reads the diagnostic settings of Microsoft Entra ID (`microsoft.aadiam/diagnosticSettings`) and passes when every declared category is enabled in at least one of them. With two or more diagnostic settings, Maester 3.0.0 counts a category as enabled when it is listed as disabled in each of them; this test does not correct that.

**What a pass supports.** The Microsoft Entra logs that the entity names leave Microsoft Entra ID for a Log Analytics workspace, a storage account or an event hub, where they can be kept longer and apart from the tenant. The destination, how long it keeps the logs and who can change them are not read. This is technical evidence for 3.2.5, within that scope. Logs of services other than Microsoft Entra ID, and what the destination does with the logs it receives, are not read.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads that they are sent elsewhere: reading the export as evidence that they are kept and backed up is ours.

**What a fail means.** At least one of the declared categories is enabled in no diagnostic setting. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.4.1](https://maester.dev/docs/tests/CISA.MS.AAD.4.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CISA.MS.AAD.4.1 on maester.dev](https://maester.dev/docs/tests/CISA.MS.AAD.4.1)

<!--- Results --->
%TestResult%
