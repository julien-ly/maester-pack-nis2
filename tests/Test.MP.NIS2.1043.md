Point 12.4.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities develop and maintain a complete, accurate, up-to-date and consistent inventory of their assets.

This test runs one built-in check, [MT.1053](https://maester.dev/docs/tests/MT.1053), which passes when a device clean-up rule is set in Intune (`deviceInactivityBeforeRetirementInDays` above zero), whatever its number of days.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** The device list of Intune hides devices that no longer check in, which keeps it up to date. Not the completeness of the inventory, nor assets that Intune does not manage. This is technical evidence for 12.4.1, within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks for a complete, accurate and up-to-date inventory of assets. The check shows one rule that keeps one inventory up to date: reading it as evidence for 12.4.1 is ours.

**What a fail means.** No device clean-up rule is set. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1053](https://maester.dev/docs/tests/MT.1053).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.4.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1053 on maester.dev](https://maester.dev/docs/tests/MT.1053)

<!--- Results --->
%TestResult%
