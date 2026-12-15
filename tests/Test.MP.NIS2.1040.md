Points 12.1.1 and 12.1.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities lay down classification levels of all assets, information included, for the level of protection required (12.1.1) and lay down a system of classification levels for assets (12.1.2(a)).

This test runs one built-in check, [CIS.M365.3.3.1](https://maester.dev/docs/tests/CIS.M365.3.3.1), which passes when at least one sensitivity label policy is published.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** Classification levels for information are laid down in Microsoft Purview and a label policy publishes them. Information in Microsoft 365 only, not other assets; not who receives the labels, whether they match the classification levels of the entity, nor whether content is labelled. This is technical evidence for 12.1.1 and 12.1.2(a), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** The point asks for classification levels of all assets. The check reads that a sensitivity label policy is published: reading published labels in place of the entity's classification levels is ours.

**What a fail means.** No sensitivity label policy is published. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.3.3.1](https://maester.dev/docs/tests/CIS.M365.3.3.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.1.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.1.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.3.3.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.3.1)

<!--- Results --->
%TestResult%
