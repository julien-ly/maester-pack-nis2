Point 11.3.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities set up specific accounts to be used for system administration operations exclusively.

This test runs one built-in check, [AD-SPN-12](https://maester.dev/docs/tests/AD-SPN-12), which reads the built-in Administrator account of the domain, whose relative identifier is 500, and passes when it has no service principal name; despite its title, the other members of Domain Admins are not read.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What the check evaluates.** The test first reads the user accounts of the domain and is skipped when the built-in Administrator account, whose relative identifier is 500, is not among them, since `AD-SPN-12` would then pass. `AD-SPN-12` reads the built-in Administrator account of the domain, whose relative identifier is 500, and passes when it has no service principal name; despite its title, the other members of Domain Admins are not read.

**What a pass supports.** The built-in Administrator account has no registered SPN. The other members of Domain Admins and other administration accounts are not read. This is technical evidence for 11.3.2(b), within that scope. Domain controllers of other domains, and systems outside the Active Directory domain, are not read.

**Interpretation.** Point 11.3.2(b) asks for accounts used only for administration. A service principal name shows that a service runs under the account: reading its absence as evidence that the account serves administration only is ours.

**What a fail means.** The built-in Administrator account of the domain has at least one service principal name. The check then reports that it could not read the data: its own text is wrong in that case. Read the results of the check under **What Maester found**.

A failure reports the account and number of SPNs read. A service running without an SPN is outside this check.

#### Remediation action

Follow the remediation of [AD-SPN-12](https://maester.dev/docs/tests/AD-SPN-12).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-SPN-12 on maester.dev](https://maester.dev/docs/tests/AD-SPN-12)

<!--- Results --->
%TestResult%
