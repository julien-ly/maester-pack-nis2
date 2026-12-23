Point 6.3.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down and implement processes and tools to enforce the secure configurations they lay down, for newly installed systems and for systems in operation.

This test runs one built-in check, [CIS.M365.4.1](https://maester.dev/docs/tests/CIS.M365.4.1), which reads the Microsoft Intune setting that this connection can read and passes when a device with no compliance policy assigned is marked not compliant (`secureByDefault`).

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** A device with no compliance policy assigned is marked not compliant, so Conditional Access policies that require a compliant device deny it. The existence and assignment of compliance policies, their content and what non-compliance blocks are not read, nor servers or networks. This is technical evidence for 6.3.2(b), within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks for processes and tools that enforce the secure configurations. The check reads one setting that marks a device enrolled in Intune without a compliance policy as not compliant: reading that setting in place of the processes and tools is ours.

**What a fail means.** A device with no compliance policy assigned is marked compliant. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.4.1](https://maester.dev/docs/tests/CIS.M365.4.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.4.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.4.1)

<!--- Results --->
%TestResult%
