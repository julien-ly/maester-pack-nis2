Point 11.3.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the policies for privileged accounts and system administration accounts individualise and restrict system administration privileges to the highest extent possible.

This test runs the built-in check [CIS.M365.5.3.1](https://maester.dev/docs/tests/CIS.M365.5.3.1) and reports its verdict. That check reads the active assignments to the privileged Microsoft Entra directory roles. Users and groups pass when the role was activated through Privileged Identity Management, service principals when the assignment has an end date, and up to two emergency access accounts listed as users in `EmergencyAccessAccounts` may keep a permanent Global Administrator assignment; a group listed there does not count.

**What a pass supports.** No privileged Microsoft Entra directory role is held through a standing assignment outside the cases above. This is technical evidence for the restriction part of 11.3.2(c), in that scope only: it does not show that privileges are individualised, nor the policy that point 11.3.2 asks for, and it does not cover other systems. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** At least one assignment does not match the configuration the check expects, or more than two listed emergency access accounts keep a permanent Global Administrator assignment. Read the check's own result under **What Maester found**.

**What to keep.** A download of the role assignments records who held these roles on the date of the run: in the Microsoft Entra admin center, Entra ID > Roles & admins > All roles > Download assignments lists the active assignments of every role, at all scopes; for a single role, its page offers Download assignments, or Export with Privileged Identity Management.

#### Remediation action

Follow the remediation of [CIS.M365.5.3.1](https://maester.dev/docs/tests/CIS.M365.5.3.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
