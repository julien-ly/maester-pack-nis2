Point 11.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure that access to network and information systems is authorised by the relevant persons.

This test runs two built-in checks and requires both:

- [CIS.M365.5.3.4](https://maester.dev/docs/tests/CIS.M365.5.3.4) reads the Privileged Identity Management settings of the Global Administrator role;
- [CIS.M365.5.3.5](https://maester.dev/docs/tests/CIS.M365.5.3.5) reads those of the Privileged Role Administrator role.

Each check passes when activating the role requires approval and at least one approver, a user or a group, is defined: the checks count the entries and do not read who belongs to a group. The test fails when either check fails, even if the other one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Privileged Identity Management needs Microsoft Entra ID P2 or Microsoft Entra ID Governance.

**What a pass supports.** Activating either role needs approval from the approvers designated in its settings, users or groups. Microsoft documents that approvers cannot approve their own activation requests, and that a request not approved within 24 hours must be submitted again. This is technical evidence for 11.2.2(c), for the activation of these two roles only. The checks read the role settings: no activation is read, nor who approved it, nor whether the approvers are still the right people. An active assignment needs no activation, so approval does not apply to it: `MP.NIS2.1001` reads the active assignments of the privileged roles. Other Microsoft Entra roles, Azure roles and groups managed in Privileged Identity Management are not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** Activating at least one of the two roles does not require approval, or requires it with no approver selected. In the second case, Microsoft documents that active Privileged Role Administrators and Global Administrators become the default approvers: the check still fails, as it expects approvers to be designated. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.3.4](https://maester.dev/docs/tests/CIS.M365.5.3.4) and of [CIS.M365.5.3.5](https://maester.dev/docs/tests/CIS.M365.5.3.5). Microsoft recommends at least two approvers, and warns that the tenant is locked out when every Privileged Role Administrator and Global Administrator is eligible but none is active, approval is required and no approver is configured: keep emergency access accounts and designate approvers.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Configure Microsoft Entra role settings in Privileged Identity Management](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)
- [Approve or deny requests for Microsoft Entra roles in Privileged Identity Management](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-approval-workflow)

<!--- Results --->
%TestResult%
