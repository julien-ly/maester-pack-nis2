Point 11.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure that access to network and information systems is authorised by the relevant persons.

This test runs the built-in check [CISA.MS.AAD.5.3](https://maester.dev/docs/tests/CISA.MS.AAD.5.3) and reports its verdict. That check reads the admin consent workflow of Microsoft Entra ID (`adminConsentRequestPolicy`) and passes when it is turned on (`isEnabled`), reviewers are notified (`notifyReviewers`) and at least one reviewer is designated: Microsoft documents that a reviewer can be a user, a group or a role, and the check counts the entries without reading who they cover.

**What a pass supports.** A user who cannot consent to an application can ask for it, and the request goes to designated reviewers, who receive an email. This is technical evidence for 11.2.2(c), for the consent to applications that users ask for. Microsoft documents that a reviewer can approve a request only with the permissions to grant consent for the application requested, as designating a reviewer does not elevate their privileges. For Microsoft Graph application permissions, its article on the workflow names only Global Administrators as able to approve a request, while its article on granting admin consent also names Privileged Role Administrator. The check reads neither who a group or role entry covers, nor the roles of the reviewers, nor the requests and their outcome. Consent that an administrator grants without a request, and consent that users can give on their own, which `MP.NIS2.1008` reads, do not go through the workflow. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point asks that access to network and information systems be authorised by the relevant persons; the check reads who reviews the requests of users for applications. Reading those requests as access to be authorised is ours.

**What a fail means.** The workflow is turned off, reviewers are not notified, or no reviewer is designated. A workflow turned on without notifications fails the check: Microsoft documents that turning them off also stops the emails to the users who make a request. Read the check's own result under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.5.3](https://maester.dev/docs/tests/CISA.MS.AAD.5.3), and designate reviewers who hold a role that can grant consent to the applications requested. Microsoft documents that the workflow can take up to an hour to become enabled.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Configure the admin consent workflow (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-admin-consent-workflow)
- [Grant tenant-wide admin consent to an application (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/enterprise-apps/grant-admin-consent)

<!--- Results --->
%TestResult%
