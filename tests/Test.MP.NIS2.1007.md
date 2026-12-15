Point 11.2.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities assign and revoke access rights based on the principles of need-to-know, least privilege and separation of duties.

This test runs the built-in check [CIS.M365.5.1.2.2](https://maester.dev/docs/tests/CIS.M365.5.1.2.2) and reports its verdict. That check reads the default user permissions of Microsoft Entra ID (`allowedToCreateApps` in `authorizationPolicy`) and passes when users cannot register applications. Microsoft documents that setting **Users can register applications** to **No** prevents users from creating application registrations, and that the right can be given back to specific people through the Application Developer role.

**What a pass supports.** By default, users cannot register applications: only those given a role that allows it can. This is technical evidence for the least privilege part of 11.2.2(a), for this one default right of Microsoft Entra member users. It does not show need-to-know or separation of duties, nor how access rights are assigned and revoked, and the check reads neither who holds a role that allows registration nor the applications that users registered before. Microsoft documents a separate setting, **Users can create agent blueprints**, that lets users create agent identity blueprints by default: the check does not read it. Point 11.2.2(a) has a second test in this pack, `MP.NIS2.1008`, for the consent that users can give to applications. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** Users can register applications, which is the default. Read the check's own result under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.1.2.2](https://maester.dev/docs/tests/CIS.M365.5.1.2.2). Before changing the setting, assign the Application Developer role to the people who need to register applications. Microsoft documents that this role also lets its holders consent to applications on their own behalf when user consent is turned off.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Restrict member users' default permissions (Microsoft Entra ID)](https://learn.microsoft.com/entra/fundamentals/users-default-permissions#restrict-member-users-default-permissions)
- [Restrict who can create applications and agents (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles#restrict-who-can-create-applications-and-agents)

<!--- Results --->
%TestResult%
