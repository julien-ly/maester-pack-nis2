Point 1.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities segregate conflicting duties and conflicting areas of responsibility, where applicable.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the active and eligible assignments of the Microsoft Entra roles in `Nis2.IncompatibleRoles` through Microsoft Graph, and the members of the role-assignable groups that hold them, eligible members included. The entity declares in `Nis2.IncompatibleRoles` the pairs of Microsoft Entra roles that its segregation of duties keeps apart. The test first resolves each declared ID against the role definitions of the tenant, by template ID or by ID, and is skipped with the ID when one is unknown, rather than reading a role that nobody can hold. It then reads who holds each role of the pairs, active or eligible, directly or through a role-assignable group, eligible members of the group included and owners not, at any scope. It fails when one user holds both roles of a declared pair, whatever the scope or the path. It asks for investigation when a principal or group is missing or an eligible group has eligible members of its own. Otherwise the test passes. It reads active users of eligible groups, including nested users. Refused access skips the test and a service error stops it. Service principals are listed when they hold a role, but a pair is judged on users only. Roles outside the pairs, Azure roles and the roles of other applications are not read.

The test needs no licence of its own: without Microsoft Entra ID P2, it reads the active assignments; eligible assignments are read with Microsoft Entra ID P2. The test reads `Nis2.IncompatibleRoles`, a list of pairs of Microsoft Entra role template IDs written `RoleTemplateId|RoleTemplateId`, and is skipped until it names at least one pair.

**What a pass supports.** No user holds two Microsoft Entra roles that the entity declares incompatible, as roles stand at the time of the run. Which duties conflict, duties outside Microsoft Entra roles, and the history of assignments are not read. This is technical evidence for 1.2.5, within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 1.2.5 asks that conflicting duties and areas of responsibility be segregated. The test reads that the role pairs the entity declares are never held by one user: reading the declared pairs as the conflicting duties is the entity's, and reading their separation in Microsoft Entra roles as segregation of duties is ours.

**What a fail means.** At least one user holds both roles of a declared pair, active or eligible, directly or through a group. Read the details under **What Maester found**.

#### Remediation action

Remove one of the two roles from each user listed, or move one duty to another administrator. Privileged Identity Management does not check pairs of roles before an assignment: to have Microsoft Entra ID refuse a second incompatible role, grant the roles through access packages of entitlement management that declare each other incompatible.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 1.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
