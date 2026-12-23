Point 11.3.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities use system administration accounts only to connect to system administration systems.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads role assignments, the device members of a group and sign-in logs through Microsoft Graph. The test lists the users who hold one of the highly privileged roles of the CISA baseline, the roles that `MP.NIS2.1025` reads, active or eligible, directly or through a role-assignable group, eligible members of the group included. It reads their successful interactive sign-ins of the last 7 days and the devices of the group in `Nis2.AdminWorkstationGroupId`, nested groups included. It fails when a successful sign-in came from a device outside the group. It asks for investigation when the only obstacle is sign-ins without a device ID, as from an InPrivate window or a client that sends no device identity, or an incomplete list of holders. Otherwise the test passes. Active members of an eligible group are included, including nested users. A missing principal, a group that cannot be found or a further level of eligibility leaves the list incomplete. Users without a principal name are identified by object ID. Refused access skips the test and a service error stops it. Limits: Microsoft Graph v1.0 gives interactive sign-ins only; the 7 days are the depth of observation, not a period of the Regulation; an eligible account counts even when it did not activate the role; roles and the group are read as they are at the time of the run, sign-ins over the last 7 days. Emergency access accounts, from Maester's `EmergencyAccessAccounts` setting, are read like the others and marked in the table.

Sign-in logs need Microsoft Entra ID P1. The test is skipped until `Nis2.AdminWorkstationGroupId` names the group of administration workstations.

**What a pass supports.** For the highly privileged roles read, the current holders made successful interactive sign-ins in the last seven days only from the workstations that the entity designates. Not what else the workstations are used for, nor their configuration, nor the other roles, nor service principals. This is technical evidence for 11.3.2(d), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point asks that administration accounts connect only to administration systems. The test reads the device each successful sign-in came from, against the group that the entity declares: reading the device of a sign-in in place of the systems the account connects to is ours. Point 11.4.2(a), the use of the administration systems for administration only, is not read: a pass says nothing about what else the workstations are used for.

**What a fail means.** A holder of one of the roles signed in successfully and interactively from a device outside the group. Read the details under **What Maester found**.

#### Remediation action

Make the holders of these roles sign in only from the administration workstations, for example with a Conditional Access policy for these roles that requires a filter for devices, and add the workstations to the group.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
