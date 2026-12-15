Point 6.7.2(h) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities allow connections of service providers only after an authorisation request and for a set time period, such as the duration of a maintenance operation.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the members of the group, its Privileged Identity Management assignments for groups, and the access packages of entitlement management that give the group, with their assignments, through Microsoft Graph. The entity declares in `Nis2.ServiceProviderGroupId` the group whose membership gives its service providers their access. The test reads the users who are members of the group now, nested groups included, and, for each, how the membership is held. A membership counts as time-bound when Privileged Identity Management for groups shows it activated from an eligible assignment, or assigned with an end date, or when an access package that gives the group with the Member role was delivered to the user with an expiration. The test lists the access packages, then reads each one by its ID with its resource roles and scopes, as Microsoft documents it; a package that gives the group with the Owner role is not counted. It fails when a member holds the membership with none of these, as a permanent member. It asks for investigation when such a member may hold it through a nested group. It is skipped when the group has no member and no eligible member, when reading Privileged Identity Management for groups or the access packages is refused, with the missing permission named, and when either cannot be read for another reason, with the reason given. One answer is read otherwise: for a group that Privileged Identity Management does not manage, Microsoft Graph answers 400 with the message `Resource type not supported for onboarding`, and the test then reads the group as one without Privileged Identity Management, judged on its access packages alone; any other 400 skips it. A dynamic group can be limited in time neither by Privileged Identity Management nor by an access package: its members are reported as holding it permanently. Eligible members, who must request activation, are reported. Whether a member requested the access is not read. A member who holds the group through a time-bound path and through another path is counted on the time-bound one: the test does not look for the second path. Access given outside the group, such as direct role or application assignments, is not read.

Privileged Identity Management for groups needs Microsoft Entra ID P2 or Microsoft Entra ID Governance; access packages need the same. The test is skipped until `Nis2.ServiceProviderGroupId` names the group of service providers.

**What a pass supports.** The service providers who hold the group now hold it for a set time, through an activation, an end date or an expiring access package. Whether each request was approved, what the group gives access to, and service provider accounts outside the group are not read. This is technical evidence for 6.7.2(h), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 6.7.2(h) asks that service providers connect only after an authorisation request and for a set time period. The test reads that the group membership that gives their access ends: reading that bounded membership as an authorised, time-limited connection is ours, and an assignment with an end date set by an administrator shows a set period, not a request.

**What a fail means.** At least one current member of the group holds the membership permanently, with no activation, end date or expiring access package. Read the details under **What Maester found**.

#### Remediation action

Manage the group with Privileged Identity Management for groups and make the service providers eligible, so that they request a time-limited activation, or give the group through an access package with an expiration; remove the permanent members.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
