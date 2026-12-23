Point 6.7.2(h) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities allow connections of service providers only after an authorisation request and for a set time period, such as the duration of a maintenance operation.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the members of the group, its Privileged Identity Management assignments for groups, and the access packages of entitlement management that give the group, with their assignments, through Microsoft Graph. The entity declares in `Nis2.ServiceProviderGroupId` the group whose membership gives its service providers their access. The test reads current members of the group, nested groups included, and, for each, how the membership is held. A membership counts as time-bound when Privileged Identity Management for groups shows it activated from an eligible assignment, or assigned with an end date, or when an access package that gives the group with the Member role was delivered to the user with an expiration. The test lists the access packages, then reads each one by its ID with its resource roles and scopes, as Microsoft documents it; a package that gives the group with the Owner role is not counted. An explicit permanent user assignment fails even if the user also holds an expiring package. A non-user, an unknown member type or a membership without a visible time limit calls for investigation. The caller might only see packages in certain catalogs. The test also lists each active PIM membership assignment whose principal is missing from the member list. An assignment without an end date fails unless it is an activation. An activation or an assignment with an end date needs investigation when the member is missing. The test skips a group with no visible member and no active or eligible PIM membership. A refusal to read assignments or packages (401 or 403) skips the test and names the missing permission. If Graph answers 400 with `Resource type not supported for onboarding`, the test judges the group on access packages alone. Any other read failure ends the test in error. Eligible members, who must request activation, are reported. Whether a member requested the access is not read. Access given outside the group, such as direct role or application assignments, is not read.

Privileged Identity Management for groups needs Microsoft Entra ID P2 or Microsoft Entra ID Governance; access packages need the same. The test is skipped until `Nis2.ServiceProviderGroupId` names the group of service providers.

**What a pass supports.** The service providers who hold the group now hold it for a set time, through an activation, an end date or an expiring access package. Whether each request was approved, what the group gives access to, and service provider accounts outside the group are not read. This is technical evidence for 6.7.2(h), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** Point 6.7.2(h) asks that service providers connect only after an authorisation request and for a set time period. The test reads that the group membership that gives their access ends: reading that bounded membership as an authorised, time-limited connection is ours, and an assignment with an end date set by an administrator shows a set period, not a request.

**What a fail means.** At least one permanent PIM membership assignment was found, even if an expiring access package also grants membership. Read the details under **What Maester found**.

#### Remediation action

Manage the group with Privileged Identity Management for groups and make the service providers eligible, so that they request a time-limited activation, or give the group through an access package with an expiration; remove the permanent members.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
