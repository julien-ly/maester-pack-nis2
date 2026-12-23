Point 11.3.3 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities review access rights of privileged accounts and system administration accounts at planned intervals and modify them based on organisational changes, and document the results of the review.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the access reviews of Microsoft Entra ID Governance through Microsoft Graph, and keeps those whose scope is the assignments of Microsoft Entra roles, as Privileged Identity Management creates them. The test lists the access review definitions whose scope reads the assignments of Microsoft Entra roles (`roleManagement/directory/`), and keeps those that cover all roles or at least one privileged role, the same set as `MP.NIS2.1047` (`Get-MtRole -CisaHighlyPrivilegedRoles`). For each instance that ended, with the status Completed, Applying or Applied (a review that was stopped or reached its end keeps its decisions while Microsoft Entra ID applies them), it reads the decisions, and passes when such a review ended with decisions: at least one Approve or Deny, made within the last `Nis2.PrivilegedAccessReviewDays` days, by the date of the decision (`reviewedDateTime`). Not reviewed and Don't know do not count. It fails when no review covers all roles or a privileged role, or none ended with a qualifying decision in that period, unless a decision needs investigation. A review covers all roles only when its query names no role definition; when it names one in a form the test does not read, the review asks for investigation if its decisions fall in the period. The roles each review names are listed. Reviews of role-assignable groups, of Azure roles and of accounts outside Microsoft Entra ID are not read.

Access reviews of Microsoft Entra roles need Microsoft Entra ID P2 or Microsoft Entra ID Governance. The Regulation sets no value: the test reads `Nis2.PrivilegedAccessReviewDays`, from 1 to 730, and is skipped when it gets no value.

Reviews limited to service principals do not count. A default decision counts even if no reviewer responded. A recent decision in an `AutoReviewing` or `AutoReviewed` instance calls for investigation if no other instance qualifies. Reviews limited to eligible assignments can count. The table identifies this scope when the query targets eligibility alone. For reviews covering mixed or all roles, a decision must identify a privileged role through its `resource`. A recent decision without a readable role calls for investigation.

**What a pass supports.** At least one privileged Microsoft Entra role assignment was reviewed within the entity's period, and the review keeps its decisions. Not whether every privileged role was in a review, nor the changes made after it. This is technical evidence for 11.3.3, within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No completed review has a qualifying Approve or Deny decision for a privileged role within the declared period. Read the details under **What Maester found**.

#### Remediation action

In Privileged Identity Management, create an access review of the Microsoft Entra roles, privileged roles first, with a recurrence within the period, and have the reviewers record their decisions.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
