Point 11.2.3 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities review access rights at planned intervals, modify them based on organisational changes, and document the results of the review.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the access reviews of Microsoft Entra ID Governance through Microsoft Graph. The test lists the access review definitions and their instances. For each instance that ended, with the status Completed, Applying or Applied (a review that was stopped or reached its end keeps its decisions while Microsoft Entra ID applies them), it reads the decisions, and passes when a review instance ended with decisions: at least one Approve or Deny, made within the last `Nis2.AccessReviewIntervalDays` days, by the date of the decision (`reviewedDateTime`), not the planned end of the review. Not reviewed and Don't know do not count. It fails when no review exists, or none ended with a qualifying decision in that period, unless a decision needs investigation.

Access reviews need Microsoft Entra ID P2 or Microsoft Entra ID Governance. The Regulation sets no value: the test reads `Nis2.AccessReviewIntervalDays`, from 1 to 730, and is skipped when it gets no value.

Reviews limited to service principals do not count. A default decision counts even if no reviewer responded. A recent decision in an `AutoReviewing` or `AutoReviewed` instance calls for investigation if no other instance qualifies.

**What a pass supports.** Access rights in Microsoft Entra ID were reviewed within the entity's period, and the review keeps its decisions. Not what each review covers, nor whether every right was reviewed, nor the changes made after it. This is technical evidence for 11.2.3, within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No access review of users exists, or none ended with an Approve or Deny decision made within the declared period. Read the details under **What Maester found**.

#### Remediation action

Create an access review of the access rights in scope, in Microsoft Entra ID Governance, with a recurrence within the period, and have the reviewers record their decisions.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
