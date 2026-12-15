Points 11.2.2(f) and 11.5.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities apply logging to the management of access rights, and to the management of identities.

This test runs the built-in check [CIS.M365.3.1.1](https://maester.dev/docs/tests/CIS.M365.3.1.1) and reports its verdict. That check reads the audit setting of the organisation in Exchange Online (`UnifiedAuditLogIngestionEnabled`, from `Get-AdminAuditLogConfig`) and passes when it is on: the Microsoft 365 unified audit log, searched in Microsoft Purview Audit, records user and admin activity. It is skipped when Exchange Online returns no value for the setting, and ends in error when the request fails. The test needs a connection to Exchange Online. It names both points, so the report shows its result under each.

**What a pass supports.** The unified audit log records activity across Microsoft 365. Microsoft documents that it holds the user, group, application, domain and directory activities of Microsoft Entra ID performed in the Microsoft 365 admin center or the Azure management portal, such as adding a user or adding a member to a group or to a role, and that by default it keeps records for 180 days, or for one year for the Microsoft Entra ID, Exchange and SharePoint activity of users with an E5 licence or an audit add-on; a custom audit retention policy can make that shorter, down to 7 days, or longer. This is technical evidence for 11.2.2(f) and 11.5.2(d), for identities and access rights managed in Microsoft Entra ID and Microsoft 365. Microsoft Entra ID also keeps its own audit log, which this setting does not turn on or off: Microsoft documents that it keeps entries for 7 days without a Microsoft Entra ID P1 or P2 licence, and for 30 days with one. A pass therefore shows that the activity is also recorded in Microsoft Purview, for longer by default, rather than logging that would be missing otherwise. The check reads no event, nor audit retention policies, nor exports to a security information and event management (SIEM) system, nor the review of the log, nor logging in other systems, such as an on-premises directory. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** Audit log search is off. Microsoft documents that it is on by default for enterprise organisations, but not for small and medium business licences, such as Microsoft 365 Business Premium, nor for unmanaged tenants on a free trial of enterprise licences. The Microsoft Entra audit log still records directory changes, for its own retention period. Read the check's own result under **What Maester found**.

**What to keep.** An export of an audit log search, in Microsoft Purview under Audit, for instance on the changes to roles and group memberships over a period, shows that the activity was recorded, which the check does not read. Audit (Standard) exports up to 50,000 records per search.

#### Remediation action

Follow the remediation of [CIS.M365.3.1.1](https://maester.dev/docs/tests/CIS.M365.3.1.1). Microsoft documents that turning auditing on can take up to 60 minutes to take effect.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 11.2.2 and 11.5.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Turn auditing on or off (Microsoft Purview)](https://learn.microsoft.com/purview/audit-log-enable-disable)
- [Search the audit log (Microsoft Purview)](https://learn.microsoft.com/purview/audit-search)
- [Manage audit log retention policies (Microsoft Purview)](https://learn.microsoft.com/purview/audit-log-retention-policies)
- [Microsoft Entra data retention](https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention)

<!--- Results --->
%TestResult%
