Point 4.2.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down backup plans which include retention periods based on business and regulatory requirements.

Azure Resource Graph identifies policies in use from protected items, excluding ProtectionStopped, ProtectionPaused and BackupsSuspended. Compare the shortest daily, weekly, monthly or yearly retention with Nis2.BackupRetentionDays. Each year or group of 12 months counts as 365 days, each remaining month as 30 days and each week as seven days. The test fails for any shorter schedule. Otherwise a missing policy ID, an unreadable policy or an unreadable duration (shown as ?) requires investigation. Policies without items do not count. VM workloads such as SQL Server use full backup schedules only. Actual recovery point dates, instant restore snapshots and archive storage remain outside this check. For a vaulted Azure Files policy the test evaluates vault retention only. It does not assess snapshot retention for that policy.

Azure Backup is billed per protected instance and storage; reading the policies needs the Reader role on the subscriptions. The Regulation sets no value: the test reads `Nis2.BackupRetentionDays`, from 1 to 36500, and is skipped when it gets no value.

**What a pass supports.** A pass supports point 4.2.2(f) for the Recovery Services policies in use. Every schedule assessed meets Nis2.BackupRetentionDays. Only full backups count for workloads inside VMs. The test excludes Backup vaults and other backup tools. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(f) asks that backup plans include retention periods based on business and regulatory requirements. The test reads the retention set in Azure Backup against the period the entity declares: reading that setting as the period of the plan is ours, and the requirements behind the period remain the entity's.

**What a fail means.** At least one assessed schedule falls short of Nis2.BackupRetentionDays. See **What Maester found**.

#### Remediation action

Review the shortest schedule in each policy in use. Raise each period below the required duration and verify the retention of recovery points separately.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)

<!--- Results --->
%TestResult%
