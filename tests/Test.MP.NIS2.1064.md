Point 4.2.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down backup plans which include retention periods based on business and regulatory requirements.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the backup policies of the Recovery Services vaults through Azure Resource Graph. The entity declares in `Nis2.BackupRetentionDays` the minimum retention, in days, that its backup policies configure. The test reads the backup policies of the Recovery Services vaults that Azure Resource Graph returns, and judges only those that protect at least one item, read on the protected items that are not stopped. For each, it takes the configured retention: the longest retention among the daily, weekly, monthly and yearly schedules that the policy sets, in days (a week counts 7, a month 30, a year 365), and shows the retention of each schedule; for a workload policy, such as SQL Server in a virtual machine, it reads the full backups, and reports the log backups without judging them. It fails when the configured retention of a policy in use is shorter than declared, asks for investigation when the retention of a policy in use cannot be read, and passes otherwise. Policies that protect nothing are listed and not judged. The oldest recovery point that a vault actually holds is not read: a policy changed recently, or an item protected recently, may not have points that far back yet. Snapshot retention for instant restore and archive tiering are not read.

Azure Backup is billed per protected instance and storage; reading the policies needs the Reader role on the subscriptions. The Regulation sets no value: the test reads `Nis2.BackupRetentionDays`, from 1 to 36500, and is skipped when it gets no value.

**What a pass supports.** The configured retention of every Azure Backup policy that protects an item keeps recovery points at least as far back as the entity declares, a month counted as 30 days and a year as 365; between the points of the longest schedule, fewer points are kept. Which items should be backed up (point 4.2.1, read by `MP.NIS2.1060`) and the requirements behind the period are not read. This is technical evidence for 4.2.2(f), within that scope. Subscriptions that this Azure connection cannot read, Backup vaults of Azure Backup, and backups made with other tools are not read.

**Interpretation.** Point 4.2.2(f) asks that backup plans include retention periods based on business and regulatory requirements. The test reads the retention set in Azure Backup against the period the entity declares: reading that setting as the period of the plan is ours, and the requirements behind the period remain the entity's.

**What a fail means.** At least one Azure Backup policy that protects an item configures a shorter retention than the entity declares. Read the details under **What Maester found**.

#### Remediation action

In each Recovery Services vault, edit the backup policies in use so that their longest schedule keeps recovery points for at least the declared number of days, or correct Nis2.BackupRetentionDays.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
