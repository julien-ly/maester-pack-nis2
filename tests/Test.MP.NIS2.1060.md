Points 4.2.1 and 4.2.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities maintain backup copies of data (4.2.1) and lay down backup plans which include assurance that backup copies are complete and accurate, including configuration data and data stored in cloud computing service environment (4.2.2(b)).

When Nis2.BackupScopes includes AzureVirtualMachines, Azure Resource Graph supplies virtual machines and their Recovery Services backup items. A machine passes with an active Protected item whose last backup is Completed, CompletedWithWarnings or Healthy, without reported disk selection. A nonempty exclusion list or any inclusion list leaves coverage to check. A stopped, paused or suspended item never overrides an active one. No item, stopped protection alone, a protection error or a failed backup fails the test. Pending setup, unknown states and selective backups require investigation if no failure is found. The table shows lastBackupTime for up to 50 active items without judging age. Other backup tools, Backup vaults and Microsoft 365 data are outside this check.

Azure Backup is billed per protected instance and storage; reading the machines and the backup items needs the Reader role on the subscriptions. The test reads only the scopes in `Nis2.BackupScopes`, among `AzureVirtualMachines`, and is skipped when it gets none.

**What a pass supports.** A pass supports points 4.2.1 and 4.2.2(b) for the VMs in Nis2.BackupScopes. Each has a protected item with a completed backup and no reported disk exclusion. No age threshold is declared. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(b) asks for assurance that backup copies are complete. The test reads that each Azure virtual machine is under protection with a completed backup: reading that coverage as completeness is ours, and it says nothing of their accuracy.

**What a fail means.** At least one Azure virtual machine has no Azure Backup item, has only stopped protection, has a protection error, or its last backup failed. Read the details under **What Maester found**.

#### Remediation action

Protect each virtual machine with Azure Backup, or remove AzureVirtualMachines from Nis2.BackupScopes when another tool backs them up.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 4.2.1 and 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)
- [Selective disk backup](https://learn.microsoft.com/azure/backup/selective-disk-backup-restore)

<!--- Results --->
%TestResult%
