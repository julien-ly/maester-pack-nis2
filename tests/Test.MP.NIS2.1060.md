Points 4.2.1 and 4.2.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities maintain backup copies of data (4.2.1) and lay down backup plans which include assurance that backup copies are complete and accurate, including configuration data and data stored in cloud computing service environment (4.2.2(b)).

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the virtual machines and the Azure Backup items of the Recovery Services vaults through Azure Resource Graph. The entity declares in `Nis2.BackupScopes` the scopes that it protects with Azure Backup; when another tool backs up its virtual machines, it does not declare them, and the test is skipped. For Azure virtual machines, the test lists the machines and the Azure Backup items of Recovery Services vaults through Azure Resource Graph, and judges each machine: protected when one of its items is `Protected` with a completed last backup; otherwise not protected when one of its items failed (`Failed` or `Unhealthy`); otherwise being set up when an item is `IRPending` or has no completed backup yet; otherwise missing. After a successful backup, the status read is `Completed` or `CompletedWithWarnings`, not `Healthy` as Microsoft documents it for `lastBackupStatus`: the test accepts all three. The verdict: a machine missing or with a failed backup fails the test; otherwise a machine being set up asks for investigation; otherwise it passes. When Azure Resource Graph cannot be read, the test is skipped and says so; with no virtual machine, it is skipped too. The Microsoft 365 part of points 4.2.1 and 4.2.2(b), mailboxes, OneDrive and sites backed up with Microsoft 365 Backup, is not tested yet: Microsoft documents its Backup Storage APIs for registered backup applications (https://learn.microsoft.com/graph/backup-storage-error-codes), and in the lab Microsoft Graph refused the protection units with a 403, delegated and app-only, with the service active.

Azure Backup is billed per protected instance and storage; reading the machines and the backup items needs the Reader role on the subscriptions. The test reads only the scopes in `Nis2.BackupScopes`, among `AzureVirtualMachines`, and is skipped when it gets none.

**What a pass supports.** Every Azure virtual machine that Azure Resource Graph returns is protected by Azure Backup, with a completed last backup. Whether backups can be restored, and configuration data, are not read; the data of Microsoft 365 is not tested yet. This is technical evidence for 4.2.1 and 4.2.2(b), within that scope. Subscriptions that this Azure connection cannot read, Backup vaults of Azure Backup, backups made with other tools, and the data of Microsoft 365 are not read.

**Interpretation.** Point 4.2.2(b) asks for assurance that backup copies are complete. The test reads that each Azure virtual machine is under protection with a completed backup: reading that coverage as completeness is ours, and it says nothing of their accuracy.

**What a fail means.** At least one Azure virtual machine has no Azure Backup item, or its last backup failed. Read the details under **What Maester found**.

#### Remediation action

Protect each virtual machine with Azure Backup, or remove AzureVirtualMachines from Nis2.BackupScopes when another tool backs them up.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 4.2.1 and 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
