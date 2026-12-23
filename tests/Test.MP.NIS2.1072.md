Point 4.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities keep backup copies in secure storage locations, online or offline, separate from the network of the system and at a sufficient distance from the main site to escape a disaster there.

Azure Resource Graph supplies Recovery Services vaults, Backup vaults, protected items, backup instances and their policies. The test lists empty vaults without assessing them and skips when none has a visible item. Managed disk snapshots remain outside vault storage. File shares require a vault retention policy and Data Protection instances a VaultStore rule to establish vaulted protection. If only operational copies are visible or the tier is unclear, investigate. With at least one identified vaulted backup, the vault must match Nis2.BackupStorageRedundancy exactly. ZoneRedundant spreads copies across zones. GeoRedundant adds a copy in a second region. Neither substitutes for the other. An unreadable redundancy requires investigation.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.BackupStorageRedundancy` names a redundancy.

**What a pass supports.** A pass supports point 4.2.2(c) for vaults with identified vaulted backups. Their storage setting matches Nis2.BackupStorageRedundancy. This says nothing about operational copies or other backup tools. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(c) asks that backup copies be kept in secure locations far enough from the main site to escape a disaster there. The test reads the storage redundancy of the vaults: reading zone or geo redundancy as that distance is ours, and it does not show that the copies sit outside the network of the system.

**What a fail means.** At least one vault with identified vaulted backups uses a different redundancy. See **What Maester found**.

#### Remediation action

Review the backup tier. Select a vault with the declared redundancy and plan migration if the setting can no longer be changed.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)
- [Azure Disk Backup](https://learn.microsoft.com/azure/backup/disk-backup-overview)
- [Azure Files](https://learn.microsoft.com/azure/backup/backup-create-recovery-services-vault#set-storage-redundancy)
- [Azure Blob Storage](https://learn.microsoft.com/azure/backup/blob-backup-overview)

<!--- Results --->
%TestResult%
