Point 4.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities keep backup copies in secure storage locations, online or offline, separate from the network of the system and at a sufficient distance from the main site to escape a disaster there.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads, through Azure Resource Graph, the storage redundancy of Recovery Services vaults and of Backup vaults. The entity declares in `Nis2.BackupStorageRedundancy` the least storage redundancy that its backup copies need: ZoneRedundant, copies in several availability zones of the region, or GeoRedundant, copies also in the paired region. For each Recovery Services vault and each Backup vault, the test reads the redundancy of its storage, for a Backup vault that of its `VaultStore` datastore, ordered LocallyRedundant, ZoneRedundant, GeoRedundant. GeoRedundant counts as at least ZoneRedundant because it keeps copies in another region; it does not spread the copies across the zones of the primary region. A vault passes when its redundancy is the declared one or stronger, and fails when it is weaker. It asks for investigation when a vault has no redundancy that the test can read. Where the copies sit in the network, the archive tier, the immutability of the vault and backups made with other tools are not read.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.BackupStorageRedundancy` names a redundancy.

**What a pass supports.** The Azure backup vaults keep their copies with the storage redundancy the entity sets: in several zones, or also in a second region. The distance between the regions, the separation of the copies from the network of the system, and other backup tools are not read. This is technical evidence for 4.2.2(c), within that scope. Subscriptions that this Azure connection cannot read, and backups made with other tools, are not read.

**Interpretation.** Point 4.2.2(c) asks that backup copies be kept in secure locations far enough from the main site to escape a disaster there. The test reads the storage redundancy of the vaults: reading zone or geo redundancy as that distance is ours, and it does not show that the copies sit outside the network of the system.

**What a fail means.** At least one vault keeps its copies with a weaker storage redundancy than the one in Nis2.BackupStorageRedundancy. Read the details under **What Maester found**.

#### Remediation action

Set the storage redundancy of each vault to the declared one before it protects any item, or move the items to a vault created with that redundancy: Azure Backup does not change the redundancy of a vault that already holds backups.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
