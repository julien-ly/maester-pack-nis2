Point 4.2.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down backup plans which include appropriate physical and logical access controls to backup copies, in accordance with the asset classification level.

This test runs one built-in check, [MT.1065](https://maester.dev/docs/tests/MT.1065), which lists the Recovery Services vaults through Azure Resource Graph, reads the backup configuration of each and, from Maester 3.1.0, passes when soft delete (`softDeleteFeatureState`) is `Enabled` or `AlwaysON` on all of them; a vault whose configuration cannot be read is not counted as protected.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What the check evaluates.** On Maester earlier than 3.1.0, the test is skipped and says why: there `MT.1065` reads `enhancedSecurityState`, fails a vault whose soft delete is `AlwaysON` and ignores a vault it cannot read. Pull request [#2828](https://github.com/maester365/maester/pull/2828) changed it to `softDeleteFeatureState` for Maester 3.1.0; a preview of 3.1.0 before preview13 is skipped too. From Maester 3.1.0, the test first lists the Recovery Services vaults through Azure Resource Graph: with none, it is skipped, since the check would pass with nothing to read. Otherwise `MT.1065` reads the backup configuration of each vault and passes when soft delete is `Enabled` or `AlwaysON` on all of them; a vault whose configuration cannot be read is not counted as protected.

**What a pass supports.** Backup copies held in Recovery Services vaults cannot be removed at once: a deleted copy is kept for a retention period and can be recovered. Who can reach the copies, immutability, multi-user authorisation and backups outside Azure Backup are not read. This is technical evidence for 4.2.2(d), within that scope. Azure subscriptions that the signed-in identity cannot read, and systems outside this Microsoft environment, are not read. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 4.2.2(d) asks for access controls to backup copies. Soft delete protects them from deletion, whoever deletes them: reading it as one of those controls is ours.

**What a fail means.** At least one Recovery Services vault does not have soft delete on, or its configuration could not be read. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1065](https://maester.dev/docs/tests/MT.1065).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 4.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1065 on maester.dev](https://maester.dev/docs/tests/MT.1065)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)

<!--- Results --->
%TestResult%
