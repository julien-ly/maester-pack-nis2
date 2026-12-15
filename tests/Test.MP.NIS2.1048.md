Point 12.4.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities develop and maintain a complete, accurate, up-to-date and consistent inventory of their assets.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the devices that Microsoft Intune manages through Microsoft Graph. The test lists the devices that Intune manages and passes when each synced with Intune within the last `Nis2.DeviceSyncDays` days (`lastSyncDateTime`). A device that never synced, or whose sync date is in the future, is not up to date. The table shows the management agent of each device listed. It is skipped when Intune manages no device.

The test needs Microsoft Intune Plan 1. The Regulation sets no value: the test reads `Nis2.DeviceSyncDays`, from 1 to 365, and is skipped when it gets no value.

**What a pass supports.** The Intune inventory holds no device whose state is older than the entity's period: its entries are up to date. Not its completeness, nor its accuracy, nor assets that Intune does not manage. This is technical evidence for 12.4.1, within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks for an accurate and up-to-date inventory. The test reads how recently each device synced with Intune: reading the freshness of the sync in place of the accuracy of the inventory is ours.

**What a fail means.** At least one device has not synced within the declared period. Read the details under **What Maester found**.

#### Remediation action

Check the listed devices: retire those no longer in use, or bring them back online so that they sync with Intune. A device clean-up rule, which `MP.NIS2.1043` reads, hides devices that stop checking in.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.4.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
