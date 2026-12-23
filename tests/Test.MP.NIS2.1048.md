Point 12.4.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities develop and maintain a complete, accurate, up-to-date and consistent inventory of their assets.

This pack checks the last sync (`lastSyncDateTime`) of Intune devices that this connection can read. A missing date, a sync older than `Nis2.DeviceSyncDays` or a timestamp more than five minutes ahead fails. The test counts Defender-only records (`msSense`) separately. It skips if there are no other devices. It also reports the platform and threshold of each visible cleanup rule from Microsoft Graph beta. These rules can hide inactive devices from Intune reports. Their effect on the Graph inventory is unverified. If this secondary read fails, a note reports the missing rules and the sync verdict stands.

The test needs Microsoft Intune Plan 1. The Regulation sets no value: the test reads `Nis2.DeviceSyncDays`, from 1 to 365, and is skipped when it gets no value.

**What a pass supports.** Each evaluated device has a recent sync. Hardware and software inventory details can be older. The test does not check completeness, accuracy or assets outside Intune.

**Interpretation.** The point asks for an accurate and up-to-date inventory. The test reads how recently each device synced with Intune: reading the freshness of the sync in place of the accuracy of the inventory is ours.

**What a fail means.** A device has an old, missing or implausibly future sync date. See **What Maester found**.

#### Remediation action

Check the listed devices: retire those no longer in use, or bring them back online so that they sync with Intune. A device clean-up rule, which `MP.NIS2.1043` reads, hides devices that stop checking in.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.4.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Intune device cleanup rules](https://learn.microsoft.com/intune/governance/configure-cleanup-rules)

<!--- Results --->
%TestResult%
