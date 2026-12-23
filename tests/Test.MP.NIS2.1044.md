Point 6.10.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities address, without undue delay, the vulnerabilities they identify as critical to their operations.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads Microsoft Defender Vulnerability Management through advanced hunting in Microsoft Graph, with queries of its own. The test first counts the devices that Defender Vulnerability Management has assessed, from `DeviceTvmSoftwareInventory`. Where advanced hunting cannot resolve that table, it counts the devices with at least one vulnerability instead, and says so. It then lists the vulnerabilities that Microsoft rates Critical and that are open on a device (`DeviceTvmSoftwareVulnerabilities`), with their publication date from `DeviceTvmSoftwareVulnerabilitiesKB`. It fails when one was published more than `Nis2.CriticalVulnerabilityDays` days ago, asks for investigation when only vulnerabilities without a publication date stand in the way, and passes otherwise. The query always returns a summary row: without it, as when Microsoft Graph throttles the query, the test is skipped. It counts from the publication of the vulnerability, the only date that advanced hunting gives, not from when the vulnerability appeared on the device.

The test needs Microsoft Defender for Endpoint with Defender Vulnerability Management data in advanced hunting; Maester checks the licence of a Microsoft Defender XDR workload before running it. The Regulation sets no value: the test reads `Nis2.CriticalVulnerabilityDays`, from 1 to 365, and is skipped when it gets no value.

**What a pass supports.** On the devices that Microsoft Defender assesses, no vulnerability rated Critical by Microsoft and published longer ago than the entity's period is open. Not the vulnerabilities that the entity itself rates critical to its operations, nor software that Defender does not assess. This is technical evidence for 6.10.2(c), within that scope. Devices without an assessment, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point names the vulnerabilities that the entity identifies as critical to its operations, and asks that they be addressed without undue delay. The test reads the severity that Microsoft gives, and the time since publication: reading these in place of the entity's own rating and delay is ours.

**What a fail means.** At least one vulnerability rated Critical and published longer ago than the declared period is open on a device. The test counts from publication, so a fail can also come from a device onboarded recently, from software installed recently, or from a vulnerability published before its fix: the vulnerability may have been open on the device for less than the period. Read the details under **What Maester found**.

Only devices assessed by Defender contribute. An access denial can arrive without an HTTP status. Check `ThreatHunting.Read.All` and the account roles.

#### Remediation action

Fix the listed vulnerabilities on the devices, through the security recommendations of Microsoft Defender Vulnerability Management, or record why a vulnerability needs no remediation, as point 6.10.3 provides.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.10.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
