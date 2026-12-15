Point 6.6.1(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities specify and apply procedures for ensuring that security patches are tested before being applied in production systems.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the group, and the Windows update rings of Microsoft Intune with their assignments, through Microsoft Graph. The entity declares in `Nis2.UpdatePilotGroupId` the group whose devices test Windows quality updates first. The test reads the Windows update rings of Microsoft Intune (`windowsUpdateForBusinessConfiguration`) and their assignments. Pilot rings are those assigned to the pilot group; the other rings are those assigned to all devices, to all users or to other groups. It passes when the longest quality update deferral among the pilot rings is shorter than the shortest among the other rings, so that the pilot devices receive each quality update first. It fails when no ring is assigned to the pilot group, when no other ring exists, or when a pilot ring defers as long as another ring. It asks for investigation when a ring assigned to all devices or all users does not exclude the pilot group, which then receives both rings and their conflict, or when an assignment uses a filter, which the test does not evaluate. Feature update deferrals and paused rings are reported, not judged. Nested groups are not compared: a pilot group placed inside the group of another ring is not detected. A pilot group without a member asks for investigation, when the rings meet the other conditions: it receives the updates first, but no device tests them.

The test needs Microsoft Intune Plan 1. The test is skipped until `Nis2.UpdatePilotGroupId` names the pilot group.

**What a pass supports.** Devices of the pilot group receive Windows quality updates a number of days before the other devices that Intune manages. Whether anyone checks the updates on the pilot devices, updates of other software, feature update profiles and Windows Autopatch are not read. This is technical evidence for 6.6.1(b), within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** Point 6.6.1(b) asks that security patches be tested before they reach production systems. The test reads that a pilot group receives quality updates first: reading that earlier delivery as testing is ours, and it does not show that the entity tests anything on the pilot devices.

**What a fail means.** No update ring is assigned to the pilot group, no ring covers the other devices, or a pilot ring defers quality updates as long as another ring. Read the details under **What Maester found**.

#### Remediation action

In the Intune admin center, under Devices, Windows updates, assign to the pilot group an update ring with a shorter quality update deferral than the rings of the other devices, and exclude the pilot group from the broader rings.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.6.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
