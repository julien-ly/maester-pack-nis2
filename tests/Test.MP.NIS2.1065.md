Point 6.6.1(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities specify and apply procedures for ensuring that security patches are tested before being applied in production systems.

The pack reads Intune update rings and assignment filters through Microsoft Graph beta. It compares the longest quality update deferral among rings assigned to `Nis2.UpdatePilotGroupId` with the shortest deferral of all other assigned rings that this connection can read. A ring targeting both the pilot and another group counts only as a pilot ring. Pilot rings must defer for fewer days. The test compares users and devices across included and excluded groups, including nested groups. It requests up to 999 members per page without filtering by type and follows subsequent pages. It counts only users and devices.

A paused pilot ring, an assignment filter, an included group with no visible user or device, a missing assignment group, a member without an ID or type, or a possible overlap requires investigation. If an excluded group returns no members, the test checks its visibility. Hidden membership requires investigation. An empty exclusion group with no hidden membership is allowed. Feature deferrals and pauses outside the pilot are displayed only.

The test needs Microsoft Intune Plan 1. The test is skipped until `Nis2.UpdatePilotGroupId` names the pilot group.

**What a pass supports.** The configured deferral schedules quality updates for the pilot before the other rings. Devices without a ring, expedited updates that bypass deferrals, settings catalog policies, Autopatch, delivery and actual testing are outside this check.

**Interpretation.** Point 6.6.1(b) asks that security patches be tested before they reach production systems. The shorter deferral gives the pilot a head start in the ring configuration. This alone cannot establish that the entity tested a patch.

**What a fail means.** An assigned pilot or comparison ring is missing, a pilot ring excludes the pilot group or one of its members, or the longest pilot deferral reaches or exceeds the shortest other deferral.

#### Remediation action

In the Intune admin center, under Devices, Windows updates, assign to the pilot group an update ring with a shorter quality update deferral than the rings of the other devices, and exclude the pilot group from the broader rings.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.6.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Expedited updates](https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy)

<!--- Results --->
%TestResult%
