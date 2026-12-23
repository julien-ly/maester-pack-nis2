Point 6.6.1(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure, through procedures, that security patches are applied within a reasonable time after they become available.

This test runs one built-in check, [ASD.ISM-1695](https://maester.dev/docs/tests/ASD.ISM-1695), which reads the Windows update rings of Microsoft Intune and passes when at least one assigned ring does not pause quality updates, sets a deadline for them, and its deferral, deadline and grace period add up to no more than `Nis2.PatchInstallDays` days.

On Maester 3.0.0 the built-in check counts a ring assigned only by exclusion. The pack also reads ring assignments. A pass by the built-in check requires investigation only when no unpaused ring with an inclusion assignment and a quality update deadline meets the declared total. On Maester 3.1.0-rc04 the built-in check itself requires an inclusion. The test is skipped when the required licence or connection is missing, or when access to the rings is denied. The Regulation sets no value: the test passes the value of `Nis2.PatchInstallDays` to the check as `MaximumInstallDelayDays`, from 1 to 365, and is skipped when it gets no value.

**What a pass supports.** Windows workstations in that ring are set to install quality updates, security patches included, within the entity's period. Not that devices installed them: the check reads the configuration of the ring, not an installation history. Nor the other rings, nor devices updated by Windows Autopatch or another tool, nor other operating systems and software. An assignment to an empty group still counts as an inclusion. Only rings that this connection can read are evaluated. This is technical evidence for 6.6.1(a), within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** The point asks that patches be applied within a reasonable time. The check reads the deferral, deadline and grace period configured in the rings, not the updates installed: reading the configured period in place of the patches applied is ours.

**What a fail means.** No ring that the built-in check counts as assigned meets all three conditions. Quality updates must be unpaused, a deadline must be set, and the deferral, deadline and grace period together must fit within the declared number of days. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [ASD.ISM-1695](https://maester.dev/docs/tests/ASD.ISM-1695).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.6.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [ASD.ISM-1695 on maester.dev](https://maester.dev/docs/tests/ASD.ISM-1695)

<!--- Results --->
%TestResult%
