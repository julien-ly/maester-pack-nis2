Points 8.1.2(a) and 10.1.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities offer an awareness raising programme that is scheduled over time, so that the activities are repeated and cover new employees (8.1.2(a)) and put in place mechanisms to ensure that all employees, direct suppliers and service providers, wherever applicable, understand and follow the standard cyber hygiene practices that the relevant entities apply pursuant to point 8.1 (10.1.2(a)).

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the simulation automations of Attack simulation training through Microsoft Graph v1.0, and its training campaigns through Microsoft Graph beta, the only version that has them. The test passes on either of two readings. A simulation automation counts when its status is `running`, its last run falls within the last `Nis2.AwarenessIntervalDays` days, and its next run is scheduled within the next `Nis2.AwarenessIntervalDays` days: the simulations repeat at that pace. A training campaign counts when it was launched within that period, is in progress or completed, targets all users, and has no exclusion target of any form (addresses, an address book or another type). The training campaigns exist only in Microsoft Graph beta: when they cannot be read, the test decides on the automations alone, and asks for investigation when none counts. It fails when no automation and no campaign counts. It reads that a campaign was assigned to all users, not that every user completed it.

Attack simulation training needs Microsoft Defender for Office 365 Plan 2. The Regulation sets no value: the test reads `Nis2.AwarenessIntervalDays`, from 1 to 730, and is skipped when it gets no value.

**What a pass supports.** Attack simulation training ran a simulation automation within the period that the entity declares, with its next run within the same period, or assigned a training campaign to all its users in that period. Who an automation reaches, which users completed a training, whether new employees are covered, what users learn, and awareness activities outside Microsoft Defender for Office 365 are not read. This is technical evidence for 8.1.2(a) and 10.1.2(a), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 8.1.2(a) asks for an awareness programme scheduled over time, repeated, that covers new employees, and point 10.1.2(a) for mechanisms that make everyone understand and follow the cyber hygiene practices. The test reads a recurring simulation automation or a campaign for all users: reading that setting as the programme and the mechanisms is ours, and it does not show that new employees are reached or that anyone follows the practices.

**What a fail means.** No running simulation automation ran within the declared period with its next run due within it, and no training campaign was assigned to all users and launched in that period. Read the details under **What Maester found**.

#### Remediation action

In the Microsoft Defender portal, under Attack simulation training, create a simulation automation with a recurring schedule, or a training campaign for all users, within the period; before the run, give the account or the app that Maester connects with the permission AttackSimulation.Read.All.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, points 8.1.2 and 10.1.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
