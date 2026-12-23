Point 8.1.3 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities test their awareness raising programme in terms of effectiveness, where appropriate, and update and offer it at planned intervals.

This test is the pack's own: no check of Maester 3.0.0 reads this. The test reads the attack simulations of Microsoft Defender for Office 365 through Microsoft Graph. The test lists the simulations of Attack simulation training and passes when at least one has the status `succeeded` and a completion date within the last `Nis2.AttackSimulationIntervalDays` days. A simulation that is running, scheduled, canceled or failed does not count. Reading the simulations needs the Microsoft Graph permission AttackSimulation.Read.All, which Connect-Maester does not ask for: without it, the test is skipped.

Attack simulation training needs Microsoft Defender for Office 365 Plan 2. The Regulation sets no value: the test reads `Nis2.AttackSimulationIntervalDays`, from 1 to 730, and is skipped when it gets no value.

**What a pass supports.** The entity tested how its users react to a simulated attack within its period. Not what the simulation showed, nor the rest of the awareness programme, nor training outside Microsoft Defender for Office 365. This is technical evidence for 8.1.3, within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** The point asks that the awareness programme be tested for effectiveness. The test reads that a simulated attack completed: reading a simulation in place of a test of the effectiveness of the programme is ours.

**What a fail means.** No attack simulation completed within the declared period. Read the details under **What Maester found**.

The pack distinguishes a permission denial (401 or 403) from throttling or a service error, including for batch responses.

#### Remediation action

Run an attack simulation in Attack simulation training, in the Microsoft Defender portal, and schedule the next ones within the period. Before the run, give the account or the app that Maester connects with the permission AttackSimulation.Read.All.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 8.1.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
