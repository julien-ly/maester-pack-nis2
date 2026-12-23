Point 6.9.2 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities implement measures that detect or prevent the use of malicious or unauthorised software and, where appropriate, equip their systems with detection and response software that is updated regularly.

This test runs four built-in checks and requires all of them:

- [MT.1153](https://maester.dev/docs/tests/MT.1153) passes when the Microsoft Defender Antivirus policies of Intune turn real-time monitoring on;
- [MT.1150](https://maester.dev/docs/tests/MT.1150) passes when they turn cloud protection on;
- [MT.1165](https://maester.dev/docs/tests/MT.1165) passes when they turn network protection on, in block or in audit mode;
- [MT.1178](https://maester.dev/docs/tests/MT.1178) passes when every rule of the attack surface reduction Standard Protection baseline of Microsoft is set to block or audit in the Intune policies, counting rules across profiles whether assigned or not.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** A pass supports point 6.9.2 for the Intune policies that this connection can read. The policies configure Defender real-time and cloud protection. Network protection and the Standard Protection attack surface reduction rules use block or audit mode. Profiles can count without an assignment. MT.1153, MT.1150 and MT.1165 combine assigned profiles by default. DefenderEndpointPolicyFiltering set to All includes unassigned profiles. MT.1178 combines rules across all matching profiles, assigned or not. Audit mode records events without blocking. The checks do not establish coverage of the same device, deployment or signature updates. A missing device count can also result from a failed read.

**Interpretation.** Point 6.9.2 asks for measures that detect or prevent the use of malicious software. The checks read the antivirus and attack surface reduction settings in Intune policies: reading these settings as the measures in place is ours.

**What a fail means.** At least one of these protections is off, or a rule of the baseline is not set to block or audit. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1153](https://maester.dev/docs/tests/MT.1153), [MT.1150](https://maester.dev/docs/tests/MT.1150), [MT.1165](https://maester.dev/docs/tests/MT.1165) and [MT.1178](https://maester.dev/docs/tests/MT.1178).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1153 on maester.dev](https://maester.dev/docs/tests/MT.1153)
- [MT.1150 on maester.dev](https://maester.dev/docs/tests/MT.1150)
- [MT.1165 on maester.dev](https://maester.dev/docs/tests/MT.1165)
- [MT.1178 on maester.dev](https://maester.dev/docs/tests/MT.1178)

<!--- Results --->
%TestResult%
