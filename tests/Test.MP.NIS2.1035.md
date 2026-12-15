Point 6.9.2 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities implement measures that detect or prevent the use of malicious or unauthorised software and, where appropriate, equip their systems with detection and response software that is updated regularly.

This test runs four built-in checks and requires all of them:

- [MT.1153](https://maester.dev/docs/tests/MT.1153) passes when the Microsoft Defender Antivirus policies of Intune turn real-time monitoring on;
- [MT.1150](https://maester.dev/docs/tests/MT.1150) passes when they turn cloud protection on;
- [MT.1165](https://maester.dev/docs/tests/MT.1165) passes when they turn network protection on, in block or in audit mode;
- [MT.1178](https://maester.dev/docs/tests/MT.1178) passes when every rule of the attack surface reduction Standard Protection baseline of Microsoft is set to block or audit in the Intune policies, the rules spread across profiles counted together.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Windows devices managed by Intune are set to detect or prevent malicious software. A rule, or network protection, in audit mode detects and does not block. The checks read the policies, not that devices apply them; not detection and response software other than Microsoft Defender. Signature updates are not read: `MT.1163` fixes an interval of one to four hours, which the Regulation does not set. This is technical evidence for 6.9.2, within that scope. Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.

**Interpretation.** Point 6.9.2 asks for measures that detect or prevent the use of malicious software. The checks read the antivirus and attack surface reduction settings that Intune assigns: reading these settings as the measures in place is ours.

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
