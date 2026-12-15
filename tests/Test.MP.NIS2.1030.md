Point 6.7.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly forbid or deactivate unneeded connections and services.

This test runs two built-in checks and requires all of them:

- [CIS.M365.6.5.4](https://maester.dev/docs/tests/CIS.M365.6.5.4) passes when SMTP AUTH is disabled in the transport configuration of the organisation (`SmtpClientAuthenticationDisabled`), with basic authentication and OAuth alike;
- [CIS.M365.6.5.5](https://maester.dev/docs/tests/CIS.M365.6.5.5) passes when `RejectDirectSend` is true: Exchange Online then rejects unauthenticated messages whose envelope sender (`MAIL FROM`) is in one of the accepted domains and that no eligible inbound connector matches.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Two connections to Exchange Online are deactivated for the organisation: client submission through SMTP AUTH, whatever the authentication, and Direct Send from the entity's own domains. A mailbox can still be allowed SMTP AUTH on its own, which is not read; a message with an external envelope sender that shows an internal address in its From header is not rejected by `RejectDirectSend`. This is technical evidence for 6.7.2(f), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** The point leaves to the entity which connections it does not need. The checks read two that a reference baseline, the CIS benchmark, names: reading that list in place of the entity's decision is ours.

**What a fail means.** SMTP AUTH is on for the organisation, or Direct Send is not rejected. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.6.5.4](https://maester.dev/docs/tests/CIS.M365.6.5.4) and [CIS.M365.6.5.5](https://maester.dev/docs/tests/CIS.M365.6.5.5).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.6.5.4 on maester.dev](https://maester.dev/docs/tests/CIS.M365.6.5.4)
- [CIS.M365.6.5.5 on maester.dev](https://maester.dev/docs/tests/CIS.M365.6.5.5)

<!--- Results --->
%TestResult%
