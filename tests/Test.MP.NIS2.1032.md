Point 6.7.2(k) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities adopt an implementation plan for the deployment of internationally agreed and interoperable modern e-mail communications standards, and measures to accelerate it.

This test runs three built-in checks and requires all of them:

- [CIS.M365.2.1.8](https://maester.dev/docs/tests/CIS.M365.2.1.8) passes when each custom accepted domain publishes an SPF record that ends in a hard or soft fail; the initial domain is left out;
- [CIS.M365.2.1.9](https://maester.dev/docs/tests/CIS.M365.2.1.9) passes when DKIM signing is on for the accepted domains;
- [CIS.M365.2.1.10](https://maester.dev/docs/tests/CIS.M365.2.1.10) checks DMARC, including the initial domain. For sending domains it requires a valid policy of quarantine or reject covering all messages and an aggregate report address (`rua`). CIS v7 also requires a forensic report address (`ruf`). In CIS v8 this address is optional.

On Maester 3.1.0-rc04, the checks apply different criteria to domains listed in `ParkedDomains`. Where the respective checks apply, such domains need SPF `v=spf1 -all`, no DKIM records on either selector and a valid DMARC record with `p=reject`. Maester 3.0.0 does not apply this exception.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Three internationally agreed e-mail authentication standards are deployed for the domains of the tenant. MTA-STS, DANE and DNSSEC are not read. This is technical evidence for 6.7.2(k), within that scope. The checks cover the accepted domains of this Microsoft 365 tenant.

**Interpretation.** The point asks for an implementation plan and for measures to accelerate deployment; the checks read what is deployed. Reading the state of deployment as evidence for the plan is ours.

**What a fail means.** At least one accepted domain fails an applicable SPF, DKIM or DMARC check. Read the results of the checks under **What Maester found**.

DNS failures can look like missing records. Check the resolver before changing records, especially after a DKIM timeout. On Linux and macOS a server failure can leave an empty answer. Maester 3.1 retries some DMARC lookups.

#### Remediation action

Follow the remediation of [CIS.M365.2.1.8](https://maester.dev/docs/tests/CIS.M365.2.1.8), [CIS.M365.2.1.9](https://maester.dev/docs/tests/CIS.M365.2.1.9) and [CIS.M365.2.1.10](https://maester.dev/docs/tests/CIS.M365.2.1.10).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.2.1.8 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.8)
- [CIS.M365.2.1.9 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.9)
- [CIS.M365.2.1.10 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.10)

<!--- Results --->
%TestResult%
