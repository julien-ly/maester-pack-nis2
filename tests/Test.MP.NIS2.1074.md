Point 11.6.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities control the allocation to users and management of secret authentication information by a process that ensures the confidentiality of the information.

With separate checks, as in Maester 3.0.0, a readable scan with no finding requires investigation because file read errors can be omitted. If a secret is reported, the test runs [AD-GPOREP-17](https://maester.dev/docs/tests/AD-GPOREP-17) for `cpassword` and `AD-GPOREP-19` for listed default passwords. When the installed catalogue confirms the merger, as in 3.1.0-rc04, it runs `AD-GPOREP-17` alone for both. If the pack cannot confirm coverage, it skips the test and flags any finding already visible in the reports.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What the checks evaluate.** Maester scans XML files for nonempty `cpassword` attributes and checks selected XML fields and registry values in `GptTmpl.inf` security templates for common default passwords. The pack skips an empty or incomplete scan with no finding. A finding in a readable file still counts when another file could not be scanned.

**What a pass supports.** The scan found neither of these two kinds of exposed secrets in the files it checked. It does not cover arbitrary clear-text passwords, scripts, files that cannot be parsed or secrets outside this domain's SYSVOL. A pass provides technical evidence for 11.6.2(b) within this scope.

**Interpretation.** Point 11.6.2(b) asks for a process that keeps secret authentication information confidential. The checks read one place where that confidentiality is known to fail: reading their absence as part of that process is ours.

**What a fail means.** At least one Group Policy object holds a `cpassword` attribute, or one of the common default passwords, in its SYSVOL files. Read the results of the checks under **What Maester found**.

Maester 3.0 can omit SYSVOL file read errors. Verify the files before concluding that no password was found. A reported secret still fails. A linked GPO without a report prevents a pass. Orphan SYSVOL folders with no directory object are outside the inventory.

#### Remediation action

Remove the exposed secrets from Group Policy and rotate the affected credentials. See [AD-GPOREP-17](https://maester.dev/docs/tests/AD-GPOREP-17).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-GPOREP-17 on maester.dev](https://maester.dev/docs/tests/AD-GPOREP-17)

<!--- Results --->
%TestResult%
