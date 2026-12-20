Point 11.3.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities individualise and restrict system administration privileges to the highest extent possible.

The test checks the user accounts and computer accounts of this Active Directory domain. Both checks must pass.

- For computers, the test runs `AD-DCOMP-02` when available. Otherwise the pack checks the cached computer inventory itself. It excludes managed service account classes and identifies a domain controller by matching its `serverReference` to the computer's distinguished name. Only a controller without a reference is matched by DNS name.
- For users, [AD-USER-29](https://maester.dev/docs/tests/AD-USER-29) checks `TrustedForDelegation`. Protocol transition (`TrustedToAuthForDelegation`) alone does not fail the test.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What the checks evaluate.** A user account or a computer outside the domain controllers with `TrustedForDelegation` set fails the test, even when another inventory is missing. An empty inventory cannot support a pass. If the pack cannot verify a computer's class, identity or delegation flag, the local check reports an error unless another account already proves the failure.

**What a pass supports.** None of the user and computer accounts assessed outside the domain controllers is trusted for unconstrained delegation. The test does not request the separate `ServiceAccounts` inventory. On Maester 3.0.0, `AD-DCOMP-02` excludes domain controllers by name and does not distinguish managed service account classes in its computer inventory. The test covers neither constrained nor resource-based delegation, other administration privileges, other domains or systems outside the domain.

**Interpretation.** Point 11.3.2(c) asks that administration privileges be restricted. Unconstrained delegation lets an account act with the privileges of any user who connects to it: reading its absence as one of those restrictions is ours.

**What a fail means.** At least one computer other than a domain controller, or one user account, is trusted for unconstrained delegation. Read the results of the checks under **What Maester found**.

#### Remediation action

Review the accounts with `TrustedForDelegation` set and remove unconstrained delegation from the affected accounts after checking service dependencies. See [AD-USER-29](https://maester.dev/docs/tests/AD-USER-29) for user accounts.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-USER-29 on maester.dev](https://maester.dev/docs/tests/AD-USER-29)

<!--- Results --->
%TestResult%
