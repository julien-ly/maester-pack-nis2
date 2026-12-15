Point 11.3.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities individualise and restrict system administration privileges to the highest extent possible.

This test runs two built-in checks and requires all of them:

- [AD-DCOMP-02](https://maester.dev/docs/tests/AD-DCOMP-02) passes when no computer account other than a domain controller is trusted for unconstrained delegation;
- [AD-USER-29](https://maester.dev/docs/tests/AD-USER-29) passes when no user account is trusted for unconstrained delegation.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What the checks evaluate.** The test first reads the computer accounts, the domain controllers and the user accounts of the domain. When one of them could not be read, it is skipped with the category named, since both checks would then pass on nothing, unless an account that was read already has `TrustedForDelegation` set: a user account, or, with the domain controllers read, a computer that is not one of them; the checks then run, and fail. `AD-DCOMP-02` reads the computer accounts and the domain controllers, and passes when no computer other than a domain controller has `TrustedForDelegation` set; `AD-USER-29` reads the user accounts and passes when none has `TrustedForDelegation` set, and lists those with `TrustedToAuthForDelegation` (protocol transition) without failing them. Constrained delegation alone is not read.

**What a pass supports.** Outside the domain controllers, no account can receive and reuse the Kerberos tickets of the users who connect to it, administrators included, which would let whoever controls it act with their privileges anywhere in the domain. Constrained and resource-based delegation, and other administration privileges, are not read. This is technical evidence for 11.3.2(c), within that scope. Domain controllers of other domains, and systems outside the Active Directory domain, are not read.

**Interpretation.** Point 11.3.2(c) asks that administration privileges be restricted. Unconstrained delegation lets an account act with the privileges of any user who connects to it: reading its absence as one of those restrictions is ours.

**What a fail means.** At least one computer other than a domain controller, or one user account, is trusted for unconstrained delegation. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AD-DCOMP-02](https://maester.dev/docs/tests/AD-DCOMP-02) and [AD-USER-29](https://maester.dev/docs/tests/AD-USER-29).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-DCOMP-02 on maester.dev](https://maester.dev/docs/tests/AD-DCOMP-02)
- [AD-USER-29 on maester.dev](https://maester.dev/docs/tests/AD-USER-29)

<!--- Results --->
%TestResult%
