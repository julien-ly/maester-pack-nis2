Point 11.6.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities control the allocation to users and management of secret authentication information by a process that ensures the confidentiality of the information.

This test runs two built-in checks and requires all of them:

- [AD-GPOREP-17](https://maester.dev/docs/tests/AD-GPOREP-17) reads the Group Policy Preferences files of each Group Policy object in SYSVOL and passes when none holds a `cpassword` attribute;
- [AD-GPOREP-19](https://maester.dev/docs/tests/AD-GPOREP-19) reads the same files and the security templates and passes when none holds, in clear text, one of ten common default passwords that the check lists.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What the checks evaluate.** The test first reads the Group Policy objects of the domain and their SYSVOL files. With no Group Policy object read, or with one whose SYSVOL files could not be read, it is skipped, since both checks count such an object as clean, unless a file that was read holds a secret: the checks then run, and fail. Otherwise `AD-GPOREP-17` passes when no Group Policy Preferences file holds a `cpassword` attribute, whose key Microsoft published, and `AD-GPOREP-19` when no file holds, in clear text, one of ten common default passwords that the check lists.

**What a pass supports.** No password set through Group Policy Preferences, and none of the common default passwords that the check lists, can be read by any user of the domain from SYSVOL. Other passwords in clear text in SYSVOL, scripts, files that cannot be parsed and secrets outside SYSVOL are not read. This is technical evidence for 11.6.2(b), within that scope. Domain controllers of other domains, and systems outside the Active Directory domain, are not read.

**Interpretation.** Point 11.6.2(b) asks for a process that keeps secret authentication information confidential. The checks read one place where that confidentiality is known to fail: reading their absence as part of that process is ours.

**What a fail means.** At least one Group Policy object holds a `cpassword` attribute, or one of the common default passwords, in its SYSVOL files. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AD-GPOREP-17](https://maester.dev/docs/tests/AD-GPOREP-17) and [AD-GPOREP-19](https://maester.dev/docs/tests/AD-GPOREP-19).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-GPOREP-17 on maester.dev](https://maester.dev/docs/tests/AD-GPOREP-17)
- [AD-GPOREP-19 on maester.dev](https://maester.dev/docs/tests/AD-GPOREP-19)

<!--- Results --->
%TestResult%
