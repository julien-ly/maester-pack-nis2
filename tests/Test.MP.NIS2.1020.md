Point 11.6.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities control the allocation to users and management of secret authentication information by a process that ensures the confidentiality of the information, including advising personnel on appropriate handling of authentication information.

This test runs the built-in check [AD-PWDPOL-05](https://maester.dev/docs/tests/AD-PWDPOL-05) and reports its verdict. That check reads the default domain password policy of the Active Directory domain (`pwdProperties` of the domain object), and fails when the policy stores passwords using reversible encryption, which Microsoft documents as essentially the same as storing them in plain text. It is skipped when it cannot read the setting. The test needs a connection to Active Directory, `Connect-Maester -Service ActiveDirectory`: without it, Maester reports it as Not run (`OptInServiceNotConnected`).

**What a pass supports.** The default domain password policy does not store passwords using reversible encryption. This is technical evidence for the confidentiality part of 11.6.2(b), for the passwords that this policy governs. Not evaluated: fine-grained password policies, which have their own reversible encryption setting for the users and groups they apply to; the option of each account that also allows it; the process of allocation; the advice to personnel. Only this Active Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.

**What a fail means.** The default domain password policy stores passwords using reversible encryption. Read the check's own result under **What Maester found**.

The pack reads the domain object first. An empty result cannot establish why the read failed and skips this test.

#### Remediation action

Turn off Store passwords using reversible encryption in the default domain password policy, after checking the applications that need it. See the remediation of [AD-PWDPOL-05](https://maester.dev/docs/tests/AD-PWDPOL-05).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Store passwords using reversible encryption (Policy CSP, Microsoft Learn)](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-devicelock#cleartextpassword)
- [ms-DS-Password-Reversible-Encryption-Enabled, the setting of fine-grained password policies](https://learn.microsoft.com/windows/win32/adschema/a-msds-passwordreversibleencryptionenabled)

<!--- Results --->
%TestResult%
