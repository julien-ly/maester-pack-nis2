Point 11.6.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities require the change of authentication credentials initially, at predefined intervals and upon suspicion that the credentials were compromised.

This test runs the built-in check [AD-KRBTGT-01](https://maester.dev/docs/tests/AD-KRBTGT-01) with the number of days that the `Nis2.KrbtgtRotationDays` setting declares, and reports its verdict. That check reads when the password of the krbtgt account of the Active Directory domain was last set (`pwdLastSet`), and fails when that is longer ago than that number of days. Microsoft documents that the Key Distribution Center of the domain derives from this password the key that encrypts and signs Kerberos tickets. The test needs a connection to Active Directory, `Connect-Maester -Service ActiveDirectory`: without it, Maester reports it as Not run (`OptInServiceNotConnected`).

The Regulation sets no interval, so the pack has no default: the test is skipped when it gets no value. Declare the setting, from 1 to 3650 days, in the `GlobalSettings` of `maester-config.json`:

```
"GlobalSettings": { "Nis2.KrbtgtRotationDays": <days> }
```

**What a pass supports.** The password of the krbtgt account was changed within the declared interval. This is technical evidence for the predefined intervals part of 11.6.2(c), for one credential of the domain. It does not show a change upon suspicion of compromise, nor the change of the credentials of users, nor that the password was reset twice, as the procedure of Microsoft asks. Only this Active Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.

**Interpretation.** The point names authentication credentials; the check reads the password of the krbtgt account, the secret of the Key Distribution Center rather than a credential that a user presents. Reading it as an authentication credential of the point is ours, and it covers one of the three cases that the point names, the predefined intervals.

**What a fail means.** The password of the krbtgt account was last set longer ago than the declared interval. Read the check's own result under **What Maester found**.

#### Remediation action

Reset the password of the krbtgt account with the procedure of Microsoft: twice, waiting between the two resets at least the maximum lifetime of Kerberos tickets, 10 hours by default. See the remediation of [AD-KRBTGT-01](https://maester.dev/docs/tests/AD-KRBTGT-01).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [KRBTGT account (Active Directory accounts, Microsoft Learn)](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts#krbtgt-account)
- [Reset the krbtgt password (Active Directory forest recovery)](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

<!--- Results --->
%TestResult%
