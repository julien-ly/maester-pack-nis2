Point 11.5.4 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities regularly review the identities for network and information systems and their users and, if no longer needed, deactivate them without delay.

This test runs the built-in check [AD-DCOMP-06](https://maester.dev/docs/tests/AD-DCOMP-06) with the number of days that the `Nis2.ComputerInactiveDays` setting declares, and reports its verdict. That check reads the enabled computer accounts of the Active Directory domain and their last logon (`lastLogonTimestamp`), and asks for investigation, never fails, when one has not logged on for that number of days or has never logged on. The test needs a connection to Active Directory, `Connect-Maester -Service ActiveDirectory`: without it, Maester reports it as Not run (`OptInServiceNotConnected`). `MP.NIS2.1003` reads the user accounts of Microsoft Entra ID for the same point.

The Regulation sets no period, so the pack has no default: the test is skipped when it gets no value. Declare the setting, from 14 to 365 days, in the `GlobalSettings` of `maester-config.json`:

```
"GlobalSettings": { "Nis2.ComputerInactiveDays": <days> }
```

The setting starts at 14 days because Microsoft documents that `lastLogonTimestamp` is updated only when its value is 9 to 14 days older than the logon: a computer in use can look inactive for up to 14 days.

The test is skipped if the computer inventory is empty or a computer has no `Enabled` state.

**What a pass supports.** At the time of the run, no enabled computer account of the domain has gone longer than the declared period without a logon. This is technical evidence for the deactivation part of 11.5.4, for the computer accounts of the domain only. It does not show the review, nor that a computer still in use is still needed, and it does not read user accounts. Only this Active Directory domain is read: other domains and forests, Microsoft Entra ID and other directories are not.

**What an investigation means.** At least one enabled computer has not logged on for longer than the declared period, or never has: the check asks for a review instead of failing. An enabled computer that has never logged on is listed whatever the period, so a computer account created in advance shows up from its creation. With a period close to 14 days, computers in use can be listed too. Read the check's own result under **What Maester found**, which lists up to ten of them.

#### Remediation action

Disable the computer accounts that are no longer needed, after checking them, or document why one must stay enabled. See the remediation of [AD-DCOMP-06](https://maester.dev/docs/tests/AD-DCOMP-06).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.5.4](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [The lastLogonTimestamp attribute may not be accurate (Microsoft Learn)](https://learn.microsoft.com/troubleshoot/mem/configmgr/discovery/lastlogontimestamp-not-accurate)
- [Last-Logon-Timestamp attribute (Active Directory schema)](https://learn.microsoft.com/windows/win32/adschema/a-lastlogontimestamp)

<!--- Results --->
%TestResult%
