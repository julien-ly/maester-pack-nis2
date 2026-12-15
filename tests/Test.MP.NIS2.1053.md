Point 6.7.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly forbid or deactivate unneeded connections and services.

This test runs one built-in check, [AD-DC-02](https://maester.dev/docs/tests/AD-DC-02), which reads the SMB server configuration of each domain controller over PowerShell remoting (`MSFT_SmbServerConfiguration`) and passes when `EnableSMB1Protocol` is false on all those that answer.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What the check evaluates.** `AD-DC-02` reads the SMB server configuration of each domain controller over PowerShell remoting (`MSFT_SmbServerConfiguration`) and passes when `EnableSMB1Protocol` is false on all those that answer. It opens a WinRM session on each domain controller with the account that Connect-Maester binds with: in the lab, an account without privilege was refused, and the session was seen with a domain administrator account. From a computer outside the domain, the domain controller has to be in the WinRM TrustedHosts list of that computer, or reachable over WinRM with HTTPS.

**What a pass supports.** The SMBv1 protocol, which Microsoft has deprecated, is off on the domain controllers that answered. Member servers, workstations and the SMBv1 client are not read; a domain controller that does not answer is not counted. This is technical evidence for 6.7.2(f), within that scope. Domain controllers of other domains, and systems outside the Active Directory domain, are not read.

**Interpretation.** The point leaves to the entity which connections and services it does not need. The check reads one that the guidance of Microsoft names: reading it in place of the entity's decision is ours.

**What a fail means.** SMBv1 is enabled on at least one domain controller. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [AD-DC-02](https://maester.dev/docs/tests/AD-DC-02).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AD-DC-02 on maester.dev](https://maester.dev/docs/tests/AD-DC-02)

<!--- Results --->
%TestResult%
