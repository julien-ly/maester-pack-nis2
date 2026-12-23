Point 9.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in their cryptography policy the type, strength and quality of the cryptographic measures that protect their assets, data at rest and data in transit included.

This test runs one built-in check, [MT.1123](https://maester.dev/docs/tests/MT.1123), which passes when an Intune policy for Windows, an Endpoint Security disk encryption profile or a settings catalog policy, selects the full disk encryption type for the operating system drive.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** At least one Intune policy that this connection can read, assigned or not, selects full disk encryption as the BitLocker type for the operating system drive. Whether encryption is required does not affect the verdict. MT.1123 displays RequireDeviceEncryption separately. It does not check the actual drive state or startup authentication.

**Interpretation.** Point 9.2 says what the cryptography policy establishes. The check reads a configured measure of the type that 9.2(a) names, for data at rest: reading that configuration in place of the policy is ours.

**What a fail means.** No Intune policy selects the full disk encryption type for the operating system drive. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1123](https://maester.dev/docs/tests/MT.1123).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1123 on maester.dev](https://maester.dev/docs/tests/MT.1123)

<!--- Results --->
%TestResult%
