Point 9.2(b) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish the protocols or families of protocols to be adopted, as well as the cryptographic algorithms, cipher strength, cryptographic solutions and usage practices to be approved and required for use.

Azure Resource Graph supplies minimum TLS settings for Storage, SQL servers, Service Bus, Event Hubs, web apps and their deployment slots. Each slot has its own setting. A lower setting needs raising even if the service has retired the protocol. When Nis2.MinimumTlsVersion is 1.3, a value of 1.2 for Storage or SQL requires investigation. Storage cannot enforce 1.3 and the Azure SQL service pages do not list 1.3 as a minimum. A missing or unreadable value also requires investigation. This test excludes HTTP, SCM settings, cipher suites, custom domains, clients and other services.

The test needs no licence; reading needs the Reader role on the subscriptions. The test is skipped until `Nis2.MinimumTlsVersion` names a TLS version.

**What a pass supports.** A pass supports point 9.2(b). Each minimum TLS setting read meets Nis2.MinimumTlsVersion. No connection is attempted to check negotiated versions. The result covers only the Azure resources this connection can read. With Reader on one resource group, even a visible subscription can return only part of its inventory. Azure Resource Graph errors 401 and 403 skip the test. Other errors, including throttling and timeouts, end it in Error.

**Interpretation.** Point 9.2(b) asks that the policy on cryptography establish the protocols to be adopted. The test reads that a minimum TLS version is enforced on Azure services: reading that setting as the protocol the policy adopts is ours, and it does not read the policy itself.

**What a fail means.** At least one minimum TLS setting needs raising. See **What Maester found**.

#### Remediation action

Review each service and each deployment slot separately. Raise settings below the declared minimum and review services where that minimum may be unavailable.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 9.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Azure Resource Graph permissions](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph)
- [App Service TLS](https://learn.microsoft.com/azure/app-service/tls-minimum-version)
- [Azure SQL Database](https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings)
- [Azure Storage TLS](https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version)

<!--- Results --->
%TestResult%
