# Where the traffic comes from

Each service reads its traffic from a SIEM (Splunk, OpenSearch, Wazuh or Elasticsearch, Cortex XSIAM, or a file),
or from the API of its WAF where that API gives all the traffic with enough fields. A SIEM works with every WAF.

**None of the three vendor log APIs (F5 Distributed Cloud, Azure Log Analytics, AWS CloudWatch Logs) has been run
against the real service.** They are implemented from the vendors' documentation and tested against a fake server.

## Matrix

| WAF | Own API as a source | Why | Retention | Sampled | Missing |
| --- | --- | --- | --- | --- | --- |
| Cloudflare | Yes (`cloudflare`), existing | GraphQL Analytics covers all requests | at least 31 days | Yes, adaptive | JA4 without Enterprise and Bot Management; WAF action |
| AWS WAF | Yes (`aws_logs`), experimental | Web ACL logs in CloudWatch Logs, queried with Logs Insights | as set on the log group (indefinite by default) | No, unless a log filter drops records | Response status; ASN without an ASN match statement; JA4 outside CloudFront and load balancers |
| Azure Front Door | Yes (`azure_logs`), experimental | Access logs in a Log Analytics workspace | 30 days by default, up to 730 | None documented | ASN; WAF action |
| Azure Application Gateway | Yes (`azure_logs`), experimental | Access and firewall logs in a workspace | 30 days by default, up to 730 | None documented | ASN; JA4 depends on the TLS policy |
| F5 Distributed Cloud | Yes (`f5_xc`), experimental | Access log API | 7 days | **Yes**, rate-adaptive | WAF action (the field is a recommendation) |
| Google Cloud Armor | Planned | Cloud Logging needs an RS256-signed token; the Python standard library cannot sign it | 30 days by default | Set per backend service | - |
| Akamai | No | The SIEM API returns security events only; DataStream 2 pushes to a destination | 12 hours of events | - | - |
| F5 BIG-IP | No | No documented API to read the full request log | - | - | - |
| Imperva | No | Log files through a paid add-on, no query by time range | not documented | - | - |
| Fastly | No | The Next-Gen WAF API stores only requests with signals | 30 days or less | Partly | - |

For the last five (Cloud Armor is planned, the other four have no usable API), send the logs to your SIEM.

"Sampled" means the counts are not totals. Volume alerts and the estimate of legitimate traffic a rule would
affect carry that warning. With F5, sampling keeps relatively fewer records when traffic rises, so both can be
badly wrong; the sample rate is not documented. Thresholds such as `min_baseline` and `min_requests` count records.

## F5 Distributed Cloud (`f5_xc`)

- Customer setup: none found for request logs.
- Credential: a service credential (API token) with a monitor role on the namespaces
  (`f5xc-waap-monitor`, read-only). That this role includes the log API is **unverified**. Tokens expire (90 days by
  default, 365 at most).
- Connection: `url = "https://<tenant>.console.ves.volterra.io"`, `secret_env`.
- Service: `namespace`, `load_balancer` (empty: every HTTP load balancer of the namespace, one after another).
- **Unverified**, all in `src/oaw/sources/f5_xc.py`: the paths, the query syntax, the name of the array of records,
  the response of the namespace and load balancer listings, and the field names. A wrong field name shows in "Test
  reading" and can be corrected with `source.fields`.
- Requests: one per 500 records. Seven days of history: at least 28 (one per six hours); 1 million records, about
  2,000. Retention is exactly seven days, so the oldest hours can expire while loading.
- Docs: <https://docs.f5.com/distributed-cloud/ves-concepts/observability/>,
  <https://docs.f5.com/distributed-cloud/reference/access-logs-ref/>,
  <https://docs.cloud.f5.com/docs-v2/platform/reference/scroll-api-changes>,
  <https://docs.f5.com/distributed-cloud/ves-concepts/rbac>,
  <https://docs.f5.com/distributed-cloud/how-to/user-mgmt/credentials/>

## Azure (`azure_logs`)

- Customer setup: a diagnostic setting that sends the logs to a Log Analytics workspace.
  Front Door: `FrontDoorAccessLog`, in the `AzureDiagnostics` table. Application Gateway: access and firewall logs in
  resource-specific mode (`AGWAccessLogs`, `AGWFirewallLogs`); the `AzureDiagnostics` mode of Application Gateway is
  not read. Ingestion is billed per GB.
- Credential: a Microsoft Entra app registration (client secret) with the Reader role on the workspace.
- Connection: `tenant_id`, `client_id`, `workspace_id`, `secret_env`. Service: `host`, optional `resource_id`.
- **Unverified**: the column names of Front Door (`hostName_s`, `userAgent_s`, ...), the `JA4Fingerprint` column of
  Application Gateway and the token scope. A missing column shows in "Test reading", except the host column, whose
  absence makes the query fail. The names are tables in `src/oaw/sources/azure_logs.py`.
- Requests: one query per six hours of history (28 for seven days) and a token per hour. A range with 100,000 rows
  or more is asked again in halves.
- Docs: <https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format>,
  <https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api>,
  <https://learn.microsoft.com/en-us/azure/frontdoor/monitor-front-door>,
  <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwaccesslogs>,
  <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwfirewalllogs>,
  <https://learn.microsoft.com/en-us/kusto/query/column-ifexists-function>

## AWS WAF (`aws_logs`)

- Customer setup: logging enabled on the web ACL, to a CloudWatch Logs group named `aws-waf-logs-*`. A log filter or
  redacted fields change what OAW sees, and OAW does not check for them: review them.
- Permissions: `logs:StartQuery`, `logs:GetQueryResults`, `logs:StopQuery` on that log group. The query operations
  are also mapped to `logs:FilterLogEvents` in the service authorization reference.
- Connection: `region`, `access_key_id`, `secret_env`. For temporary credentials the secret is
  `<secret access key>:<session token>`. Service: `log_group`, `host`.
- No response status: error rates, probing and origin failures are not computed, and the alert says so. An attack is
  then recognised only if it concentrates on a sensitive path and shows a second behaviour.
- **Unverified**: how Logs Insights treats a missing field (queries use `coalesce`) and the delivery delay (consider
  `delay_minutes = 10`). The User-Agent is parsed from the raw record; one containing a quote is cut there.
- Cost: AWS bills each query by the data it scans, including every window of the watch.
- Requests: one query per six hours of history (28 for seven days), each with one or more result calls.
- Docs: <https://docs.aws.amazon.com/waf/latest/developerguide/logging-cw-logs.html>,
  <https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>,
  <https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_StartQuery.html>,
  <https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_GetQueryResults.html>,
  <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>,
  <https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html>

## Not available

- Google Cloud Armor: <https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list>,
  <https://developers.google.com/identity/protocols/oauth2/service-account>
- Akamai: <https://techdocs.akamai.com/siem-integration/reference/api>,
  <https://techdocs.akamai.com/datastream2/docs/stream-logs>
- F5 BIG-IP:
  <https://techdocs.f5.com/en-us/bigip-15-0-0/big-ip-asm-implementations/logging-application-security-events.html>
- Imperva: <https://github.com/imperva/incapsula-logs-downloader>
- Fastly:
  <https://www.fastly.com/documentation/guides/next-gen-waf/data-storage-and-privacy/about-data-storage-and-privacy/>
- Cloudflare: <https://developers.cloudflare.com/analytics/graphql-api/limits/>
