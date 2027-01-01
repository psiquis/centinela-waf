"""Every text the server sends to be shown in the web interface, as a code plus parameters.

A ``Message`` is the English text (so logs, the CLI and notifications just use it) that also remembers
its ``code`` and ``params``, so the interface can translate it. To add a language, translate the codes
of ``CATALOG``; the English text stays as the fallback.
"""

from __future__ import annotations

from typing import Any

CATALOG: dict[str, str] = {
    "cloudflare_check_token": "Check that the token is valid and has the Zone Read and Analytics Read permissions.",
    "tenants_missing": "tenant {names} does not exist",
    "user_missing": "user {name} does not exist",
    "cloudflare_unconfirmed": "Cloudflare does not confirm that the rule was created",
    "analytics_unreadable": "the token cannot read the analytics of that domain",
    "analytics_missing": "that domain has no HTTP analytics available",
    "analytics_too_much": "more traffic per minute than Cloudflare analytics can return: use your SIEM logs",
    "analytics_unexpected": "unexpected response from Cloudflare Analytics",
    "response_unreadable": "unreadable response from {host}",
    "response_cut": "response cut short from {host}",
    "response_too_large": "response too large from {host}",
    "response_too_slow": "{host} is taking too long to answer",
    "window_records_over": "more than {maximum} records in one window",
    "range_too_slow": "reading that time range takes too long",
    "proposal_expired": "proposal {id} has already expired",
    "already_marked_applied": "rule {id} is already marked as applied by hand",
    "identifier_malformed": "{what} identifier not valid: use lowercase letters, numbers and hyphens",
    "tenant_missing": "tenant {name} does not exist",
    "tenant_reserved": 'tenant "{name}" is reserved',
    "connection_missing": "connection {name} of tenant {tenant} does not exist",
    "service_missing": "service {name} does not exist",
    "proposal_missing": "proposal {id} does not exist",
    "deployment_missing": "no such open deployment",
    "actor_missing": "no such known actor",
    "no_rule_to_approve": "this alert has no rule to approve",
    "language_not_valid": "language: options are {options}",
    "deploy_order_hint": "Check how this WAF orders its rules: no rule evaluated earlier may allow this traffic",
    "target_incomplete": "fill in where the rule goes before approving it: {fields}",
    "reason_required": "write a reason",
    "ticket_not_valid": "the ticket is at most 100 characters on one line",
    "manual_rule_overdue": "its term is over and it is still marked as in place",
    "history_withdraw_reminder": "reminder: the rule added by hand has to be removed",
    "no_records": "the last reading returned no records: check the query, the index and the domain field",
    "notice_user_added": "user {user} added with role {role} by {by}",
    "notice_user_role": "user {user} now has role {role}, changed by {by}",
    "notice_second_factor_off": "user {user} turned off their second factor",
    "notice_second_factor_reset": "the second factor of user {user} was turned off from the command line",
    "notice_recovery_code_used": "user {user} logged in with a recovery code instead of the authenticator app",
    "notice_second_factor_guessing": "several wrong second factor codes for user {user} after the right password: the password may be known to someone else",
    "notice_actor_added": "{service}: known actor added by {by} until {until}: {who}. Its traffic raises no alert",
    "notice_deployment": "{service}: deployment window of {hours} h opened by {by}: {why}. Changes of client version raise no alert",
    "notice_service_settings": "{service}: {what} changed by {by}",
    "notice_service_error": "{service}: it is not being watched because of an error, see the console",
    "notice_service_behind": "{service}: the watch is falling behind",
    "notice_service_back": "{service}: it is being watched again",
    "notice_alerts_not_notified": "{service} is no longer configured and {count} of its alerts were never notified: {ids}. They stay in the console",
    "notice_rule_unknown": "rule {id} in zone {zone} of {waf} carries the mark of this installation but is not in its database, as happens after restoring a backup or copying the database. It was left in place. See them with 'oaw unknown-rules' and remove one with 'oaw unknown-rules --remove {id} --person NAME --yes'",
    "notice_rule_withdrawn_late": "{service}: rule {id} stayed in the WAF {late} after its term was over, because the server was stopped or the WAF did not answer. It has now been withdrawn",
    "history_service_gone": "its service is no longer configured: it was not notified",
    "history_withdrawn_late": "removed from the WAF {late} after its term was over",
    "history_pending_too_old": "nobody decided in time and the figures are out of date",
    "history_approval_outdated": "the configuration changed after the approval: it has to be approved again",
    "approval_outdated": "the configuration changed since it was approved: review the rule and approve it again",
    "permission_server_only": "that permission can only be turned on in the server configuration file ({key})",
    "password_weak": "that password is too easy to guess: avoid repeated characters and your user name",
    "current_password_required": "enter your current password to make this change",
    "zone_not_visible": "this client's Cloudflare token cannot see that domain",
    "apply_needs_own_connection": "to create rules, the service needs a Cloudflare connection that belongs to this client",
    "zone_of_another_client": "that domain is already registered to another client",
    "remote_rejects_write": "{name} rejects the write with code {status}: the token needs Zone > Zone WAF: Edit",
    "remote_rejects_read": "{name} rejects reading the rules with code {status}: the token needs Zone > Zone WAF: Read or Edit",
    "too_many_downloads": "too many downloads in a short time: try again later",
    "expiry_required": "a known actor needs an expiry date no more than {days} days ahead",
    "deployment_already_open": "a deployment window is already open: close it before opening another",
    "since_out_of_range": "that date range is out of bounds",
    "insufficient_baseline": "the history holds {total} requests; {minimum} are needed",
    "low_window_traffic": "not enough traffic in the window",
    "not_hostile": "the traffic has changed, but it does not behave like an attack",
    "no_safe_combination": "no combination covers the attack without touching legitimate traffic",
    "waf_cannot_express": "the target WAF cannot express the conditions that set the attack apart",
    "condition_ja4": "the JA4 fingerprint",
    "condition_asn": "the network (ASN)",
    "condition_ua": "the User-Agent",
    "condition_method": "the method",
    "condition_path": "the path",
    "conditions_and": "{first} and {second}",
    "waf_cannot_express_condition": "this WAF cannot express {condition}, which is what tells this traffic apart",
    "waf_no_identity": "on this WAF most attacks will raise an alert without a rule",
    "deploy_order_cloudflare": (
        "Rules run in the order of the list and a block or a challenge ends the evaluation: place it before any rule that skips or allows this traffic"
    ),
    "deploy_order_aws": (
        "By Priority, lowest number first, and Allow or Block end the evaluation: give it a free number lower than that of any rule that allows this traffic"
    ),
    "deploy_order_azure_fd": (
        "By priority number, lowest first, and any action but Log ends the evaluation: give it a free number lower than that of any rule that allows or blocks this traffic"
    ),
    "deploy_order_azure_appgw": (
        "By priority from 1 to 100, lowest first, and any action but Log ends the evaluation: give it a free number lower than that of any rule that allows or blocks this traffic"
    ),
    "deploy_order_akamai": (
        "This rule carries no position number: set its action in the security policy and check that no IP or network list of that policy lets this traffic through first"
    ),
    "deploy_order_f5_xc": (
        "Rules are evaluated in order and the first match decides: put it after the blocking rules and before the one that allows the rest"
    ),
    "deploy_order_imperva": (
        "The order in which Imperva evaluates rules and policies was not confirmed: check that no allow list or exception of the site lets this traffic through"
    ),
    "deploy_order_fastly": (
        "Request rules carry no position number: check that no rule with an allow action matches this traffic"
    ),
    "deploy_order_gcp_armor": (
        "By priority number, lowest first, and the first match decides: give it a free number lower than that of any allow rule for this traffic"
    ),
    "deploy_order_f5_bigip": (
        "Check the order of the iRules of the virtual server: another one that responds or redirects earlier keeps this one from acting"
    ),
    "warn_gcp_no_has": (
        "With five conditions there is no room for has(): on a request without User-Agent the reference says the expression returns an error."
    ),
    "waf_options_not_a_table": "The WAF options do not have the expected format.",
    "waf_option_not_valid": "Some option is not valid for that WAF.",
    "waf_action_not_valid": "The rule action is not valid for that WAF.",
    "waf_priority_out_of_range": "The rule priority must be a whole number between {minimum} and {maximum}.",
    "waf_asn_lists_not_valid": "The Akamai ASN lists are not valid: ASN number and list identifier.",
    "waf_condition_not_expressible": "This WAF cannot express some condition of the rule exactly.",
    "target_not_a_table": "The deployment target does not have the expected format.",
    "target_unknown_field": "The deployment target has a field this WAF does not use.",
    "target_field_not_valid": "Deployment target: the value of {field} is not valid.",
    "target_cloudfront_region": "Deployment target: with the CLOUDFRONT scope the region is us-east-1.",
    "target_arn_mismatch": "Deployment target: the ARN does not match the scope or the region.",
    "deploy_path_cloudflare": "Cloudflare dashboard > the zone > Security > Security rules > Create rule > Custom rules",
    "deploy_path_aws": "AWS console > AWS WAF > Web ACLs (Resources & protection packs in the new console) > the web ACL > Rules > Add rules > Add my own rules and rule groups > Rule builder > Rule JSON editor",
    "deploy_path_azure_fd": (
        'Azure portal > Web Application Firewall policies > the policy > Custom rules. By API, where the JSON goes as it is: read the policy with az rest --method get --url "/subscriptions/<subscription ID>/resourceGroups/<resource group>/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/<policy>?api-version=2026-04-01", add the rule to the list properties.customRules.rules, and send the whole policy back with az rest --method put, the same URL and --body @policy.json'
    ),
    "deploy_path_akamai": "Akamai Control Center > Security Configurations > the configuration > Custom Rules, then set its action in the security policy and activate",
    "deploy_path_f5_xc": "F5 Distributed Cloud Console > Multi-Cloud App Connect > the namespace > Security > Service Policies > Service Policies > the policy > Custom Rule List",
    "deploy_path_unknown": "The service is no longer in the configuration: there is no path to show.",
    "deploy_how_direct": "Open Autonomous WAF can create it in Cloudflare once a person approves it, or you can add it by hand. Creation is experimental: against the real Cloudflare API it has been tried once, with a managed_challenge rule on one zone, withdrawn seconds later.",
    "deploy_how_cloudflare": "Copy or download the rule and add it by hand: Open Autonomous WAF cannot create it for this service now.",
    "deploy_how_manual": "A person adds it: for this WAF Open Autonomous WAF only proposes the rule.",
    "deploy_how_no_rule": "No rule is proposed for this alert: there is nothing to create.",
    "deploy_how_unknown": "The service is no longer in the configuration.",
    "deploy_effect_logs": "It only records the matching requests. Nobody is blocked.",
    "deploy_effect_challenge": "Whoever matches the rule is asked to pass a check.",
    "deploy_effect_block": "Every request that matches is blocked.",
    "deploy_effect_f5_log": (
        "It only logs, as long as Log Rule Evaluation is ticked on the saved rule. Without the tick, matching traffic skips the rest of that service policy, later DENY rules included."
    ),
    "deploy_effect_unknown": "Its effect is not known.",
    "deploy_remove_direct": "OAW withdraws it on {date}, or earlier if the alert is closed. The server has to be running.",
    "deploy_remove_either": "If OAW creates it, OAW withdraws it on {date}. If you add it by hand, remove it yourself on that date.",
    "deploy_remove_either_pending": "If OAW creates it, it withdraws it {hours} hours after approval or when the alert is closed. If you add it by hand, remove it yourself.",
    "deploy_remove_by_hand": "OAW does not remove it: remove it yourself on {date}, or earlier if the attack stops.",
    "deploy_remove_after_approval": "OAW does not remove it: remove it yourself {hours} hours after approving it, or earlier if the attack stops.",
    "deploy_remove_now_manual": "It was added by hand and the alert is closed: remove it from the WAF now and mark it as withdrawn.",
    "deploy_remove_now_direct": "The alert is closed: OAW is withdrawing it. If it cannot, remove it by hand.",
    "deploy_remove_closed": "The alert is closed: there is nothing to apply.",
    "deploy_remove_no_rule": "There is no rule to deploy.",
    "deploy_end_date_in_rule": "The rule text also carries an end date; whether the product honors it has not been tried.",
    "tenant_exists": "tenant {name} already exists",
    "connection_exists": "connection {name} already exists",
    "service_exists": "service {name} already exists",
    "connection_removed": "connection {name} has been removed",
    "already_decided": "this alert has already been decided",
    "warn_cloudflare_log_needs_enterprise": "It only logs. The log action needs an Enterprise plan; without one, Cloudflare rejects it.",
    "warn_cloudflare_challenge": "Managed challenge affects visitors. With an Enterprise plan you can start with log.",
    "warn_cloudflare_block": "Block cuts requests off from the first moment.",
    "warn_cloudflare_ja4_needs_bot_management": (
        "The JA4 field needs Bot Management on an Enterprise plan. It can be empty (plain HTTP, resumed TLS sessions, some Worker subrequests, or when Bot Management is skipped for the request), and then the rule does not match."
    ),
    "warn_cloudflare_challenge_breaks_api": "AJAX and fetch requests and API clients cannot solve a challenge: for them it works as a block.",
    "warn_cloudflare_rule_quota": "Custom rules per zone depend on the plan (Free 5, Pro 20, Business 100, Enterprise 1,000). A new rule goes last: an earlier Block or Skip rule can stop a request before it gets to this one.",
    "warn_aws_priority": "The rule goes with Priority {priority}: check that it is free in your web ACL. Lower numbers run first, and an earlier Allow or Block ends the evaluation.",
    "warn_aws_challenge": "Only a browser loading a page can solve Challenge or CAPTCHA: XHR, fetch and API requests without a valid token are stopped. AWS charges extra for these actions.",
    "warn_aws_block": "Block answers 403 from the first moment.",
    "warn_aws_ja4": "JA4 matching exists only on CloudFront, Application Load Balancer and ELB for Envoy, and needs web ACL logging turned on.",
    "warn_aws_forwarded_ip": "The ASN is that of the address that connects to AWS. Behind another CDN or proxy it would be theirs: add ForwardedIPConfig to AsnMatchStatement before relying on the rule.",
    "warn_aws_searchstring": "SearchString is plain text, as the console JSON editor and the SDKs take it; the raw API expects base64, and AWS CLI v2 may too. UpdateWebACL replaces the whole list of rules: read it first.",
    "warn_azure_asnmatch_api": (
        "AsnMatch needs Front Door Premium. The rule was written against API version 2026-04-01: which earlier versions accept the operator is not verified."
    ),
    "warn_azure_ja4": (
        "JA4 needs Front Door Premium. The rule was written against API version 2026-04-01: which earlier versions accept it is not verified. Check in the WAF log that it matches."
    ),
    "warn_azure_remoteaddr": "RemoteAddr follows the X-Forwarded-For header, which a client can fill in. If nothing trusted sits in front of Front Door, consider ip_source = SocketAddr.",
    "warn_azure_socketaddr": "SocketAddr is the address that connects to Front Door. The history uses the client address: behind another CDN or proxy they differ, and then this rule is not the one replayed.",
    "warn_azure_case": "Microsoft does not say whether Contains tells upper case from lower case: check in the WAF log what it matches.",
    "warn_azure_cli": "The documented az network front-door waf-policy commands do not offer this operator or action: use the API or a template.",
    "warn_azure_order": "Priority {priority}: check that it is free and ahead of any rule that allows or blocks this traffic, and that the policy is associated with the affected domain or route.",
    "warn_azure_whole_policy": (
        "This is one element of properties.customRules.rules. Through the API the whole policy is written again: read it first."
    ),
    "warn_azure_prevention": "The action applies only if the policy is in Prevention mode; in Detection mode matches are only logged.",
    "warn_azure_captcha": (
        "Only a person in a browser can solve a CAPTCHA: AJAX and API requests are not supported. It needs Front Door Premium, and a first request with a body over 64 KB is blocked."
    ),
    "warn_azure_jschallenge": "The JavaScript challenge needs Front Door Premium and AJAX and API requests cannot pass it. A first request with a body over 64 KB is blocked.",
    "warn_azure_block": "Block cuts requests off as soon as the policy is in Prevention mode.",
    "warn_akamai_activate": "It does nothing until you set its action to alert in the security policy and activate the configuration version (staging first); an active version may have to be cloned before. The end date disables the rule: delete it anyway.",
    "warn_akamai_ua": "The User-Agent value uses * wildcards and is case-sensitive: check on staging that it matches what was replayed.",
    "warn_akamai_asn_lists_ignored": "The asn_lists option is no longer used: the rule names the network with asNumberMatch. Remove the option.",
    "warn_f5_deny": (
        "This rule blocks from the first moment. It carries no log_rule_evaluation: leave Log Rule Evaluation off."
    ),
    "warn_f5_deny_test_first": "Try it on a pre-production load balancer first.",
    "warn_f5_log_rule_evaluation": (
        "The JSON sets log_rule_evaluation: check that Log Rule Evaluation shows as ticked on the saved rule. Warning: without it, NEXT_POLICY makes matching traffic skip the rest of the policy, later DENY rules included."
    ),
    "warn_f5_one_rule_policy": "Never apply a policy that holds only this rule: what no rule matches is denied. Add it to the existing policy, after the blocking rules and before the one that allows the rest.",
    "warn_f5_unverified_json": (
        "The JSON has not been tried against F5. Three names rest on a single source each: log_rule_evaluation (Terraform provider), ja4_tls_fingerprint (API reference) and the action text NEXT_POLICY (the console calls it Next Policy). challenge_action, which the Terraform provider marks as required, is left out because its values are not documented. Compare every condition, the actions and the expiration date with the console before saving."
    ),
    "warn_f5_ua_case": "The User-Agent regular expression is assumed to be case-sensitive; F5 does not say so clearly.",
    "waf_where_cloudflare": "In the Cloudflare dashboard, under My Profile > API Tokens. Create a custom token.",
    "waf_where_aws": "The rule is pasted into the JSON editor of your web ACL.",
    "waf_where_azure_fd": "The rule goes into the custom rules of your WAF policy.",
    "waf_where_akamai": "The rule goes into the custom rules of your security configuration.",
    "waf_where_f5_xc": "The rule goes into the Custom Rule List of a service policy.",
    "waf_where_imperva": "The rule goes into the custom rules of the site.",
    "waf_where_fastly": "The rule goes into the rules of your Next-Gen WAF workspace.",
    "waf_where_gcp_armor": "The rule goes into a Cloud Armor security policy attached to your backend service.",
    "waf_where_azure_appgw": "The rule goes into the custom rules of the WAF policy of your Application Gateway.",
    "waf_where_f5_bigip": "The rule is an iRule attached to the virtual server.",
    "deploy_path_imperva": (
        "Imperva Cloud Security Console > Application > Websites > the site > Security > Rules > Add Rule (paste the value of filter in the editor; name and action as in the JSON)"
    ),
    "deploy_path_fastly": "Fastly control panel > Security > Next-Gen WAF > Rules > the workspace > Add workspace rule",
    "deploy_path_gcp_armor": "Google Cloud console > Cloud Armor policies > the policy > Rules > Add rule > Advanced mode",
    "deploy_path_azure_appgw": (
        'Azure portal > Web Application Firewall policies > the policy > Custom rules > Add custom rule, filling in name, priority, rule type Match, each condition (variable, selector, operator, value) and the action as in the JSON. Or by API: read the policy with az rest --method get --url "/subscriptions/<subscription ID>/resourceGroups/<resource group>/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/<policy>?api-version=2026-05-01", add the rule to the list properties.customRules, and send the whole policy back with az rest --method put, the same URL and --body @policy.json'
    ),
    "deploy_path_f5_bigip": "BIG-IP > Local Traffic > Virtual Servers > iRules > iRule List to create it; then the virtual server > Resources > iRules > Manage",
    "deploy_effect_signal": "It only tags the matching requests with a signal. Nobody is blocked.",
    "deploy_effect_preview": "Preview: nothing is enforced. Cloud Armor only notes in its logs what matched.",
    "target_gcp_region": "Deployment target: a global policy has no region.",
    "warn_imperva_no_expiry": "The rule does not expire: delete it by hand.",
    "warn_imperva_matching": (
        "Not verified: the order in which rules and policies are evaluated, and whether your plan needs an add-on for security rules. Review the matches with the alert action first."
    ),
    "warn_imperva_method": "Imperva's examples do not show the method {method}: check that the rule editor accepts it.",
    "warn_imperva_captcha": "CAPTCHA is shown inside an HTML page: it does not work for API or XHR requests.",
    "warn_imperva_block": "Block cuts requests off from the first moment. Try the alert action first.",
    "warn_fastly_workspace": "Replace <WORKSPACE_ID> with the ID of your workspace.",
    "warn_fastly_signal": 'Create the signal "{name}" first (in the console, or with POST /ngwaf/v1/workspaces/<WORKSPACE_ID>/signals): the rule only tags requests with {signal}; search for that signal. Request rules have no log-only action.',
    "warn_fastly_challenge": "The browser challenge breaks API logins and other clients that are not browsers. It depends on your platform and package, and its effect with the workspace in log mode is not verified.",
    "warn_fastly_block": "With the workspace in Blocking mode, block acts at once; in Not blocking mode it blocks nothing.",
    "warn_fastly_expiry": "The rule is disabled on its end date but stays listed: delete it, and the signal if you created one.",
    "warn_fastly_case": "Values are case sensitive.",
    "warn_fastly_ua_field": "The API name of the User-Agent field, user_agent, comes from Fastly's agent toolkit and not from the API reference: check that the workspace accepts it.",
    "warn_fastly_path": "Not verified: whether the * of the path also covers /, and whether path leaves out the query string.",
    "warn_gcp_priority": "Choose a free priority, lower in number than any allow rule that matches this traffic.",
    "warn_gcp_console": (
        "The JSON is the body of the addRule API call. In the console, paste only the value of expression and set action, priority and preview by hand."
    ),
    "warn_gcp_no_expiry": "The rule does not expire: remove it by hand.",
    "warn_gcp_preview_logging": "To see preview matches, turn on request logging on the backend service. A match is logged only if the rule would have taken priority over the one enforced.",
    "warn_gcp_challenge": "The reCAPTCHA redirect needs a global backend security policy and a browser: it breaks APIs and mobile apps. Use your own reCAPTCHA site key.",
    "warn_gcp_block": "Block is enforced at once: try it in preview first.",
    "warn_gcp_ja4": (
        "JA4 exists only in global backend policies: Google documents JA3 only for regional ones, and edge policies have no fingerprint. It is empty on plain HTTP, and then the rule does not match."
    ),
    "warn_gcp_ja4_regional": (
        "This service points at a regional policy, and Google documents JA3 only for regional load balancers: this JA4 condition may be rejected or never match. Use a global backend policy, or leave ja4 out of the conditions of the service."
    ),
    "warn_gcp_ua": (
        "Cloud Armor's reference implies that the comparison is case sensitive (it recommends lower() to catch variants) but does not say so."
    ),
    "warn_gcp_path": (
        "Not verified: that request.path leaves out the query string. The reference implies that the comparison is case sensitive, and the path is not normalized: encoded forms of it do not match."
    ),
    "warn_gcp_escaping": (
        "A value has quotes, backslashes or unusual characters, and Cloud Armor's reference does not describe escape sequences: validate the expression before saving."
    ),
    "warn_gcp_unverified": "Not verified: whether any condition needs the Cloud Armor Enterprise tier, and how long a change takes to apply.",
    "warn_azure_appgw_priority": "Choose a free priority between 1 and 100, lower in number than any Allow rule that matches this traffic.",
    "warn_azure_appgw_policy": "The policy only acts on the gateway, listener or path it is associated with. The rule does not expire: remove it by hand. An update by API rewrites the whole policy, so send back what you read.",
    "warn_azure_appgw_jschallenge": "JavaScript challenge is in preview: it does not work for API or AJAX requests, and it blocks a first request with a body over 128 KB.",
    "warn_azure_appgw_prevention": "This action only takes effect with the policy in Prevention mode; in Detection mode matches are only logged.",
    "warn_azure_appgw_path": "Microsoft does not document what RequestUri contains in a custom rule: check in the log that the path condition matches before blocking.",
    "warn_azure_appgw_case": "Not verified: whether the comparison is case sensitive, and how long a change takes to apply.",
    "warn_f5_bigip_untested": "This is code on the data path, generated and never run on a BIG-IP: put it through change control and try it on a non-production virtual server. Not verified: its order with other iRules and with Advanced WAF enforcement, and the menu names of your version.",
    "warn_f5_bigip_attach": "Attach it keeping the iRules the virtual server already has; never replace the list. On a high availability pair, sync the device group. With AS3, add it through the declaration.",
    "warn_f5_bigip_expiry": "The iRule stops matching on its end date (its clock seconds check was not confirmed in F5 documentation) but stays attached: remove it.",
    "warn_f5_bigip_block": "Block acts at once: try the log action first. HTTP::respond fails if another iRule has already answered the request.",
    "warn_f5_bigip_log": "Many matches fill /var/log/ltm: F5 suggests high-speed logging for volume.",
    "warn_f5_bigip_ua": "The User-Agent comparison is case sensitive, and with repeated headers only the last one is checked.",
    "warn_f5_bigip_method": (
        "F5's example shows HTTP::method in upper case, but nothing states it: check that the rule matches."
    ),
    "warn_f5_bigip_path": "The path is compared as received, without the query string: //login or encoded forms do not match. F5 does not state whether starts_with is case sensitive.",
    "warn_f5_bigip_non_ascii": "A value has non-ASCII characters and F5 does not document how headers and paths are encoded: the rule may not match.",
    "channel_address_missing": "The address of the {kind} channel is missing.",
    "channel_signing_key_missing": "The key used to sign notifications is missing.",
    "single_client_hint": "as almost everything comes from a single IP, a per-IP rate limit fits better",
    "few_clients_hint": "as almost everything comes from very few IPs, a per-IP rate limit fits better",
    "deployment_in_progress": "there is a deployment in progress",
    "would_touch_known_actor": "the rule would touch a known actor",
    "llm_says_legitimate": "the model believes the traffic is legitimate",
    "window_too_large": "window not analyzed because of its volume: possible volumetric attack",
    "window_unreadable": "window not analyzed: too many unreadable records",
    "rule_hits_visitors": "the only combination that fits would hit people who are browsing the site, loading its static files",
    "crawler_network": "the traffic comes from the network of a known crawler: check it before blocking it",
    "not_confirmed_recent_days": "the rule that fits the older days of the history matches too much of the most recent ones, which were kept apart to check it",
    "no_history_common": "the only combination that fits was never seen before, and on this site traffic never seen in those fields arrives every day: its absence from the history proves nothing",
    "new_client_version": "a client never seen, on the usual networks, that fails without probing: a new version of an app or a browser looks the same, and the history cannot tell them apart",
    "shared_network": "one network with many addresses and a common browser, probably an office or a mobile operator: a rule would hit all of them",
    "no_identity": "this source has no ASN or JA4: alerts only, a rule can rarely be proposed",
    "no_waf_action": "this source does not say what the WAF already blocked, so blocked requests may raise alerts again",
    "history_still_pending": "still pending and the traffic continues",
    "history_term_over": "the approved term is over",
    "history_in_waf": "in the WAF",
    "history_creating": "the rule is about to be created in the WAF",
    "history_confirmed": "confirmed when checking the WAF",
    "history_withdrawn": "removed from the WAF",
    "history_never_created": "the rule was never created",
    "history_should_not_be_there": "it should not have been in the WAF",
    "history_added_manually": "added to the WAF by hand",
    "history_removed_manually": "removed from the WAF by hand",
    "history_known_actor": "known actor: {note}",
    "volume_requests": "requests have multiplied by {factor} compared with the same hour on other days",
    "volume_requests_path": "requests to {path} have multiplied by {factor} compared with the same hour on other days",
    "volume_errors_path": "failures on {path} have multiplied by {factor} compared with the same hour on other days",
    "source_name_cloudflare": "Cloudflare analytics",
    "source_name_opensearch": "OpenSearch, Wazuh or Elastic",
    "source_summary_cloudflare": "No SIEM. Sampled data, for trying it out",
    "source_where_cloudflare": "Use the same token you entered for Cloudflare.",
    "source_summary_splunk": "Search API, port 8089",
    "source_where_splunk": "Settings > Tokens. The user only needs to read the WAF index.",
    "source_summary_opensearch": "Search API, port 9200",
    "source_where_opensearch": "A user with read access to the WAF index.",
    "source_summary_xsiam": "XQL query API",
    "source_where_xsiam": "Settings > Configurations > API Keys. You need the key and its identifier.",
    "connection_secret_missing": "The connection secret is missing.",
    "connection_query_missing": "The SIEM query is missing.",
    "connection_index_missing": "The index is missing.",
    "connection_url_missing": "The connection address is missing.",
    "connection_key_id_missing": "The key identifier is missing.",
    "connection_zone_missing": "The Cloudflare domain has not been chosen.",
    "connection_data_missing": "The log connection is missing a value.",
    "source_type_not_valid": "The log source is not valid.",
    "field_format_not_valid": "The field format is not valid.",
    "source_without_query": "That source does not use a query.",
    "index_required": "give the index or dataset, only with letters, numbers and . _ * : -",
    "domain_not_valid": "domain not valid: {domain}",
    "domain_field_required": "give the domain field in the log",
    "template_unverified": "Not verified against the product: check the field names.",
    "template_note_aws_alb": "These are the columns of the Athena table, not what Splunk or OpenSearch ingestion produces: check each name. AWS WAF logs do not carry the response status.",
    "template_note_azure_fd": "The WAF action goes in another log (FrontDoorWebApplicationFirewallLog): to use it the two have to be joined.",
    "template_name_aws_alb": "AWS ALB (Athena column names)",
    "template_name_cloudfront": "AWS CloudFront (W3C log field names)",
    "template_note_cloudfront": "These are the field names of the log files themselves: a SIEM that ingests them usually renames them.",
    "template_name_normalized": "Already normalized names",
    "connection_not_allowed": "Connecting to {host} is not allowed: {reason}.",
    "address_is_cloud_metadata": "it is the cloud metadata service",
    "address_is_link_local": "it is a link-local or cloud metadata address",
    "address_is_internal": "it is an internal address. Whoever administers the server can allow it in [network] allowed",
    "url_not_valid": "The address is not valid: it must start with https:// and include the server name.",
    "url_has_credentials": "Do not put a user name or key in the address: each has its own field.",
    "url_has_query": 'The address cannot contain "?" or "#".',
    "url_https_only": '{host}: only https is accepted. On a trusted network, turn on "Allow unencrypted connection".',
    "check_credentials": "Check that the credentials are valid and have permission.",
    "remote_rejects_credentials": "{name} rejects the credentials ({status}). {detail}",
    "remote_no_credit": "{name} answers that the account or the key has no credit left (402).",
    "remote_not_found": "{name} answers that the address does not exist (404). Check it.",
    "remote_rate_limited": "{name} is rate limiting requests (429). Try again in a few minutes.",
    "remote_server_error": "{name} has an internal error ({status}).",
    "remote_refused": "{name} did not accept the request ({status}). The detail is in the server log.",
    "remote_unreachable": "Cannot connect to {name}. Check the address, the network and the certificate.",
    "llm_no_json": "the model did not return the requested JSON",
    "llm_bad_verdict": "the model returned a verdict that is not valid",
    "llm_bad_server_response": "unexpected response from the model server",
    "llm_incomplete": "the model did not finish the answer ({reason})",
    "llm_bad_response": "unexpected response from the LLM",
    "llm_bad_field": "the answer of the model is not valid: {field}",
    "llm_too_long": "the answer of the model is too long",
    "llm_other_verdict": "the text of the model contradicts the verdict of the panel",
    "llm_not_grounded": "the model quoted figures that are not in the data, or an address or a command",
    "reviewer_no_answer": "did not answer",
    "reviewer_timeout": "did not answer in {seconds} s",
    "panel_role_traffic": "traffic analyst",
    "panel_role_advocate": "customer advocate",
    "panel_role_rule": "rule engineer",
    "panel_role_writer": "report writer",
    "panel_running": "the reviewers are still reading the alert",
    "panel_interrupted": "the review was interrupted: there is no opinion of the panel",
    "panel_nobody": "no reviewer answered",
    "panel_too_few": "only {answered} reviewer answered, and at least 2 are needed",
    "panel_no_majority": "there is no majority: attack {attack}, legitimate {benign}, unsure {unsure}",
    "panel_verdict_attack": "{votes} of {answered} reviewers say it is an attack",
    "panel_verdict_benign": "{votes} of {answered} reviewers say it is legitimate traffic",
    "panel_verdict_unsure": "{votes} of {answered} reviewers cannot tell",
    "panel_weighted": "votes weighted by how often each reviewer agreed with your analysts",
    "panel_confidence_high": "high confidence: they all agree and the figures of the engine are strong",
    "panel_confidence_medium": "medium confidence: the agreement or the figures of the engine leave some doubt",
    "panel_confidence_low": "low confidence: the reviewers do not agree or the evidence is weak",
    "panel_advice_benign": "the panel believes the traffic is legitimate",
    "panel_advice_rule": "the {role} rejects the rule",
    "panel_advice_rule_unchecked": "the {role} rejects the rule, but none of its reasons passed the check",
    "panel_advises_against": "The review panel advises against this rule: one person has to approve it and another one create it.",
    "panel_gave_no_opinion": "The review panel gave no opinion on this rule: one person has to approve it and another one create it.",
    "panel_still_running": "The review panel is still reading this alert: the rule can be created when it finishes.",
    "history_panel": "review panel: {why}",
    "history_panel_against": "review panel: {why}. It advises against the rule",
    "model_provider_not_valid": "Choose a model provider: {options}.",
    "model_secret_missing": "The key of the model provider is missing.",
    "model_connection_missing": "model connection {name} does not exist",
    "model_connection_exists": "model connection {name} already exists",
    "model_connection_in_use": "An agent uses this connection: assign it another one first.",
    "model_connection_from_file": "That connection is in the server configuration file: change it there.",
    "model_list_missing": "This server does not list its models. Give it to an agent with the name of a model, save and test again.",
    "model_name_not_valid": "Choose a model for each role that has a connection.",
    "agents_not_valid": "The list of agents is not valid: it needs the four roles, each with its connection and model or empty.",
    "notice_models": "model settings changed by {by}: {what}",
    "debate_attack": "Argues that it is an attack",
    "debate_legitimate": "Argues that it is legitimate",
    "config_window_range": "The window must be between {minimum} and {maximum} minutes.",
    "config_delay_range": "The log delay must be between {minimum} and {maximum} minutes.",
    "config_baseline_days_range": "History days must be between {minimum} and {maximum}.",
    "config_min_baseline_days_range": "Minimum history days must be between {minimum} and {maximum}.",
    "config_max_events_range": "The maximum number of records per window must be between {minimum} and {maximum}.",
    "config_threshold_range": "A detection setting must be between {minimum} and {maximum}.",
    "config_paths_not_valid": "Some of the other known paths is not valid: each one starts with / and has no spaces.",
    "config_sensitive_paths_not_valid": "Some sensitive path is not valid: each one starts with / and has no spaces.",
    "config_ua_tokens_not_valid": "Some browser or tool name is not valid.",
    "config_unknown_data": "Some data sent was not recognized.",
    "config_bad_format": "Some value is not in the expected format.",
    "config_value_not_valid": "Some value is not valid.",
    "config_boolean": "A permission must be either yes or no.",
    "actor_asn_number": "The ASN must be a number.",
    "actor_ua_not_valid": "The User-Agent text is not valid.",
    "actor_needs_network_or_ua": "Give the network (ASN), the User-Agent or both.",
    "actor_ua_too_short": "The User-Agent text is too short to identify anyone.",
    "actor_ua_any_browser": "Any browser carries that text: add the network (ASN) or be more specific.",
    "actor_note_required": "Say who it is, in under 200 characters.",
    "actor_expiry_format": "Write the expiry date like 2027-01-31.",
    "rule_not_compilable": "With those options no rule can be written for that WAF.",
    "service_id_not_valid": "The service identifier is not valid: use lowercase letters, numbers and hyphens.",
    "choose_waf": "Choose a WAF: {names}.",
    "log_field_format_not_valid": "The format of the log fields is not valid.",
    "log_field_names_text": "Log field names must be text.",
    "path_root_matches_all": 'The path "/" matches everything: give specific paths.',
    "waf_condition_not_supported": "That WAF does not support some of the conditions requested for the rule.",
    "exception_not_valid": "Some exception is not valid.",
    "zone_not_valid": "The chosen Cloudflare domain is not valid: search for it again and pick it from the list.",
    "window_must_divide_day": "The window must divide the day into equal parts: 10, 15, 30 or 60 minutes, for example.",
    "block_needs_permission": "To request a rule that blocks, the service has to allow blocking explicitly.",
    "too_many_actors": "Known actors are a list of at most {maximum}.",
    "secret_name_taken": "That identifier would give the same secret name as another one already registered: choose another.",
    "secret_not_saved": "The secret cannot be saved.",
    "secret_empty_or_multiline": "The secret cannot be empty or contain line breaks.",
    "text_required": "The {field} is required and takes at most {maximum} characters.",
    "channels_bad_format": "The notification channels do not have the expected format.",
    "channel_type_not_valid": "The notification channel must be console, Teams, Slack or webhook.",
    "channel_needs_address": "The address of the {kind} notification is missing.",
    "channel_secret_not_saved": "The notification secret cannot be saved.",
    "connection_type_choose": "Choose a connection type: Cloudflare, Splunk, Cortex XSIAM or OpenSearch.",
    "connection_url_required": "Enter the address of the connection.",
    "connection_url_not_valid": "The address of the connection is not valid.",
    "service_bad_format": "The service configuration does not have the expected format.",
    "service_needs_connection": "Choose the connection the logs come from.",
    "waf_connection_only_cloudflare": "The connection used to create rules is only valid if both the WAF and the connection are Cloudflare.",
    "service_values_not_valid": "Some values in the service configuration are not valid.",
    "password_length": "the password must be between {minimum} and {maximum} characters",
    "role_not_valid": "The role is not valid: choose administrator, analyst or read-only.",
    "tenants_not_a_list": "Clients must be given as a list.",
    "username_not_valid": "user name not valid: use lowercase letters, numbers and . _ @ -",
    "user_exists": "user {name} already exists",
    "last_admin": "this is the last active administrator: register another one first",
    "current_password_wrong": "the current password is not correct, or you have to wait a few minutes before trying again",
    "new_password_same": "the new password has to be different from the current one",
    "account_changed": "the account has changed in the meantime: try again",
    "unexpected_failure": "unexpected failure ({kind})",
    "window_too_many_records": "There are more than {maximum} records in one window: group them in the SIEM query.",
    "siem_too_slow": "The SIEM takes too long to deliver a window.",
    "origin_failing": "The origin is failing: {percent}% of 5xx responses in the last hour.",
    "history_days_missing": "not enough days of history",
    "waf_token_missing": "The {provider} token is missing: check the connection or the server configuration.",
    "service_gone": "The service is no longer registered.",
    "apply_needs_provider_and_domain": "Creating the rule from Open Autonomous WAF only works with {names} and with the chosen domain.",
    "apply_disabled_server": "Rule creation in Cloudflare is turned off on this server.",
    "apply_disabled_service": "Open Autonomous WAF does not create rules for this service: copy the rule into the WAF.",
    "apply_blocks_not_allowed": 'The action "{action}" blocks, and this service does not allow blocking.',
    "apply_visible_not_allowed": 'Visitors would notice the action "{action}", and this service does not allow that: copy the rule into the WAF.',
    "apply_not_possible": "the rule cannot be created: {why}",
    "apply_needs_second_person": "This service asks for dual approval: approve it and have another person create the rule.",
    "apply_by_another_person": "This service asks for dual approval: another person has to create the rule.",
    "mark_applied_only_approved": "Only an approved rule that is not on record as in place can be marked as applied.",
    "mark_withdrawn_only_manual": "Only a rule that was marked as applied by hand can be marked as withdrawn.",
    "note_length": "the note must be between 1 and {maximum} characters",
    "service_gone_no_rule": "The service {service} is no longer registered: its rule cannot be generated.",
    "configuration_not_valid": "configuration not valid ({kind})",
    "service_timeout": "the service did not finish within its time limit",
    "read_missing_fields": "{invalid} of {total} records without method, path or status: check the fields",
    "read_missing_fields_detail": "{invalid} of {total} records without method, path or status: check the fields. Missing: {missing}",
    "long_stop": "There was a stop: {hours} hours have been loaded as history without being analyzed.",
    "history_load_failed": "cannot load the history: {why}",
    "bad_credentials": "wrong user or password",
    "totp_required": "the code of your authenticator app is needed",
    "totp_code_wrong": "that code is not valid: check the clock of your device and use a new one",
    "totp_not_started": "start the set-up of the second factor first",
    "totp_already_on": "the second factor is already on: turn it off before setting it up again",
    "totp_setup_expired": "the set-up was started too long ago: start it again",
    "totp_too_many": "too many wrong codes for this account: wait a few minutes or use a recovery code",
    "too_many_attempts": "too many failed attempts: wait a few minutes",
    "token_not_valid": "that API token is not valid",
    "token_cannot_apply": "an API token cannot create a rule in a WAF: approve it and have a person create it from the console",
    "token_cannot_withdraw": "an API token cannot close an alert whose rule is in a WAF, because that withdraws the rule: a person has to do it from the console",
    "token_actor_days": "with an API token a known actor can last {days} days at most",
    "token_deployment_hours": "with an API token a deployment window can last {hours} hours at most",
    "notice_token_decide": "user {user} created an API token that can decide on alerts: {name} ({id})",
    "token_not_allowed": "an API token cannot do that: sign in to the console",
    "token_read_only": "this API token can only read: create one that can decide",
    "token_rate": "too many requests with this API token: at most {maximum} a minute",
    "two_credentials": "send the session cookie or an API token, not both",
    "token_name": "give the token a name of up to {maximum} characters",
    "token_scope": "what the token can do is not valid. Options: {options}",
    "token_days": "the token has to expire in 1 to {maximum} days",
    "token_too_many": "you already have {maximum} tokens in force: revoke one first",
    "token_missing": "that API token does not exist",
    "too_many_logins": "too many people are logging in at once: try again",
    "login_required": "you have to sign in",
    "field_text_length": "{field}: enter a text of at most {maximum} characters.",
    "field_expects_boolean": "{field}: true or false was expected.",
    "field_expects_text": "{field}: a text was expected.",
    "field_expects_list": "{field}: a list was expected.",
    "field_expects_object": "{field}: an object was expected.",
    "identifier_not_valid": "{what} identifier not valid: use lowercase letters, numbers and hyphens",
    "not_found": "not found",
    "filter_number": "{filter} must be a number.",
    "admin_required": "you need to be an administrator",
    "internal_error": "internal error",
    "configuration_unreadable": "the server configuration cannot be read: check its log",
    "withdraw_by_hand": "It was added by hand: remove it from the WAF and mark it as withdrawn",
    "withdraw_failed": "It could not be withdrawn: do it by hand",
    "filter_status": "The status filter must be one of: {options}.",
    "filter_assignee": "The assignment filter must be nobody or mine.",
    "filter_order": "The order must be one of: {options}.",
    "filter_priority": "The priority filter must be 1, 2 or 3.",
    "page_range": "Pages start at 1 and take at most {maximum} items.",
    "read_only_tenant": "you can only view this client",
    "action_not_valid": "The action is not valid: you can {options}.",
    "write_rejection_reason": "Write the reason for the rejection.",
    "write_reason": "Write a reason.",
    "assign_missing": "Say who the alert is assigned to, or that it is left unassigned.",
    "assign_not_possible": "it cannot be assigned to that user",
    "too_many_notes": "This alert already has {maximum} notes, which is the maximum.",
    "expiry_in_past": "The expiry date has already passed.",
    "service_too_many_actors": "This service already has {maximum} known actors, which is the maximum.",
    "download_mode": "The download mode is copy or file.",
    "alert_without_rule_to_download": "This alert has no rule.",
    "deployment_hours": "The hours of the deployment must be between 1 and 168.",
    "report_too_large": "The report is over {maximum} rows: choose a client or a shorter period.",
    "notification_not_delivered": "the notification is not being delivered",
    "not_watched": "it is not being watched: tell the administrator",
    "ca_name_only": "Certificate: enter only the name of a file in the ca/ folder of the server.",
    "ca_missing": "Certificate: that file does not exist in the ca/ folder of the server.",
    "ca_not_valid": "Certificate: the file is not a valid certificate.",
    "secret_clashes_server": "That identifier matches a secret of the server itself: choose another.",
    "secret_from_environment": "That secret comes from the server environment: it has to be changed there.",
    "one_channel_per_type": "There can only be one notification of each type: console, Teams, Slack or webhook.",
    "channel_address_required": "{kind} notification: enter the address of the channel (again if the way it connects changes).",
    "channel_error": "{kind} notification: {why}",
    "channel_address_not_valid": "{kind} notification: the address is not valid.",
    "number_range": "{field} must be between {minimum} and {maximum}.",
    "allow_http_boolean": '"Allow unencrypted connection" can only be on or off.',
    "connection_values_text": "Connection values must be texts of at most 500 characters.",
    "file_connection_not_from_api": "file connections cannot be created, changed or tested from the API",
    "secret_again_required": "when you change the address or the way it connects you have to send the secret again",
    "waf_connection_needed": "an active {names} connection is needed",
    "connection_without_secret": "the connection has no secret",
    "cloudflare_bad_response": "unexpected response from Cloudflare",
    "test_needs_service_config": "to test this connection give the service configuration (query or index)",
    "domain_length": "The domain must be a text of at most 253 characters.",
    "choose_log_source": "choose where the logs come from",
    "cloudflare_analytics_needs_cloudflare": "Cloudflare analytics only work if the WAF is Cloudflare",
    "choose_local_model": "choose the local model",
    "choose_model": "choose a model",
    "choose_domain": "choose at least one domain",
    "repeated_domains": "there are repeated domains",
    "secret_line_breaks": "a key cannot contain line breaks",
    "loading_days": "Loading {days} days of {service}",
    "checking_windows": "Checking the new windows",
    "last_check_errors": "The check at {when} had errors. See the server console.",
    "last_check": "Last check at {when}",
    "unexpected_error_console": "Unexpected error. See the console.",
    "paste_token": "paste the Cloudflare token",
    "preparing_history": "Preparing the history",
    "data_missing_or_invalid": "data is missing or not valid",
    "header_missing": "the X-OAW header is missing",
    "method_not_allowed": "method not allowed",
    "json_expected": "application/json was expected",
    "unreadable_request_object": "unreadable request: a JSON object was expected",
    "host_not_allowed": "address not allowed",
    "unreadable_request": "unreadable request",
    "request_too_large": "request too large",
    "invalid_request": "invalid request",
    # log sources
    "log_note_cloudflare": "Cloudflare analytics API: sampled estimates, about 30 days of history. JA4 needs Enterprise with Bot Management.",
    "log_note_aws": "CloudWatch Logs Insights: needs web ACL logging. No response status; ASN only with an ASN match statement, JA4 only on CloudFront and load balancers. AWS bills each query by data scanned. Not tried against AWS.",
    "log_note_azure_fd": "Azure Log Analytics: needs the Front Door access logs in a workspace. No ASN. Kept as long as the workspace is set to (30 days by default). Not tried against Azure.",
    "log_note_azure_appgw": "Azure Log Analytics: needs access and firewall logs in resource-specific mode. No ASN and no JA4. Not tried against Azure.",
    "log_note_gcp_armor": "Planned: Google Cloud Logging needs a signature that is not available yet. Use your SIEM.",
    "log_note_akamai": "Not available: the Akamai API only returns security events, for 12 hours. Send all the traffic to your SIEM with DataStream 2.",
    "log_note_f5_xc": "F5 Distributed Cloud API: sampled request logs, kept 7 days. Counts are of samples, not totals. Not tried against F5.",
    "log_note_f5_bigip": "Not available: BIG-IP has no documented API to read the full request log. Send the logs to your SIEM.",
    "log_note_imperva": "Not available: Imperva delivers log files through a paid add-on, with no query by time range. Send the logs to your SIEM.",
    "log_note_fastly": "Not available: the Next-Gen WAF API only holds flagged requests. Use log streaming to your SIEM.",
    "logs_sampled": "these logs are a sample: request counts, volume alerts and the estimate of affected legitimate traffic are not totals and may be far off",
    "sampled_volume": "measured on a sample of the traffic",
    "no_status": "this source has no response status: error rates and probing are not computed",
    "no_asn": "this source has no ASN: rules cannot use it",
    "log_source_one_domain": "that log source is set up for one domain at a time: choose only one",
    "log_source_wrong_waf": "the {source} log source cannot read the logs of that WAF",
    "condition_not_in_logs": "these logs do not carry {conditions}: remove it from the conditions of the service",
    "log_fields_fixed": "the field names of this log source cannot be changed",
    "source_field_not_valid": "{field} is missing or not valid",
    "result_without_time": 'a result has no understandable time in "{field}"',
    "logs_too_much_per_minute": "more traffic per minute than one query can return: use your SIEM logs",
    "f5_unexpected": "unexpected response from F5 Distributed Cloud",
    "f5_no_load_balancers": "no HTTP load balancer can be listed in namespace {namespace}: enter its name",
    "azure_sign_in_failed": "Microsoft Entra rejects the sign-in with code {status}: check the tenant, the application and its secret",
    "azure_unexpected": "unexpected response from Azure",
    "azure_partial": "Azure Log Analytics returned partial results",
    "aws_unexpected": "unexpected response from AWS CloudWatch Logs",
    "aws_query_failed": "the CloudWatch Logs query did not complete (status {status})",
    "connection_has_no_sites": "that connection cannot list sites",
}
# parameterless texts can be recognized after a round trip through the database
_CODES = {text: code for code, text in CATALOG.items() if "{" not in text}


def join_sentences(parts: list[str]) -> str:
    """Sentences that already end in a full stop are not followed by a semicolon."""
    out = ""
    for part in parts:
        out += part if not out else (" " if out.endswith(".") else "; ") + part
    return out


class Message(str):
    code: str
    params: dict[str, Any]

    def __new__(cls, code: str, **params: Any) -> Message:
        # a message inside another travels with its code, so that the interface can translate both
        params = {k: item(v) if isinstance(v, Message) else v for k, v in params.items()}
        parts = params.get("parts", ())
        shown = {k: v["message"] if isinstance(v, dict) and "code" in v else v for k, v in params.items()}
        text = join_sentences([x["message"] for x in parts]) if code == "joined" else CATALOG[code].format(**shown)
        self = super().__new__(cls, text)
        self.code, self.params = code, params
        return self

    def __reduce__(self) -> tuple[Any, ...]:
        return _rebuild, (self.code, self.params)


def _rebuild(code: str, params: dict[str, Any]) -> Message:
    return Message(code, **params)


def msg(code: str, **params: Any) -> Message:
    return Message(code, **params)


def reread(x: dict[str, Any]) -> str:
    """The message back from its ``item``."""
    return Message(x["code"], **x["params"])


def join(*parts: str) -> Message:
    """Several sentences as one message, each keeping its own code: ``{parts: [{code, params, message}]}``."""
    return Message("joined", parts=[item(p) for p in parts])


def coded(name: str, text: str, code: str = "", params: dict[str, Any] | None = None) -> dict[str, Any]:
    """``{name, name_code, name_params}`` for the API. A plain text without a known code has an empty one."""
    if isinstance(text, Message):
        code, params = text.code, text.params
    return {name: str(text), f"{name}_code": code or _CODES.get(text, ""), f"{name}_params": params or {}}


def item(text: str) -> dict[str, Any]:
    """``{code, params, message}``, for lists of messages."""
    x = coded("message", text)
    return {"code": x["message_code"], "params": x["message_params"], "message": x["message"]}


def error_body(text: str) -> dict[str, Any]:
    """``{error, code, params}``: what every failed request answers."""
    x = coded("error", text)
    return {"error": x["error"], "code": x["error_code"], "params": x["error_params"]}
