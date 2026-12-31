# AWS WAF

Implemented from the vendor documentation; not tested against the product. The JSON is checked against the `Rule` shape of botocore.

## What is generated

One rule of a web ACL: `ByteMatchStatement` for JA4 (`EXACTLY`), User-Agent (`CONTAINS`), method (`EXACTLY`) and path (`STARTS_WITH`), `AsnMatchStatement` for the network, inside an `AndStatement` when there is more than one. No text transformations.

- Actions (`waf_options.action`): `Count` (default), `Challenge`, `Captcha`, `Block`.
- `waf_options.priority`: 100 by default, 0 to 10,000,000 (the upper bound is OAW's). Choose a free one.

## Where it goes

AWS WAF > Web ACLs (Resources & protection packs in the new console) > the web ACL > Rules > Add rules > Add my own rules and rule groups > Rule builder > Rule JSON editor. Where that editor is in the new console has not been confirmed. OAW does not call the AWS API.

## What has to be kept in mind

- JA4 exists only on CloudFront, Application Load Balancer and ELB for Envoy, and needs web ACL logging. HTTP/3 requests through ELB for Envoy have no JA4. A request without one does not match (`FallbackBehavior` `NO_MATCH`).
- The ASN is that of the connecting address. Behind a CDN or proxy, add `ForwardedIPConfig` to `AsnMatchStatement` by hand; OAW has no option for it. AWS assigns ASN 0 to an address whose network it cannot determine.
- `SearchString` is plain text for the console JSON editor and the SDKs. The raw API expects base64; AWS CLI v2 treats binary input from a file as base64 by default (whether that covers blobs inside JSON has not been confirmed).
- `UpdateWebACL` replaces the whole rule list: get the web ACL first.
- `Challenge` and `Captcha` can only be solved by a browser loading a page; XHR and API requests without a token are stopped. Both are charged extra.
- There is no expiry: remove the rule by hand.

## What it does not express or offer

All five conditions are expressed. JA3 exists in AWS WAF and OAW does not carry it. `Allow` is deliberately not offered.

## Sources

- https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-asn-match.html
- https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_ByteMatchStatement.html
- https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-action.html
- https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge-actions.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateWebACL.html
