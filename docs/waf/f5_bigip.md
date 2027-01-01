# F5 BIG-IP (iRule)

Implemented from the vendor documentation; not tested against the product.

## What is generated

An iRule for the `HTTP_REQUEST` event. It logs to `local0` (action `log`, default) or logs and answers 403 (action `block`). The condition starts with `[clock seconds] < <end>`, so it stops matching on the end date; the iRule stays attached until somebody removes it.

An iRule rather than an LTM policy or an Advanced WAF object: it is one text to paste, its comparisons are case sensitive like the ones OAW tested, and it can carry its end date. No Advanced WAF security policy object for an arbitrary AND of conditions was found. The cost is that it is code on the data path.

## Where it goes

Local Traffic > Virtual Servers > iRules > iRule List to create it, then the virtual server > Resources > iRules > Manage to enable it, keeping the iRules already there. OAW does not call the iControl REST API.

## What it cannot express, and why

- ASN: `whereis` and the LTM geoip selectors give no AS number; `org` or `isp` do not mean the same.
- JA4 (or JA3): no native command or field.

Without them the engine often finds no safe rule for this WAF: the alert is raised without one.

## What is not verified

`clock seconds`, `IP::client_addr` and brace quoting were not confirmed on an F5 reference page (they are standard Tcl and iRules); the letter case returned by `HTTP::method` (F5's example prints `GET`, in upper case, and nothing states it); case sensitivity of `starts_with`; encoding of non-ASCII values; order with other iRules and with Advanced WAF enforcement; configuration sync on high availability pairs; menu names per version. Only the last User-Agent header is checked, and the path is not normalized.

## Sources

- https://clouddocs.f5.com/api/irules/HTTP_REQUEST.html
- https://clouddocs.f5.com/api/irules/HTTP__header.html
- https://clouddocs.f5.com/api/irules/HTTP__method.html
- https://clouddocs.f5.com/api/irules/HTTP__path.html
- https://clouddocs.f5.com/api/irules/contains.html
- https://clouddocs.f5.com/api/irules/starts_with.html
- https://clouddocs.f5.com/api/irules/whereis.html
- https://clouddocs.f5.com/api/irules/log.html
- https://clouddocs.f5.com/api/irules/HTTP__respond.html
- https://clouddocs.f5.com/training/community/adc/html/class8/Module1/lab1-3.html
- https://techdocs.f5.com/en-us/bigip-21-0-0/big-ip-release-notes/big-ip-new-features.html
