# Creed Web Report — example

- Engagement: `eng-1`
- Profile: `client`
- Creed: `0.1.3`
- Scope: `{"allow":[{"subdomain":"example.com"}],"deny":[],"allow_all":false}`

## Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 1 |
| Medium | 0 |
| Low | 0 |
| Info | 0 |

Hosts scanned: 1

Report data gaps — 0 records without validation detail or rationale, 0 notes without a classification reason, 0 records without a last observation time, 0 unmatched instances and 0 repeated fingerprints.

Counts include saved findings from earlier runs and hosts outside the current scope. Check Last seen before treating a finding as current.

## Host Status

Completed means the run finished. Partial means coverage was incomplete. Unknown means no recognized status was recorded. Finding counts are independent of coverage.

| Host | Coverage | Findings | Current scope |
|---|---|---|---|
| www.example.com | unknown | 1 | included |

## Assets

| Host | IP | Scheme | WAF |
|---|---|---|---|
| www.example.com | 203.0.113.10 | https | - |

## Findings

| Severity | Confidence | Type | Title | Host | URL | Instances | Validation | Detail | Last seen |
|---|---|---|---|---|---|---|---|---|---|
| high | confirmed | OpenAI Key | OpenAI Key exposed in response body | www.example.com | https://www.example.com/ | 2 | LiveApi/Confirmed | sk-a...zzzz | 2026-12-08T00:00:00Z |

## Errors

- www.example.com: timeout