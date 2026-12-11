# Creed Web Report — example

- Engagement: `eng-1`
- Profile: `client`
- Creed: `0.1.2`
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

## Host Status

Coverage per host. `blocked` means a WAF/challenge stopped the scan, `needs-auth` means the root demanded credentials, `throttled` means the host rate-limited the scan, and `untestable` means every path answered one SPA shell — none of these is a clean result.

| Host | Coverage | Findings |
|---|---|---|
| www.example.com | partial | 1 |

## Assets

| Host | IP | Scheme | WAF |
|---|---|---|---|
| www.example.com | 203.0.113.10 | https | - |

## Findings

| Severity | Confidence | Type | Title | Host | URL | Instances | Validation | Detail |
|---|---|---|---|---|---|---|---|---|
| high | confirmed | OpenAI Key | OpenAI Key exposed in response body | www.example.com | https://www.example.com/ | 2 | LiveApi/Confirmed | sk-a...zzzz |

## Errors

- www.example.com: timeout