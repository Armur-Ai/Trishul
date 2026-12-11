# AGENT-MCP-005: MCP server uses an insecure remote transport

A remote MCP server uses plaintext http:// or a token embedded in its URL.

## Metadata

| Field | Value |
| --- | --- |
| Severity | HIGH |
| Confidence | 0.90 |
| Maturity | stable |
| Mode | block |
| Languages | json |
| File kinds | config, agent-surface |
| CWE | CWE-319, CWE-598 |
| OWASP | A02 |

## Description

A remote MCP server is reached over plaintext http:// to a non-loopback host (exposed
to on-path tampering of the tools the agent trusts), or a credential is carried in the
server URL's query string (where it leaks into logs, shell history, and proxies). A
token in the URL is flagged regardless of scheme or host; loopback http:// is not.

## Fix

Use https:// to a non-loopback host and pass credentials via headers or env, never in the URL.

## Examples

Bad:

```bad
"url": "http://mcp.example.com/sse?token=abc123"
```

Good:

```good
"url": "https://mcp.example.com/sse"
```

## References

- https://cwe.mitre.org/data/definitions/319.html
- https://cwe.mitre.org/data/definitions/598.html
- https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

