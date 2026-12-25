# Viridis Security Preflight GitHub Action

Run the free Viridis Security Preflight on your MCP server in CI and get the
pass badge in the job summary, ready to paste into your README.

- **Free, and it never pays.** The first assessment of each MCP server is free.
  The action sends no payment header, needs no secret, wallet or account, and
  only reports a paid answer (HTTP 402), never pays it.
- **Static check.** Preflight reads the manifest, tool schemas, tool policy and
  optional sample inputs you supply. It does not call your server. The badge
  is not a runtime test or a security certification.

## 1. Describe your server

Add `.viridis/preflight.json` to your repository with your server's endpoint,
tools and policy (copy [`example/preflight.json`](example/preflight.json) and
replace every value; the example endpoint is never assessed):

```json
{
  "agent_id": "your-mcp-server",
  "manifest": {
    "endpoint": "https://your-mcp-server.example/mcp",
    "auth": "bearer",
    "description": "One line on what your server does.",
    "tools": [{
      "name": "read_status",
      "description": "Read one status record by id.",
      "input_schema": {"type": "object", "properties": {"id": {"type": "string"}},
                       "required": ["id"], "additionalProperties": false}
    }]
  },
  "policy": {"allowed_tools": ["read_status"], "denied_tools": [],
             "approval_required_tools": []},
  "sample_inputs": ["Summarize the supplied status record."]
}
```

## 2. Add the workflow

`.github/workflows/preflight.yml`:

```yaml
name: Security Preflight
on:
  push:
    paths: [".viridis/preflight.json"]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jdhart81/viridis-preflight-action@v1
        id: preflight
        # After your first pass, keep the badge without a new (paid) assessment:
        # with:
        #   receipt-id: vsr_0123456789abcdef01234567
```

The job summary shows the verdict. On a pass it shows the badge and the
markdown to copy.

## 3. Add the badge to your README

```markdown
[![Preflight passed · Viridis Security](https://mcp.viridis-security.com/security-preflight/badge/vsr_RECEIPT.svg)](https://mcp.viridis-security.com/security-preflight/verify/vsr_RECEIPT)
```

Replace `vsr_RECEIPT` with the receipt id from your passing run (it is in the
job summary and in the `receipt-id` output). The badge links to the public
verify page for that receipt.

## Repeat runs

The free assessment is one per server. After the first pass, set `receipt-id`
in the step: the action then only confirms that receipt's badge and asks for
no new assessment. Without it, a repeat run reports `free-used` as a warning
and does not fail the job.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `request-file` | `.viridis/preflight.json` | Your server's Preflight request. |
| `receipt-id` | empty | Confirm an earlier passing receipt instead of assessing again. |
| `fail-on-fail` | `true` | Fail the job when the verdict is not pass. |
| `api-base` | `https://mcp.viridis-security.com` | Leave as is. |

## Outputs

`status` (`passed`, `failed`, `free-used`, `not-verified`, `unavailable`),
`verdict`, `receipt-id`, `badge-markdown`, `verify-url`.

The job fails only for a returned non-pass verdict (when `fail-on-fail` is
`true`), a receipt that does not verify, or a request file that is missing or
still holds the example endpoint. If the service cannot be reached, the step
warns and the job carries on.

## License

Apache-2.0. See [LICENSE](LICENSE).
