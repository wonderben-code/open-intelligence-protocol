---
"@oip/cli": minor
---

`oip send --data <json>` carries data as `application/json`, beside `--text` and `--record` or alone. A request to a bridged MCP server is such a packet: `oip send <address> --verb request --data '{"tool":"search","arguments":{"query":"leases"}}'`.
