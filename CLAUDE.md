# CLAUDE.md

See `@AGENTS.md` for full architecture and MCP tool conventions.

## Quick Commands

- Run test suite: `python3 -m unittest discover -s tests -v`
- Check local OS & GUI/SSH controller readiness: `python3 -m ts_dsh.cli doctor`
- List Tailscale / mesh peers: `python3 -m ts_dsh.cli nodes --provider auto --probe`
- Check Parsec & remote desktop clients: `python3 -m ts_dsh.cli gui backends`
- Launch stdio MCP server: `python3 -m ts_dsh.cli mcp`
