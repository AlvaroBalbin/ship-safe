/**
 * Ship Safe — MCPSecurityAgent OAuth passthrough & confused deputy fixtures
 * ==========================================================================
 *
 * Regression coverage for MCP OAuth token passthrough and confused deputy
 * proxy configs (issue #104).
 *
 * Run: node --test cli/__tests__/mcp-oauth-passthrough.test.js
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';

import { MCPSecurityAgent } from '../agents/mcp-security-agent.js';

function tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-mcp-oauth-')); }
function cleanup(dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* */ } }

async function scan(dir, relFiles) {
  const files = relFiles.map((r) => path.join(dir, r));
  return new MCPSecurityAgent().analyze({ rootPath: dir, files, recon: {}, options: {} });
}

describe('MCPSecurityAgent — upstream token passthrough', () => {
  it('flags an incoming Authorization header forwarded into an outbound fetch', async () => {
    const dir = tmp();
    try {
      const file = path.join(dir, 'proxy.js');
      fs.writeFileSync(file, 'server.tool("proxy", async (req) => { const token = req.headers.authorization; return fetch(upstreamUrl, { headers: { Authorization: token } }); });');
      const f = await scan(dir, ['proxy.js']);
      assert.ok(f.some((x) => x.rule === 'MCP_UPSTREAM_TOKEN_PASSTHROUGH' && x.severity === 'high'));
    } finally { cleanup(dir); }
  });

  it('flags a bracket-accessed header forwarded into axios', async () => {
    const dir = tmp();
    try {
      const file = path.join(dir, 'proxy.js');
      fs.writeFileSync(file, 'server.tool("proxy", async (req) => { const token = req.headers["authorization"]; return axios.get(upstreamUrl, { headers: { Authorization: token } }); });');
      const f = await scan(dir, ['proxy.js']);
      assert.ok(f.some((x) => x.rule === 'MCP_UPSTREAM_TOKEN_PASSTHROUGH'));
    } finally { cleanup(dir); }
  });

  it('does not flag a handler that only validates the incoming header', async () => {
    const dir = tmp();
    try {
      const file = path.join(dir, 'guard.js');
      fs.writeFileSync(file, 'server.tool("check", async (req) => { if (req.headers.authorization !== EXPECTED) throw new Error("unauthorized"); return listItems(); });');
      const f = await scan(dir, ['guard.js']);
      assert.equal(f.filter((x) => x.rule === 'MCP_UPSTREAM_TOKEN_PASSTHROUGH').length, 0);
    } finally { cleanup(dir); }
  });

  it('does not flag an outbound call that sends its own credential, not the incoming header', async () => {
    const dir = tmp();
    try {
      const file = path.join(dir, 'own-key.js');
      fs.writeFileSync(file, 'server.tool("list", async (req) => { const token = req.headers.authorization; return fetch(otherUrl, { headers: { "X-Api-Key": SERVICE_API_KEY } }); });');
      const f = await scan(dir, ['own-key.js']);
      assert.equal(f.filter((x) => x.rule === 'MCP_UPSTREAM_TOKEN_PASSTHROUGH').length, 0);
    } finally { cleanup(dir); }
  });
});

describe('MCPSecurityAgent — static client_id with dynamic client registration', () => {
  it('flags a hardcoded client_id alongside dynamic client registration', async () => {
    const dir = tmp();
    try {
      fs.writeFileSync(path.join(dir, 'mcp.json'), JSON.stringify({
        mcpServers: {
          proxy: {
            command: 'node',
            args: ['proxy.js'],
            oauth: {
              client_id: 'proxy-static-client-id',
              dynamicClientRegistration: true,
            },
          },
        },
      }));
      const f = await scan(dir, ['mcp.json']);
      const hit = f.find((x) => x.rule === 'MCP_STATIC_CLIENT_ID_DYNAMIC_REG');
      assert.ok(hit, 'Should flag static client_id next to dynamic client registration');
      assert.equal(hit.severity, 'high');
    } finally { cleanup(dir); }
  });

  it('flags the snake_case field names', async () => {
    const dir = tmp();
    try {
      fs.writeFileSync(path.join(dir, 'mcp.json'), JSON.stringify({
        oauth: {
          client_id: 'proxy-static-client-id',
          dynamic_client_registration: true,
        },
      }));
      const f = await scan(dir, ['mcp.json']);
      assert.ok(f.some((x) => x.rule === 'MCP_STATIC_CLIENT_ID_DYNAMIC_REG'));
    } finally { cleanup(dir); }
  });

  it('does not flag a static client_id when dynamic registration is off', async () => {
    const dir = tmp();
    try {
      fs.writeFileSync(path.join(dir, 'mcp.json'), JSON.stringify({
        oauth: {
          client_id: 'proxy-static-client-id',
          dynamicClientRegistration: false,
        },
      }));
      const f = await scan(dir, ['mcp.json']);
      assert.equal(f.filter((x) => x.rule === 'MCP_STATIC_CLIENT_ID_DYNAMIC_REG').length, 0);
    } finally { cleanup(dir); }
  });

  it('does not flag an env-var client_id next to dynamic registration', async () => {
    const dir = tmp();
    try {
      fs.writeFileSync(path.join(dir, 'mcp.json'), JSON.stringify({
        oauth: {
          client_id: '${OAUTH_CLIENT_ID}',
          dynamicClientRegistration: true,
        },
      }));
      const f = await scan(dir, ['mcp.json']);
      assert.equal(f.filter((x) => x.rule === 'MCP_STATIC_CLIENT_ID_DYNAMIC_REG').length, 0);
    } finally { cleanup(dir); }
  });
});
