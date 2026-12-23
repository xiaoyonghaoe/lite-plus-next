#!/usr/bin/env node
/**
 * Cloudflare Workers Builds helper for public Git repositories.
 *
 * Reads base `wrangler.toml`, injects `WORKER_NAME` (optional) and KV namespace bindings
 * from Cloudflare Workers Builds environment variables (`PUBLIC_KV_ID`, `SSH_SECRET_KV_ID`),
 * then invokes `npx wrangler deploy` (or `preview`) so Dashboard KV bindings are NEVER wiped
 * and personal namespace IDs never need to be committed to Git.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const cwd = process.cwd();
const localConfigPath = resolve(cwd, 'wrangler.local.toml');
const baseConfigPath = resolve(cwd, 'wrangler.toml');
const generatedConfigPath = resolve(cwd, '.wrangler.deploy.toml');

const rawArgs = process.argv.slice(2);
const subcommand = rawArgs.length > 0 ? rawArgs : ['deploy'];

function escapeTomlString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function runWrangler(configPath) {
  const args = ['wrangler', ...subcommand, '-c', configPath];
  console.log(`[cf-worker] Running: npx ${args.join(' ')}`);
  const result = spawnSync('npx', args, {
    cwd,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  process.exit(result.status ?? 1);
}

if (existsSync(localConfigPath)) {
  console.log('[cf-worker] Using local wrangler.local.toml');
  runWrangler(localConfigPath);
}

let toml = readFileSync(baseConfigPath, 'utf8');

const workerName = (process.env.WORKER_NAME || '').trim();
if (workerName) {
  toml = toml.replace(/^name\s*=\s*"[^"]*"/m, `name = "${escapeTomlString(workerName)}"`);
}

const publicKvId = (process.env.PUBLIC_KV_ID || process.env.PUBLIC_KV_NAMESPACE_ID || '').trim();
const sshKvId = (
  process.env.SSH_SECRET_KV_ID ||
  process.env.SSH_SECRET_KV_NAMESPACE_ID ||
  ''
).trim();

const kvBlocks = [];
if (publicKvId) {
  kvBlocks.push(`[[kv_namespaces]]\nbinding = "PUBLIC_KV"\nid = "${escapeTomlString(publicKvId)}"`);
}
if (sshKvId) {
  kvBlocks.push(
    `[[kv_namespaces]]\nbinding = "SSH_SECRET_KV"\nid = "${escapeTomlString(sshKvId)}"`,
  );
}

if (!publicKvId) {
  console.warn(
    '[cf-worker] WARNING: PUBLIC_KV_ID build variable is not set! Configure PUBLIC_KV_ID (and optional SSH_SECRET_KV_ID) in Cloudflare Workers Builds -> Build variables so KV bindings persist across deployments.',
  );
}

if (kvBlocks.length > 0) {
  toml = `${toml.trimEnd()}\n\n${kvBlocks.join('\n\n')}\n`;
}

writeFileSync(generatedConfigPath, toml, 'utf8');
try {
  const args = ['wrangler', ...subcommand, '-c', generatedConfigPath];
  console.log(
    `[cf-worker] Deploying Worker (PUBLIC_KV=${publicKvId ? 'bound' : 'unset'}, SSH_SECRET_KV=${sshKvId ? 'bound' : 'unset'})`,
  );
  const result = spawnSync('npx', args, {
    cwd,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(generatedConfigPath, { force: true });
}
