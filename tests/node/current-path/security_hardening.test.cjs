const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  validateMountName,
  validateRelativePathWithinHome,
} = require('../../../stubs/cowork/dirs.js');

const {
  filterEnv,
  ADDITIONAL_ENV_ALLOWLIST,
  ADDITIONAL_ENV_PREFIX_ALLOWLIST,
} = require('../../../stubs/cowork/env_filter.js');

const {
  computeMetadataChecksum,
  verifyMetadataChecksum,
  findSessionMetadataPath,
} = require('../../../stubs/cowork/session_store.js');

const {
  createOverrideRegistry,
  matchOverride,
} = require('../../../stubs/cowork/ipc_overrides.js');

function createTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-hardening-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function setupPackedStubFixture(tempRoot) {
  const tempHome = path.join(tempRoot, 'home');
  const tempRepoRoot = path.join(tempRoot, 'packed-app');
  const tempCoworkRoot = path.join(tempRepoRoot, 'cowork');
  const tempStubDir = path.join(tempRepoRoot, 'stubs', '@ant', 'claude-swift', 'js');
  const modulePath = path.join(tempStubDir, 'index.js');

  fs.mkdirSync(tempHome, { recursive: true });
  fs.mkdirSync(tempStubDir, { recursive: true });
  const repoRoot = path.join(__dirname, '..', '..', '..');
  fs.cpSync(path.join(repoRoot, 'stubs', 'cowork'), tempCoworkRoot, { recursive: true });
  fs.copyFileSync(path.join(repoRoot, 'stubs', '@ant', 'claude-swift', 'js', 'index.js'), modulePath);

  return { tempHome, tempRepoRoot, modulePath };
}

// ---------------------------------------------------------------------------
// Mount name validation (unit)
// ---------------------------------------------------------------------------

test('validateMountName accepts valid simple names', () => {
  assert.equal(validateMountName('.claude'), true);
  assert.equal(validateMountName('uploads'), true);
  assert.equal(validateMountName('project'), true);
  assert.equal(validateMountName('outputs'), true);
  assert.equal(validateMountName('.skills'), true);
});

test('validateMountName accepts valid nested paths', () => {
  assert.equal(validateMountName('.local-plugins/cache/mcpb-cache'), true);
  assert.equal(validateMountName('some/nested/dir'), true);
});

test('validateMountName enforces containment within mount directory', () => {
  assert.equal(validateMountName('..'), false);
  assert.equal(validateMountName('../escape'), false);
  assert.equal(validateMountName('foo/../../escape'), false);
  assert.equal(validateMountName('/absolute/path'), false);
  assert.equal(validateMountName(''), false);
  assert.equal(validateMountName(42), false);
  assert.equal(validateMountName(null), false);
});

// ---------------------------------------------------------------------------
// Relative path home containment (unit)
// ---------------------------------------------------------------------------

test('validateRelativePathWithinHome accepts paths within home directory', () => {
  assert.equal(validateRelativePathWithinHome('projects/my-app'), true);
  assert.equal(validateRelativePathWithinHome('.config/Claude'), true);
  assert.equal(validateRelativePathWithinHome('Documents'), true);
});

test('validateRelativePathWithinHome accepts empty path (homedir itself)', () => {
  assert.equal(validateRelativePathWithinHome(''), true);
});

test('validateRelativePathWithinHome enforces containment within home', () => {
  assert.equal(validateRelativePathWithinHome('../../outside'), false);
  assert.equal(validateRelativePathWithinHome('/etc/passwd'), false);
  assert.equal(validateRelativePathWithinHome(null), false);
  assert.equal(validateRelativePathWithinHome(42), false);
});

// ---------------------------------------------------------------------------
// Mount path validation (integration via vm.spawn)
// ---------------------------------------------------------------------------

test('createMountSymlinks rejects mount names that escape mnt directory', (t) => {
  const tempRoot = createTempDir(t);
  const { tempHome, tempRepoRoot, modulePath } = setupPackedStubFixture(tempRoot);
  const fakeClaudePath = path.join(tempHome, '.local', 'bin', 'claude');
  const workspaceDir = path.join(tempHome, 'workspace');
  fs.mkdirSync(path.dirname(fakeClaudePath), { recursive: true });
  fs.writeFileSync(fakeClaudePath, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  fs.mkdirSync(workspaceDir, { recursive: true });

  const escapeTarget = path.join(tempRoot, 'escaped-dir');
  fs.mkdirSync(escapeTarget, { recursive: true });

  const script = `
    const addon = require(${JSON.stringify(modulePath)});
    addon.vm.setEventCallbacks(() => {}, () => {}, () => {}, () => {}, () => {}, () => {});

    const result = addon.vm.spawn(
      'proc-1', 'demo',
      ${JSON.stringify(fakeClaudePath)},
      [],
      {},
      { CLAUDE_CONFIG_DIR: ${JSON.stringify(path.join(tempHome, '.claude'))} },
      {
        '.claude': { path: '.config/Claude/sessions/.claude', mode: 'rw' },
        '../escaped': { path: 'workspace', mode: 'rw' },
      },
      false,
      [],
      ${JSON.stringify(workspaceDir)}
    );

    // Write whether the escaped symlink was created
    const fs = require('fs');
    const path = require('path');
    const sessionsBase = path.join(${JSON.stringify(tempHome)}, '.config', 'Claude', 'local-agent-mode-sessions', 'sessions');
    const mntDirs = [];
    try {
      const sessions = fs.readdirSync(sessionsBase);
      for (const s of sessions) {
        const mnt = path.join(sessionsBase, s, 'mnt');
        if (fs.existsSync(mnt)) {
          mntDirs.push(...fs.readdirSync(mnt));
        }
      }
    } catch (_) {}
    fs.writeFileSync(${JSON.stringify(path.join(tempRoot, 'result.json'))},
      JSON.stringify({ mntContents: mntDirs }));
    process.exit(0);
  `;

  const child = spawnSync(process.execPath, ['-e', script], {
    cwd: tempRepoRoot,
    env: { ...process.env, HOME: tempHome },
    encoding: 'utf8',
    timeout: 5000,
  });

  const resultPath = path.join(tempRoot, 'result.json');
  assert.ok(fs.existsSync(resultPath), 'result file should exist: ' + (child.stderr || child.stdout));
  const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
  assert.ok(!result.mntContents.includes('escaped'),
    'escaped mount should not exist in mnt/, got: ' + JSON.stringify(result.mntContents));
  assert.ok(!result.mntContents.includes('..'),
    '.. should not appear in mnt/, got: ' + JSON.stringify(result.mntContents));
});

test('createMountSymlinks rejects relative paths that escape home directory', (t) => {
  const tempRoot = createTempDir(t);
  const { tempHome, tempRepoRoot, modulePath } = setupPackedStubFixture(tempRoot);
  const fakeClaudePath = path.join(tempHome, '.local', 'bin', 'claude');
  const workspaceDir = path.join(tempHome, 'workspace');
  fs.mkdirSync(path.dirname(fakeClaudePath), { recursive: true });
  fs.writeFileSync(fakeClaudePath, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  fs.mkdirSync(workspaceDir, { recursive: true });

  const script = `
    const addon = require(${JSON.stringify(modulePath)});
    addon.vm.setEventCallbacks(() => {}, () => {}, () => {}, () => {}, () => {}, () => {});

    const result = addon.vm.spawn(
      'proc-1', 'demo',
      ${JSON.stringify(fakeClaudePath)},
      [],
      {},
      { CLAUDE_CONFIG_DIR: ${JSON.stringify(path.join(tempHome, '.claude'))} },
      {
        'legit': { path: 'workspace', mode: 'rw' },
        'bad-uploads': { path: '../../etc', mode: 'ro' },
      },
      false,
      [],
      ${JSON.stringify(workspaceDir)}
    );

    const fs = require('fs');
    const path = require('path');
    const sessionsBase = path.join(${JSON.stringify(tempHome)}, '.config', 'Claude', 'local-agent-mode-sessions', 'sessions');
    const mntDirs = [];
    try {
      const sessions = fs.readdirSync(sessionsBase);
      for (const s of sessions) {
        const mnt = path.join(sessionsBase, s, 'mnt');
        if (fs.existsSync(mnt)) {
          mntDirs.push(...fs.readdirSync(mnt));
        }
      }
    } catch (_) {}
    fs.writeFileSync(${JSON.stringify(path.join(tempRoot, 'result.json'))},
      JSON.stringify({ mntContents: mntDirs }));
    process.exit(0);
  `;

  const child = spawnSync(process.execPath, ['-e', script], {
    cwd: tempRepoRoot,
    env: { ...process.env, HOME: tempHome },
    encoding: 'utf8',
    timeout: 5000,
  });

  const resultPath = path.join(tempRoot, 'result.json');
  assert.ok(fs.existsSync(resultPath), 'result file should exist: ' + (child.stderr || child.stdout));
  const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
  assert.ok(!result.mntContents.includes('bad-uploads'),
    'mount with escaping relative path should not be created, got: ' + JSON.stringify(result.mntContents));
});

// ---------------------------------------------------------------------------
// Environment variable filtering
// ---------------------------------------------------------------------------

test('filterEnv forwards every key in ADDITIONAL_ENV_ALLOWLIST', () => {
  const input = {};
  for (const key of ADDITIONAL_ENV_ALLOWLIST) {
    input[key] = 'val-' + key;
  }
  const result = filterEnv({}, input);
  for (const key of ADDITIONAL_ENV_ALLOWLIST) {
    assert.equal(result[key], 'val-' + key, key + ' should pass through');
  }
});

test('filterEnv forwards keys matching prefix allowlist', () => {
  const result = filterEnv({}, {
    CLAUDE_CUSTOM_SETTING: 'a',
    ANTHROPIC_CUSTOM_FLAG: 'b',
  });
  assert.equal(result.CLAUDE_CUSTOM_SETTING, 'a');
  assert.equal(result.ANTHROPIC_CUSTOM_FLAG, 'b');
});

test('filterEnv rejects additionalEnv keys not in allowlist or prefix list', () => {
  const result = filterEnv({}, {
    LD_PRELOAD: 'bad',
    NODE_OPTIONS: 'bad',
    PYTHONPATH: 'bad',
    RANDOM_KEY: 'bad',
    BASH_ENV: 'bad',
  });
  assert.equal(result.LD_PRELOAD, undefined);
  assert.equal(result.NODE_OPTIONS, undefined);
  assert.equal(result.PYTHONPATH, undefined);
  assert.equal(result.RANDOM_KEY, undefined);
  assert.equal(result.BASH_ENV, undefined);
});

test('filterEnv forwards base env through ENV_ALLOWLIST only', () => {
  const result = filterEnv({ PATH: '/usr/bin', HOME: '/home/user', UNRELATED: 'val' }, {});
  assert.equal(result.PATH, '/usr/bin');
  assert.equal(result.HOME, '/home/user');
  assert.equal(result.UNRELATED, undefined);
});

test('ADDITIONAL_ENV_ALLOWLIST contains expected production keys', () => {
  const expected = [
    'CLAUDE_CODE_OAUTH_TOKEN',
    'CLAUDE_CONFIG_DIR',
    'ANTHROPIC_API_KEY',
    'ANTHROPIC_BASE_URL',
    'AWS_ACCESS_KEY_ID',
    'AWS_SECRET_ACCESS_KEY',
    'AWS_SESSION_TOKEN',
    'AWS_REGION',
    'AWS_DEFAULT_REGION',
    'GOOGLE_APPLICATION_CREDENTIALS',
    'VERTEX_PROJECT',
    'VERTEX_REGION',
  ];
  for (const key of expected) {
    assert.ok(ADDITIONAL_ENV_ALLOWLIST.has(key), key + ' should be in ADDITIONAL_ENV_ALLOWLIST');
  }
});

// ---------------------------------------------------------------------------
// Session metadata integrity
// ---------------------------------------------------------------------------

test('computeMetadataChecksum produces consistent hash', () => {
  const data = { sessionId: 'abc', cwd: '/home/user' };
  const hash1 = computeMetadataChecksum(data);
  const hash2 = computeMetadataChecksum(data);
  assert.equal(hash1, hash2);
  assert.equal(typeof hash1, 'string');
  assert.equal(hash1.length, 64);
});

test('computeMetadataChecksum excludes _checksum field from hash', () => {
  const data = { sessionId: 'abc', cwd: '/home/user' };
  const dataWithChecksum = { ...data, _checksum: 'old-value' };
  assert.equal(computeMetadataChecksum(data), computeMetadataChecksum(dataWithChecksum));
});

test('verifyMetadataChecksum validates correct checksum', () => {
  const data = { sessionId: 'abc', cwd: '/home/user' };
  data._checksum = computeMetadataChecksum(data);
  const result = verifyMetadataChecksum(data);
  assert.equal(result.valid, true);
});

test('verifyMetadataChecksum detects modified data', () => {
  const data = { sessionId: 'abc', cwd: '/home/user' };
  data._checksum = computeMetadataChecksum(data);
  data.cwd = '/tmp/tampered';
  const result = verifyMetadataChecksum(data);
  assert.equal(result.valid, false);
  assert.equal(result.reason, 'checksum_mismatch');
});

test('verifyMetadataChecksum handles missing checksum gracefully', () => {
  const result = verifyMetadataChecksum({ sessionId: 'abc' });
  assert.equal(result.valid, false);
  assert.equal(result.reason, 'missing_checksum');
});

test('findSessionMetadataPath enforces sessionId format', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-test-'));
  try {
    assert.equal(findSessionMetadataPath(tmpDir, '../escape'), null);
    assert.equal(findSessionMetadataPath(tmpDir, 'has/slash'), null);
    assert.equal(findSessionMetadataPath(tmpDir, ''), null);
    assert.equal(findSessionMetadataPath(tmpDir, null), null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Bridge handlers: verify every handler returns a non-operational value
// ---------------------------------------------------------------------------

test('all 12 bridge handlers return non-operational values', async () => {
  const registry = createOverrideRegistry(() => ({ running: false, exitCode: 0 }));

  const expectations = {
    'LocalAgentModeSessions_$_abandonBridgeEnvironment': null,
    'LocalAgentModeSessions_$_deleteBridgeAgentMemory': null,
    'LocalAgentModeSessions_$_deleteBridgeSession': null,
    'LocalAgentModeSessions_$_getBridgeConsent': { consented: true },
    'LocalAgentModeSessions_$_getSessionsBridgeEnabled': false,
    'LocalAgentModeSessions_$_kickBridgePoll': null,
    'LocalAgentModeSessions_$_onBridgePermissionPreflight': null,
    'LocalAgentModeSessions_$_resetBridge': null,
    'LocalAgentModeSessions_$_resetBridgeSession': null,
    'LocalAgentModeSessions_$_respondBridgePermissionPreflight': null,
    'LocalAgentModeSessions_$_sessionsBridgeStatus': { status: 'disconnected', enabled: false },
    'LocalAgentModeSessions_$_setSessionsBridgeEnabled': null,
  };

  assert.equal(Object.keys(expectations).length, 12, 'expected 12 bridge handlers');

  for (const [suffix, expected] of Object.entries(expectations)) {
    const handler = matchOverride('claude.web_$_' + suffix, registry);
    assert.ok(handler, suffix + ' should be registered');
    const result = await handler({}, 'session-id');
    assert.deepEqual(result, expected, suffix + ' returned unexpected value');
  }
});
