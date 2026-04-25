const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  validateMountName,
  validateRelativePathWithinHome,
} = require('../../../stubs/cowork/dirs.js');

const {
  filterEnv,
  DENIED_ENV_KEYS,
  CREDENTIAL_EXEMPT_KEYS,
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

// ---------------------------------------------------------------------------
// Mount name validation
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
// Relative path home containment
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
// Environment variable allowlist
// ---------------------------------------------------------------------------

test('filterEnv forwards legitimate additionalEnv keys', () => {
  const result = filterEnv({}, {
    CLAUDE_CODE_OAUTH_TOKEN: 'tok',
    ANTHROPIC_BASE_URL: 'https://api.anthropic.com',
    CLAUDE_CONFIG_DIR: '/some/path',
    AWS_ACCESS_KEY_ID: 'AKIA...',
    AWS_SECRET_ACCESS_KEY: 'secret',
    VERTEX_PROJECT: 'my-project',
    CUSTOM_APP_KEY: 'value',
  });
  assert.equal(result.CLAUDE_CODE_OAUTH_TOKEN, 'tok');
  assert.equal(result.ANTHROPIC_BASE_URL, 'https://api.anthropic.com');
  assert.equal(result.CLAUDE_CONFIG_DIR, '/some/path');
  assert.equal(result.AWS_ACCESS_KEY_ID, 'AKIA...');
  assert.equal(result.AWS_SECRET_ACCESS_KEY, 'secret');
  assert.equal(result.VERTEX_PROJECT, 'my-project');
  assert.equal(result.CUSTOM_APP_KEY, 'value');
});

test('filterEnv denies dangerous loader/injection keys from additionalEnv', () => {
  for (const key of DENIED_ENV_KEYS) {
    const result = filterEnv({}, { [key]: 'val' });
    assert.equal(result[key], undefined, key + ' should be denied');
  }
});

test('filterEnv denies credential-pattern keys except exempt ones', () => {
  const result = filterEnv({}, {
    CLAUDE_CODE_OAUTH_TOKEN: 'allowed',
    some_oauth_token: 'denied',
    ANTHROPIC_AUTH_TOKEN: 'denied',
  });
  assert.equal(result.CLAUDE_CODE_OAUTH_TOKEN, 'allowed');
  assert.equal(result.some_oauth_token, undefined);
  assert.equal(result.ANTHROPIC_AUTH_TOKEN, undefined);
});

test('filterEnv forwards base env through ENV_ALLOWLIST only', () => {
  const result = filterEnv({ PATH: '/usr/bin', HOME: '/home/user', UNRELATED: 'val' }, {});
  assert.equal(result.PATH, '/usr/bin');
  assert.equal(result.HOME, '/home/user');
  assert.equal(result.UNRELATED, undefined);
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
  data.cwd = '/etc/shadow';
  const result = verifyMetadataChecksum(data);
  assert.equal(result.valid, false);
  assert.equal(result.reason, 'checksum_mismatch');
});

test('verifyMetadataChecksum handles missing checksum gracefully', () => {
  const result = verifyMetadataChecksum({ sessionId: 'abc' });
  assert.equal(result.valid, false);
  assert.equal(result.reason, 'missing_checksum');
});

test('computeMetadataChecksum handles null/invalid input', () => {
  assert.equal(computeMetadataChecksum(null), null);
  assert.equal(computeMetadataChecksum('string'), null);
  assert.equal(computeMetadataChecksum(42), null);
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
// Bridge handlers are non-operational
// ---------------------------------------------------------------------------

test('all 12 bridge handlers are registered as stubs', () => {
  const registry = createOverrideRegistry(() => ({ running: false, exitCode: 0 }));
  const BRIDGE_SUFFIXES = [
    'LocalAgentModeSessions_$_abandonBridgeEnvironment',
    'LocalAgentModeSessions_$_deleteBridgeAgentMemory',
    'LocalAgentModeSessions_$_deleteBridgeSession',
    'LocalAgentModeSessions_$_getBridgeConsent',
    'LocalAgentModeSessions_$_getSessionsBridgeEnabled',
    'LocalAgentModeSessions_$_kickBridgePoll',
    'LocalAgentModeSessions_$_onBridgePermissionPreflight',
    'LocalAgentModeSessions_$_resetBridge',
    'LocalAgentModeSessions_$_resetBridgeSession',
    'LocalAgentModeSessions_$_respondBridgePermissionPreflight',
    'LocalAgentModeSessions_$_sessionsBridgeStatus',
    'LocalAgentModeSessions_$_setSessionsBridgeEnabled',
  ];
  assert.equal(BRIDGE_SUFFIXES.length, 12, 'expected 12 bridge handlers');
  for (const suffix of BRIDGE_SUFFIXES) {
    const handler = matchOverride('claude.web_$_' + suffix, registry);
    assert.ok(handler, 'bridge handler should be registered: ' + suffix);
  }
});

test('bridge handlers return safe default values', async () => {
  const registry = createOverrideRegistry(() => ({ running: false, exitCode: 0 }));

  const abandon = matchOverride('claude.web_$_LocalAgentModeSessions_$_abandonBridgeEnvironment', registry);
  assert.equal(await abandon({}, 'session1'), null);

  const consent = matchOverride('claude.web_$_LocalAgentModeSessions_$_getBridgeConsent', registry);
  const consentResult = await consent({}, 'session1');
  assert.equal(consentResult.consented, true);

  const status = matchOverride('claude.web_$_LocalAgentModeSessions_$_sessionsBridgeStatus', registry);
  const statusResult = await status({});
  assert.equal(statusResult.enabled, false);
  assert.equal(statusResult.status, 'disconnected');
});

// ---------------------------------------------------------------------------
// No network listeners in stubs
// ---------------------------------------------------------------------------

test('stubs contain no network server creation', () => {
  const NETWORK_PATTERNS = [
    /net\.createServer/,
    /http\.createServer/,
    /https\.createServer/,
    /\.listen\(\s*\d+/,
    /new\s+WebSocket\b/i,
    /dgram\.createSocket/,
  ];

  const stubsDir = path.join(__dirname, '..', '..', '..', 'stubs');
  const jsFiles = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) jsFiles.push(full);
    }
  }
  walk(stubsDir);

  for (const file of jsFiles) {
    const content = fs.readFileSync(file, 'utf8');
    for (const pattern of NETWORK_PATTERNS) {
      assert.ok(
        !pattern.test(content),
        'Network pattern ' + pattern + ' found in ' + path.relative(stubsDir, file)
      );
    }
  }
});
