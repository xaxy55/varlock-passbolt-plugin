import { describe, it, expect, vi, beforeEach } from 'vitest';
import * as openpgp from 'openpgp';

// -- Helpers --

async function generateTestKeys(passphrase: string) {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name: 'Test User', email: 'test@example.com' }],
    passphrase,
  });
  return { privateKeyArmored: privateKey, publicKeyArmored: publicKey };
}

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = Buffer.from('test-signature').toString('base64url');
  return `${header}.${body}.${sig}`;
}

// -- Mock ky --

const mockKyGet = vi.fn();
const mockKyPost = vi.fn();

vi.mock('ky', () => ({
  default: {
    get: (...args: unknown[]) => ({ json: () => mockKyGet(...args) }),
    post: (...args: unknown[]) => ({ json: () => mockKyPost(...args) }),
  },
}));

// -- Mock varlock plugin global --

type RegisteredDef = { name: string; [key: string]: unknown };

const registeredDataTypes: RegisteredDef[] = [];
const registeredRootDecorators: RegisteredDef[] = [];
const registeredResolverFunctions: RegisteredDef[] = [];

const mockPlugin = {
  ERRORS: {
    ValidationError: class ValidationError extends Error {
      more?: Record<string, unknown>;
      constructor(msg: string, more?: Record<string, unknown>) {
        super(msg); this.name = 'ValidationError'; this.more = more;
      }
    },
    SchemaError: class SchemaError extends Error {
      more?: Record<string, unknown>;
      constructor(msg: string, more?: Record<string, unknown>) {
        super(msg); this.name = 'SchemaError'; this.more = more;
      }
    },
    ResolutionError: class ResolutionError extends Error {
      more?: Record<string, unknown>;
      constructor(msg: string, more?: Record<string, unknown>) {
        super(msg); this.name = 'ResolutionError'; this.more = more;
      }
    },
    CoercionError: class CoercionError extends Error {
      constructor(msg: string) { super(msg); this.name = 'CoercionError'; }
    },
  },
  name: '',
  version: '0.0.1-test',
  icon: '',
  debug: vi.fn(),
  registerDataType(def: RegisteredDef) { registeredDataTypes.push(def); },
  registerRootDecorator(def: RegisteredDef) { registeredRootDecorators.push(def); },
  registerItemDecorator: vi.fn(),
  registerResolverFunction(def: RegisteredDef) { registeredResolverFunctions.push(def); },
};

// -- Helper to get registered defs --

function getDataType(name: string): any {
  return registeredDataTypes.find((d) => d.name === name);
}
function getInitDec(): any {
  return registeredRootDecorators.find((d) => d.name === 'initPassbolt');
}
function getResolverDef(): any {
  return registeredResolverFunctions.find((d) => d.name === 'passbolt');
}

const makeResolver = (value: unknown, isStatic = true) => ({
  isStatic,
  staticValue: value,
  resolve: vi.fn().mockResolvedValue(value),
});

async function freshImport() {
  vi.resetModules();
  (globalThis as any).plugin = mockPlugin;
  registeredDataTypes.length = 0;
  registeredRootDecorators.length = 0;
  registeredResolverFunctions.length = 0;
  mockKyGet.mockReset();
  mockKyPost.mockReset();
  await import('./plugin.ts');
}

// ===================================================================
// Tests
// ===================================================================

describe('plugin registration', () => {
  beforeEach(freshImport);

  it('sets plugin name and icon', () => {
    expect(mockPlugin.name).toBe('passbolt');
    expect(mockPlugin.icon).toBe('simple-icons:passbolt');
  });

  it('registers all expected data types', () => {
    const names = registeredDataTypes.map((d) => d.name);
    expect(names).toContain('passboltServerUrl');
    expect(names).toContain('passboltPrivateKey');
    expect(names).toContain('passboltResourceId');
  });

  it('registers initPassbolt root decorator', () => {
    expect(registeredRootDecorators.map((d) => d.name)).toContain('initPassbolt');
  });

  it('registers passbolt resolver function', () => {
    expect(registeredResolverFunctions.map((d) => d.name)).toContain('passbolt');
  });
});

// -------------------------------------------------------------------
// Data type validators (testing the actual registered validate fns)
// -------------------------------------------------------------------

describe('passboltServerUrl validation', () => {
  let validate: (val: unknown) => Promise<void>;
  beforeEach(async () => {
    await freshImport();
    validate = getDataType('passboltServerUrl').validate;
  });

  it('accepts valid HTTPS URL', async () => {
    await expect(validate('https://passbolt.example.com')).resolves.not.toThrow();
  });

  it('accepts HTTPS URL with path', async () => {
    await expect(validate('https://passbolt.example.com/api')).resolves.not.toThrow();
  });

  it('rejects HTTP URL', async () => {
    await expect(validate('http://passbolt.example.com')).rejects.toThrow('must use HTTPS');
  });

  it('rejects empty string', async () => {
    await expect(validate('')).rejects.toThrow('non-empty string');
  });

  it('rejects non-string', async () => {
    await expect(validate(123)).rejects.toThrow('non-empty string');
  });

  it('rejects invalid URL', async () => {
    await expect(validate('not-a-url')).rejects.toThrow('valid URL');
  });
});

describe('passboltPrivateKey validation', () => {
  let validate: (val: unknown) => Promise<void>;
  beforeEach(async () => {
    await freshImport();
    validate = getDataType('passboltPrivateKey').validate;
  });

  it('accepts valid PGP private key', async () => {
    await expect(
      validate('-----BEGIN PGP PRIVATE KEY BLOCK-----\ndata\n-----END PGP PRIVATE KEY BLOCK-----'),
    ).resolves.not.toThrow();
  });

  it('rejects string without PGP header', async () => {
    await expect(validate('just some text')).rejects.toThrow('PGP private key header');
  });

  it('rejects empty string', async () => {
    await expect(validate('')).rejects.toThrow('non-empty string');
  });

  it('rejects non-string', async () => {
    await expect(validate(null)).rejects.toThrow('non-empty string');
  });

  it('is marked sensitive', () => {
    expect(getDataType('passboltPrivateKey').sensitive).toBe(true);
  });
});

describe('passboltResourceId validation', () => {
  let validate: (val: unknown) => Promise<void>;
  beforeEach(async () => {
    await freshImport();
    validate = getDataType('passboltResourceId').validate;
  });

  it('accepts valid UUID', async () => {
    await expect(validate('12345678-1234-1234-1234-123456789abc')).resolves.not.toThrow();
  });

  it('accepts uppercase UUID', async () => {
    await expect(validate('12345678-1234-1234-1234-123456789ABC')).resolves.not.toThrow();
  });

  it('rejects invalid UUID', async () => {
    await expect(validate('not-a-uuid')).rejects.toThrow('valid UUID');
  });

  it('rejects UUID without dashes', async () => {
    await expect(validate('12345678123412341234123456789abc')).rejects.toThrow('valid UUID');
  });

  it('rejects non-string', async () => {
    await expect(validate(42)).rejects.toThrow('must be a string');
  });
});

// -------------------------------------------------------------------
// @initPassbolt decorator
// -------------------------------------------------------------------

describe('initPassbolt decorator', () => {
  beforeEach(freshImport);

  it('throws if no args provided', async () => {
    await expect(getInitDec().process({ objArgs: undefined })).rejects.toThrow(
      'Expected configuration arguments',
    );
  });

  it('throws if serverUrl is missing', async () => {
    await expect(
      getInitDec().process({
        objArgs: {
          userId: makeResolver('id'),
          privateKey: makeResolver('key'),
          passphrase: makeResolver('pass'),
        },
      }),
    ).rejects.toThrow('serverUrl is required');
  });

  it('throws if serverUrl is not static', async () => {
    await expect(
      getInitDec().process({
        objArgs: {
          serverUrl: makeResolver('https://test.com', false),
          userId: makeResolver('id'),
          privateKey: makeResolver('key'),
          passphrase: makeResolver('pass'),
        },
      }),
    ).rejects.toThrow('Expected serverUrl to be static');
  });

  it('throws if userId is missing', async () => {
    await expect(
      getInitDec().process({
        objArgs: {
          serverUrl: makeResolver('https://test.com'),
          privateKey: makeResolver('key'),
          passphrase: makeResolver('pass'),
        },
      }),
    ).rejects.toThrow('userId is required');
  });

  it('throws if privateKey is missing', async () => {
    await expect(
      getInitDec().process({
        objArgs: {
          serverUrl: makeResolver('https://test.com'),
          userId: makeResolver('id'),
          passphrase: makeResolver('pass'),
        },
      }),
    ).rejects.toThrow('privateKey is required');
  });

  it('throws if passphrase is missing', async () => {
    await expect(
      getInitDec().process({
        objArgs: {
          serverUrl: makeResolver('https://test.com'),
          userId: makeResolver('id'),
          privateKey: makeResolver('key'),
        },
      }),
    ).rejects.toThrow('passphrase is required');
  });

  it('strips trailing slashes from serverUrl', async () => {
    const result = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com///'),
        userId: makeResolver('id'),
        privateKey: makeResolver('key'),
        passphrase: makeResolver('pass'),
      },
    });
    expect(result.serverUrl).toBe('https://test.com');
  });

  it('uses _default id when none provided', async () => {
    const result = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com'),
        userId: makeResolver('id'),
        privateKey: makeResolver('key'),
        passphrase: makeResolver('pass'),
      },
    });
    expect(result.id).toBe('_default');
  });

  it('throws if privateKey does not resolve to a string', async () => {
    const processed = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com'),
        userId: makeResolver('id'),
        privateKey: makeResolver(123),
        passphrase: makeResolver('pass'),
      },
    });
    await expect(getInitDec().execute(processed)).rejects.toThrow(
      'privateKey must resolve to a string',
    );
  });

  it('throws if passphrase does not resolve to a string', async () => {
    const processed = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com'),
        userId: makeResolver('id'),
        privateKey: makeResolver('some-key'),
        passphrase: makeResolver(null),
      },
    });
    await expect(getInitDec().execute(processed)).rejects.toThrow(
      'passphrase must resolve to a string',
    );
  });
});

// -------------------------------------------------------------------
// passbolt() resolver - process() validation
// -------------------------------------------------------------------

describe('passbolt resolver process()', () => {
  beforeEach(freshImport);

  it('throws when no arguments provided', () => {
    expect(() => getResolverDef().process.call({ arrArgs: [] })).toThrow(
      'Expected resource ID',
    );
  });

  it('throws when no instances are initialized', () => {
    const ctx = {
      arrArgs: [{ isStatic: true, staticValue: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }],
    };
    expect(() => getResolverDef().process.call(ctx)).toThrow(
      'No Passbolt plugin instances found',
    );
  });

  it('rejects invalid UUID at resolve time', async () => {
    const processed = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com'),
        userId: makeResolver('uid'),
        privateKey: makeResolver('-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake'),
        passphrase: makeResolver('pass'),
      },
    });
    await getInitDec().execute(processed);

    const ctx = {
      arrArgs: [
        { isStatic: true, staticValue: 'bad', resolve: vi.fn().mockResolvedValue('bad') },
      ],
    };
    const processResult = getResolverDef().process.call(ctx);
    await expect(getResolverDef().resolve.call(ctx, processResult)).rejects.toThrow(
      'Invalid resource ID format',
    );
  });
});

// -------------------------------------------------------------------
// Error mapping (404, 401, 403)
// -------------------------------------------------------------------

describe('error handling - HTTP status mapping', () => {
  const RESOURCE_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

  async function setupWithAccessToken() {
    await freshImport();
    const processed = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver('https://test.com'),
        userId: makeResolver('uid'),
        privateKey: makeResolver('-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake'),
        passphrase: makeResolver('pass'),
        accessToken: makeResolver('pre-made-token'),
      },
    });
    await getInitDec().execute(processed);
  }

  function callResolver() {
    const ctx = {
      arrArgs: [
        { isStatic: true, staticValue: RESOURCE_ID, resolve: vi.fn().mockResolvedValue(RESOURCE_ID) },
      ],
    };
    const processResult = getResolverDef().process.call(ctx);
    return getResolverDef().resolve.call(ctx, processResult);
  }

  it('maps 404 to "not found"', async () => {
    await setupWithAccessToken();
    mockKyGet.mockRejectedValue(
      Object.assign(new Error('Not Found'), { response: { status: 404 } }),
    );
    await expect(callResolver()).rejects.toThrow('not found');
  });

  it('maps 401 to "Authentication failed"', async () => {
    await setupWithAccessToken();
    mockKyGet.mockRejectedValue(
      Object.assign(new Error('Unauthorized'), { response: { status: 401 } }),
    );
    await expect(callResolver()).rejects.toThrow('Authentication failed');
  });

  it('maps 403 to "Access denied"', async () => {
    await setupWithAccessToken();
    mockKyGet.mockRejectedValue(
      Object.assign(new Error('Forbidden'), { response: { status: 403 } }),
    );
    await expect(callResolver()).rejects.toThrow('Access denied');
  });

  it('maps unknown errors to generic message', async () => {
    await setupWithAccessToken();
    mockKyGet.mockRejectedValue(new Error('Connection refused'));
    await expect(callResolver()).rejects.toThrow('Failed to fetch resource');
  });
});

// -------------------------------------------------------------------
// Full JWT login + secret retrieval (integration-style)
// -------------------------------------------------------------------

describe('full JWT login flow', () => {
  const SERVER_URL = 'https://passbolt.test.com';
  const USER_ID = '11111111-1111-1111-1111-111111111111';
  const PASSPHRASE = 'test-passphrase-123';
  const RESOURCE_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

  let serverKeys: Awaited<ReturnType<typeof generateTestKeys>>;
  let userKeys: Awaited<ReturnType<typeof generateTestKeys>>;

  beforeEach(async () => {
    [serverKeys, userKeys] = await Promise.all([
      generateTestKeys('server-pass'),
      generateTestKeys(PASSPHRASE),
    ]);
  });

  async function setupInstance() {
    await freshImport();
    const processed = await getInitDec().process({
      objArgs: {
        serverUrl: makeResolver(SERVER_URL),
        userId: makeResolver(USER_ID),
        privateKey: makeResolver(userKeys.privateKeyArmored),
        passphrase: makeResolver(PASSPHRASE),
      },
    });
    await getInitDec().execute(processed);
  }

  function mockAuthEndpoints() {
    mockKyGet.mockImplementation(async (url: string) => {
      if (url.includes('/auth/verify.json')) {
        return { body: { fingerprint: 'test', keydata: serverKeys.publicKeyArmored } };
      }
      throw new Error(`Unexpected GET: ${url}`);
    });

    mockKyPost.mockImplementation(async (_url: string, opts: any) => {
      const serverPrivKey = await openpgp.decryptKey({
        privateKey: await openpgp.readPrivateKey({ armoredKey: serverKeys.privateKeyArmored }),
        passphrase: 'server-pass',
      });
      const decrypted = await openpgp.decrypt({
        message: await openpgp.readMessage({ armoredMessage: opts.json.challenge }),
        decryptionKeys: serverPrivKey,
      });
      const challengeData = JSON.parse(decrypted.data as string);

      const userPubKey = await openpgp.readKey({ armoredKey: userKeys.publicKeyArmored });
      const jwt = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 });
      const encryptedResponse = await openpgp.encrypt({
        message: await openpgp.createMessage({
          text: JSON.stringify({
            access_token: jwt,
            verify_token: challengeData.verify_token,
          }),
        }),
        encryptionKeys: userPubKey,
      });
      return { body: { challenge: encryptedResponse } };
    });
  }

  function callResolver() {
    const ctx = {
      arrArgs: [
        { isStatic: true, staticValue: RESOURCE_ID, resolve: vi.fn().mockResolvedValue(RESOURCE_ID) },
      ],
    };
    const processResult = getResolverDef().process.call(ctx);
    return getResolverDef().resolve.call(ctx, processResult);
  }

  it('retrieves a legacy plain-string secret', async () => {
    await setupInstance();
    const originalGet = mockKyGet;

    mockAuthEndpoints();

    // Override GET to also handle resource fetch
    const authGet = mockKyGet.getMockImplementation()!;
    mockKyGet.mockImplementation(async (url: string, ...rest: any[]) => {
      if (url.includes(`/resources/${RESOURCE_ID}`)) {
        const userPubKey = await openpgp.readKey({ armoredKey: userKeys.publicKeyArmored });
        const encrypted = await openpgp.encrypt({
          message: await openpgp.createMessage({ text: 'my-secret-password' }),
          encryptionKeys: userPubKey,
        });
        return {
          body: {
            id: RESOURCE_ID,
            secrets: [{ user_id: USER_ID, data: encrypted }],
          },
        };
      }
      return authGet(url, ...rest);
    });

    const secret = await callResolver();
    expect(secret).toBe('my-secret-password');
  });

  it('extracts password from v5 JSON format', async () => {
    await setupInstance();
    mockAuthEndpoints();

    const authGet = mockKyGet.getMockImplementation()!;
    mockKyGet.mockImplementation(async (url: string, ...rest: any[]) => {
      if (url.includes(`/resources/${RESOURCE_ID}`)) {
        const userPubKey = await openpgp.readKey({ armoredKey: userKeys.publicKeyArmored });
        const v5 = JSON.stringify({ password: 'v5-password', description: 'test' });
        const encrypted = await openpgp.encrypt({
          message: await openpgp.createMessage({ text: v5 }),
          encryptionKeys: userPubKey,
        });
        return {
          body: {
            id: RESOURCE_ID,
            secrets: [{ user_id: USER_ID, data: encrypted }],
          },
        };
      }
      return authGet(url, ...rest);
    });

    const secret = await callResolver();
    expect(secret).toBe('v5-password');
  });

  it('rejects verify_token mismatch (MITM protection)', async () => {
    await setupInstance();

    mockKyGet.mockImplementation(async (url: string) => {
      if (url.includes('/auth/verify.json')) {
        return { body: { fingerprint: 'test', keydata: serverKeys.publicKeyArmored } };
      }
      throw new Error(`Unexpected GET: ${url}`);
    });

    // Return wrong verify_token
    mockKyPost.mockImplementation(async () => {
      const userPubKey = await openpgp.readKey({ armoredKey: userKeys.publicKeyArmored });
      const jwt = makeJwt({ exp: Math.floor(Date.now() / 1000) + 3600 });
      const encryptedResponse = await openpgp.encrypt({
        message: await openpgp.createMessage({
          text: JSON.stringify({ access_token: jwt, verify_token: 'wrong-token' }),
        }),
        encryptionKeys: userPubKey,
      });
      return { body: { challenge: encryptedResponse } };
    });

    await expect(callResolver()).rejects.toThrow('verify_token mismatch');
  });

  it('throws when user secret not found for userId', async () => {
    await setupInstance();
    mockAuthEndpoints();

    const authGet = mockKyGet.getMockImplementation()!;
    mockKyGet.mockImplementation(async (url: string, ...rest: any[]) => {
      if (url.includes(`/resources/${RESOURCE_ID}`)) {
        const userPubKey = await openpgp.readKey({ armoredKey: userKeys.publicKeyArmored });
        const encrypted = await openpgp.encrypt({
          message: await openpgp.createMessage({ text: 'secret' }),
          encryptionKeys: userPubKey,
        });
        return {
          body: {
            id: RESOURCE_ID,
            secrets: [{ user_id: 'other-user-id', data: encrypted }],
          },
        };
      }
      return authGet(url, ...rest);
    });

    await expect(callResolver()).rejects.toThrow('No secret found for user');
  });
});

// -------------------------------------------------------------------
// PGP operations (standalone crypto tests)
// -------------------------------------------------------------------

describe('PGP operations', () => {
  const passphrase = 'test-passphrase';

  it('decrypts a passphrase-protected private key', async () => {
    const { privateKeyArmored } = await generateTestKeys(passphrase);
    const encryptedKey = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
    expect(encryptedKey.isDecrypted()).toBe(false);

    const decryptedKey = await openpgp.decryptKey({ privateKey: encryptedKey, passphrase });
    expect(decryptedKey.isDecrypted()).toBe(true);
  });

  it('fails with wrong passphrase', async () => {
    const { privateKeyArmored } = await generateTestKeys(passphrase);
    const encryptedKey = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
    await expect(
      openpgp.decryptKey({ privateKey: encryptedKey, passphrase: 'wrong' }),
    ).rejects.toThrow();
  });

  it('encrypt/decrypt roundtrip works', async () => {
    const { privateKeyArmored, publicKeyArmored } = await generateTestKeys(passphrase);
    const publicKey = await openpgp.readKey({ armoredKey: publicKeyArmored });

    const encrypted = await openpgp.encrypt({
      message: await openpgp.createMessage({ text: 'hello world' }),
      encryptionKeys: publicKey,
    });

    const privateKey = await openpgp.decryptKey({
      privateKey: await openpgp.readPrivateKey({ armoredKey: privateKeyArmored }),
      passphrase,
    });
    const decrypted = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: encrypted }),
      decryptionKeys: privateKey,
    });

    expect(decrypted.data).toBe('hello world');
  });
});

// -------------------------------------------------------------------
// Secret parsing logic
// -------------------------------------------------------------------

describe('secret parsing', () => {
  function parseSecret(plaintext: string): string {
    try {
      const parsed = JSON.parse(plaintext);
      if (typeof parsed === 'object' && parsed !== null && 'password' in parsed) {
        return parsed.password;
      }
      return plaintext;
    } catch {
      return plaintext;
    }
  }

  it('extracts password from JSON object', () => {
    expect(parseSecret('{"password":"s3cret","description":"test"}')).toBe('s3cret');
  });

  it('returns raw string for legacy format', () => {
    expect(parseSecret('my-plain-password')).toBe('my-plain-password');
  });

  it('returns raw string for JSON without password field', () => {
    expect(parseSecret('{"key":"value"}')).toBe('{"key":"value"}');
  });

  it('returns raw string for JSON array', () => {
    expect(parseSecret('["a","b"]')).toBe('["a","b"]');
  });

  it('handles empty password field', () => {
    expect(parseSecret('{"password":""}')).toBe('');
  });
});
