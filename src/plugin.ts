import { Resolver } from 'varlock/plugin-lib';
import ky from 'ky';
import * as openpgp from 'openpgp';

const { ValidationError, SchemaError, ResolutionError } = plugin.ERRORS;

const PASSBOLT_ICON = 'simple-icons:passbolt';

plugin.name = 'passbolt';
const { debug } = plugin;
debug('init - version =', plugin.version);
plugin.icon = PASSBOLT_ICON;

class PassboltPluginInstance {
  private serverUrl?: string;
  private userId?: string;
  private privateKeyArmored?: string;
  private passphrase?: string;
  private accessToken?: string;

  private cachedDecryptedKey?: openpgp.PrivateKey;
  private cachedJwt?: string;

  constructor(readonly id: string) {}

  setAuth(
    serverUrl: string,
    userId: string,
    privateKeyArmored: string,
    passphrase: string,
    accessToken?: string,
  ) {
    this.serverUrl = serverUrl;
    this.userId = userId;
    this.privateKeyArmored = privateKeyArmored;
    this.passphrase = passphrase;
    this.accessToken = accessToken;
    this.cachedDecryptedKey = undefined;
    this.cachedJwt = undefined;
    debug('passbolt instance', this.id, 'set auth - serverUrl:', this.serverUrl);
  }

  private async getDecryptedPrivateKey(): Promise<openpgp.PrivateKey> {
    if (this.cachedDecryptedKey) return this.cachedDecryptedKey;
    if (!this.privateKeyArmored || !this.passphrase) {
      throw new ResolutionError('Private key or passphrase not configured');
    }
    debug('Decrypting PGP private key');
    const privateKey = await openpgp.readPrivateKey({
      armoredKey: this.privateKeyArmored,
    });
    this.cachedDecryptedKey = await openpgp.decryptKey({
      privateKey,
      passphrase: this.passphrase,
    });
    return this.cachedDecryptedKey;
  }

  private async ensureAuthenticated(): Promise<string> {
    if (this.accessToken) {
      debug('Using provided access token');
      return this.accessToken;
    }
    if (this.cachedJwt) {
      debug('Using cached JWT');
      return this.cachedJwt;
    }
    return this.performJwtLogin();
  }

  private async performJwtLogin(): Promise<string> {
    if (!this.serverUrl || !this.userId) {
      throw new ResolutionError('Server URL or user ID not configured');
    }

    debug('Fetching server public key from:', this.serverUrl);
    const verifyResponse = await ky.get(`${this.serverUrl}/auth/verify.json`).json<{
      body: { fingerprint: string; keydata: string };
    }>();
    const serverPublicKeyArmored = verifyResponse.body.keydata;
    const serverPublicKey = await openpgp.readKey({ armoredKey: serverPublicKeyArmored });

    const userPrivateKey = await this.getDecryptedPrivateKey();

    const verifyToken = crypto.randomUUID();
    const challenge = JSON.stringify({
      version: '1.0.0',
      domain: this.serverUrl,
      verify_token: verifyToken,
      verify_token_expiry: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    });

    debug('Encrypting JWT challenge');
    const encryptedChallenge = await openpgp.encrypt({
      message: await openpgp.createMessage({ text: challenge }),
      encryptionKeys: serverPublicKey,
      signingKeys: userPrivateKey,
    });

    debug('Posting JWT login to:', this.serverUrl);
    const loginResponse = await ky.post(`${this.serverUrl}/auth/jwt/login.json`, {
      json: {
        user_id: this.userId,
        challenge: encryptedChallenge,
      },
    }).json<{
      body: { challenge: string };
    }>();

    debug('Decrypting JWT login response');
    const decryptedResponse = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: loginResponse.body.challenge }),
      decryptionKeys: userPrivateKey,
    });

    const responseData = JSON.parse(decryptedResponse.data as string);

    if (responseData.verify_token !== verifyToken) {
      throw new ResolutionError('JWT login verify_token mismatch — possible MITM attack');
    }

    const jwt = responseData.access_token;
    if (!jwt) {
      throw new ResolutionError('No access_token in JWT login response');
    }

    this.cachedJwt = jwt;
    debug('Successfully authenticated via JWT');
    return jwt;
  }

  async getSecret(resourceId: string): Promise<string> {
    const jwt = await this.ensureAuthenticated();
    try {
      const url = `${this.serverUrl}/resources/${resourceId}.json?contain[secret]=1`;
      debug('Fetching resource from:', url);
      const response = await ky.get(url, {
        headers: { Authorization: `Bearer ${jwt}` },
        timeout: 30000,
      }).json<{
        body: {
          id: string;
          secrets: Array<{ user_id: string; data: string }>;
        };
      }>();

      const secret = response.body.secrets.find((s) => s.user_id === this.userId);
      if (!secret) {
        throw new ResolutionError(`No secret found for user "${this.userId}" in resource "${resourceId}"`);
      }

      debug('Decrypting PGP-encrypted secret data');
      const userPrivateKey = await this.getDecryptedPrivateKey();
      const decrypted = await openpgp.decrypt({
        message: await openpgp.readMessage({ armoredMessage: secret.data }),
        decryptionKeys: userPrivateKey,
      });

      const plaintext = decrypted.data as string;

      // Passbolt secrets can be JSON (v5 format with password field) or plain strings (legacy)
      try {
        const parsed = JSON.parse(plaintext);
        if (typeof parsed === 'object' && parsed !== null && 'password' in parsed) {
          return parsed.password;
        }
        return plaintext;
      } catch {
        return plaintext;
      }
    } catch (err: any) {
      if (err instanceof ResolutionError) throw err;
      return this.handlePassboltError(err, resourceId);
    }
  }

  private handlePassboltError(err: any, resourceId: string): never {
    const statusCode = err?.response?.status;
    const errorMsg = err?.message || String(err);
    debug('Passbolt API error:', { statusCode, errorMsg, resourceId, serverUrl: this.serverUrl });

    if (statusCode === 404) {
      throw new ResolutionError(`Resource "${resourceId}" not found`, {
        tip: [
          'Verify the resource ID is correct (must be a valid UUID)',
          'Check if the resource exists in your Passbolt instance',
          'Ensure your user has access to this resource',
        ].join('\n'),
      });
    }

    if (statusCode === 401) {
      throw new ResolutionError(`Authentication failed for resource "${resourceId}"`, {
        tip: [
          'Verify your private key and passphrase are correct',
          'Check if your access token has expired',
          'Ensure your user account is active in Passbolt',
        ].join('\n'),
      });
    }

    if (statusCode === 403) {
      // Passbolt returns 403 for MFA required or insufficient permissions
      throw new ResolutionError(`Access denied for resource "${resourceId}"`, {
        tip: [
          'Check that your user has permission to access this resource',
          'If MFA is enabled, provide a valid accessToken instead of using JWT login',
          'Review the sharing settings for this resource in Passbolt',
        ].join('\n'),
      });
    }

    throw new ResolutionError(`Failed to fetch resource "${resourceId}": ${errorMsg}`, {
      tip: 'Check your Passbolt server URL and network connection',
    });
  }
}

// -- Instance management --

const pluginInstances: Record<string, PassboltPluginInstance> = {};

// -- Root Decorator: @initPassbolt --

plugin.registerRootDecorator({
  name: 'initPassbolt',
  description: 'Initialize a Passbolt plugin instance for passbolt() resolver',
  isFunction: true,
  async process(argsVal) {
    const objArgs = argsVal.objArgs;
    if (!objArgs) throw new SchemaError('Expected configuration arguments');

    // serverUrl — required, static
    if (!objArgs.serverUrl) {
      throw new SchemaError('serverUrl is required', {
        tip: 'Add serverUrl parameter: @initPassbolt(serverUrl=https://passbolt.example.com, ...)',
      });
    }
    if (!objArgs.serverUrl.isStatic) {
      throw new SchemaError('Expected serverUrl to be static');
    }
    const serverUrl = String(objArgs.serverUrl.staticValue).replace(/\/+$/, '');

    // userId — required, static
    if (!objArgs.userId) {
      throw new SchemaError('userId is required', {
        tip: 'Add userId parameter: @initPassbolt(..., userId=your-passbolt-user-uuid)',
      });
    }
    if (!objArgs.userId.isStatic) {
      throw new SchemaError('Expected userId to be static');
    }
    const userId = String(objArgs.userId.staticValue);

    // id — optional, static
    if (objArgs.id && !objArgs.id.isStatic) {
      throw new SchemaError('Expected id to be static');
    }
    const id = String(objArgs?.id?.staticValue || '_default');

    if (pluginInstances[id]) {
      throw new SchemaError(`Instance with id "${id}" already initialized`);
    }

    // privateKey — required, dynamic ok
    if (!objArgs.privateKey) {
      throw new SchemaError('privateKey is required', {
        tip: 'Add privateKey parameter: @initPassbolt(..., privateKey=$PB_PRIVATE_KEY)',
      });
    }

    // passphrase — required, dynamic ok
    if (!objArgs.passphrase) {
      throw new SchemaError('passphrase is required', {
        tip: 'Add passphrase parameter: @initPassbolt(..., passphrase=$PB_PASSPHRASE)',
      });
    }

    pluginInstances[id] = new PassboltPluginInstance(id);

    return {
      id,
      serverUrl,
      userId,
      privateKeyResolver: objArgs.privateKey,
      passphraseResolver: objArgs.passphrase,
      accessTokenResolver: objArgs.accessToken,
    };
  },
  async execute({ id, serverUrl, userId, privateKeyResolver, passphraseResolver, accessTokenResolver }) {
    const privateKeyValue = await privateKeyResolver?.resolve();
    if (!privateKeyValue || typeof privateKeyValue !== 'string') {
      throw new SchemaError('privateKey must resolve to a string');
    }

    const passphraseValue = await passphraseResolver?.resolve();
    if (!passphraseValue || typeof passphraseValue !== 'string') {
      throw new SchemaError('passphrase must resolve to a string');
    }

    let accessTokenValue: string | undefined;
    if (accessTokenResolver) {
      const resolved = await accessTokenResolver.resolve();
      if (resolved && typeof resolved === 'string') {
        accessTokenValue = resolved;
      }
    }

    pluginInstances[id].setAuth(serverUrl, userId, privateKeyValue, passphraseValue, accessTokenValue);
  },
});

// -- Data Types --

plugin.registerDataType({
  name: 'passboltServerUrl',
  sensitive: false,
  typeDescription: 'URL of a Passbolt server instance',
  icon: PASSBOLT_ICON,
  docs: [{
    description: 'Passbolt Help',
    url: 'https://help.passbolt.com/',
  }],
  async validate(val) {
    if (typeof val !== 'string' || val.length === 0) {
      throw new ValidationError('Server URL must be a non-empty string');
    }
    try {
      const url = new URL(val);
      if (url.protocol !== 'https:') {
        throw new ValidationError('Server URL must use HTTPS');
      }
    } catch (e) {
      if (e instanceof ValidationError) throw e;
      throw new ValidationError('Server URL must be a valid URL');
    }
  },
});

plugin.registerDataType({
  name: 'passboltPrivateKey',
  sensitive: true,
  typeDescription: 'PGP private key for Passbolt authentication',
  icon: PASSBOLT_ICON,
  docs: [{
    description: 'Passbolt Authentication',
    url: 'https://help.passbolt.com/api/authentication',
  }],
  async validate(val) {
    if (typeof val !== 'string' || val.length === 0) {
      throw new ValidationError('Private key must be a non-empty string');
    }
    if (!val.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----')) {
      throw new ValidationError('Private key must contain a valid PGP private key header');
    }
  },
});

plugin.registerDataType({
  name: 'passboltResourceId',
  sensitive: false,
  typeDescription: 'UUID that identifies a resource in Passbolt',
  icon: PASSBOLT_ICON,
  docs: [{
    description: 'Passbolt API Resources',
    url: 'https://help.passbolt.com/api/resources',
  }],
  async validate(val) {
    if (typeof val !== 'string') {
      throw new ValidationError('Resource ID must be a string');
    }
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidPattern.test(val)) {
      throw new ValidationError('Resource ID must be a valid UUID');
    }
  },
});

// -- Resolver Function: passbolt() --

plugin.registerResolverFunction({
  name: 'passbolt',
  label: 'Fetch secret value from Passbolt',
  icon: PASSBOLT_ICON,
  argsSchema: {
    type: 'array',
    arrayMinLength: 1,
    arrayMaxLength: 2,
  },
  process() {
    let instanceId: string;
    let secretIdResolver: Resolver;
    const argCount = this.arrArgs?.length ?? 0;

    if (argCount === 0) {
      throw new SchemaError('Expected resource ID as argument', {
        tip: 'Provide a resource UUID: passbolt("12345678-1234-1234-1234-123456789abc")',
      });
    } else if (argCount === 1) {
      instanceId = '_default';
      secretIdResolver = this.arrArgs![0];
    } else if (argCount === 2) {
      if (!this.arrArgs![0].isStatic) {
        throw new SchemaError('Expected instance id (first argument) to be a static value');
      }
      instanceId = String(this.arrArgs![0].staticValue);
      secretIdResolver = this.arrArgs![1];
    } else {
      throw new SchemaError('Expected 1-2 arguments');
    }

    if (!Object.values(pluginInstances).length) {
      throw new SchemaError('No Passbolt plugin instances found', {
        tip: 'Initialize at least one Passbolt plugin instance using @initPassbolt() decorator',
      });
    }

    const selectedInstance = pluginInstances[instanceId];
    if (!selectedInstance) {
      if (instanceId === '_default') {
        throw new SchemaError('Passbolt plugin instance (without id) not found', {
          tip: [
            'Either remove the `id` param from your @initPassbolt call',
            'or use `passbolt(id, resourceId)` to select an instance by id',
            `Available ids: ${Object.keys(pluginInstances).join(', ')}`,
          ].join('\n'),
        });
      } else {
        throw new SchemaError(`Passbolt plugin instance id "${instanceId}" not found`, {
          tip: `Available ids: ${Object.keys(pluginInstances).join(', ')}`,
        });
      }
    }

    return { instanceId, secretIdResolver };
  },
  async resolve({ instanceId, secretIdResolver }) {
    const selectedInstance = pluginInstances[instanceId];
    const resourceId = await secretIdResolver.resolve();
    if (typeof resourceId !== 'string') {
      throw new SchemaError('Expected resource ID to resolve to a string');
    }
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if (!uuidPattern.test(resourceId)) {
      throw new SchemaError(`Invalid resource ID format: "${resourceId}"`, {
        tip: 'Resource ID must be a valid UUID (e.g., "12345678-1234-1234-1234-123456789abc")',
      });
    }
    const secretValue = await selectedInstance.getSecret(resourceId);
    return secretValue;
  },
});
