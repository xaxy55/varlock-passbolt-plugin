# @varlock/passbolt-plugin

<a href="https://buymeacoffee.com/xaxy55" target="_blank" rel="noopener">
		<img alt="Buy me a pizza" width="200" src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20pizza&emoji=%F0%9F%8D%95&slug=xaxy55&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" />
    
Varlock plugin to load secrets from [Passbolt](https://www.passbolt.com/) — an open-source password manager.

Authenticates via PGP-signed JWT challenge and decrypts secrets using your private key. Supports both legacy plain-string secrets and the v5 JSON format.

## Requirements

- Node.js >= 22
- [Varlock](https://varlock.dev) installed as a peer dependency
- A Passbolt server instance with HTTPS enabled
- Your Passbolt user's PGP private key and passphrase

## Install

```bash
npm install @varlock/passbolt-plugin
```

## Usage

### .env.schema

Add the `@plugin` and `@initPassbolt` decorators to your `.env.schema` file, then use the `passbolt()` resolver to fetch secrets by resource ID.

```env
@plugin(@varlock/passbolt-plugin)
@initPassbolt(serverUrl=https://passbolt.example.com, userId=your-user-uuid, privateKey=$PB_PRIVATE_KEY, passphrase=$PB_PASSPHRASE)

DB_PASSWORD=passbolt("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
API_KEY=passbolt("11111111-2222-3333-4444-555555555555")
```

### @initPassbolt parameters

| Parameter | Required | Static | Description |
|-----------|----------|--------|-------------|
| `serverUrl` | Yes | Yes | HTTPS URL of your Passbolt instance |
| `userId` | Yes | Yes | Your Passbolt user UUID |
| `privateKey` | Yes | No | PGP private key (can reference env var) |
| `passphrase` | Yes | No | Private key passphrase (can reference env var) |
| `accessToken` | No | No | Pre-made access token (skips JWT login) |
| `id` | No | Yes | Instance ID for multiple Passbolt connections |

### Multiple instances

To connect to multiple Passbolt servers, give each instance an `id`:

```env
@initPassbolt(id=prod, serverUrl=https://passbolt.prod.com, userId=..., privateKey=..., passphrase=...)
@initPassbolt(id=staging, serverUrl=https://passbolt.staging.com, userId=..., privateKey=..., passphrase=...)

PROD_SECRET=passbolt(prod, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
STAGING_SECRET=passbolt(staging, "11111111-2222-3333-4444-555555555555")
```

### Data types

The plugin registers three data types for use in schemas:

- `passboltServerUrl` — validates HTTPS URLs
- `passboltPrivateKey` — validates PGP private key format (marked sensitive)
- `passboltResourceId` — validates UUID format

## Authentication flow

1. Plugin decrypts your PGP private key using the passphrase
2. Fetches the server's public key from `/auth/verify.json`
3. Creates a PGP-signed JWT challenge and sends it to `/auth/jwt/login.json`
4. Decrypts the server's response and verifies the `verify_token` to prevent MITM attacks
5. Caches the JWT and automatically refreshes it before expiry

If you provide an `accessToken`, the JWT login flow is skipped entirely.

## Development

```bash
npm install
npm run build     # compile with tsup
npm run dev       # watch mode
make test         # run tests
make lint         # type check
make              # show all available commands
```

## License

MIT
