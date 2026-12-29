import { expect } from 'chai';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { CreateChargebee } from '../src/createChargebee.js';
import { AuthError, CachedTokenSource } from '../src/auth/index.js';
import { clock } from '../src/auth/clock.js';
import { dpopAuth, dpopConfigFromEnv } from '../src/auth/dpop.js';
import { clientSecretPost, oauthClientCredentials } from '../src/auth/oauth.js';
import type {
  AccessToken,
  AuthContext,
  TokenSource,
  TokenStore,
} from '../src/auth/types.js';

const TOKEN_URL = 'https://auth.example.com/token';
const T0 = Date.UTC(2026, 0, 1);

type Handler = (request: Request) => Response | Promise<Response>;

let tokenRequests: Request[] = [];
let apiRequests: Request[] = [];
let onToken: Handler;
let onApi: Handler;
let now = T0;
let slept: number[] = [];

const originalClock = { ...clock };

const httpClient = {
  makeApiRequest: async (request: Request): Promise<Response> => {
    if (request.url.startsWith(TOKEN_URL)) {
      tokenRequests.push(request.clone());
      return onToken(request);
    }
    apiRequests.push(request.clone());
    return onApi(request);
  },
};

const Chargebee = CreateChargebee(httpClient);

function json(body: unknown, status = 200, headers = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function tokenResponse(value: string, expiresIn = 3600): Response {
  return json({
    access_token: value,
    token_type: 'DPoP',
    expires_in: expiresIn,
  });
}

function client(authProvider: unknown, conf: Record<string, unknown> = {}) {
  return new (Chargebee as any)({ site: 'acme', authProvider, ...conf });
}

function context(overrides: Partial<AuthContext> = {}): AuthContext {
  return {
    send: (request) => httpClient.makeApiRequest(request),
    log: () => {},
    retry: { enabled: false, maxRetries: 3, delayMs: 0, retryOn: [500, 503] },
    ...overrides,
  };
}

function decode(jwt: string): { header: any; payload: any } {
  const [header, payload] = jwt.split('.');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString()),
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString()),
  };
}

function signedBy(jwt: string, jwk: any, dsaEncoding = true): boolean {
  const [header, payload, signature] = jwt.split('.');
  return verify(
    'sha256',
    Buffer.from(`${header}.${payload}`),
    dsaEncoding
      ? {
          key: createPublicKey({ key: jwk, format: 'jwk' }),
          dsaEncoding: 'ieee-p1363',
        }
      : createPublicKey({ key: jwk, format: 'jwk' }),
    Buffer.from(signature, 'base64url'),
  );
}

function ecKey() {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = privateKey.export({ format: 'jwk' });
  return { jwk, publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } };
}

describe('Auth providers', () => {
  beforeEach(() => {
    tokenRequests = [];
    apiRequests = [];
    now = T0;
    slept = [];
    clock.now = () => now;
    clock.sleep = async (ms) => {
      slept.push(ms);
    };
    clock.random = () => 0;
    onToken = () => tokenResponse('token-1');
    onApi = () => json({ list: [], next_offset: null });
  });

  afterEach(() => {
    Object.assign(clock, originalClock);
  });

  describe('CachedTokenSource', () => {
    function countingSource(values: Array<AccessToken | Error>) {
      const calls = { count: 0 };
      const source: TokenSource = {
        async token() {
          const value = values[Math.min(calls.count, values.length - 1)];
          calls.count++;
          await Promise.resolve();
          if (value instanceof Error) throw value;
          return value;
        },
      };
      return { source, calls };
    }

    function rateLimited(retryAfter?: string): AuthError {
      return new AuthError({
        message: 'slow down',
        api_error_code: 'rate_limited',
        http_status_code: 429,
        headers: retryAfter ? { 'retry-after': retryAfter } : {},
      });
    }

    const inSeconds = (s: number) => Math.floor(now / 1000) + s;

    it('should share one renewal between concurrent callers', async () => {
      const { source, calls } = countingSource([
        { value: 'a', expiresAt: inSeconds(3600) },
      ]);
      const cached = new CachedTokenSource(source);

      const tokens = await Promise.all([
        cached.token(context()),
        cached.token(context()),
        cached.token(context()),
      ]);

      expect(calls.count).to.equal(1);
      expect(tokens.map((t) => t.value)).to.deep.equal(['a', 'a', 'a']);
    });

    it('should renew a token shortly before it expires', async () => {
      const { source, calls } = countingSource([
        { value: 'a', expiresAt: inSeconds(3600) },
        { value: 'b', expiresAt: inSeconds(7200) },
      ]);
      const cached = new CachedTokenSource(source);
      await cached.token(context());

      now += (3600 - 301) * 1000;
      expect((await cached.token(context())).value).to.equal('a');
      now += 2000;
      expect((await cached.token(context())).value).to.equal('b');
      expect(calls.count).to.equal(2);
    });

    it('should renew a short-lived token at half its lifetime', async () => {
      const { source, calls } = countingSource([
        { value: 'a', expiresAt: inSeconds(60) },
        { value: 'b', expiresAt: inSeconds(120) },
      ]);
      const cached = new CachedTokenSource(source);
      await cached.token(context());

      now += 29_000;
      expect((await cached.token(context())).value).to.equal('a');
      now += 2_000;
      expect((await cached.token(context())).value).to.equal('b');
      expect(calls.count).to.equal(2);
    });

    it('should keep a valid token when renewal gets HTTP 429', async () => {
      const { source, calls } = countingSource([
        { value: 'a', expiresAt: inSeconds(600) },
        rateLimited('10'),
        { value: 'b', expiresAt: inSeconds(3600) },
      ]);
      const cached = new CachedTokenSource(source);
      await cached.token(context());
      now += 400_000; // inside the renewal window, still valid

      expect((await cached.token(context())).value).to.equal('a');
      now += 5_000;
      expect((await cached.token(context())).value).to.equal('a');
      expect(calls.count).to.equal(2);
      now += 6_000;
      expect((await cached.token(context())).value).to.equal('b');
    });

    it('should fail on HTTP 429 when it holds no valid token', async () => {
      const { source } = countingSource([rateLimited()]);
      const cached = new CachedTokenSource(source);

      const err = await cached.token(context()).catch((e) => e);

      expect(err).to.be.instanceOf(AuthError);
      expect(err.http_status_code).to.equal(429);
    });

    it('should adopt a newer token from the store', async () => {
      const { source, calls } = countingSource([
        { value: 'own', expiresAt: inSeconds(3600) },
      ]);
      const saved: AccessToken[] = [];
      const store: TokenStore = {
        load: async () => ({ value: 'shared', expiresAt: inSeconds(3600) }),
        save: async (token) => {
          saved.push(token);
        },
      };
      const cached = new CachedTokenSource(source, { store });

      expect((await cached.token(context())).value).to.equal('shared');
      expect(calls.count).to.equal(0);
      expect(saved).to.deep.equal([]);
    });

    it('should save a renewed token to the store', async () => {
      const { source } = countingSource([
        { value: 'own', expiresAt: inSeconds(3600) },
      ]);
      const saved: AccessToken[] = [];
      const store: TokenStore = {
        load: async () => null,
        save: async (token) => {
          saved.push(token);
        },
      };

      await new CachedTokenSource(source, { store }).token(context());

      expect(saved.map((t) => t.value)).to.deep.equal(['own']);
    });

    it('should get a new token after invalidation', async () => {
      const { source, calls } = countingSource([
        { value: 'a', expiresAt: inSeconds(3600) },
        { value: 'b', expiresAt: inSeconds(3600) },
      ]);
      const cached = new CachedTokenSource(source);
      const first = await cached.token(context());

      cached.invalidate(first);

      expect((await cached.token(context())).value).to.equal('b');
      expect(calls.count).to.equal(2);
    });
  });

  describe('Token endpoint requests', () => {
    it('should not retry a refused token request by default', async () => {
      const { jwk } = ecKey();
      onToken = () =>
        json({ error: 'temporarily_unavailable', message: 'Try later.' }, 503);

      const err = await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk }))
        .customer.list()
        .catch((e: unknown) => e);

      expect(err).to.be.instanceOf(AuthError);
      expect(err.http_status_code).to.equal(503);
      expect(err.api_error_code).to.equal('temporarily_unavailable');
      expect(err.message).to.equal('Try later.');
      expect(tokenRequests).to.have.length(1);
      expect(apiRequests).to.have.length(0);
    });

    it('should retry a 429 after Retry-After if enabled', async () => {
      const { jwk } = ecKey();
      let calls = 0;
      onToken = () =>
        calls++ === 0
          ? json({ error: 'rate_limited' }, 429, { 'Retry-After': '2' })
          : tokenResponse('token-1');

      await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk }), {
        retryConfig: { enabled: true, maxRetries: 2, delayMs: 0 },
      }).customer.list();

      expect(tokenRequests).to.have.length(2);
      expect(slept).to.deep.equal([2000]);
      expect(apiRequests).to.have.length(1);
    });

    it('should read a camelCase token response', async () => {
      const { jwk } = ecKey();
      onToken = () =>
        json({ accessToken: 'camel', tokenExpiresAt: T0 / 1000 + 600 });

      await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk })).customer.list();

      expect(apiRequests[0].headers.get('Authorization')).to.equal(
        'DPoP camel',
      );
    });

    it('should send token requests with the client timeout', async () => {
      const { jwk } = ecKey();
      const timeouts: number[] = [];
      const Timed = CreateChargebee({
        makeApiRequest: async (request: Request, timeout: number) => {
          timeouts.push(timeout);
          return request.url.startsWith(TOKEN_URL)
            ? tokenResponse('token-1')
            : json({ list: [] });
        },
      });

      await new (Timed as any)({
        site: 'acme',
        timeout: 1234,
        authProvider: dpopAuth({ tokenUrl: TOKEN_URL, key: jwk }),
      }).customer.list();

      expect(timeouts).to.deep.equal([1234, 1234]);
    });
  });

  describe('DPoP auth', () => {
    it('should sign every API request with a fresh proof', async () => {
      const { jwk, publicJwk } = ecKey();
      const chargebee = client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk }));

      await chargebee.customer.list({ limit: 1 });
      await chargebee.customer.list({ limit: 2 });

      expect(tokenRequests).to.have.length(1);
      const tokenProof = decode(tokenRequests[0].headers.get('DPoP')!);
      expect(tokenProof.payload).to.include({ htm: 'POST', htu: TOKEN_URL });
      expect(tokenProof.payload).to.not.have.property('ath');
      expect(await tokenRequests[0].text()).to.equal('');

      const proofs = apiRequests.map((r) => r.headers.get('DPoP')!);
      expect(apiRequests[0].headers.get('Authorization')).to.equal(
        'DPoP token-1',
      );
      expect(decode(proofs[0]).header.jwk).to.deep.equal(publicJwk);
      expect(decode(proofs[0]).payload).to.include({
        htm: 'GET',
        htu: 'https://acme.chargebee.com/api/v2/customers',
      });
      expect(decode(proofs[0]).payload.ath).to.be.a('string');
      expect(decode(proofs[0]).payload.jti).to.not.equal(
        decode(proofs[1]).payload.jti,
      );
      expect(signedBy(proofs[0], publicJwk)).to.equal(true);
    });

    it('should retry a token request with the server DPoP nonce', async () => {
      const { jwk } = ecKey();
      let calls = 0;
      onToken = () =>
        calls++ === 0
          ? json({ error: 'use_dpop_nonce' }, 400, { 'DPoP-Nonce': 'n-1' })
          : tokenResponse('token-1');

      await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk })).customer.list();

      expect(tokenRequests).to.have.length(2);
      const first = decode(tokenRequests[0].headers.get('DPoP')!).payload;
      const second = decode(tokenRequests[1].headers.get('DPoP')!).payload;
      expect(first).to.not.have.property('nonce');
      expect(second.nonce).to.equal('n-1');
    });

    it('should resend an API call once with its nonce', async () => {
      const { jwk } = ecKey();
      let calls = 0;
      onApi = () =>
        calls++ === 0
          ? json({ message: 'nonce required' }, 401, {
              'WWW-Authenticate': 'DPoP error="use_dpop_nonce"',
              'DPoP-Nonce': 'api-nonce',
            })
          : json({ list: [] });

      await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk })).customer.list();

      expect(tokenRequests).to.have.length(1);
      expect(apiRequests).to.have.length(2);
      const resent = decode(apiRequests[1].headers.get('DPoP')!).payload;
      expect(resent.nonce).to.equal('api-nonce');
      expect(apiRequests[1].headers.get('Authorization')).to.equal(
        'DPoP token-1',
      );
    });

    it('should renew the token once when the API rejects it', async () => {
      const { jwk } = ecKey();
      let tokens = 0;
      onToken = () => tokenResponse(`token-${++tokens}`);
      onApi = (request) =>
        request.headers.get('Authorization') === 'DPoP token-1'
          ? json({ api_error_code: 'unauthorized' }, 401)
          : json({ list: [] });

      await client(dpopAuth({ tokenUrl: TOKEN_URL, key: jwk })).customer.list();

      expect(tokenRequests).to.have.length(2);
      expect(
        apiRequests.map((r) => r.headers.get('Authorization')),
      ).to.deep.equal(['DPoP token-1', 'DPoP token-2']);
    });

    it('should start with a configured token', async () => {
      const { jwk } = ecKey();

      await client(
        dpopAuth({
          tokenUrl: TOKEN_URL,
          key: jwk,
          token: 'given',
          expiresAt: T0 / 1000 + 3600,
        }),
      ).customer.list();

      expect(tokenRequests).to.have.length(0);
      expect(apiRequests[0].headers.get('Authorization')).to.equal(
        'DPoP given',
      );
    });

    it('should reject an http token URL other than localhost', () => {
      const { jwk } = ecKey();

      expect(() =>
        dpopAuth({ tokenUrl: 'http://auth.example.com/token', key: jwk }),
      ).to.throw(AuthError, 'https');
    });

    it('should build a client config from environment variables', () => {
      const { jwk } = ecKey();

      const config = dpopConfigFromEnv({
        CHARGEBEE_SITE: 'acme',
        CHARGEBEE_DPOP_KEY: JSON.stringify(jwk),
        CHARGEBEE_DPOP_TOKEN_URL: TOKEN_URL,
        CHARGEBEE_HOST_SUFFIX: '.example.com',
      });

      expect(config.site).to.equal('acme');
      expect(config.hostSuffix).to.equal('.example.com');
      expect(config.authProvider.authorize).to.be.a('function');
    });

    it('should name every missing environment variable', () => {
      expect(() => dpopConfigFromEnv({ CHARGEBEE_SITE: 'acme' })).to.throw(
        AuthError,
        'Missing CHARGEBEE_DPOP_KEY, CHARGEBEE_DPOP_TOKEN_URL.',
      );
    });
  });

  describe('OAuth client credentials', () => {
    const formOf = async (request: Request) =>
      Object.fromEntries(new URLSearchParams(await request.text()));

    it('should use a client secret and a Bearer token', async () => {
      onToken = () => json({ access_token: 'bearer-1', expires_in: 3600 });

      await client(
        oauthClientCredentials({
          tokenUrl: TOKEN_URL,
          clientId: 'client-1',
          clientAuth: { clientSecret: 'secret-1' },
          scope: ['read', 'write'],
        }),
      ).customer.list();

      expect(tokenRequests[0].headers.get('Authorization')).to.equal(
        `Basic ${Buffer.from('client-1:secret-1').toString('base64')}`,
      );
      expect(await formOf(tokenRequests[0])).to.deep.equal({
        grant_type: 'client_credentials',
        scope: 'read write',
      });
      expect(apiRequests[0].headers.get('Authorization')).to.equal(
        'Bearer bearer-1',
      );
    });

    it('should send client_secret_post credentials in the body', async () => {
      onToken = () => json({ access_token: 'bearer-1' });

      await client(
        oauthClientCredentials({
          tokenUrl: TOKEN_URL,
          clientId: 'client-1',
          clientAuth: clientSecretPost('secret-1'),
        }),
      ).customer.list();

      expect(tokenRequests[0].headers.get('Authorization')).to.equal(null);
      expect(await formOf(tokenRequests[0])).to.deep.equal({
        grant_type: 'client_credentials',
        client_id: 'client-1',
        client_secret: 'secret-1',
      });
    });

    it('should authenticate with a private_key_jwt assertion', async () => {
      const { privateKey, publicKey } = generateKeyPairSync('rsa', {
        modulusLength: 2048,
      });
      onToken = () => json({ access_token: 'bearer-1' });

      await client(
        oauthClientCredentials({
          tokenUrl: TOKEN_URL,
          clientId: 'client-1',
          clientAuth: { privateKey, keyId: 'kid-1' },
        }),
      ).customer.list();

      const form = await formOf(tokenRequests[0]);
      const { header, payload } = decode(form.client_assertion);
      expect(form.client_assertion_type).to.equal(
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      );
      expect(header).to.deep.equal({ alg: 'RS256', typ: 'JWT', kid: 'kid-1' });
      expect(payload).to.include({
        iss: 'client-1',
        sub: 'client-1',
        aud: TOKEN_URL,
        exp: T0 / 1000 + 60,
      });
      expect(
        signedBy(
          form.client_assertion,
          publicKey.export({ format: 'jwk' }),
          false,
        ),
      ).to.equal(true);
    });

    it('should bind client credentials tokens to a DPoP key', async () => {
      const { jwk, publicJwk } = ecKey();
      onToken = () => json({ access_token: 'bound-1', token_type: 'DPoP' });

      await client(
        oauthClientCredentials({
          tokenUrl: TOKEN_URL,
          clientId: 'client-1',
          clientAuth: { clientSecret: 'secret-1' },
          dpopKey: jwk,
        }),
      ).customer.list();

      const tokenProof = tokenRequests[0].headers.get('DPoP')!;
      expect(decode(tokenProof).payload).to.include({ htm: 'POST' });
      expect(signedBy(tokenProof, publicJwk)).to.equal(true);
      expect(apiRequests[0].headers.get('Authorization')).to.equal(
        'DPoP bound-1',
      );
      expect(apiRequests[0].headers.get('DPoP')).to.be.a('string');
    });
  });
});
