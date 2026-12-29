import { expect } from 'chai';
import { createPublicKey, verify } from 'node:crypto';
import { clock } from '../src/auth/clock.js';
import { jwtId } from '../src/auth/jose.js';
import {
  accessTokenHash,
  dpopKey,
  dpopProof,
  jwkThumbprint,
} from '../src/auth/dpop.js';
import { clientSecretBasic, privateKeyJwt } from '../src/auth/oauth.js';
import type { TokenRequest } from '../src/auth/types.js';

// Test vectors from docs/auth-provider-contract.yaml in sdk-generator. Every
// SDK reproduces them. The key is a published test key, never used for real.
const VECTOR_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: '1RMBZ-XrrnWq0PaM7a2ssIvm2p2Mue7P3lZif4HJ-NI',
  y: 'NpEssN_QaWcHaVhEpx9zFpuHorWVAoXTwwt8suD8UHU',
  d: 'wAShF4msEesboSB_ncHPavEn3QkM4lLZIzcr6WaNCqo',
};
const VECTOR_NOW_MS = 1767225600 * 1000;
const VECTOR_JTI = 'vector-jti-0001';

const originalNow = clock.now;
const originalJti = jwtId.next;

function verifies(jwt: string): boolean {
  const [header, payload, signature] = jwt.split('.');
  const publicKey = createPublicKey({
    key: {
      kty: VECTOR_KEY.kty,
      crv: VECTOR_KEY.crv,
      x: VECTOR_KEY.x,
      y: VECTOR_KEY.y,
    },
    format: 'jwk',
  });
  return verify(
    'sha256',
    Buffer.from(`${header}.${payload}`),
    { key: publicKey, dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature, 'base64url'),
  );
}

describe('Auth contract test vectors', () => {
  beforeEach(() => {
    clock.now = () => VECTOR_NOW_MS;
    jwtId.next = () => VECTOR_JTI;
  });

  afterEach(() => {
    clock.now = originalNow;
    jwtId.next = originalJti;
  });

  it('should compute the RFC 7638 example thumbprint', () => {
    const rfcKey = {
      kty: 'RSA',
      e: 'AQAB',
      n:
        '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1R' +
        'K7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9' +
        'yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZg' +
        'nYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6We' +
        'Zu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDK' +
        'gw',
    };

    expect(jwkThumbprint(rfcKey)).to.equal(
      'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
    );
  });

  it('should compute the RFC 9449 example access token hash', () => {
    expect(
      accessTokenHash('Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU'),
    ).to.equal('fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo');
  });

  it('should derive the vector key thumbprint', () => {
    expect(dpopKey(VECTOR_KEY).jkt).to.equal(
      'jIMGIIf-g9lX4v6y_Y_L0DFtHEuTqDt2yMGc4ozW4QY',
    );
  });

  it('should build the vector proof for an API request', () => {
    const proof = dpopProof(dpopKey(VECTOR_KEY), {
      method: 'get',
      url: 'https://acme.chargebee.com/api/v2/customers?limit=1#top',
      accessToken: 'test-access-token',
    });
    const [header, payload] = proof.split('.');

    expect(header).to.equal(
      'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVD' +
        'IiwiY3J2IjoiUC0yNTYiLCJ4IjoiMVJNQlotWHJybldxMFBhTTdhMnNzSXZtMnAy' +
        'TXVlN1AzbFppZjRISi1OSSIsInkiOiJOcEVzc05fUWFXY0hhVmhFcHg5ekZwdUhv' +
        'cldWQW9YVHd3dDhzdUQ4VUhVIn19',
    );
    expect(payload).to.equal(
      'eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL2FjbWUuY2hhcmdlYmVlLmNvbS9h' +
        'cGkvdjIvY3VzdG9tZXJzIiwiaWF0IjoxNzY3MjI1NjAwLCJqdGkiOiJ2ZWN0b3It' +
        'anRpLTAwMDEiLCJhdGgiOiJXWFNBMUxZc3BoSVpQeG5uUC1UTU90Rl9DX25Qd1dw' +
        'OHYwdFFaQk1jU0FVIn0',
    );
    expect(verifies(proof)).to.equal(true);
  });

  it('should build the vector proof for a token request with a nonce', () => {
    const proof = dpopProof(dpopKey(VECTOR_KEY), {
      method: 'POST',
      url: 'https://auth.example.com/token',
      nonce: 'server-nonce-1',
    });

    expect(proof.split('.')[1]).to.equal(
      'eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuY29tL3Rv' +
        'a2VuIiwiaWF0IjoxNzY3MjI1NjAwLCJqdGkiOiJ2ZWN0b3ItanRpLTAwMDEiLCJu' +
        'b25jZSI6InNlcnZlci1ub25jZS0xIn0',
    );
    expect(verifies(proof)).to.equal(true);
  });

  it('should build the vector private_key_jwt client assertion', async () => {
    const request: TokenRequest = {
      url: 'https://auth.example.com/token',
      clientId: 'client-1',
      headers: {},
      body: new URLSearchParams({ grant_type: 'client_credentials' }),
    };

    await privateKeyJwt(VECTOR_KEY).apply(request);
    const assertion = request.body!.get('client_assertion')!;
    const [header, payload] = assertion.split('.');

    expect(request.body!.get('client_assertion_type')).to.equal(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    );
    expect(header).to.equal('eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(payload).to.equal(
      'eyJpc3MiOiJjbGllbnQtMSIsInN1YiI6ImNsaWVudC0xIiwiYXVkIjoiaHR0cHM6' +
        'Ly9hdXRoLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNzY3MjI1NjAwLCJleHAi' +
        'OjE3NjcyMjU2NjAsImp0aSI6InZlY3Rvci1qdGktMDAwMSJ9',
    );
    expect(verifies(assertion)).to.equal(true);
  });

  it('should form-encode client_secret_basic credentials', async () => {
    const request: TokenRequest = {
      url: 'https://auth.example.com/token',
      clientId: 'client:1',
      headers: {},
    };

    await clientSecretBasic('s&cret /').apply(request);

    expect(request.headers.Authorization).to.equal(
      'Basic Y2xpZW50JTNBMTpzJTI2Y3JldCslMkY=',
    );
  });
});
