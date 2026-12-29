/// <reference path="../types/index.d.ts" />
import { expect } from 'chai';
import * as entryPoint from '../src/chargebee.esm.js';
import {
  CHARGEBEE_TELEMETRY_PREFER_HEADER,
  CHARGEBEE_TELEMETRY_PREFER_VALUE,
  TelemetryAttributeKeys,
} from '../src/chargebee.esm.js';
import type {
  RequestTelemetryContext as SrcRequestTelemetryContext,
  RequestTelemetryResult as SrcRequestTelemetryResult,
} from '../src/telemetry/types.js';
import type {
  AuthContext as SrcAuthContext,
  AuthProvider as SrcAuthProvider,
  AccessToken as SrcToken,
  TokenSource as SrcTokenSource,
} from '../src/auth/types.js';
import type { Config as SrcConfig } from '../src/types.js';

// `types/index.d.ts` is hand-maintained and not covered by the src build, so the checks
// below compare it against the real entry point. They are compile-time assertions: a
// mismatch fails `npm test` before any assertion runs.
type Declared = typeof import('chargebee');

type ExpectExtends<Super, Sub extends Super> = Sub;

// `keyof` on an ambient module namespace collapses to `string`, so the export surface
// cannot be diffed generically. Each value export is named here instead, which fails to
// compile when a declaration is missing, and the runtime test below keeps the list
// exhaustive by asserting the entry point exposes exactly these names.
const declaredValueExports = [
  'AuthError',
  'AuthErrorCode',
  'BearerPresenter',
  'CHARGEBEE_TELEMETRY_PREFER_HEADER',
  'CHARGEBEE_TELEMETRY_PREFER_VALUE',
  'CachedTokenSource',
  'ChargebeeZodValidationError',
  'SDK_TELEMETRY_HEADER_NAME',
  'TelemetryAttributeKeys',
  'TokenAuthProvider',
  'WebhookAuthenticationError',
  'WebhookContentType',
  'WebhookError',
  'WebhookEventType',
  'WebhookPayloadParseError',
  'WebhookPayloadValidationError',
  'apiKeyAuth',
  'basicAuthValidator',
  'default',
] as const;

type _EveryRuntimeExportIsDeclared = [
  Declared['AuthError'],
  Declared['AuthErrorCode'],
  Declared['BearerPresenter'],
  Declared['CHARGEBEE_TELEMETRY_PREFER_HEADER'],
  Declared['CHARGEBEE_TELEMETRY_PREFER_VALUE'],
  Declared['CachedTokenSource'],
  Declared['ChargebeeZodValidationError'],
  Declared['SDK_TELEMETRY_HEADER_NAME'],
  Declared['TelemetryAttributeKeys'],
  Declared['TokenAuthProvider'],
  Declared['WebhookAuthenticationError'],
  Declared['WebhookContentType'],
  Declared['WebhookError'],
  Declared['WebhookEventType'],
  Declared['WebhookPayloadParseError'],
  Declared['WebhookPayloadValidationError'],
  Declared['apiKeyAuth'],
  Declared['basicAuthValidator'],
  Declared['default'],
];

// Telemetry payloads the SDK hands to adapters must be fully representable by the
// declared types, including every attribute value type the parser can emit.
type _ContextIsRepresentable = ExpectExtends<
  import('chargebee').RequestTelemetryContext,
  SrcRequestTelemetryContext
>;
type _ResultIsRepresentable = ExpectExtends<
  import('chargebee').RequestTelemetryResult,
  SrcRequestTelemetryResult
>;

// Response headers stay readable from the declared result type.
type _ResponseHeadersAreReadable = ExpectExtends<
  import('chargebee').RequestTelemetryResult['responseHeaders'],
  SrcRequestTelemetryResult['responseHeaders']
>;

// A provider written against the declared types works with the client, and
// the SDK's own providers satisfy the declared interfaces.
type _ProviderIsAccepted = ExpectExtends<
  SrcAuthProvider,
  import('chargebee').AuthProvider
>;
type _DeclaredProviderMatchesSource = ExpectExtends<
  import('chargebee').AuthProvider,
  SrcAuthProvider
>;
type _AuthContextIsRepresentable = ExpectExtends<
  import('chargebee').AuthContext,
  SrcAuthContext
>;
type _TokenSourceMatches = ExpectExtends<
  import('chargebee').TokenSource,
  SrcTokenSource
>;
type _TokenMatches = ExpectExtends<import('chargebee').AccessToken, SrcToken>;
// The declared config and the source config accept the same shapes.
type _ConfigMatches = ExpectExtends<SrcConfig, import('chargebee').Config>;

// Constants resolved from the declarations, so these fail if either goes missing or
// drifts from its literal value.
type DeclaredPreferHeader = Declared['CHARGEBEE_TELEMETRY_PREFER_HEADER'];
type DeclaredPreferValue = Declared['CHARGEBEE_TELEMETRY_PREFER_VALUE'];

describe('Chargebee public type declarations', () => {
  it('should declare every value exported from the package entry point', () => {
    expect(Object.keys(entryPoint).sort()).to.deep.equal(
      [...declaredValueExports].sort(),
    );
  });

  it('should declare telemetry Prefer constants with literal types', () => {
    const header: DeclaredPreferHeader = CHARGEBEE_TELEMETRY_PREFER_HEADER;
    const value: DeclaredPreferValue = CHARGEBEE_TELEMETRY_PREFER_VALUE;

    expect(header).to.equal('Prefer');
    expect(value).to.equal('chargebee-telemetry=include');
  });

  it('should declare TelemetryAttributeKeys with the same keys and values as runtime', () => {
    const declared: Declared['TelemetryAttributeKeys'] = TelemetryAttributeKeys;

    expect(declared).to.deep.equal(TelemetryAttributeKeys);
    expect(Object.keys(declared).sort()).to.deep.equal(
      Object.keys(TelemetryAttributeKeys).sort(),
    );
  });

  it('should accept telemetry options on the declared Config type', () => {
    const config: import('chargebee').Config = {
      apiKey: 'test-api-key',
      site: 'test-site',
      preferChargebeeTelemetry: true,
      telemetryAdapter: {
        onRequestStart: () => 'span-1',
        onRequestEnd: () => {},
      },
    };

    expect(config.preferChargebeeTelemetry).to.equal(true);
  });

  it('should accept either apiKey or authProvider on the declared Config type', () => {
    const withKey: import('chargebee').Config = {
      apiKey: 'test-api-key',
      site: 'test-site',
    };
    const provider: import('chargebee').AuthProvider = {
      authorize: async () => ({ Authorization: 'Bearer t' }),
    };
    const withProvider: import('chargebee').Config = {
      authProvider: provider,
      site: 'test-site',
    };
    // @ts-expect-error a config takes apiKey or authProvider, not both
    const both: import('chargebee').Config = {
      apiKey: 'test-api-key',
      authProvider: provider,
      site: 'test-site',
    };

    expect(withKey.apiKey).to.equal('test-api-key');
    expect(withProvider.authProvider).to.equal(provider);
    expect(both.site).to.equal('test-site');
  });

  it('should declare AuthErrorCode with the same values as runtime', () => {
    const declared: Declared['AuthErrorCode'] = entryPoint.AuthErrorCode;

    expect(declared).to.deep.equal(entryPoint.AuthErrorCode);
  });

  it('should let adapters read every telemetry attribute value type', () => {
    const result: import('chargebee').RequestTelemetryResult = {
      httpStatusCode: 200,
      durationMs: 12,
      endAttributes: { 'http.response.status_code': 200 },
      responseTelemetryAttributes: {
        'chargebee.telemetry.cb.time_ms': 3800,
        'chargebee.telemetry.tp.stripe.pm': 'card',
        'chargebee.telemetry.cb.enabled': true,
        'chargebee.telemetry.features': ['account_hierarchy'],
      },
    };

    // endAttributes keeps its original value type for existing adapters.
    const legacy: Record<string, string | number> = result.endAttributes;
    expect(legacy['http.response.status_code']).to.equal(200);
    expect(
      result.responseTelemetryAttributes?.['chargebee.telemetry.features'],
    ).to.deep.equal([
      'account_hierarchy',
    ]);
  });
});
