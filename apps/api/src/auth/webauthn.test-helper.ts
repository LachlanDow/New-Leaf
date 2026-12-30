import { type KeyObject, createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoCBOR } from '@simplewebauthn/server/helpers';

export interface VirtualPasskeyAuthenticator {
  readonly credentialId: Buffer;
  readonly credentialIdBase64Url: string;
  readonly privateKey: KeyObject;
  readonly cosePublicKey: Uint8Array;
  counter: number;
  buildRegistrationResponse: (
    options: PublicKeyCredentialCreationOptionsJSON,
    overrides?: {
      origin?: string;
      rpId?: string;
      userVerified?: boolean;
      initialCounter?: number;
    },
  ) => RegistrationResponseJSON;
  buildAuthenticationResponse: (
    options: PublicKeyCredentialRequestOptionsJSON,
    overrides?: {
      origin?: string;
      rpId?: string;
      userVerified?: boolean;
      explicitCounter?: number;
      userHandleBase64Url?: string;
    },
  ) => AuthenticationResponseJSON;
}

const encodeCoseEc2P256PublicKey = (xBytes: Uint8Array, yBytes: Uint8Array): Uint8Array => {
  // RFC 8152 COSE_Key Map for EC2 P-256 / ES256:
  // 1 (kty): 2 (EC2), 3 (alg): -7 (ES256), -1 (crv): 1 (P-256), -2 (x): 32B, -3 (y): 32B
  const coseKeyMap = new Map<number, number | Uint8Array>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, xBytes],
    [-3, yBytes],
  ]);
  return isoCBOR.encode(coseKeyMap);
};

const encodeUint32BigEndian = (value: number): Buffer => {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value, 0);
  return buf;
};

const encodeUint16BigEndian = (value: number): Buffer => {
  const buf = Buffer.alloc(2);
  buf.writeUInt16BE(value, 0);
  return buf;
};

/**
 * Creates a real cryptographic ECDSA P-256 (`ES256`, COSE alg `-7`) virtual WebAuthn authenticator
 * so integration tests exercise genuine `@simplewebauthn/server` attestation and assertion verification
 * end-to-end without mocking cryptographic checks.
 */
export const createVirtualPasskeyAuthenticator = (
  defaultOrigin = 'http://localhost:5173',
): VirtualPasskeyAuthenticator => {
  const credentialId = randomBytes(32);
  const credentialIdBase64Url = credentialId.toString('base64url');

  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const cosePublicKey = encodeCoseEc2P256PublicKey(
    new Uint8Array(Buffer.from(jwk.x, 'base64url')),
    new Uint8Array(Buffer.from(jwk.y, 'base64url')),
  );

  const authenticator: VirtualPasskeyAuthenticator = {
    credentialId,
    credentialIdBase64Url,
    privateKey,
    cosePublicKey,
    counter: 1,

    buildRegistrationResponse: (options, overrides = {}) => {
      const origin = overrides.origin ?? defaultOrigin;
      const rpId = overrides.rpId ?? options.rp.id ?? 'localhost';
      const userVerified = overrides.userVerified ?? true;
      if (overrides.initialCounter !== undefined) {
        authenticator.counter = overrides.initialCounter;
      }

      const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
      // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40)
      const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0x00) | 0x08 | 0x10 | 0x40]);
      const signCount = encodeUint32BigEndian(authenticator.counter);
      const aaguid = Buffer.alloc(16, 0);
      const credIdLength = encodeUint16BigEndian(credentialId.byteLength);

      const authData = new Uint8Array(
        Buffer.concat([
          rpIdHash,
          flags,
          signCount,
          aaguid,
          credIdLength,
          credentialId,
          Buffer.from(cosePublicKey),
        ]),
      );

      const attestationMap = new Map<string, unknown>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
      ]);
      const attestationObject = Buffer.from(
        isoCBOR.encode(attestationMap as Parameters<typeof isoCBOR.encode>[0]),
      );

      const clientDataJSON = Buffer.from(
        JSON.stringify({
          type: 'webauthn.create',
          challenge: options.challenge,
          origin,
          crossOrigin: false,
        }),
        'utf8',
      );

      return {
        id: credentialIdBase64Url,
        rawId: credentialIdBase64Url,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          attestationObject: attestationObject.toString('base64url'),
          transports: ['internal', 'hybrid'],
        },
      };
    },

    buildAuthenticationResponse: (options, overrides = {}) => {
      const origin = overrides.origin ?? defaultOrigin;
      const rpId = overrides.rpId ?? options.rpId ?? 'localhost';
      const userVerified = overrides.userVerified ?? true;

      const nextCounter = overrides.explicitCounter ?? authenticator.counter + 1;
      authenticator.counter = nextCounter;

      const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
      // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10)
      const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0x00) | 0x08 | 0x10]);
      const signCount = encodeUint32BigEndian(nextCounter);
      const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);

      const clientDataJSON = Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge: options.challenge,
          origin,
          crossOrigin: false,
        }),
        'utf8',
      );
      const clientDataHash = createHash('sha256').update(clientDataJSON).digest();
      const derSignature = sign(
        'sha256',
        Buffer.concat([authenticatorData, clientDataHash]),
        privateKey,
      );

      return {
        id: credentialIdBase64Url,
        rawId: credentialIdBase64Url,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          authenticatorData: authenticatorData.toString('base64url'),
          signature: derSignature.toString('base64url'),
          ...(overrides.userHandleBase64Url ? { userHandle: overrides.userHandleBase64Url } : {}),
        },
      };
    },
  };

  return authenticator;
};
