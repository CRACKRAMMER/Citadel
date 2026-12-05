export interface WebAuthnCapabilities {
  supported: boolean;
  conditionalGet: boolean;
  platformAuthenticator: boolean;
}

function base64UrlToUint8Array(base64url: string): Uint8Array {
  const padding = "=".repeat((4 - (base64url.length % 4)) % 4);
  const base64 = (base64url + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

function arrayBufferToBase64Url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer
      ? new Uint8Array(buf)
      : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy.buffer;
}

export async function detectWebAuthnCapabilities(): Promise<WebAuthnCapabilities> {
  if (typeof window === "undefined" || typeof PublicKeyCredential === "undefined") {
    return { supported: false, conditionalGet: false, platformAuthenticator: false };
  }

  let conditionalGet = false;
  let platformAuthenticator = false;

  const pkc = PublicKeyCredential as unknown as {
    getClientCapabilities?: () => Promise<Record<string, boolean>>;
    isConditionalMediationAvailable?: () => Promise<boolean>;
    isUserVerifyingPlatformAuthenticatorAvailable?: () => Promise<boolean>;
  };

  if (typeof pkc.getClientCapabilities === "function") {
    try {
      const caps = await pkc.getClientCapabilities();
      conditionalGet = Boolean(caps.conditionalGet);
      platformAuthenticator = Boolean(
        caps.passkeyPlatformAuthenticator ?? caps.userVerifyingPlatformAuthenticator
      );
      return { supported: true, conditionalGet, platformAuthenticator };
    } catch {
      // Fall through to legacy feature detection methods.
    }
  }

  try {
    if (typeof pkc.isConditionalMediationAvailable === "function") {
      conditionalGet = await pkc.isConditionalMediationAvailable();
    }
    if (typeof pkc.isUserVerifyingPlatformAuthenticatorAvailable === "function") {
      platformAuthenticator = await pkc.isUserVerifyingPlatformAuthenticatorAvailable();
    }
  } catch {
    // Keep safe defaults.
  }

  return { supported: true, conditionalGet, platformAuthenticator };
}

export function parseRequestOptions(serverOptions: {
  publicKey: Record<string, unknown>;
}): PublicKeyCredentialRequestOptions {
  const pkc = PublicKeyCredential as unknown as {
    parseRequestOptionsFromJSON?: (
      json: Record<string, unknown>
    ) => PublicKeyCredentialRequestOptions;
  };
  const pk = serverOptions.publicKey ?? (serverOptions as unknown as Record<string, unknown>);
  if (typeof pkc.parseRequestOptionsFromJSON === "function") {
    return pkc.parseRequestOptionsFromJSON(pk);
  }

  const parsed: Record<string, unknown> = {
    ...pk,
    challenge: toArrayBuffer(base64UrlToUint8Array(String(pk.challenge)))
  };
  if (Array.isArray(pk.allowCredentials)) {
    parsed.allowCredentials = pk.allowCredentials.map((item) => {
      const entry = item as Record<string, unknown>;
      return {
        ...entry,
        id: toArrayBuffer(base64UrlToUint8Array(String(entry.id)))
      };
    });
  }
  return parsed as unknown as PublicKeyCredentialRequestOptions;
}

export function parseCreationOptions(serverOptions: {
  publicKey: Record<string, unknown>;
}): PublicKeyCredentialCreationOptions {
  const pkc = PublicKeyCredential as unknown as {
    parseCreationOptionsFromJSON?: (
      json: Record<string, unknown>
    ) => PublicKeyCredentialCreationOptions;
  };
  const pk = serverOptions.publicKey ?? (serverOptions as unknown as Record<string, unknown>);
  if (typeof pkc.parseCreationOptionsFromJSON === "function") {
    return pkc.parseCreationOptionsFromJSON(pk);
  }

  const userObj = (pk.user ?? {}) as Record<string, unknown>;
  const parsed: Record<string, unknown> = {
    ...pk,
    challenge: toArrayBuffer(base64UrlToUint8Array(String(pk.challenge))),
    user: {
      ...userObj,
      id: toArrayBuffer(base64UrlToUint8Array(String(userObj.id)))
    }
  };
  if (Array.isArray(pk.excludeCredentials)) {
    parsed.excludeCredentials = pk.excludeCredentials.map((item) => {
      const entry = item as Record<string, unknown>;
      return {
        ...entry,
        id: toArrayBuffer(base64UrlToUint8Array(String(entry.id)))
      };
    });
  }
  return parsed as unknown as PublicKeyCredentialCreationOptions;
}

export function serializeCredential(credential: PublicKeyCredential): Record<string, unknown> {
  const credWithToJSON = credential as PublicKeyCredential & {
    toJSON?: () => Record<string, unknown>;
  };
  if (typeof credWithToJSON.toJSON === "function") {
    return credWithToJSON.toJSON();
  }

  const response = credential.response;
  const serializedResponse: Record<string, unknown> = {
    clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON)
  };

  if ("authenticatorData" in response) {
    const assertion = response as AuthenticatorAssertionResponse;
    serializedResponse.authenticatorData = arrayBufferToBase64Url(assertion.authenticatorData);
    serializedResponse.signature = arrayBufferToBase64Url(assertion.signature);
    if (assertion.userHandle) {
      serializedResponse.userHandle = arrayBufferToBase64Url(assertion.userHandle);
    }
  } else if ("attestationObject" in response) {
    const attestation = response as AuthenticatorAttestationResponse;
    serializedResponse.attestationObject = arrayBufferToBase64Url(attestation.attestationObject);
    if (typeof attestation.getTransports === "function") {
      serializedResponse.transports = attestation.getTransports();
    }
  }

  const out: Record<string, unknown> = {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response: serializedResponse,
    clientExtensionResults: credential.getClientExtensionResults()
  };
  if ("authenticatorAttachment" in credential && credential.authenticatorAttachment) {
    out.authenticatorAttachment = credential.authenticatorAttachment;
  }
  return out;
}

export async function signalUnknownCredentialIfSupported(
  rpId: string | undefined,
  credentialId: string | undefined
): Promise<void> {
  if (!rpId || !credentialId || typeof PublicKeyCredential === "undefined") {
    return;
  }
  const pkc = PublicKeyCredential as unknown as {
    signalUnknownCredential?: (options: {
      rpId: string;
      credentialId: string;
    }) => Promise<void>;
  };
  if (typeof pkc.signalUnknownCredential === "function") {
    try {
      await pkc.signalUnknownCredential({ rpId, credentialId });
    } catch {
      // Ignore signaling errors in unsupported environments.
    }
  }
}
