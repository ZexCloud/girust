// WebAuthn glue. The server sends and expects the JSON forms of the browser's objects, which the
// browser converts itself (`parse…FromJSON`, `toJSON`), so no byte-encoding is done here.

export function passkeysSupported(): boolean {
  const pk = (globalThis as any).PublicKeyCredential;
  return Boolean(pk && pk.parseCreationOptionsFromJSON && pk.parseRequestOptionsFromJSON && navigator.credentials);
}

/** `options` is what the server returned: either the options themselves or `{publicKey: …}`. */
export async function createPasskey(options: any): Promise<unknown> {
  const pk = (globalThis as any).PublicKeyCredential;
  const cred = (await navigator.credentials.create({
    publicKey: pk.parseCreationOptionsFromJSON(options.publicKey ?? options),
  })) as any;
  if (!cred) throw new Error('cancelled');
  return cred.toJSON();
}

export async function getPasskey(options: any): Promise<unknown> {
  const pk = (globalThis as any).PublicKeyCredential;
  const cred = (await navigator.credentials.get({
    publicKey: pk.parseRequestOptionsFromJSON(options.publicKey ?? options),
  })) as any;
  if (!cred) throw new Error('cancelled');
  return cred.toJSON();
}
