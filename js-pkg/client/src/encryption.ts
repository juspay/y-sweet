const ALGORITHM: AesKeyGenParams = {
  name: 'AES-GCM',
  length: 256,
}

const NONCE_LENGTH = 12

export async function encryptData(data: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH))
  const encrypted = await crypto.subtle.encrypt({ name: ALGORITHM.name, iv }, key, data)

  const result = new Uint8Array(iv.length + encrypted.byteLength)
  result.set(iv)
  result.set(new Uint8Array(encrypted), iv.length)
  return result
}

export async function decryptData(encryptedData: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  const iv = encryptedData.slice(0, NONCE_LENGTH)
  const data = encryptedData.slice(NONCE_LENGTH)
  const decrypted = await crypto.subtle.decrypt({ name: ALGORITHM.name, iv }, key, data)
  return new Uint8Array(decrypted)
}
