// Browser-side Web Crypto helpers for BCC Connect.
// Private keys are unlocked locally with the user's password and never sent to the server.

function toBase64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function fromBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function encryptPrivateKeyBytes(privBuf, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt']
  );
  const encPriv = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, privBuf);
  return {
    encryptedPrivateKey: toBase64(encPriv),
    keySalt: toBase64(salt),
    keyIv: toBase64(iv)
  };
}

async function makeKeys(password) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']
  );
  const pub = await crypto.subtle.exportKey('spki', pair.publicKey);
  const priv = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
  const wrapped = await encryptPrivateKeyBytes(priv, password);
  return {
    publicKey: toBase64(pub),
    ...wrapped
  };
}

async function reencryptPrivateKey(newPassword) {
  const b64 = sessionStorage.getItem('bcc_priv_pkcs8');
  if (!b64) {
    throw new Error('Unlock your private key first before changing your password.');
  }
  return encryptPrivateKeyBytes(fromBase64(b64), newPassword);
}

async function unlockPrivateKey(keysObj, password) {
  if (!keysObj || !keysObj.encryptedPrivateKey || !keysObj.keySalt || !keysObj.keyIv) {
    throw new Error('Missing encrypted key material.');
  }
  const salt = fromBase64(keysObj.keySalt);
  const iv = fromBase64(keysObj.keyIv);
  const encPriv = fromBase64(keysObj.encryptedPrivateKey);

  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base,
    { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );

  let privBuf;
  try {
    privBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aes, encPriv);
  } catch {
    throw new Error('Could not unlock your private key. Check your password or key data.');
  }

  const privateKey = await crypto.subtle.importKey(
    'pkcs8', privBuf,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false, ['decrypt']
  );

  // Cache for the current tab session so navigation to /home.html retains the unlocked key
  sessionStorage.setItem('bcc_priv_pkcs8', toBase64(privBuf));
  if (keysObj.publicKey) sessionStorage.setItem('bcc_pub_spki', keysObj.publicKey);
  return privateKey;
}

async function getSessionPrivateKey() {
  const b64 = sessionStorage.getItem('bcc_priv_pkcs8');
  if (!b64) return null;
  try {
    return await crypto.subtle.importKey(
      'pkcs8', fromBase64(b64),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false, ['decrypt']
    );
  } catch {
    sessionStorage.removeItem('bcc_priv_pkcs8');
    return null;
  }
}

function clearSessionKeys() {
  sessionStorage.removeItem('bcc_priv_pkcs8');
  sessionStorage.removeItem('bcc_pub_spki');
}

async function importPublicKey(spkiB64) {
  return crypto.subtle.importKey(
    'spki', fromBase64(spkiB64),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false, ['encrypt']
  );
}

async function encryptFileForRecipients(file, recipientList) {
  const aesKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true, ['encrypt', 'decrypt']
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plainBuf = await file.arrayBuffer();
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBuf);
  const rawAes = await crypto.subtle.exportKey('raw', aesKey);

  const wrappedKeys = [];
  for (const rec of recipientList) {
    const pub = await importPublicKey(rec.publicKey);
    const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, rawAes);
    wrappedKeys.push({ recipientId: rec.recipientId, wrappedKey: toBase64(wrapped) });
  }

  return {
    encryptedBlob: new Blob([cipherBuf], { type: 'application/octet-stream' }),
    iv: toBase64(iv),
    wrappedKeys,
    rawAesKeyB64: toBase64(rawAes)
  };
}

async function decryptWithRawAesKey(encryptedBuf, ivB64, rawAesB64, mimeType) {
  const aesKey = await crypto.subtle.importKey('raw', fromBase64(rawAesB64), { name: 'AES-GCM' }, false, ['decrypt']);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(ivB64) }, aesKey, encryptedBuf);
  return new Blob([plainBuf], { type: mimeType || 'application/octet-stream' });
}

async function wrapAesKeyForRecipient(wrappedKeyForMeB64, myPrivateKey, recipientPublicKeyB64) {
  const rawAes = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, myPrivateKey, fromBase64(wrappedKeyForMeB64));
  const pub = await importPublicKey(recipientPublicKeyB64);
  const rewrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, rawAes);
  return toBase64(rewrapped);
}

async function decryptDownloadedFile(encryptedBuf, ivB64, wrappedKeyB64, myPrivateKey, mimeType) {
  const rawAes = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, myPrivateKey, fromBase64(wrappedKeyB64));
  const aesKey = await crypto.subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(ivB64) }, aesKey, encryptedBuf);
  return new Blob([plainBuf], { type: mimeType || 'application/octet-stream' });
}
