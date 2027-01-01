const PBKDF2_ITERATIONS = 600000;

export async function hashSeedPhrase(seedPhrase, username) {
    const encoder = new TextEncoder();
    const saltData = encoder.encode(`gadnet.recovery.${username || 'admin'}`);
    const saltBuffer = await crypto.subtle.digest('SHA-256', saltData);

    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        encoder.encode(seedPhrase),
        'PBKDF2',
        false,
        ['deriveBits']
    );

    const derivedBits = await crypto.subtle.deriveBits(
        {
            name: 'PBKDF2',
            salt: saltBuffer,
            iterations: PBKDF2_ITERATIONS,
            hash: 'SHA-256'
        },
        keyMaterial,
        256
    );

    return Array.from(new Uint8Array(derivedBits))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

export function normaliseSeedWords(words) {
    return words.map(w => String(w || '').trim().toLowerCase()).filter(Boolean);
}

if (typeof window !== 'undefined') {
    window.GadnetRecoveryHash = { hashSeedPhrase, normaliseSeedWords };
}
