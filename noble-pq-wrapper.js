import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export { ml_dsa44 };

const suites = new Map([
    ['ML-KEM-512', ml_kem512],
    ['ML-KEM-768', ml_kem768],
    ['ML-KEM-1024', ml_kem1024],
]);
const genesis = {
    mainnet: '00000044d33c0c0ba019be5c0249730424a69cb4c222153322f68c6104484806',
    testnet: '000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d',
};

export function strictDestination(version, pubkey) {
    const pq = version === 2;
    if (!(pq && pubkey.length === 1312) && !(version === 3 && pubkey.length === 33)) {
        throw new Error('Invalid strict address signing key');
    }
    const key = pq ? concatBytes(Uint8Array.of(5), pubkey) : pubkey;
    const tag = sha256(utf8ToBytes('NeuraiAuthScript'));
    const commitment = sha256(concatBytes(tag, tag, Uint8Array.of(version, pq ? 1 : 2),
        ripemd160(sha256(key)), sha256(Uint8Array.of(0x51))));
    return concatBytes(Uint8Array.of(version), commitment);
}

export function receptionKeypair(seedHex, network, destination, suite, rotation) {
    if (!/^[0-9a-f]{128}$/i.test(seedHex)) throw new Error('Enter a 64-byte BIP39 seed');
    if (!Object.hasOwn(genesis, network) || !suites.has(suite)) throw new Error('Unknown network or ML-KEM suite');
    const validID = destination[0] === 0 && destination.length === 21 ||
        (destination[0] === 2 || destination[0] === 3) && destination.length === 33;
    if (!validID) throw new Error('Invalid DePIN destination');
    if (!Number.isInteger(rotation) || rotation < 0 || rotation > 0xffffffff) throw new Error('Invalid key rotation');
    const counter = new Uint8Array(4);
    new DataView(counter.buffer).setUint32(0, rotation, false);
    const info = concatBytes(hexToBytes(genesis[network]), destination, counter);
    const salt = utf8ToBytes('Neurai/DePIN/' + suite + '/receive/v1');
    const seed = hexToBytes(seedHex);
    const kemSeed = hkdf(sha512, seed, salt, info, 64);
    try {
        return { ...suites.get(suite).keygen(kemSeed), seed: kemSeed.slice() };
    } finally {
        seed.fill(0);
        kemSeed.fill(0);
    }
}
