import assert from 'node:assert/strict';
import { createHash, hkdfSync, pbkdf2Sync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { receptionKeypair } from './noble-pq-wrapper.js';

const words = Array(11).fill('abandon').concat('about').join(' ');
const seed = pbkdf2Sync(words, 'mnemonic', 2048, 64, 'sha512');
const suites = { 'ML-KEM-512': ml_kem512, 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 };
const vectors = JSON.parse(readFileSync(new URL('./tests/depin-recovery-v1.json', import.meta.url)));
let count = 0;
for (const vector of vectors) {
    const destination = Buffer.from(vector.destination, 'hex');
    for (const [suite, expected] of Object.entries(vector.suites)) {
        const kem = suites[suite];
        const pair = receptionKeypair(seed.toString('hex'), vector.network, destination, suite, vector.rotation);
        const info = Buffer.from(vector.info, 'hex');
        const reference = hkdfSync('sha512', seed, Buffer.from('Neurai/DePIN/' + suite + '/receive/v1'), info, 64);
        assert.equal(Buffer.from(reference).toString('hex'), expected.kemSeed);
        assert.equal(Buffer.from(pair.seed).toString('hex'), expected.kemSeed);
        assert.equal(createHash('sha256').update(pair.publicKey).digest('hex'), expected.publicKeySha256);
        const { cipherText, sharedSecret } = kem.encapsulate(pair.publicKey);
        const restored = kem.keygen(Buffer.from(expected.kemSeed, 'hex'));
        assert.deepEqual(pair.secretKey, restored.secretKey);
        assert.deepEqual(kem.decapsulate(cipherText, restored.secretKey), sharedSecret);
        count++;
    }
}
assert.equal(count, 36);
assert.throws(() => receptionKeypair('', 'testnet', Buffer.alloc(21), 'ML-KEM-512', 0));
assert.throws(() => receptionKeypair(seed.toString('hex'), 'testnet', Buffer.alloc(33, 1), 'ML-KEM-512', 0));
console.log('Verified 36 DePIN recovery vectors and KEM round trips.');
