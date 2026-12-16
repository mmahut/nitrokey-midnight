// Shows, without a device, the signature format this firmware relies on: ledger-v9 "schnorr" is
// BIP-340 over sha256(data), the verifying key is the x-only key, the address is sha256(key).
import { signData, signatureVerifyingKey, verifySignature, addressFromKey } from '@midnightntwrk/ledger-v9';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { MIDNIGHT_NK3 } from './config.js';

const key = { tag: 'schnorr' as const, value: randomBytes(32).toString('hex') };
const vk = signatureVerifyingKey(key);
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
const check = (what: string, ok: boolean) => { console.log(ok ? 'ok  ' : 'FAIL', what); if (!ok) process.exitCode = 1; };

check('verifying key is 32 bytes of hex', /^[0-9a-f]{64}$/.test(vk.value));
check('address is sha256(verifying key)', addressFromKey(vk) === sha256(Buffer.from(vk.value, 'hex')));
for (const len of [5, 32, 200]) {
  const data = randomBytes(len);
  const sig = signData(key, data);
  check(`signature of ${len} bytes is 64 bytes of hex`, /^[0-9a-f]{128}$/.test(sig.value));
  check(`ledger verifies its own ${len}-byte signature`, verifySignature(vk, data, sig));
  // Our verifier (the same code path as the firmware's self-check) must agree with the ledger.
  const run = (input: Buffer) => {
    try {
      return execFileSync(MIDNIGHT_NK3, ['verify', vk.value, sig.value, '-'], { input }).toString().trim();
    } catch (error: unknown) {
      const stdout = (error as { stdout?: Buffer | string }).stdout;
      return stdout?.toString().trim();
    }
  };
  check(`midnight-nk3 accepts the ledger's signature of ${len} bytes`, run(data) === 'valid');
  check(`midnight-nk3 rejects it for other data`, run(Buffer.concat([data, Buffer.from([0])])) === 'INVALID');
}
