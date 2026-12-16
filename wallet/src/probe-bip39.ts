// Verifies that our BIP-39 + BIP-32 (m/44'/2400'/0'/0/0) derivation matches Midnight's SDK / Lace.
// Runs without a device; pass `--device` to also check a connected Nitrokey loaded with the same phrase.
import { mnemonicToSeedSync } from '@scure/bip39';
import { WalletSeeds } from '@midnight-ntwrk/wallet-sdk';
import { addressFromKey, signatureVerifyingKey } from '@midnightntwrk/ledger-v9';
import { bech32Unshielded } from './wallet.js';
import { hdSigner } from './signer.js';

const check = (what: string, ok: boolean) => {
  console.log(ok ? 'ok  ' : 'FAIL', what);
  if (!ok) process.exitCode = 1;
};

// Known vectors also pinned in components/midnight-app/src/bip32.rs and
// components/nitrokey-midnight-cli/src/bip39.rs.
const VECTORS = [
  {
    name: '24-word Lace default (no passphrase)',
    mnemonic:
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
    passphrase: '',
    vk: '1a106adf788d757917bcb7efab1eb2170c357dd12091f05114e85c1bcfad67ca',
    addrHex: '2d8c83c0c382c91f67fbde88dd1d7c27823192505a8753e7a14a92d5b4e2aa02',
    dust: 'eb8d1f8ec996205145c8409d790edea11b2da93e67924db6e0664f6de1a96f15',
    shielded: 'b7637860b12f892ee07c67ad441c7935e37ac2153cefa39ae79083284f6d9180',
  },
  {
    name: '12-word with passphrase "TREZOR"',
    mnemonic:
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    passphrase: 'TREZOR',
    vk: '0177ef58ab3ca7897682c4fa36d90e4d76c72bd4523ccbcc6bd83fbfba9ae058',
    addrHex: '039d6c5e7c187b8a9dca55c676b49ca9f9999ccdd247706e67b38134f3813914',
    dust: '02ad1a5b6988355d68b610ca5c2598e406d1f3b968d405d7be10f834d4d8e86e',
    shielded: '86184dbb8da9ef94f99b07875166cf31d8df19b3ba633044b46ca27a9263b98f',
  },
];

for (const v of VECTORS) {
  const masterSeed = mnemonicToSeedSync(v.mnemonic, v.passphrase);
  const seeds = WalletSeeds.fromMasterSeed(masterSeed);
  const vk = signatureVerifyingKey({ tag: 'schnorr', value: Buffer.from(seeds.unshielded).toString('hex') });
  const addrHex = addressFromKey(vk);
  check(`${v.name}: verifying key matches firmware/CLI`, vk.value === v.vk);
  check(`${v.name}: address bytes match firmware/CLI`, addrHex === v.addrHex);
  check(`${v.name}: DUST seed matches CLI export`, Buffer.from(seeds.dust).toString('hex') === v.dust);
  check(`${v.name}: shielded seed matches CLI export`, Buffer.from(seeds.shielded).toString('hex') === v.shielded);
  console.log(`     Preview address: ${bech32Unshielded(addrHex)}`);
}

if (process.argv.includes('--device')) {
  const signer = await hdSigner(0, 0, 0, false);
  console.log(`Device ${signer.label}:`);
  console.log(`  verifying key: ${signer.verifyingKey.value}`);
  console.log(`  Preview addr : ${bech32Unshielded(signer.address)}`);
}
