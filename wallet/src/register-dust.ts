// Register the device-owned NIGHT UTXOs for DUST generation. The registration is signed by the
// Nitrokey.
import { isInsufficientDustForFeeError } from '@midnight-ntwrk/wallet-sdk';
import { withWallet, synced } from './wallet.js';

await withWallet(async ({ wallet, signer, address }) => {
  console.log(`Unshielded address (key in Nitrokey ${signer.label}):`, address);
  const state = await synced(wallet);

  const unregistered = state.unshielded.availableCoins.filter((c) => !c.meta.registeredForDustGeneration);
  if (unregistered.length === 0) {
    console.log('Nothing to register (no unregistered NIGHT UTXOs).');
    return;
  }
  console.log(`Registering ${unregistered.length} NIGHT UTXO(s) for DUST generation…`);

  const register = () => wallet.registerNightUtxosForDustGeneration(unregistered, signer.verifyingKey, signer.sign);
  const recipe = await register().catch(async (error: unknown) => {
    if (!isInsufficientDustForFeeError(error) || error.estimate._tag !== 'Reachable') throw error;
    const timeoutMs = Number(error.estimate.seconds) * 1000 + 60_000;
    console.log(`Waiting ~${Math.ceil(timeoutMs / 1000)}s for enough DUST to pay the registration fee…`);
    await wallet.waitForGeneratedDust(unregistered, error.fee, { timeoutMs });
    return register();
  });
  console.log('Proving (proof server)…');
  const tx = await wallet.finalizeRecipe(recipe);
  const id = await wallet.submitTransaction(tx);
  console.log('Submitted DUST registration:', id);
  console.log(`Nitrokey signatures used: ${signer.signCount()}`);
});
process.exit(0);
