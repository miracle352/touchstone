// node solana/pay.js <to> <sol> <memo>
// Sends <sol> SOL on devnet from the keypair in SOLANA_KEYPAIR (a JSON secret-key array kept outside the repo),
// with an SPL Memo instruction carrying <memo>. Prints one JSON line: {signature, from, to, lamports, slot, explorer}.
// Guard only calls this after a RELEASE decision; it never runs for HOLD or REVIEW.
const fs = require("fs");
const {
  Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction,
  LAMPORTS_PER_SOL, sendAndConfirmTransaction,
} = require("@solana/web3.js");

const MEMO = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

async function main() {
  const [to, sol, memo] = process.argv.slice(2);
  if (!to || !sol || !memo) throw new Error("usage: pay.js <to> <sol> <memo>");
  const rpc = process.env.SOLANA_RPC || "https://api.devnet.solana.com";
  if (!/devnet|testnet|localhost|127\.0\.0\.1/.test(rpc)) throw new Error("refusing to send outside devnet/testnet");
  const kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(process.env.SOLANA_KEYPAIR, "utf8"))));
  const conn = new Connection(rpc, "confirmed");
  const lamports = Math.round(Number(sol) * LAMPORTS_PER_SOL);
  const tx = new Transaction()
    .add(SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: new PublicKey(to), lamports }))
    .add(new TransactionInstruction({ keys: [{ pubkey: kp.publicKey, isSigner: true, isWritable: false }],
                                      programId: MEMO, data: Buffer.from(memo, "utf8") }));
  const signature = await sendAndConfirmTransaction(conn, tx, [kp], { commitment: "confirmed" });
  const st = await conn.getSignatureStatus(signature);
  console.log(JSON.stringify({ signature, from: kp.publicKey.toBase58(), to, lamports, slot: st.value && st.value.slot,
    cluster: rpc.includes("testnet") ? "testnet" : "devnet",
    explorer: `https://explorer.solana.com/tx/${signature}?cluster=${rpc.includes("testnet") ? "testnet" : "devnet"}` }));
}
main().catch((e) => { console.log(JSON.stringify({ error: String(e.message || e).slice(0, 300) })); process.exit(1); });
