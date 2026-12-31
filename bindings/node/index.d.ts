// All names are complete Name TLVs. Seeds and pins are raw 32-byte keys.
export function publicKey(seed: Buffer): Buffer;
export function signData(name: Buffer, keyName: Buffer, content: Buffer, seed: Buffer, freshnessMs: number): Buffer;
export function verifyData(wire: Buffer, name: Buffer, keyName: Buffer, pin: Buffer): Buffer;
export function interest(name: Buffer, lifetimeMs: number): Buffer;
export function publicationName(node: Buffer, group: Buffer, boot: bigint, sequence: bigint): Buffer;
export function reconcileJson(local: Buffer, peer: Buffer, now: bigint): string;
