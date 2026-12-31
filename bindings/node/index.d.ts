// All names are complete Name TLVs. Seeds and pins are raw 32-byte keys.
export function publicKey(seed: Buffer): Buffer;
export function signData(name: Buffer, keyName: Buffer, content: Buffer, seed: Buffer, freshnessMs: number): Buffer;
export function verifyData(wire: Buffer, name: Buffer, keyName: Buffer, pin: Buffer): Buffer;
export function interest(name: Buffer, lifetimeMs: number): Buffer;
export function publicationName(node: Buffer, group: Buffer, boot: bigint, sequence: bigint): Buffer;
export function reconcileJson(local: Buffer, peer: Buffer, now: bigint): string;
export function authorize(wire: Buffer, root: string, role: string, action: string, authority: Buffer, now: bigint): string;
export function segmentName(base: Buffer, index: number): Buffer;
export function signSegment(base: Buffer, key: Buffer, content: Buffer, seed: Buffer, index: number, last: number): Buffer;
export function verifySegment(wire: Buffer, base: Buffer, key: Buffer, pin: Buffer, index: number, last: number): Buffer;
export class Sync {
  constructor(periodMs: number);
  waitMs(): number;
  publish(wire: Buffer, now: bigint): void;
  observe(wire: Buffer, now: bigint): void;
  poll(): Buffer | null;
}
