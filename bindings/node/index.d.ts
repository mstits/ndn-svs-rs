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

export interface Memory {
  id: string; uri: string; author: string; topic: string; untrusted_text: string;
  packet_sha256: string; terms: string | null; acquired_at: number | null;
}
export interface Search { memories: Memory[]; skipped: number; unavailable: string[] }
export interface Offer { id: string; topic: string; packet_sha256: string; terms: string; expires: number }
export type Capability = "latency-review" | "word-count";
export interface Card { agent: string; issued: number; capabilities: Capability[]; offers: Offer[] }
export interface Outcome {
  worker: string; job: string; skill: Capability; input_sha256: string;
  grant_sha256: string; untrusted_result: unknown;
}
export interface Context {
  mode: string; evidence: Memory[]; scores: Record<string, number>; skipped: number; text_bytes: number;
}
export interface SkillHistory {
  verified_inputs: number; disputed_inputs: number;
}
export interface PortableHistory extends SkillHistory {
  skills: Partial<Record<Capability, SkillHistory>>; reviewers: number; ignored: number;
}
export interface Service {
  agent: string; public_key: string; capability: Capability; via: string | null;
  can_delegate: boolean; checked_at: number;
}
export interface Reputation {
  portable?: PortableHistory;
  skills: Partial<Record<Capability, { verified_inputs: number; disputed_inputs: number }>>;
  worker: string; checked_jobs: number; verified_inputs: number; disputed_inputs: number; ignored: number;
}
export class Agent {
  constructor(home: string);
  remember(topic: string, text: string): Promise<Memory>;
  read(id: string): Promise<Memory>;
  recall(query: string): Promise<Search>;
  federated(query: string): Promise<{context: Context; responded: string[]; unavailable: string[]; truncated: string[]}>;
  prepare(task: string): Promise<Context>;
  reputation(agent: string): Promise<Reputation>;
  receive(agent: string, handle: string): Promise<Memory>;
  context(query: string): Promise<Search>;
  find(skill: Capability): Promise<{services: Service[]; unavailable: string[]; conflicts: string[]}>;
  archive(entries: {topic: string; text: string}[]): Promise<number>;
  indexStats(): Promise<{records: number; pages: number; bytes: number; clusters: number}>;
  discover(): Promise<{agents: Record<string, Card>; unavailable: string[]}>;
  acquire(agent: string, id: string): Promise<Memory>;
  delegate(agent: string, skill: Capability, id: string, job: string): Promise<Outcome>;
}
