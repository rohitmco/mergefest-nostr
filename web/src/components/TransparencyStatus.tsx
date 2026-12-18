import { useEffect, useState } from "react";
import { verifyEvent, type Event } from "nostr-tools";
import { RELAY_URL } from "../lib/relay";

type Proof = {
  status: string;
  entry?: {
    event_id: string;
    event_commitment: string;
    first_seen_at: number;
    created_at: number;
  };
  checkpoint?: {
    tree_size: number;
    root_hash: string;
    timestamp: number;
    event: Event;
  };
  timestamp_discrepancy?: boolean;
  index?: number;
  tree_size?: number;
  root?: string;
  proof?: string[];
  event_commitment?: string;
};

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stable(object[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) return new Uint8Array();
  return Uint8Array.from(hex.match(/.{2}/g) ?? [], (byte) => Number.parseInt(byte, 16));
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

function concat(...values: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(values.reduce((sum, value) => sum + value.length, 0));
  let offset = 0;
  values.forEach((value) => {
    result.set(value, offset);
    offset += value.length;
  });
  return result;
}

async function verify(proof: Proof, event?: Event): Promise<boolean> {
  if (
    !proof.entry ||
    proof.index === undefined ||
    proof.tree_size === undefined ||
    !proof.root ||
    !proof.proof ||
    !proof.checkpoint
  )
    return false;
  if (
    !event ||
    proof.index < 0 ||
    proof.index >= proof.tree_size ||
    proof.checkpoint.tree_size !== proof.tree_size ||
    !Number.isSafeInteger(proof.index) ||
    !Number.isSafeInteger(proof.tree_size) ||
    !Number.isSafeInteger(proof.checkpoint.timestamp) ||
    proof.checkpoint.root_hash !== proof.root ||
    !/^[0-9a-f]{64}$/i.test(proof.root)
  )
    return false;
  if (event.id !== proof.entry.event_id) return false;
  const canonicalEvent = {
    id: event.id,
    pubkey: event.pubkey,
    created_at: event.created_at,
    kind: event.kind,
    tags: event.tags,
    content: event.content,
    sig: event.sig,
  };
  const commitment = Array.from(
    await sha256(new TextEncoder().encode(stable(canonicalEvent))),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
  if (commitment !== proof.entry.event_commitment) return false;
  let hash = await sha256(
    concat(new Uint8Array([0]), new TextEncoder().encode(stable(proof.entry))),
  );
  let fn = proof.index;
  let sn = proof.tree_size - 1;
  for (const hex of proof.proof) {
    const sibling = fromHex(hex);
    if (sibling.length !== 32) return false;
    if ((fn & 1) === 1 || fn === sn) {
      hash = await sha256(concat(new Uint8Array([1]), sibling, hash));
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else hash = await sha256(concat(new Uint8Array([1]), hash, sibling));
    fn >>= 1;
    sn >>= 1;
  }
  if (
    sn !== 0 ||
    Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("") !== proof.root ||
    proof.checkpoint.root_hash !== proof.root
  )
    return false;
  const headEvent = proof.checkpoint.event;
  if (
    headEvent.kind !== 30078 ||
    headEvent.created_at !== proof.checkpoint.timestamp ||
    headEvent.tags.length !== 2 ||
    headEvent.tags[0]?.[0] !== "d" ||
    headEvent.tags[0]?.[1] !==
      `chaupal-transparency-head:${proof.checkpoint.tree_size}:${proof.checkpoint.root_hash}` ||
    headEvent.tags[1]?.[0] !== "t" ||
    headEvent.tags[1]?.[1] !== "chaupal-transparency-head"
  )
    return false;
  const verifiableHeadEvent = {
    id: headEvent.id,
    pubkey: headEvent.pubkey,
    created_at: headEvent.created_at,
    kind: headEvent.kind,
    tags: headEvent.tags,
    content: headEvent.content,
    sig: headEvent.sig,
  };
  try {
    return (
      verifyEvent(verifiableHeadEvent) &&
      stable(JSON.parse(headEvent.content)) ===
      stable({
        version: 1,
        tree_size: proof.checkpoint.tree_size,
        root_hash: proof.checkpoint.root_hash,
        timestamp: proof.checkpoint.timestamp,
      })
    );
  } catch {
    return false;
  }
}

function apiBase() {
  return RELAY_URL.replace(/^ws:/, "http:").replace(/^wss:/, "https:");
}

export function TransparencyStatus({
  eventId,
  createdAt,
  event,
}: {
  eventId: string;
  createdAt: number;
  event?: Event;
}) {
  const [proof, setProof] = useState<Proof | null>(null);
  useEffect(() => {
    let active = true;
    fetch(`${apiBase()}/api/transparency/${eventId}`)
      .then((response) => response.json() as Promise<Proof>)
      .then(async (result) => {
        if (result.status === "included" && !(await verify(result, event)))
          result.status = "invalid";
        if (active) setProof(result);
      })
      .catch(() => active && setProof({ status: "invalid" }));
    return () => {
      active = false;
    };
  }, [eventId, event]);

  if (!proof || proof.status === "unsupported" || proof.status === "missing") return null;
  const label =
    proof.status === "legacy"
      ? "Published before transparency logging began"
      : proof.status === "pending"
        ? "Awaiting signed log checkpoint"
        : proof.status === "included"
          ? "Included in relay's public log"
          : proof.status === "inconsistent"
            ? "Relay log history is inconsistent"
            : "Log proof could not be verified";
  return (
    <details className="transparency-status">
      <summary>{label}</summary>
      {proof.entry && (
        <div className="transparency-details">
          <span>Author timestamp: {new Date(createdAt * 1000).toLocaleString()}</span>
          <span>
            Relay first seen: {new Date(proof.entry.first_seen_at * 1000).toLocaleString()}
          </span>
          {proof.timestamp_discrepancy && (
            <strong role="status">Author timestamp differs from relay's first-seen time</strong>
          )}
          {proof.checkpoint && (
            <span>
              Signed checkpoint: {proof.checkpoint.tree_size} entries ·{" "}
              {new Date(proof.checkpoint.timestamp * 1000).toLocaleString()}
            </span>
          )}
          <span>
            Inclusion shows the relay committed to this event; it does not prove the post is true.
          </span>
        </div>
      )}
    </details>
  );
}
