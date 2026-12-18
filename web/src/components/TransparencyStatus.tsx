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
  checkpoint?: TreeHead;
  timestamp_discrepancy?: boolean;
  index?: number;
  tree_size?: number;
  root?: string;
  proof?: string[];
  event_commitment?: string;
};

type TreeHead = { tree_size: number; root_hash: string; timestamp: number; event: Event };
type TreeHeadResponse = { head: TreeHead; consistency_proof: string[] };

const LAST_CHECKED_HEAD = "chaupal:transparency:last-tree-head";
const TREE_HEAD_KIND = 30078;
const TREE_HEAD_TAG = "chaupal-transparency-head";

type HeadSaveResult = "saved" | "newer-already-saved" | "conflict" | "invalid-saved";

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

async function nodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  return sha256(concat(new Uint8Array([1]), left, right));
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

function verifySignedTreeHead(head: TreeHead): boolean {
  try {
    const event = head.event;
    if (
      !Number.isSafeInteger(head.tree_size) ||
      head.tree_size < 0 ||
      !Number.isSafeInteger(head.timestamp) ||
      !/^[0-9a-f]{64}$/i.test(head.root_hash) ||
      event.kind !== TREE_HEAD_KIND ||
      event.created_at !== head.timestamp ||
      event.tags.length !== 2 ||
      event.tags[0]?.[0] !== "d" ||
      event.tags[0]?.[1] !== `${TREE_HEAD_TAG}:${head.tree_size}:${head.root_hash}` ||
      event.tags[1]?.[0] !== "t" ||
      event.tags[1]?.[1] !== TREE_HEAD_TAG
    )
      return false;
    const cleanEvent = {
      id: event.id,
      pubkey: event.pubkey,
      created_at: event.created_at,
      kind: event.kind,
      tags: event.tags,
      content: event.content,
      sig: event.sig,
    };
    return (
      verifyEvent(cleanEvent) &&
      stable(JSON.parse(event.content)) ===
        stable({
          version: 1,
          tree_size: head.tree_size,
          root_hash: head.root_hash,
          timestamp: head.timestamp,
        })
    );
  } catch {
    return false;
  }
}

function saveHeadWithoutRollback(candidate: TreeHead): HeadSaveResult {
  const raw = localStorage.getItem(LAST_CHECKED_HEAD);
  if (raw) {
    let current: TreeHead;
    try {
      current = JSON.parse(raw) as TreeHead;
    } catch {
      return "invalid-saved";
    }
    if (!verifySignedTreeHead(current)) return "invalid-saved";
    if (current.tree_size > candidate.tree_size) return "newer-already-saved";
    if (current.tree_size === candidate.tree_size && current.root_hash !== candidate.root_hash)
      return "conflict";
  }
  localStorage.setItem(LAST_CHECKED_HEAD, JSON.stringify(candidate));
  return "saved";
}

async function verifyConsistency(
  oldSize: number,
  newSize: number,
  oldRoot: string,
  newRoot: string,
  proof: string[],
): Promise<boolean> {
  try {
    const oldHash = fromHex(oldRoot);
    const newHash = fromHex(newRoot);
    const nodes = proof.map(fromHex);
    if (
      !Number.isSafeInteger(oldSize) ||
      !Number.isSafeInteger(newSize) ||
      oldSize < 0 ||
      oldSize > newSize ||
      oldHash.length !== 32 ||
      newHash.length !== 32 ||
      nodes.some((node) => node.length !== 32)
    )
      return false;
    if (oldSize === 0) {
      const emptyRoot = await sha256(new Uint8Array());
      if (oldHash.some((byte, index) => byte !== emptyRoot[index]) || nodes.length) return false;
      return newSize === 0 ? oldRoot === newRoot : true;
    }
    if (oldSize === newSize) return nodes.length === 0 && oldRoot === newRoot;

    let fn = oldSize - 1;
    let sn = newSize - 1;
    while (fn & 1) {
      fn >>= 1;
      sn >>= 1;
    }
    let fr: Uint8Array;
    let sr: Uint8Array;
    let offset = 0;
    if (fn === 0) {
      fr = oldHash;
      sr = oldHash;
    } else {
      if (!nodes.length) return false;
      fr = nodes[0];
      sr = nodes[0];
      offset = 1;
    }
    for (; offset < nodes.length; offset++) {
      const node = nodes[offset];
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = await nodeHash(node, fr);
        sr = await nodeHash(node, sr);
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = await nodeHash(sr, node);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return (
      sn === 0 &&
      fr.every((byte, index) => byte === oldHash[index]) &&
      sr.every((byte, index) => byte === newHash[index])
    );
  } catch {
    return false;
  }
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
  return verifySignedTreeHead(proof.checkpoint);
}

function apiBase() {
  return RELAY_URL.replace(/^ws:/, "http:").replace(/^wss:/, "https:");
}

async function checkSavedHead(setWarning: (warning: string) => void): Promise<void> {
  let saved: TreeHead | null = null;
  try {
    const raw = localStorage.getItem(LAST_CHECKED_HEAD);
    if (raw) {
      saved = JSON.parse(raw) as TreeHead;
      if (!verifySignedTreeHead(saved)) {
        setWarning("This browser's saved transparency checkpoint is invalid; comparison is paused.");
        return;
      }
    }
  } catch {
    setWarning("This browser could not read its saved transparency checkpoint.");
    return;
  }

  try {
    const url = new URL(`${apiBase()}/api/transparency/head`);
    if (saved) url.searchParams.set("from_size", String(saved.tree_size));
    const response = await fetch(url);
    if (!response.ok) throw new Error("tree-head request failed");
    const result = (await response.json()) as TreeHead | TreeHeadResponse | { status: string };
    if ("status" in result && result.status === "awaiting") return;
    const head = saved ? (result as TreeHeadResponse).head : (result as TreeHead);
    if (!head || !verifySignedTreeHead(head)) {
      setWarning("The relay returned an invalid signed tree head; possible split view.");
      return;
    }
    if (!saved) {
      const savedResult = saveHeadWithoutRollback(head);
      setWarning(
        savedResult === "conflict"
          ? `The relay reported a different root at ${head.tree_size} entries. Possible split view.`
          : savedResult === "invalid-saved"
            ? "This browser's saved transparency checkpoint is invalid; comparison is paused."
            : "",
      );
      return;
    }
    if (head.tree_size < saved.tree_size) {
      setWarning(
        `The relay's tree head rolled back from ${saved.tree_size} to ${head.tree_size} entries. Possible split view.`,
      );
      return;
    }
    if (head.tree_size === saved.tree_size) {
      if (head.root_hash !== saved.root_hash) {
        setWarning(
          `The relay reported a different root at ${head.tree_size} entries. Possible split view.`,
        );
        return;
      }
    } else {
      const consistency = result as TreeHeadResponse;
      if (
        !Array.isArray(consistency.consistency_proof) ||
        !(await verifyConsistency(
          saved.tree_size,
          head.tree_size,
          saved.root_hash,
          head.root_hash,
          consistency.consistency_proof,
        ))
      ) {
        setWarning("The new tree head does not extend this browser's saved checkpoint. Possible split view.");
        return;
      }
    }
    const savedResult = saveHeadWithoutRollback(head);
    setWarning(
      savedResult === "conflict"
        ? `The relay reported a different root at ${head.tree_size} entries. Possible split view.`
        : savedResult === "invalid-saved"
          ? "This browser's saved transparency checkpoint is invalid; comparison is paused."
          : "",
    );
  } catch {
    setWarning("Could not compare the relay's tree head with this browser's saved checkpoint.");
  }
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
  const [lineageWarning, setLineageWarning] = useState("");
  useEffect(() => {
    let active = true;
    void checkSavedHead((warning) => active && setLineageWarning(warning));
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

  if (!proof || proof.status === "unsupported" || proof.status === "missing")
    return lineageWarning ? <p className="transparency-warning" role="alert">{lineageWarning}</p> : null;
  const label =
    proof.status === "legacy"
      ? "Not in a signed log; published before logging began"
      : proof.status === "pending"
        ? "Not in a signed log yet"
        : proof.status === "included"
          ? `In the relay's public log since ${new Date(
              (proof.entry?.first_seen_at ?? createdAt) * 1000,
            )
              .toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })
              .toLowerCase()}`
          : "The relay couldn't prove this post is in its log";
  return (
    <>
      {lineageWarning && (
        <p className="transparency-warning" role="alert">
          {lineageWarning}
        </p>
      )}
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
    </>
  );
}
