import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { finalizeEvent } from "nostr-tools";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TransparencyStatus } from "../src/components/TransparencyStatus";

function treeHeadEvent(root: string, treeSize = 1, timestamp = 1_700_000_002) {
  return finalizeEvent(
    {
      kind: 30078,
      created_at: timestamp,
      tags: [
        ["d", `chaupal-transparency-head:${treeSize}:${root}`],
        ["t", "chaupal-transparency-head"],
      ],
      content: JSON.stringify({
        version: 1,
        tree_size: treeSize,
        root_hash: root,
        timestamp,
      }),
    },
    new Uint8Array(32).fill(1),
  );
}

describe("transparency status", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it.each([
    ["pending", "Not in a signed log yet"],
    ["invalid", "The relay couldn't prove this post is in its log"],
    ["inconsistent", "The relay couldn't prove this post is in its log"],
    ["legacy", "Not in a signed log; published before logging began"],
  ])("renders the %s state explicitly", async (status, label) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ json: async () => ({ status }) }));
    render(<TransparencyStatus eventId="event-id" createdAt={1_700_000_000} />);
    expect(await screen.findByText(label)).toBeInTheDocument();
  });

  it("shows both timestamps and the discrepancy warning", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        json: async () => ({
          status: "invalid",
          timestamp_discrepancy: true,
          entry: { created_at: 1_700_000_000, first_seen_at: 1_700_000_600 },
        }),
      }),
    );
    render(<TransparencyStatus eventId="event-id" createdAt={1_700_000_000} />);
    expect(
      await screen.findByText("Author timestamp differs from relay's first-seen time"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Author timestamp:/)).toBeInTheDocument();
    expect(screen.getByText(/Relay first seen:/)).toBeInTheDocument();
  });

  it("shows inclusion only after the browser accepts the proof and checkpoint", async () => {
    const root = "aa".repeat(32);
    const headEvent = treeHeadEvent(root);
    vi.stubGlobal("crypto", {
      subtle: {
        digest: vi.fn().mockResolvedValue(new Uint8Array(32).fill(0xaa).buffer),
        importKey: vi.fn().mockResolvedValue({}),
        verify: vi.fn().mockResolvedValue(true),
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        json: async () => ({
          status: "included",
          entry: {
            event_id: "event-id",
            event_commitment: root,
            first_seen_at: 1_700_000_001,
            created_at: 1_700_000_000,
          },
          index: 0,
          tree_size: 1,
          root,
          proof: [],
          checkpoint: {
            tree_size: 1,
            root_hash: root,
            timestamp: 1_700_000_002,
            event: headEvent,
          },
        }),
      }),
    );
    render(
      <TransparencyStatus
        eventId="event-id"
        createdAt={1_700_000_000}
        event={{
          id: "event-id",
          pubkey: "33".repeat(32),
          created_at: 1_700_000_000,
          kind: 1,
          tags: [],
          content: "notice",
          sig: "44".repeat(64),
        }}
      />,
    );
    const firstSeen = new Date(1_700_000_001_000)
      .toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })
      .toLowerCase();
    expect(
      await screen.findByText(`In the relay's public log since ${firstSeen}`),
    ).toBeInTheDocument();
    expect(screen.getByText(/Signed checkpoint:/)).toBeInTheDocument();
  });

  it("rejects an invalidly signed Nostr checkpoint event", async () => {
    const root = "aa".repeat(32);
    const headEvent = treeHeadEvent(root);
    const invalidSignatureEvent = finalizeEvent(
      {
        kind: headEvent.kind,
        created_at: headEvent.created_at,
        tags: headEvent.tags,
        content: headEvent.content + " ",
      },
      new Uint8Array(32).fill(1),
    );
    invalidSignatureEvent.sig = "22".repeat(64);
    vi.stubGlobal("crypto", {
      subtle: {
        digest: vi.fn().mockResolvedValue(new Uint8Array(32).fill(0xaa).buffer),
        importKey: vi.fn(),
        verify: vi.fn(),
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        json: async () => ({
          status: "included",
          entry: {
            event_id: "event-id",
            event_commitment: root,
            first_seen_at: 1_700_000_001,
            created_at: 1_700_000_000,
          },
          index: 0,
          tree_size: 1,
          root,
          proof: [],
          checkpoint: {
            tree_size: 1,
            root_hash: root,
            timestamp: 1_700_000_002,
            event: invalidSignatureEvent,
          },
        }),
      }),
    );
    render(
      <TransparencyStatus
        eventId="event-id"
        createdAt={1_700_000_000}
        event={{
          id: "event-id",
          pubkey: "33".repeat(32),
          created_at: 1_700_000_000,
          kind: 1,
          tags: [],
          content: "notice",
          sig: "44".repeat(64),
        }}
      />,
    );
    expect(
      await screen.findByText("The relay couldn't prove this post is in its log"),
    ).toBeInTheDocument();
  });

  it("remembers its first checked tree head in local storage", async () => {
    const root = "aa".repeat(32);
    const head = treeHeadEvent(root);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string) =>
        Promise.resolve(
          Response.json(
            String(url).includes("/api/transparency/head")
              ? {
                  tree_size: 1,
                  root_hash: root,
                  timestamp: 1_700_000_002,
                  event: head,
                }
              : { status: "missing" },
          ),
        ),
      ),
    );
    render(<TransparencyStatus eventId="event-id" createdAt={1_700_000_000} />);
    await waitFor(() => expect(localStorage.getItem("chaupal:transparency:last-tree-head")).not.toBeNull());
    expect(JSON.parse(localStorage.getItem("chaupal:transparency:last-tree-head")!).root_hash).toBe(
      root,
    );
  });

  it("warns and keeps the saved head when the new checkpoint does not extend it", async () => {
    const savedRoot = "aa".repeat(32);
    const conflictingRoot = "bb".repeat(32);
    const saved = {
      tree_size: 1,
      root_hash: savedRoot,
      timestamp: 1_700_000_002,
      event: treeHeadEvent(savedRoot),
    };
    localStorage.setItem("chaupal:transparency:last-tree-head", JSON.stringify(saved));
    const current = {
      tree_size: 2,
      root_hash: conflictingRoot,
      timestamp: 1_700_000_003,
      event: finalizeEvent(
        {
          kind: 30078,
          created_at: 1_700_000_003,
          tags: [
            ["d", `chaupal-transparency-head:2:${conflictingRoot}`],
            ["t", "chaupal-transparency-head"],
          ],
          content: JSON.stringify({
            version: 1,
            tree_size: 2,
            root_hash: conflictingRoot,
            timestamp: 1_700_000_003,
          }),
        },
        new Uint8Array(32).fill(2),
      ),
    };
    vi.stubGlobal("crypto", {
      subtle: {
        digest: vi.fn().mockResolvedValue(new Uint8Array(32).fill(0xaa).buffer),
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string) =>
        Promise.resolve(
          Response.json(
            String(url).includes("/api/transparency/head")
              ? { head: current, consistency_proof: [] }
              : { status: "missing" },
          ),
        ),
      ),
    );
    render(<TransparencyStatus eventId="event-id" createdAt={1_700_000_000} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The new tree head does not extend this browser's saved checkpoint. Possible split view.",
    );
    expect(JSON.parse(localStorage.getItem("chaupal:transparency:last-tree-head")!).root_hash).toBe(
      savedRoot,
    );
  });

  it("advances its saved head after verifying a valid consistency proof", async () => {
    const root = "aa".repeat(32);
    const saved = {
      tree_size: 1,
      root_hash: root,
      timestamp: 1_700_000_002,
      event: treeHeadEvent(root),
    };
    const newer = {
      tree_size: 2,
      root_hash: root,
      timestamp: 1_700_000_003,
      event: treeHeadEvent(root, 2, 1_700_000_003),
    };
    localStorage.setItem("chaupal:transparency:last-tree-head", JSON.stringify(saved));
    vi.stubGlobal("crypto", {
      subtle: {
        digest: vi.fn().mockResolvedValue(new Uint8Array(32).fill(0xaa).buffer),
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string | URL) =>
        Promise.resolve(
          Response.json(
            String(url).includes("/api/transparency/head")
              ? { head: newer, consistency_proof: ["bb".repeat(32)] }
              : { status: "missing" },
          ),
        ),
      ),
    );
    render(<TransparencyStatus eventId="event-id" createdAt={1_700_000_000} />);
    await waitFor(() => {
      expect(
        JSON.parse(localStorage.getItem("chaupal:transparency:last-tree-head")!).tree_size,
      ).toBe(2);
    });
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
