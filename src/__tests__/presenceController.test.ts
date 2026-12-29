import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  MAX_PRESENCE_FPRS,
  PRESENCE_MAX_REQUESTS_PER_WINDOW,
  PRESENCE_MIN_INTERVAL_MS,
  PRESENCE_PERIODIC_INTERVAL_MS,
  PRESENCE_RECONNECT_BURST_LIMIT,
  PRESENCE_RECONNECT_RECHECK_DELAYS_MS,
  collectAllowedPresenceFprs,
  createPresenceController,
  filterPresenceResponse,
  isFreshLiveRelayMessage,
  type PresenceBinding,
} from "../lib/presenceController";

const FPR_ME = "a".repeat(40);
const FPR_BOB = "b".repeat(40);
const FPR_CAROL = "c".repeat(40);
const FPR_DAVE = "d".repeat(40);
const FPR_STRANGER = "e".repeat(40);
const FPR_64 = "f".repeat(64);

const BASE_TS = 1_750_000_000_000;

interface FakeClient {
  id: string;
  status: "disconnected" | "connecting" | "online";
  connGen: number;
}

describe("presenceController helpers", () => {
  it("collectAllowedPresenceFprs enforces privacy, normalization, deduplication, and sorting without truncating past 256", () => {
    const manyContacts = Array.from({ length: MAX_PRESENCE_FPRS + 20 }, (_, i) => ({
      fingerprint: i.toString(16).padStart(40, "0"),
    }));
    const fullAllowed = collectAllowedPresenceFprs({
      myFpr: FPR_ME,
      contacts: manyContacts,
      groups: [],
    });
    expect(fullAllowed.length).toBe(MAX_PRESENCE_FPRS + 20);

    const allowed = collectAllowedPresenceFprs({
      myFpr: FPR_ME.toUpperCase(),
      contacts: [
        { fingerprint: `${FPR_BOB.slice(0, 20)} ${FPR_BOB.slice(20).toUpperCase()}` },
        { fingerprint: FPR_ME },
        { fingerprint: "not-a-valid-fpr" },
        { fingerprint: null },
        { fingerprint: FPR_BOB },
      ],
      groups: [
        { id: "g_active", members: [FPR_CAROL, FPR_ME, FPR_BOB, FPR_64], membershipUnverified: false },
        { id: "sr_archived", members: [FPR_DAVE], membershipUnverified: false },
        { id: "g_unverified", members: [FPR_STRANGER], membershipUnverified: true },
        { id: "g_room_bound", members: [FPR_DAVE], membershipUnverified: false },
      ],
      roomBoundGroupIds: new Set(["g_room_bound"]),
    });
    expect(allowed).toEqual([FPR_BOB, FPR_CAROL, FPR_64]);
  });

  it("filterPresenceResponse drops unauthorized, self, invalid, and duplicate entries", () => {
    const res = filterPresenceResponse(
      [
        FPR_BOB.toUpperCase(),
        FPR_BOB,
        FPR_ME,
        FPR_STRANGER,
        "bad",
        `${FPR_CAROL.slice(0, 10)}:${FPR_CAROL.slice(10)}`,
        123,
        `${FPR_CAROL.slice(0, 10)} ${FPR_CAROL.slice(10).toUpperCase()}`,
      ],
      [FPR_BOB, FPR_CAROL],
    );
    expect(res).toEqual([FPR_BOB, FPR_CAROL]);
    expect(filterPresenceResponse([FPR_BOB], [])).toEqual([]);
  });

  it("isFreshLiveRelayMessage rejects queued, replayed, forged-queuedAt, future, invalid, and missing-timestamp frames", () => {
    const connectedAt = BASE_TS;
    const receivedAt = BASE_TS + 20_000;

    // Live message with both timestamps fresh
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: receivedAt - 50,
        signedAt: receivedAt - 120,
        attempt: 0,
      }),
    ).toBe(true);

    // Minor past and future clock skew tolerated
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt: connectedAt + 500,
        queuedAt: connectedAt - 1_000,
        signedAt: connectedAt + 1_500,
      }),
    ).toBe(true);

    // Legacy relay omitting queuedAt still allowed if signedAt is fresh
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        signedAt: receivedAt - 500,
      }),
    ).toBe(true);

    // Buffered replay always rejected
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: receivedAt - 10,
        signedAt: receivedAt - 10,
        attempt: 1,
      }),
    ).toBe(false);

    // Missing both timestamps fails closed
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: undefined,
        signedAt: null,
      }),
    ).toBe(false);

    // Queued before reconnect
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt: connectedAt + 500,
        queuedAt: connectedAt - 5_000,
        signedAt: connectedAt - 5_000,
      }),
    ).toBe(false);

    // Untrusted relay spoofs fresh created_at on an old signed message
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: receivedAt - 10,
        signedAt: receivedAt - 20_000,
      }),
    ).toBe(false);

    // Old server queuedAt even with fresh signedAt
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: receivedAt - 20_000,
        signedAt: receivedAt - 10,
      }),
    ).toBe(false);

    // Suspicious future timestamp
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: receivedAt + 10_000,
        signedAt: receivedAt - 10,
      }),
    ).toBe(false);

    // Invalid timestamp (seconds instead of ms / NaN)
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: 1_750_000_000,
        signedAt: receivedAt - 10,
      }),
    ).toBe(false);
    expect(
      isFreshLiveRelayMessage({
        connectedAt,
        receivedAt,
        queuedAt: Number.NaN,
        signedAt: receivedAt - 10,
      }),
    ).toBe(false);
  });
});

describe("createPresenceController", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(BASE_TS);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function setup(initialAllowed = [FPR_BOB, FPR_CAROL]) {
    let activeClient: FakeClient = { id: "c1", status: "online", connGen: 1 };
    let sessionEpoch = 1;
    let writeToken: number | null = 1;
    let unlocked = true;
    let allowed = [...initialAllowed];
    const sent: Array<{ clientId: string; fprs: string[]; at: number }> = [];
    const onlineUpdates: Array<{ online: string[]; at: number }> = [];

    const ctrl = createPresenceController<FakeClient>({
      isBindingCurrent: (b) =>
        unlocked &&
        activeClient === b.client &&
        b.client.status === "online" &&
        b.client.connGen === b.connGen &&
        sessionEpoch === b.sessionEpoch &&
        writeToken === b.writeToken,
      getAllowedFprs: () => [...allowed],
      sendPresence: (client, fprs) => {
        sent.push({ clientId: client.id, fprs, at: Date.now() });
        return true;
      },
      setOnlineFprs: (online) => {
        onlineUpdates.push({ online, at: Date.now() });
      },
    });

    const binding = (client = activeClient): PresenceBinding<FakeClient> => ({
      client,
      connGen: client.connGen,
      sessionEpoch,
      writeToken,
    });

    return {
      ctrl,
      sent,
      onlineUpdates,
      binding,
      setAllowed: (next: string[]) => {
        allowed = [...next];
      },
      setClient: (next: FakeClient) => {
        activeClient = next;
      },
      getClient: () => activeClient,
      setSession: (next: { epoch?: number; writeToken?: number | null; unlocked?: boolean }) => {
        if (next.epoch !== undefined) sessionEpoch = next.epoch;
        if (next.writeToken !== undefined) writeToken = next.writeToken;
        if (next.unlocked !== undefined) unlocked = next.unlocked;
      },
    };
  }

  it("performs immediate query, short reconnect burst checks, and steady periodic poll", () => {
    const h = setup([FPR_BOB]);
    h.ctrl.startOnline(h.binding());
    // Duplicate startOnline for same binding is idempotent
    h.ctrl.startOnline(h.binding());

    expect(h.sent.map((x) => x.at - BASE_TS)).toEqual([0]);

    vi.advanceTimersByTime(PRESENCE_RECONNECT_RECHECK_DELAYS_MS[0] - 1);
    expect(h.sent.length).toBe(1);
    vi.advanceTimersByTime(1);
    expect(h.sent.map((x) => x.at - BASE_TS)).toEqual([0, 1_500]);

    // Peer reconnects at t=2s -> caught at t=4.5s without waiting 30s
    vi.advanceTimersByTime(3_000);
    expect(h.sent.map((x) => x.at - BASE_TS)).toEqual([0, 1_500, 4_500]);
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [FPR_BOB]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([FPR_BOB]);

    vi.advanceTimersByTime(5_500);
    expect(h.sent.map((x) => x.at - BASE_TS)).toEqual([0, 1_500, 4_500, 10_000]);

    vi.advanceTimersByTime(PRESENCE_PERIODIC_INTERVAL_MS - 10_000);
    expect(h.sent.map((x) => x.at - BASE_TS)).toEqual([0, 1_500, 4_500, 10_000, 30_000]);
  });

  it("does not send empty presence frames and fires immediately once a contact is added", () => {
    const h = setup([]);
    h.ctrl.startOnline(h.binding());
    expect(h.sent).toEqual([]);

    vi.advanceTimersByTime(200);
    h.setAllowed([FPR_BOB]);
    expect(h.ctrl.requestRefresh("membership")).toBe(true);
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].fprs).toEqual([FPR_BOB]);
  });

  it("refreshes on-demand on fresh verified message, coalesces bursts, cancels obsolete trailing wait, and ignores late/offline/unauthorized messages", () => {
    const h = setup([FPR_BOB, FPR_CAROL]);
    h.ctrl.startOnline(h.binding());
    expect(h.sent).toHaveLength(1);

    // Move past burst checks so we observe message-driven refreshes cleanly
    vi.advanceTimersByTime(20_000);
    const countBefore = h.sent.length;
    expect(countBefore).toBe(4);

    // Late/queued message triggers nothing and does NOT mark Bob online
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: BASE_TS - 10_000,
        signedAt: BASE_TS - 10_000,
        receivedAt: Date.now(),
        attempt: 0,
      }),
    ).toBe(false);
    // Stranger message triggers nothing
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_STRANGER,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
        attempt: 0,
      }),
    ).toBe(false);
    expect(h.sent).toHaveLength(countBefore);
    expect(h.onlineUpdates).toEqual([]);

    // First fresh live message from offline-marked Bob triggers 1 immediate request (never optimistically online)
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now() - 20,
        signedAt: Date.now() - 40,
        receivedAt: Date.now(),
        attempt: 0,
      }),
    ).toBe(true);
    expect(h.sent).toHaveLength(countBefore + 1);
    expect(h.onlineUpdates).toEqual([]);

    // Burst of 5 more messages within cooldown schedules at most 1 trailing refresh
    vi.advanceTimersByTime(200);
    for (let i = 0; i < 5; i += 1) {
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
        attempt: 0,
      });
    }
    expect(h.sent).toHaveLength(countBefore + 1);

    // Authoritative presence response marks Bob online -> cancels the obsolete trailing timer!
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [FPR_BOB]);
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS + 500);
    expect(h.sent).toHaveLength(countBefore + 1);

    // Additional live message from already-online Bob sends 0 extra frames
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
        attempt: 0,
      }),
    ).toBe(false);
    expect(h.sent).toHaveLength(countBefore + 1);
  });

  it("preserves upgraded membership trailing refresh even when pending message sender comes online", () => {
    const h = setup([FPR_BOB]);
    h.ctrl.startOnline(h.binding());
    vi.advanceTimersByTime(20_000);
    const before = h.sent.length;

    // Trigger immediate refresh for Bob's message, then within cooldown enqueue another message and a membership update
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(true);
    vi.advanceTimersByTime(100);
    h.ctrl.notifyVerifiedMessage({
      ...h.binding(),
      senderFpr: FPR_BOB,
      groupId: null,
      queuedAt: Date.now(),
      signedAt: Date.now(),
      receivedAt: Date.now(),
    });
    h.setAllowed([FPR_BOB, FPR_CAROL]);
    h.ctrl.requestRefresh("membership");

    // Bob comes online before trailing timer fires, yet Carol's membership refresh still runs
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [FPR_BOB]);
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.sent).toHaveLength(before + 2);
    expect(h.sent[h.sent.length - 1]?.fprs).toEqual([FPR_BOB, FPR_CAROL]);
  });

  it("enforces per-connection sliding-window rate limit and reconnect flap protection", () => {
    const h = setup([FPR_BOB]);
    h.ctrl.startOnline(h.binding());

    // Manual bursts strictly respect both min interval and 8/30s sliding window cap
    for (let i = 0; i < 20; i += 1) {
      h.ctrl.requestRefresh("manual");
      vi.advanceTimersByTime(1_000);
    }
    const windowSent = h.sent.filter((s) => s.at - BASE_TS < 30_000);
    expect(windowSent.length).toBeLessThanOrEqual(PRESENCE_MAX_REQUESTS_PER_WINDOW);
    expect(windowSent.every((s) => !s.fprs.includes(FPR_STRANGER))).toBe(true);

    // Flap storm: rapid disconnect/reconnect beyond reconnectBurstLimit defers immediate send
    h.ctrl.reset();
    h.sent.length = 0;
    const flapBase = Date.now();
    for (let i = 1; i <= PRESENCE_RECONNECT_BURST_LIMIT + 3; i += 1) {
      const c: FakeClient = { id: `flap-${i}`, status: "online", connGen: i };
      h.setClient(c);
      h.ctrl.startOnline(h.binding(c));
      vi.advanceTimersByTime(100);
    }
    expect(h.sent.length).toBe(PRESENCE_RECONNECT_BURST_LIMIT);
    expect(h.sent.every((s) => s.at - flapBase < 1_000)).toBe(true);
  });

  it("rejects stale client/connGen/session callbacks, clears timers on stop/reset, and prunes deleted contacts", () => {
    const h = setup([FPR_BOB, FPR_CAROL]);
    const c1 = h.getClient();
    h.ctrl.startOnline(h.binding(c1));
    h.ctrl.handlePresenceResponse(c1, c1.connGen, [FPR_BOB, FPR_CAROL]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([FPR_BOB, FPR_CAROL]);

    // Deleting Carol immediately prunes onlineFprs without sending a frame
    const sentBeforeSync = h.sent.length;
    h.setAllowed([FPR_BOB]);
    h.ctrl.syncAllowedFprs();
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([FPR_BOB]);
    expect(h.sent.length).toBe(sentBeforeSync);

    // Switching to c2 invalidates c1 completely
    const c2: FakeClient = { id: "c2", status: "online", connGen: 1 };
    h.setClient(c2);
    h.ctrl.startOnline(h.binding(c2));
    // Stale startOnline with old binding must NOT stop healthy c2 session
    h.ctrl.startOnline({ client: c1, connGen: c1.connGen, sessionEpoch: 1, writeToken: 1 });
    expect(h.ctrl.handlePresenceResponse(c2, c2.connGen, [FPR_BOB])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([FPR_BOB]);

    expect(h.ctrl.handlePresenceResponse(c1, c1.connGen, [FPR_BOB])).toBe(false);
    expect(
      h.ctrl.notifyVerifiedMessage({
        client: c1,
        connGen: c1.connGen,
        sessionEpoch: 1,
        writeToken: 1,
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(false);

    // Same client auto-reconnect with incremented connGen rejects old connGen
    c2.connGen = 2;
    expect(h.ctrl.handlePresenceResponse(c2, 1, [FPR_BOB])).toBe(false);

    // Lock / reset clears timers and onlineFprs; advancing time sends zero frames
    h.setSession({ epoch: 2, writeToken: null, unlocked: false });
    h.ctrl.reset();
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([]);
    const sentAfterReset = h.sent.length;
    vi.advanceTimersByTime(120_000);
    expect(h.sent.length).toBe(sentAfterReset);
  });

  it("preserves throttle and sliding-window budget across stop/reconnect while keeping normal initial handshake and rechecks", () => {
    const h = setup([FPR_BOB]);
    const c1 = h.getClient();
    h.ctrl.startOnline(h.binding(c1));
    expect(h.sent).toHaveLength(1);

    // Normal disconnect & reconnect shortly after still sends initial handshake + scheduled recheck
    vi.advanceTimersByTime(200);
    h.ctrl.stop();
    const c2: FakeClient = { id: "c2", status: "online", connGen: 1 };
    h.setClient(c2);
    h.ctrl.startOnline(h.binding(c2));
    expect(h.sent).toHaveLength(2);

    // Immediate membership / message refreshes right after reconnect must obey minIntervalMs (cannot bypass via stop)
    expect(h.ctrl.requestRefresh("membership")).toBe(false);
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(c2),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(false);
    expect(h.sent).toHaveLength(2);

    // Reconnect recheck runs once cooldown passes
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.sent).toHaveLength(3);

    // Even after repeated stop/start within 30s, total non-reset requests obey sliding-window cap for membership/message
    for (let i = 3; i <= 8; i += 1) {
      h.ctrl.stop();
      const ci: FakeClient = { id: `c${i}`, status: "online", connGen: 1 };
      h.setClient(ci);
      h.ctrl.startOnline(h.binding(ci));
      expect(h.ctrl.requestRefresh("membership")).toBe(false);
      expect(
        h.ctrl.notifyVerifiedMessage({
          ...h.binding(ci),
          senderFpr: FPR_BOB,
          groupId: null,
          queuedAt: Date.now(),
          signedAt: Date.now(),
          receivedAt: Date.now(),
        }),
      ).toBe(false);
      vi.advanceTimersByTime(100);
    }
    const withinWindow = h.sent.filter((s) => s.at - BASE_TS < 30_000);
    // 2 initial handshakes + 1 membership trailing + 2 more handshakes up to reconnectBurstLimit (4 total)
    expect(withinWindow.length).toBeLessThanOrEqual(PRESENCE_RECONNECT_BURST_LIMIT + 1);
  });

  it("rotates beyond 256 contacts, prioritizes verified message senders and newly added contacts, merges partial online/offline batches, resyncs dropped frames, avoids duplicate in-flight overlap, and expires stale online state", () => {
    const contacts = Array.from({ length: 600 }, (_, i) => i.toString(16).padStart(40, "0")).sort();
    const fpr0 = contacts[0];
    const fpr255 = contacts[255];
    const fpr300 = contacts[300];
    const fpr599 = contacts[599];
    const fprNew = "9".repeat(40);
    const h = setup(contacts);

    h.ctrl.startOnline(h.binding());
    // Frame 1 queries first 256 (0..255)
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].fprs).toEqual(contacts.slice(0, MAX_PRESENCE_FPRS));
    // Reconnect recheck at t=1.5s queries next 256 (256..511) without overlapping still-in-flight batch 1
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.sent).toHaveLength(2);
    expect(h.sent[1].fprs).toEqual(contacts.slice(MAX_PRESENCE_FPRS, MAX_PRESENCE_FPRS * 2));
    // Duplicate message trigger for fpr0 (still in flight) must not fire duplicate concurrent request
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: fpr0,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(false);

    // Reply batch 1 (fpr0 + fpr255 online), then batch 2 (fpr300 online) -> merged accurately
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fpr0, fpr255]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr0, fpr255]);
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fpr300]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr0, fpr255, fpr300]);

    // Unexpected extra response with no in-flight batch must be ignored in >256 mode
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fpr599])).toBe(false);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr0, fpr255, fpr300]);

    // Advance past cooldown and receive verified live message from 599th contact (past 512) -> jumps to front
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: fpr599,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(true);
    expect(h.sent).toHaveLength(3);
    expect(h.sent[2].fprs[0]).toBe(fpr599);
    expect(h.sent[2].fprs.length).toBeLessThanOrEqual(MAX_PRESENCE_FPRS);
    // Unrequested fpr0 injected by relay into batch 3 reply must not refresh/override batch 1 state
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fpr599]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr0, fpr255, fpr300, fpr599]);

    // Wait past t=4.5s burst recheck (replying batch 4), then at t=6.0s add fprNew (>256 mode) -> prioritized in batch 5
    vi.advanceTimersByTime(1_500);
    expect(h.sent).toHaveLength(4);
    expect(h.sent[3].fprs).toEqual(contacts.slice(0, MAX_PRESENCE_FPRS));
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fpr255]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr255, fpr300, fpr599]);

    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    h.setAllowed([...contacts, fprNew].sort());
    expect(h.ctrl.requestRefresh("membership")).toBe(true);
    expect(h.sent).toHaveLength(5);
    expect(h.sent[4].fprs[0]).toBe(fprNew);
    expect(h.sent[4].fprs).toContain(fpr300);
    // Batch 5 queries [fprNew, 256..510], so omitting fpr300 accurately marks fpr300 offline while keeping fpr255 & fpr599 online
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [fprNew]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([fpr255, fpr599, fprNew].sort());

    // Dropped/reordered frame resync: send batch A then batch B; batch B reply matches only batch B and preserves batch A
    const sentBeforeDrop = h.sent.length;
    vi.advanceTimersByTime(4_000);
    expect(h.sent.length).toBe(sentBeforeDrop + 1);
    const batchA = h.sent[sentBeforeDrop].fprs;
    vi.advanceTimersByTime(20_000);
    const sentAfterDrop = h.sent.length;
    expect(sentAfterDrop).toBeGreaterThan(sentBeforeDrop + 1);
    const batchB = h.sent[sentAfterDrop - 1].fprs;
    const onlyInA = batchA.find((f) => !batchB.includes(f));
    const onlyInB = batchB.find((f) => !batchA.includes(f));
    if (onlyInB) {
      expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [onlyInB])).toBe(true);
      expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toContain(onlyInB);
    }
    if (onlyInA) {
      // Batch A was preserved instead of swallowed by splice(0, matchIdx + 1)
      expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [onlyInA])).toBe(true);
      expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toContain(onlyInA);
    }

    // Stale online TTL expires entries that stop being re-confirmed in >256 mode
    vi.advanceTimersByTime(150_000);
    h.ctrl.syncAllowedFprs();
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([]);
  });

  it("handles 257 contacts across two non-overlapping batches and rejects duplicate batch-1 replies without dropping batch 2", () => {
    const contacts = Array.from({ length: 257 }, (_, i) => i.toString(16).padStart(40, "0")).sort();
    const firstContact = contacts[0];
    const lastContact = contacts[256];
    const h = setup(contacts);

    h.ctrl.startOnline(h.binding());
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].fprs).toEqual(contacts.slice(0, 256));
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [firstContact]);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact]);

    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.sent).toHaveLength(2);
    expect(h.sent[1].fprs).toEqual([lastContact]);
    // Duplicate/late non-empty reply from batch 1 must be rejected and leave batch 2 in flight
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [firstContact])).toBe(false);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact]);
    // Real batch 2 reply now succeeds and merges with contact #1
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [lastContact])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);
    // Follow-up batch 2 after #257 is already online: duplicate reply for #1 must not clear #257
    vi.advanceTimersByTime(3_000);
    expect(h.sent).toHaveLength(3);
    expect(h.sent[2].fprs).toEqual(contacts.slice(0, 256));
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [firstContact]);
    vi.advanceTimersByTime(5_500);
    expect(h.sent).toHaveLength(4);
    expect(h.sent[3].fprs).toEqual([lastContact]);
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [firstContact])).toBe(false);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [lastContact])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);
  });

  it("rejects ambiguous empty responses when multiple partial batches are in flight so wrong batch stays online", () => {
    const contacts = Array.from({ length: 257 }, (_, i) => i.toString(16).padStart(40, "0")).sort();
    const firstContact = contacts[0];
    const lastContact = contacts[256];
    const h = setup(contacts);

    // Prime both contacts online in round 1
    h.ctrl.startOnline(h.binding());
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [firstContact])).toBe(true);
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [lastContact])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);

    // Round 2: leave both batch A (0..255) and batch B (#257) concurrently in flight
    vi.advanceTimersByTime(3_000);
    expect(h.sent).toHaveLength(3);
    expect(h.sent[2].fprs).toEqual(contacts.slice(0, 256));
    vi.advanceTimersByTime(5_500);
    expect(h.sent).toHaveLength(4);
    expect(h.sent[3].fprs).toEqual([lastContact]);

    // Ambiguous empty response arriving while A and B are both in flight must be rejected without clearing either
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [])).toBe(false);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);

    // Non-empty reply for batch B still matches only batch B and keeps batch A intact
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [lastContact])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([firstContact, lastContact]);
    // Now only batch A remains in flight, so an empty response unambiguously clears batch A only
    expect(h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, [])).toBe(true);
    expect(h.onlineUpdates[h.onlineUpdates.length - 1]?.online).toEqual([lastContact]);
  });

  it("recovers immediately after a manual backwards clock jump of 1 hour instead of pausing cooldown", () => {
    const h = setup([FPR_BOB]);
    h.ctrl.startOnline(h.binding());
    expect(h.sent).toHaveLength(1);
    h.ctrl.handlePresenceResponse(h.getClient(), h.getClient().connGen, []);

    // Roll wall clock backwards by 1 hour
    const rolledBack = BASE_TS - 3_600_000;
    vi.setSystemTime(rolledBack);

    // Periodic poll and manual/message refreshes must recover immediately rather than stalling for 1 hour
    expect(h.ctrl.requestRefresh("manual")).toBe(true);
    expect(h.sent).toHaveLength(2);

    // Reconnect recheck timer at +1.5s also recovers immediately after rollback
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(h.sent).toHaveLength(3);

    // Advance just past cooldown and verify live message after rollback is also accepted cleanly
    vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
    expect(
      h.ctrl.notifyVerifiedMessage({
        ...h.binding(),
        senderFpr: FPR_BOB,
        groupId: null,
        queuedAt: Date.now(),
        signedAt: Date.now(),
        receivedAt: Date.now(),
      }),
    ).toBe(true);
    expect(h.sent).toHaveLength(4);

    // Steady periodic interval continues firing normally
    vi.advanceTimersByTime(PRESENCE_PERIODIC_INTERVAL_MS);
    expect(h.sent.length).toBeGreaterThanOrEqual(5);
  });

  it("caps reconnect handshake against the shared 8/30s total window budget (no 9th frame at t=11s)", () => {
    const h = setup([FPR_BOB]);
    const c1 = h.getClient();
    h.ctrl.startOnline(h.binding(c1));
    expect(h.sent).toHaveLength(1);

    // Send 7 more refreshes every 1500ms through t=10.5s -> 8 frames total in 30s window
    // (at t=1.5s the scheduled reconnect recheck already emits frame #2)
    for (let i = 1; i < PRESENCE_MAX_REQUESTS_PER_WINDOW; i += 1) {
      vi.advanceTimersByTime(PRESENCE_MIN_INTERVAL_MS);
      if (h.sent.length === i) {
        expect(h.ctrl.requestRefresh("manual")).toBe(true);
      }
    }
    expect(h.sent.map((s) => s.at - BASE_TS)).toEqual([0, 1_500, 3_000, 4_500, 6_000, 7_500, 9_000, 10_500]);

    // Reconnect at t=11s must NOT emit a 9th frame inside the 30s window
    vi.advanceTimersByTime(500);
    h.ctrl.stop();
    const c2: FakeClient = { id: "c2", status: "online", connGen: 1 };
    h.setClient(c2);
    h.ctrl.startOnline(h.binding(c2));
    expect(h.sent).toHaveLength(PRESENCE_MAX_REQUESTS_PER_WINDOW);

    // Deferred handshake fires only once the 30s sliding window rolls past t=0
    vi.advanceTimersByTime(18_999);
    expect(h.sent).toHaveLength(PRESENCE_MAX_REQUESTS_PER_WINDOW);
    vi.advanceTimersByTime(1);
    expect(h.sent).toHaveLength(PRESENCE_MAX_REQUESTS_PER_WINDOW + 1);
    expect(h.sent[h.sent.length - 1].at - BASE_TS).toBe(30_000);
  });
});
