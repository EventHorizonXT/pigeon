import { describe, expect, it } from "vitest";
import {
  PIGEON_CLOUDFLARE_RELAY_TEMPLATE_URL,
  PIGEON_CLOUDFLARE_TEMPLATE_URL,
  PIGEON_GITHUB_REPO,
  PIGEON_RELEASES_URL,
  PIGEON_VERCEL_TEMPLATE_URL,
  buildCloudflareCommands,
  buildCloudflareDeployUrl,
  buildCloudflareRelayCommands,
  buildCloudflareRelayDeployUrl,
  buildRelayEnvBlock,
  buildRelayEnvPairs,
  buildRelayInvite,
  buildRoomEnvPairs,
  buildRoomInvite,
  buildVercelDeployUrl,
  buildVercelEnvBlock,
  generateRoomSecret,
  normalizeRoomHttpUrl,
  parseRelayInvite,
  parseRoomInvite,
  sanitizeRelayWorkerName,
  sanitizeWorkerName,
  toRoomWsUrl,
} from "../lib/roomInvite";

describe("roomInvite", () => {
  it("normalizes http/https/ws/wss and bare domain URLs cleanly", () => {
    expect(normalizeRoomHttpUrl("my-chat.workers.dev/")).toBe("https://my-chat.workers.dev");
    expect(normalizeRoomHttpUrl("wss://my-chat.workers.dev/ws")).toBe("https://my-chat.workers.dev");
    expect(normalizeRoomHttpUrl("https://room.vercel.app/health")).toBe("https://room.vercel.app");
    expect(normalizeRoomHttpUrl("localhost:8787")).toBe("http://localhost:8787");
    expect(toRoomWsUrl("https://my-chat.workers.dev")).toBe("wss://my-chat.workers.dev/ws");
    expect(toRoomWsUrl("http://localhost:8787")).toBe("ws://localhost:8787/ws");
  });

  it("roundtrips pigeon://room invite links and accepts bare URLs", () => {
    const link = buildRoomInvite({
      url: "https://dm-alice.workers.dev/",
      secret: "abc-XYZ_123",
      name: "Alice 私聊",
    });
    expect(link.startsWith("pigeon://room?")).toBe(true);
    expect(parseRoomInvite(link)).toEqual({
      url: "https://dm-alice.workers.dev",
      secret: "abc-XYZ_123",
      name: "Alice 私聊",
    });
    expect(parseRoomInvite("room.vercel.app")).toEqual({
      url: "https://room.vercel.app",
      secret: "",
      name: "",
    });
  });

  it("generates high-entropy URL-safe secrets and valid deploy configs", () => {
    const s1 = generateRoomSecret();
    const s2 = generateRoomSecret();
    expect(s1).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect(s1).not.toBe(s2);

    expect(sanitizeWorkerName("Core Team!", "group")).toBe("pigeon-group-core-team");
    const pairs = buildRoomEnvPairs({
      mode: "dm",
      roomName: "秘密通道",
      secret: "sec-1",
      allowedFprs: ["AAAA".repeat(10)],
    });
    expect(pairs.map((p) => p.key)).toEqual(["ROOM_MODE", "ROOM_NAME", "ROOM_SECRET", "ALLOWED_FPRS"]);

    const cfCmd = buildCloudflareCommands({
      mode: "dm",
      roomName: "秘密通道",
      secret: "sec-1",
      workerName: "pigeon-dm-test",
    });
    expect(cfCmd).toContain("cd pigeon-room/cloudflare");
    expect(cfCmd).toContain("wrangler deploy --name pigeon-dm-test");
    expect(cfCmd).toContain("wrangler secret put ROOM_SECRET --name pigeon-dm-test");

    const vcEnv = buildVercelEnvBlock({ mode: "group", roomName: "核心群", secret: "sec-2" });
    expect(vcEnv).toContain("ROOM_MODE=group");
    expect(vcEnv).toContain("ROOM_SECRET=sec-2");
  });

  it("builds valid official Cloudflare and Vercel one-click deploy URLs", () => {
    expect(PIGEON_GITHUB_REPO).toBe("https://github.com/EventHorizonXT/pigeon");
    expect(PIGEON_RELEASES_URL).toBe("https://github.com/EventHorizonXT/pigeon/releases/latest");

    const cfDeploy = buildCloudflareDeployUrl();
    expect(cfDeploy).toBe(`https://deploy.workers.cloudflare.com/?url=${PIGEON_CLOUDFLARE_TEMPLATE_URL}`);

    const vcDeploy = new URL(buildVercelDeployUrl({ projectName: "Pigeon DM Alpha!" }));
    expect(vcDeploy.origin + vcDeploy.pathname).toBe("https://vercel.com/new/clone");
    expect(vcDeploy.searchParams.get("repository-url")).toBe(PIGEON_VERCEL_TEMPLATE_URL);
    expect(vcDeploy.searchParams.get("project-name")).toBe("pigeon-dm-alpha");
    expect(vcDeploy.searchParams.get("env")).toContain("ROOM_SECRET");
    expect(vcDeploy.searchParams.get("env")).toContain("UPSTASH_REDIS_REST_URL");
  });

  it("builds and parses Cloudflare Workers private relay invites and deploy configs", () => {
    expect(PIGEON_CLOUDFLARE_RELAY_TEMPLATE_URL).toBe(
      `${PIGEON_GITHUB_REPO}/tree/main/pigeon-relay/cloudflare`,
    );
    expect(buildCloudflareRelayDeployUrl()).toBe(
      `https://deploy.workers.cloudflare.com/?url=${PIGEON_CLOUDFLARE_RELAY_TEMPLATE_URL}`,
    );
    expect(sanitizeRelayWorkerName("My Home Relay!")).toBe("pigeon-relay-my-home-relay");
    expect(sanitizeRelayWorkerName("家庭中继")).toBe("pigeon-relay");

    const invite = buildRelayInvite({
      url: "wss://my-relay.workers.dev/ws",
      secret: "sec_relay_123",
      name: "家庭中继",
    });
    expect(invite.startsWith("pigeon://relay?")).toBe(true);
    expect(parseRelayInvite(invite)).toEqual({
      url: "https://my-relay.workers.dev",
      secret: "sec_relay_123",
      name: "家庭中继",
    });
    expect(parseRelayInvite("my-relay.workers.dev")).toEqual({
      url: "https://my-relay.workers.dev",
      secret: "",
      name: "",
    });
    expect(() => parseRelayInvite("pigeon://relay?secret=only")).toThrow(/url/);

    const pairs = buildRelayEnvPairs({
      relayName: "团队私人中继",
      secret: "rel-sec",
      allowedFprs: ["AAAA".repeat(10)],
    });
    expect(pairs.map((p) => p.key)).toEqual(["RELAY_NAME", "RELAY_SECRET", "ALLOWED_FPRS"]);
    expect(buildRelayEnvBlock({ relayName: "团队私人中继", secret: "rel-sec" })).toBe(
      "RELAY_NAME=团队私人中继\nRELAY_SECRET=rel-sec",
    );
    const cmds = buildCloudflareRelayCommands({
      relayName: "Team's Relay",
      secret: "rel-sec",
      workerName: "pigeon-relay-team",
      allowedFprs: ["aaaa".repeat(10)],
    });
    expect(cmds).toContain("cd pigeon-relay/cloudflare");
    expect(cmds).toContain("wrangler deploy --name pigeon-relay-team");
    expect(cmds).toContain("'RELAY_NAME:Team'\\''s Relay'");
    expect(cmds).toContain("wrangler secret put RELAY_SECRET --name pigeon-relay-team");
  });
});
