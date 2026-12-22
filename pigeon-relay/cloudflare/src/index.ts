// Cloudflare Workers 入口：1 个免费 Worker = 全部私聊 + 无限多个加密群组（内置 SQLite Durable Object）
import { PigeonRelayDO, type CloudflareRelayEnv } from "./relay-do.js";

export { PigeonRelayDO };

export default {
  async fetch(request: Request, env: CloudflareRelayEnv): Promise<Response> {
    const stub = env.RELAY.getByName("relay");
    return stub.fetch(request);
  },
} satisfies ExportedHandler<CloudflareRelayEnv>;
