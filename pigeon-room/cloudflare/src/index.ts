// Cloudflare Workers 入口：一个 Worker 部署 = 一个独立私聊或群聊房间（零外置数据库）
import { PigeonRoomDO, type CloudflareRoomEnv } from "./room-do.js";

export { PigeonRoomDO };

export default {
  async fetch(request: Request, env: CloudflareRoomEnv): Promise<Response> {
    // 单 Worker 单房间模型：所有请求固定路由到本 Worker 唯一的 Durable Object 实例
    const stub = env.ROOM.getByName("room");
    return stub.fetch(request);
  },
} satisfies ExportedHandler<CloudflareRoomEnv>;
