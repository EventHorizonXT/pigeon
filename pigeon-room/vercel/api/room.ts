// Vercel 单入口 Serverless Function（只占 1 个函数名额，适配免费计划）
import { createVercelRoomHandler } from "../src/handler.js";

const handle = createVercelRoomHandler();

export async function GET(request: Request): Promise<Response> {
  return handle(request);
}

export async function POST(request: Request): Promise<Response> {
  return handle(request);
}

export async function OPTIONS(request: Request): Promise<Response> {
  return handle(request);
}
