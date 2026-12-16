// 重置后的常规日常模板数据生成：随机抽取普通昵称与 3–4 组人畜无害的日常对话，时间自然错落
import { toHex } from "./bundle";
import { randomSeed } from "./pq";
import type { Direction } from "./types";

export interface MundaneMessageSeed {
  direction: Direction;
  body: string;
  /** 距离当前时刻的偏移（分钟，正数表示过去） */
  minsAgo: number;
}

export interface MundaneContactSeed {
  name: string;
  fingerprint: string;
  verified: boolean;
  createdMinsAgo: number;
  messages: MundaneMessageSeed[];
}

export interface MundaneWorkspaceSeed {
  ownerName: string;
  ownerEmail: string;
  contacts: MundaneContactSeed[];
}

const OWNER_PROFILES: ReadonlyArray<{ name: string; email: string }> = [
  { name: "陈舟", email: "" },
  { name: "林远", email: "" },
  { name: "周宁", email: "" },
  { name: "许禾", email: "" },
  { name: "沈安", email: "" },
  { name: "顾言", email: "" },
];

interface ContactTemplate {
  name: string;
  verified: boolean;
  /** 距离当前的基准偏移（小时） */
  baseHoursAgo: number;
  messages: ReadonlyArray<{ direction: Direction; body: string; offsetMins: number }>;
}

const CONTACT_TEMPLATES: ReadonlyArray<ContactTemplate> = [
  {
    name: "小区物业-张姐",
    verified: false,
    baseHoursAgo: 30,
    messages: [
      { direction: "in", body: "您好，本周六上午九点到十一点小区配电房例行检修，届时会短暂停电。", offsetMins: -180 },
      { direction: "out", body: "收到，谢谢张姐提醒，到时候提前把电脑充好电。", offsetMins: -165 },
      { direction: "in", body: "不客气，有问题随时联系物业值班电话。", offsetMins: -160 },
    ],
  },
  {
    name: "老周",
    verified: true,
    baseHoursAgo: 5,
    messages: [
      { direction: "in", body: "中午楼下那家新开的牛肉面去不去？听同事说汤底不错。", offsetMins: -95 },
      { direction: "out", body: "行啊，十二点十分电梯口碰头？", offsetMins: -88 },
      { direction: "in", body: "妥，顺便把上次借你的 Type-C 线带给你。", offsetMins: -82 },
      { direction: "out", body: "哈哈差点忘了，谢啦！", offsetMins: -79 },
    ],
  },
  {
    name: "阿杰",
    verified: true,
    baseHoursAgo: 18,
    messages: [
      { direction: "in", body: "周日羽毛球场订好了，下午三点到五点，三号馆 4 号场。", offsetMins: -120 },
      { direction: "out", body: "收到，我带两筒新球过去。", offsetMins: -102 },
      { direction: "in", body: "靠谱，记得多带件换洗 T 恤，这几天湿度有点高。", offsetMins: -96 },
    ],
  },
  {
    name: "妈",
    verified: true,
    baseHoursAgo: 10,
    messages: [
      { direction: "in", body: "天气预报说这两天要降温，出门记得多加件外套。", offsetMins: -150 },
      { direction: "out", body: "知道啦，今天已经穿上厚卫衣了，你们在家也注意保暖。", offsetMins: -131 },
      { direction: "in", body: "嗯，周末有空回来喝排骨莲藕汤。", offsetMins: -125 },
      { direction: "out", body: "好，周六下午过去。", offsetMins: -118 },
    ],
  },
  {
    name: "小陈",
    verified: false,
    baseHoursAgo: 52,
    messages: [
      { direction: "in", body: "上次你说东门那家手冲咖啡叫什么来着？我朋友过来想带他去坐坐。", offsetMins: -240 },
      { direction: "out", body: "叫「拾光焙豆」，就在路口面包房隔壁，美式和桂花拿铁都不错。", offsetMins: -220 },
      { direction: "in", body: "找到了！周末去打卡，谢啦。", offsetMins: -210 },
    ],
  },
  {
    name: "林师傅（家电清洗）",
    verified: false,
    baseHoursAgo: 96,
    messages: [
      { direction: "out", body: "林师傅你好，客厅空调滤网洗完吹风凉快多了，辛苦了。", offsetMins: -300 },
      { direction: "in", body: "应该的，建议明年入夏前再清理一次外机就行。", offsetMins: -275 },
    ],
  },
  {
    name: "王敏",
    verified: true,
    baseHoursAgo: 26,
    messages: [
      { direction: "in", body: "你上次推荐的那本散文集我看完了，写得很舒服。", offsetMins: -140 },
      { direction: "out", body: "对吧，睡前翻十几页特别放松，回头还有几本类似的书单发你。", offsetMins: -122 },
      { direction: "in", body: "好呀，等你发我。", offsetMins: -115 },
    ],
  },
  {
    name: "驿站小刘",
    verified: false,
    baseHoursAgo: 14,
    messages: [
      { direction: "in", body: "您有个大件纸箱放门口货架 B3 了，下班晚的话九点前都能取。", offsetMins: -65 },
      { direction: "out", body: "好的，七点半左右下楼去拿，麻烦帮我留一下。", offsetMins: -50 },
    ],
  },
];

function randomInt(maxExclusive: number, rng: () => number): number {
  return Math.floor(rng() * maxExclusive);
}

function defaultRng(): number {
  const bytes = randomSeed(4);
  const val = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  return val / 0x100000000;
}

/** 生成一组自然、随机、人畜无害的常规日常工作区模板 */
export function generateMundaneWorkspaceSeed(rng: () => number = defaultRng): MundaneWorkspaceSeed {
  const owner = OWNER_PROFILES[randomInt(OWNER_PROFILES.length, rng)];
  const pool = [...CONTACT_TEMPLATES];
  for (let i = pool.length - 1; i > 0; i--) {
    const j = randomInt(i + 1, rng);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  const count = 3 + randomInt(2, rng); // 随机 3 或 4 位联系人
  const chosen = pool.slice(0, count);

  const contacts: MundaneContactSeed[] = chosen.map((tpl, idx) => {
    const jitterMins = randomInt(45, rng);
    const baseMins = tpl.baseHoursAgo * 60 + jitterMins + idx * 17;
    const msgs: MundaneMessageSeed[] = tpl.messages.map((m) => ({
      direction: m.direction,
      body: m.body,
      minsAgo: Math.max(5, baseMins - m.offsetMins),
    }));
    msgs.sort((a, b) => b.minsAgo - a.minsAgo);
    const oldest = msgs[0]?.minsAgo ?? baseMins;
    return {
      name: tpl.name,
      fingerprint: toHex(randomSeed(20)),
      // P1-04: 绝不给未经过当面核验的初始模板联系人打上“已验证”安全印章
      verified: false,
      createdMinsAgo: oldest + 120 + randomInt(600, rng),
      messages: msgs,
    };
  });

  return {
    ownerName: owner.name,
    ownerEmail: owner.email,
    contacts,
  };
}
