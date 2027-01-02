import React from "react";

// 只在本机给出长度与重复度提示，不记录输入，也不改变兼容的最低长度。
export function estimatePassphrase(value: string) {
  const characters = [...value];
  const unique = new Set(characters).size;
  if (!characters.length) return 0;
  if (characters.length < 8 || unique < 5 || /^(\d+|password|qwerty|123456|abcdef)/i.test(value) ||
      /^(.{1,8})\1+$/.test(value)) return 1;
  const variety = [/\p{Ll}/u, /\p{Lu}/u, /\p{N}/u, /[^\p{L}\p{N}]/u, /\p{Lo}/u].filter(re => re.test(value)).length;
  return (characters.length >= 12 && unique >= 8 && (variety >= 3 || characters.length >= 16)) ? 3 : 2;
}

export default function PassphraseStrength({ value }: { value: string }) {
  const score = estimatePassphrase(value);
  const label = ["待输入", "弱", "中", "强"][score];
  return (
    <div className="pass-strength" data-level={score}>
      <div className="flex items-center gap-2">
        <span role="status">口令强度 · {label}</span>
        <div className="flex flex-1 gap-1" aria-hidden="true">
          {[1, 2, 3].map(step => <i key={step} data-filled={score >= step} />)}
        </div>
      </div>
      <p>建议至少 12 位，或使用密码管理器生成独一无二的口令。</p>
    </div>
  );
}
