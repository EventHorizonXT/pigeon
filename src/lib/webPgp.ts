// 仅导出 Web 适配器使用的接口，避免动态导入时将整个库的命名空间打包。
export {
  createMessage, decryptKey, encrypt, encryptKey, enums, generateKey,
  readKey, readKeys, readMessage, readPrivateKeys, readSignature, sign, verify,
} from "openpgp";
