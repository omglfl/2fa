import { http } from '@kit.NetworkKit';
import { appendWebDavPath, normalizeWebDavRootUrl } from '../core/RustSyncCore';
import { WebDavConfig } from '../model/OtpModels';
import { WebDavSyncCrypto } from './WebDavSyncCrypto';

const ENCRYPTED_BACKUP_FILE = 'backup.enc.json';
const OTP_AUTH_BACKUP_FILE = 'accounts.otpauth.txt';
const OTP_ACCOUNTS_BACKUP_FILE = 'accounts.json';
const PLAINTEXT_BACKUP_FILE = 'twofa-plaintext.json';
const LEGACY_PLAINTEXT_BACKUP_FILE = 'backup.json';
const MANIFEST_FILE = 'manifest.json';

interface WebDavHeader {
  Depth?: string;
  ifMatch?: string;
  ifNoneMatch?: string;
}

// 同一远端的版本冲突不能通过外网重试绕过。
class WebDavVersionError extends Error {
  constructor(message: string = '远端快照已变化，请先从 WebDAV 恢复并合并，再上传。本地待同步数据已保留。') {
    super(message);
  }
}

export interface WebDavSyncResult {
  endpointUrl: string;
  message: string;
  etag: string;
}

export interface WebDavPullResult {
  endpointUrl: string;
  backupText: string;
  etag: string;
}

export interface WebDavPlaintextBackupFolder {
  name: string;
  url: string;
}

export type WebDavStepReporter = (message: string) => void;

export class WebDavSyncService {
  static async testConnection(config: WebDavConfig): Promise<string> {
    const endpoints = WebDavSyncService.resolveEndpoints(config);
    let lastError = '';
    for (let index = 0; index < endpoints.length; index += 1) {
      try {
        await WebDavSyncService.ensureCollection(endpoints[index], config);
        const response = await WebDavSyncService.request(
          endpoints[index], 'PROPFIND', '', config, 'application/xml; charset=utf-8', { Depth: '0' },
        );
        if ([200, 207].indexOf(response.responseCode as number) < 0) {
          throw new Error(`WebDAV 连接测试失败：HTTP ${response.responseCode}`);
        }
        return endpoints[index];
      } catch (error) {
        lastError = (error as Error).message;
      }
    }
    throw new Error(lastError.length > 0 ? lastError : 'WebDAV 连接失败。');
  }

  static async push(config: WebDavConfig, backupText: string, manifestText: string): Promise<WebDavSyncResult> {
    const endpoints = WebDavSyncService.resolveEndpoints(config);
    const encryptedBackupText = await WebDavSyncCrypto.encrypt(backupText, config.syncPassword);
    let lastError = '';
    for (let index = 0; index < endpoints.length; index += 1) {
      const endpoint = endpoints[index];
      try {
        await WebDavSyncService.ensureCollection(endpoint, config);
        const backupUrl = appendWebDavPath(endpoint, ENCRYPTED_BACKUP_FILE);
        const current = await WebDavSyncService.request(backupUrl, http.RequestMethod.GET, '', config, '');
        const condition: WebDavHeader = {};
        if (current.responseCode === 404) {
          condition.ifNoneMatch = '*';
        } else if (current.responseCode === 200) {
          const currentTag = extractEtag(current);
          if (!/^"[!#-~]*"$/.test(currentTag)) {
            throw new WebDavVersionError('远端快照缺少强 ETag，已停止覆盖。请检查 WebDAV 服务的版本支持。');
          }
          if (config.lastEndpointUrl !== endpoint || config.lastRemoteEtag !== currentTag) {
            throw new WebDavVersionError();
          }
          condition.ifMatch = currentTag;
        } else {
          throw new Error('无法检查远端快照版本，已停止上传。');
        }
        const backupResponse = await WebDavSyncService.putText(
          backupUrl, encryptedBackupText, config, 'application/json; charset=utf-8', condition,
        );
        let etag = extractEtag(backupResponse);
        if (!/^"[!#-~]*"$/.test(etag)) {
          // 部分服务只在 GET 中返回版本，必须确认读回的密文仍属于本次上传。
          const verified = await WebDavSyncService.getText(backupUrl, config);
          if (verified.result !== encryptedBackupText) throw new WebDavVersionError();
          etag = extractEtag(verified);
          if (!/^"[!#-~]*"$/.test(etag)) {
            throw new WebDavVersionError('无法确认上传后的强 ETag，请检查 WebDAV 服务的版本支持。');
          }
        }
        await WebDavSyncService.putText(
          appendWebDavPath(endpoint, MANIFEST_FILE),
          manifestText,
          config,
          'application/json; charset=utf-8',
        );
        return {
          endpointUrl: endpoint,
          message: 'WebDAV 上传成功。',
          etag,
        };
      } catch (error) {
        if (error instanceof WebDavVersionError) throw error;
        lastError = (error as Error).message;
      }
    }
    throw new Error(lastError.length > 0 ? lastError : 'WebDAV 上传失败。');
  }

  static async pushInternalPlaintextBackup(
    config: WebDavConfig,
    otpAuthText: string,
    otpAccountsJson: string,
    backupText: string,
    folderName: string,
  ): Promise<WebDavSyncResult> {
    const endpoint = normalizeEndpoint(config.internalUrl);
    if (endpoint.length === 0) {
      throw new Error('请先配置 WebDAV 内网地址。');
    }
    await WebDavSyncService.ensureCollection(endpoint, config);
    const backupEndpoint = appendWebDavPath(endpoint, `${folderName.replace(/\/+$/g, '')}/`);
    await WebDavSyncService.ensureCollection(backupEndpoint, config);
    await WebDavSyncService.putText(
      appendWebDavPath(backupEndpoint, OTP_AUTH_BACKUP_FILE),
      otpAuthText,
      config,
      'text/plain; charset=utf-8',
    );
    await WebDavSyncService.putText(
      appendWebDavPath(backupEndpoint, OTP_ACCOUNTS_BACKUP_FILE),
      otpAccountsJson,
      config,
      'application/json; charset=utf-8',
    );
    const backupResponse = await WebDavSyncService.putText(
      appendWebDavPath(backupEndpoint, PLAINTEXT_BACKUP_FILE),
      backupText,
      config,
      'application/json; charset=utf-8',
    );
    return {
      endpointUrl: backupEndpoint,
      message: 'WebDAV 内网明文备份成功。',
      etag: extractEtag(backupResponse),
    };
  }

  static async listInternalPlaintextBackupFolders(config: WebDavConfig): Promise<WebDavPlaintextBackupFolder[]> {
    const endpoint = normalizeEndpoint(config.internalUrl);
    if (endpoint.length === 0) {
      throw new Error('请先配置 WebDAV 内网地址。');
    }
    const response = await WebDavSyncService.request(
      endpoint,
      'PROPFIND',
      '',
      config,
      'application/xml; charset=utf-8',
      { Depth: '1' },
    );
    if ([200, 207].indexOf(response.responseCode as number) < 0) {
      throw new Error(`WebDAV 备份目录读取失败：HTTP ${response.responseCode}`);
    }
    return parseCollectionEntries(endpoint, `${response.result}`)
      .filter((folder: WebDavPlaintextBackupFolder): boolean => folder.name.endsWith('_bak'))
      .sort((left: WebDavPlaintextBackupFolder, right: WebDavPlaintextBackupFolder): number => right.name.localeCompare(left.name));
  }

  static async pullInternalPlaintextBackup(
    config: WebDavConfig,
    folder: WebDavPlaintextBackupFolder,
    reportStep: WebDavStepReporter = (_message: string): void => {},
  ): Promise<WebDavPullResult> {
    const endpoint = normalizeEndpoint(config.internalUrl);
    if (endpoint.length === 0) {
      throw new Error('请先配置 WebDAV 内网地址。');
    }
    if (!folder.url.startsWith(endpoint)) {
      throw new Error('只能恢复当前内网 WebDAV 地址下的备份目录。');
    }
    reportStep(`步骤1 指令：读取明文备份目录 ${folder.name}。提示：开始。`);
    const backupUrl = appendWebDavPath(folder.url, PLAINTEXT_BACKUP_FILE);
    try {
      reportStep(`步骤2 指令：GET ${backupUrl}。提示：等待服务器响应。`);
      const response = await WebDavSyncService.getText(backupUrl, config);
      const backupText = `${response.result}`;
      reportStep(`步骤2 提示：HTTP ${response.responseCode}，已下载 ${backupText.length} 字符。`);
      return {
        endpointUrl: folder.url,
        backupText,
        etag: extractEtag(response),
      };
    } catch (error) {
      const message = (error as Error).message;
      if (!message.includes('HTTP 404')) {
        throw new Error(message);
      }
      const legacyUrl = appendWebDavPath(folder.url, LEGACY_PLAINTEXT_BACKUP_FILE);
      reportStep(`步骤2 提示：未找到 ${PLAINTEXT_BACKUP_FILE}，尝试旧文件 ${LEGACY_PLAINTEXT_BACKUP_FILE}。`);
      const response = await WebDavSyncService.getText(legacyUrl, config);
      const backupText = `${response.result}`;
      reportStep(`步骤2 提示：HTTP ${response.responseCode}，已下载 ${backupText.length} 字符。`);
      return {
        endpointUrl: folder.url,
        backupText,
        etag: extractEtag(response),
      };
    }
  }

  static async pull(config: WebDavConfig, reportStep: WebDavStepReporter = (_message: string): void => {}): Promise<WebDavPullResult> {
    reportStep('步骤1 指令：解析 WebDAV 地址。提示：开始。');
    const endpoints = WebDavSyncService.resolveEndpoints(config);
    reportStep(`步骤1 提示：得到 ${endpoints.length} 个可用地址。`);
    let lastError = '';
    for (let index = 0; index < endpoints.length; index += 1) {
      const endpoint = endpoints[index];
      let currentStep = `步骤2 指令：连接第 ${index + 1} 个地址 ${endpoint}。提示：准备请求。`;
      reportStep(currentStep);
      let encryptedBackupText = '';
      let etag = '';
      try {
        const backupUrl = appendWebDavPath(endpoint, ENCRYPTED_BACKUP_FILE);
        currentStep = `步骤3 指令：GET ${backupUrl}。提示：等待服务器响应。`;
        reportStep(currentStep);
        const encryptedResponse = await WebDavSyncService.getText(backupUrl, config);
        encryptedBackupText = `${encryptedResponse.result}`;
        etag = extractEtag(encryptedResponse);
        reportStep(`步骤3 提示：HTTP ${encryptedResponse.responseCode}，已下载 ${encryptedBackupText.length} 字符。`);
      } catch (error) {
        lastError = `${currentStep} 停止：${(error as Error).message}`;
        reportStep(lastError);
        continue;
      }
      // 下载成功后的密码/数据错误不能被下一地址的 HTTP 错误掩盖。
      currentStep = '步骤4 指令：解密 backup.enc.json。提示：开始 AES-GCM 解密。';
      reportStep(currentStep);
      try {
        const backupText = await WebDavSyncCrypto.decrypt(encryptedBackupText, config.syncPassword, reportStep);
        reportStep(`步骤4 提示：解密成功，明文长度 ${backupText.length} 字符。`);
        return { endpointUrl: endpoint, backupText, etag };
      } catch (error) {
        const message = `步骤4 解密失败：${(error as Error).message}。请核对同步加密密码。`;
        reportStep(message);
        throw new Error(message);
      }
    }
    throw new Error(lastError.length > 0 ? lastError : 'WebDAV 拉取失败。');
  }

  private static resolveEndpoints(config: WebDavConfig): string[] {
    const endpoints: string[] = [];
    const internalUrl = normalizeEndpoint(config.internalUrl);
    const externalUrl = normalizeEndpoint(config.externalUrl);
    if (internalUrl.length > 0) {
      endpoints.push(internalUrl);
    }
    if (externalUrl.length > 0 && externalUrl !== internalUrl) {
      endpoints.push(externalUrl);
    }
    if (endpoints.length === 0) {
      throw new Error('请先配置 WebDAV 外网或内网地址。');
    }
    return endpoints;
  }

  private static async ensureCollection(url: string, config: WebDavConfig): Promise<void> {
    const existing = await WebDavSyncService.request(
      url,
      'PROPFIND',
      '',
      config,
      'application/xml; charset=utf-8',
      { Depth: '0' },
    );
    if (existing.responseCode !== 404) {
      if ([200, 207].indexOf(existing.responseCode as number) < 0) {
        throw new Error(`WebDAV 目录检查失败：HTTP ${existing.responseCode}`);
      }
      return;
    }
    const created = await WebDavSyncService.request(url, 'MKCOL', '', config, '');
    if ([200, 201, 204, 405].indexOf(created.responseCode as number) < 0) {
      throw new Error(`WebDAV 创建 2fa 目录失败：HTTP ${created.responseCode}`);
    }
  }

  private static async putText(url: string, text: string, config: WebDavConfig, contentType: string,
    condition: WebDavHeader = {}): Promise<http.HttpResponse> {
    const response = await WebDavSyncService.request(url, http.RequestMethod.PUT, text, config, contentType, condition);
    if ((response.responseCode === 412 || response.responseCode === 409) &&
      (condition.ifMatch !== undefined || condition.ifNoneMatch !== undefined)) {
      throw new WebDavVersionError();
    }
    if ([200, 201, 204].indexOf(response.responseCode as number) < 0) {
      if (response.responseCode === 404 || response.responseCode === 409) {
        throw new Error(`WebDAV 上传失败：HTTP ${response.responseCode}。`);
      }
      throw new Error(`WebDAV 上传失败：HTTP ${response.responseCode}`);
    }
    return response;
  }

  private static async getText(url: string, config: WebDavConfig): Promise<http.HttpResponse> {
    const response = await WebDavSyncService.request(url, http.RequestMethod.GET, '', config, '');
    if ([200, 203].indexOf(response.responseCode as number) < 0) {
      throw new Error(`WebDAV 拉取失败：HTTP ${response.responseCode}`);
    }
    return response;
  }

  private static async request(
    url: string,
    method: http.RequestMethod | string,
    body: string,
    config: WebDavConfig,
    contentType: string,
    extraHeader: WebDavHeader = {},
  ): Promise<http.HttpResponse> {
    const request = http.createHttp();
    try {
      const header: Record<string, string> = {};
      header['Accept'] = 'application/json,text/plain,*/*';
      if (contentType.length > 0) header['Content-Type'] = contentType;
      if (config.username.trim().length > 0) {
        header['Authorization'] = `Basic ${base64Encode(`${config.username}:${config.password}`)}`;
      }
      if (extraHeader.Depth !== undefined) {
        header['Depth'] = extraHeader.Depth;
      }
      if (extraHeader.ifMatch !== undefined) header['If-Match'] = extraHeader.ifMatch;
      if (extraHeader.ifNoneMatch !== undefined) header['If-None-Match'] = extraHeader.ifNoneMatch;
      const options: http.HttpRequestOptions = {
        // PROPFIND/MKCOL 不是 RequestMethod 枚举值，API 23 必须通过 customMethod 发送。
        method: method === 'PROPFIND' || method === 'MKCOL' ? http.RequestMethod.GET : method as http.RequestMethod,
        header,
        expectDataType: http.HttpDataType.STRING,
        readTimeout: 15000,
        connectTimeout: 8000,
        usingCache: false,
        remoteValidation: config.allowUntrustedHttps ? 'skip' : 'system',
      };
      if (method === 'PROPFIND' || method === 'MKCOL') {
        options.customMethod = method;
      }
      if (body.length > 0) {
        options.extraData = body;
      }
      const response = await request.request(url, options);
      if (response.responseCode === 401) {
        const headers = response.header as Record<string, Object>;
        const challenge = `${headers['WWW-Authenticate'] ?? headers['www-authenticate'] ?? ''}`;
        const schemes = challenge.match(/(?:^|,)\s*(Basic|Digest|NTLM|Bearer)\b/gi)?.map((value: string): string =>
          value.replace(/^,\s*/, '').trim()).join('/') ?? '';
        throw new Error(`HTTP 401：服务器拒绝 ${method} 请求${schemes.length > 0 ? `（认证方式：${schemes}）` : ''}，请核对请求地址和服务器认证配置。`);
      }
      return response;
    } catch (error) {
      throw new Error(`WebDAV ${method} 请求失败：${formatThrownError(error)}`);
    } finally {
      request.destroy();
    }
  }
}

function parseCollectionEntries(rootUrl: string, body: string): WebDavPlaintextBackupFolder[] {
  const responses = body.match(/<[^>]*response[\s\S]*?<\/[^>]*response>/gi) ?? [];
  const folders: WebDavPlaintextBackupFolder[] = [];
  responses.forEach((response: string) => {
    if (!/<[^>]*collection[\s/>]/i.test(response)) {
      return;
    }
    const hrefMatch = response.match(/<[^>]*href[^>]*>([\s\S]*?)<\/[^>]*href>/i);
    if (hrefMatch === null || hrefMatch.length < 2) {
      return;
    }
    const url = resolveWebDavHref(rootUrl, decodeXmlText(hrefMatch[1])).replace(/\/+$/g, '/');
    if (url === rootUrl) {
      return;
    }
    const name = decodeURIComponent(url.replace(/\/+$/g, '').substring(url.replace(/\/+$/g, '').lastIndexOf('/') + 1));
    if (name.length > 0) {
      folders.push({ name, url });
    }
  });
  return folders;
}

function resolveWebDavHref(rootUrl: string, href: string): string {
  if (href.startsWith('http://') || href.startsWith('https://')) {
    return href.endsWith('/') ? href : `${href}/`;
  }
  const schemeEnd = rootUrl.indexOf('://');
  const afterScheme = schemeEnd < 0 ? rootUrl : rootUrl.substring(schemeEnd + 3);
  const authorityEnd = afterScheme.indexOf('/');
  const origin = schemeEnd < 0 || authorityEnd < 0 ? '' : `${rootUrl.substring(0, schemeEnd + 3)}${afterScheme.substring(0, authorityEnd)}`;
  const resolved = href.startsWith('/') ? `${origin}${href}` : `${rootUrl}${href}`;
  return resolved.endsWith('/') ? resolved : `${resolved}/`;
}

function decodeXmlText(value: string): string {
  return value
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function normalizeEndpoint(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return '';
  }
  try {
    return normalizeWebDavRootUrl(trimmed);
  } catch (_error) {
    // 兜底保留旧规范化逻辑，避免 Rust native 初始化异常时影响基础 WebDAV 配置。
  }
  const withoutFragment = trimmed.split('#')[0].split('?')[0];
  const schemeEnd = withoutFragment.indexOf('://');
  if (schemeEnd < 0) {
    throw new Error('WebDAV 地址必须以 http:// 或 https:// 开头。');
  }
  const scheme = withoutFragment.substring(0, schemeEnd).toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    throw new Error('WebDAV 地址必须以 http:// 或 https:// 开头。');
  }
  const afterScheme = withoutFragment.substring(schemeEnd + 3);
  const pathStart = afterScheme.indexOf('/');
  const authority = pathStart < 0 ? afterScheme : afterScheme.substring(0, pathStart);
  if (authority.length === 0) {
    throw new Error('WebDAV 地址缺少主机名。');
  }
  const rawPath = pathStart < 0 ? '/' : afterScheme.substring(pathStart);
  const trimmedPath = rawPath.replace(/\/+$/g, '');
  const lastSegment = trimmedPath.substring(trimmedPath.lastIndexOf('/') + 1);
  const rootPath = lastSegment === '2fa' ? `${trimmedPath}/` : `${trimmedPath.length === 0 ? '' : trimmedPath}/2fa/`;
  return `${scheme}://${authority}${rootPath.startsWith('/') ? rootPath : `/${rootPath}`}`;
}

function extractEtag(response: http.HttpResponse): string {
  const header = (response.header ?? {}) as Record<string, Object>;
  // HTTP 头名称不区分大小写，ETag 值必须保留引号和原始大小写。
  const key = Object.keys(header).find((name: string): boolean => name.toLowerCase() === 'etag');
  return key === undefined ? '' : String(header[key] ?? '').trim();
}

function formatThrownError(error: Object): string {
  const record = error as Record<string, Object>;
  const code = record['code'] === undefined ? '' : `code=${record['code']} `;
  const message = (error as Error).message;
  return `${code}${message ?? error}`.trim();
}

function base64Encode(value: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes = utf8Bytes(value);
  let output = '';
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index];
    const second = index + 1 < bytes.length ? bytes[index + 1] : 0;
    const third = index + 2 < bytes.length ? bytes[index + 2] : 0;
    const triple = (first << 16) | (second << 8) | third;
    output += alphabet.charAt((triple >> 18) & 0x3f);
    output += alphabet.charAt((triple >> 12) & 0x3f);
    output += index + 1 < bytes.length ? alphabet.charAt((triple >> 6) & 0x3f) : '=';
    output += index + 2 < bytes.length ? alphabet.charAt(triple & 0x3f) : '=';
  }
  return output;
}

function utf8Bytes(value: string): number[] {
  const bytes: number[] = [];
  for (let index = 0; index < value.length; index += 1) {
    let code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff && index + 1 < value.length) {
      const low = value.charCodeAt(index + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        index += 1;
      }
    }
    if (code >= 0xd800 && code <= 0xdfff) {
      code = 0xfffd;
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6));
      bytes.push(0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(0xe0 | (code >> 12));
      bytes.push(0x80 | ((code >> 6) & 0x3f));
      bytes.push(0x80 | (code & 0x3f));
    } else {
      bytes.push(0xf0 | (code >> 18));
      bytes.push(0x80 | ((code >> 12) & 0x3f));
      bytes.push(0x80 | ((code >> 6) & 0x3f));
      bytes.push(0x80 | (code & 0x3f));
    }
  }
  return bytes;
}
