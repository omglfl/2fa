import { http } from '@kit.NetworkKit';
import { WebDavConfig } from '../model/OtpModels';
import { WebDavSyncCrypto } from './WebDavSyncCrypto';

const ENCRYPTED_BACKUP_FILE = 'backup.enc.json';
const MANIFEST_FILE = 'manifest.json';

interface WebDavHeader {
  Authorization?: string;
  'Content-Type'?: string;
  Accept?: string;
  Depth?: string;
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

export type WebDavStepReporter = (message: string) => void;

export class WebDavSyncService {
  static async push(config: WebDavConfig, backupText: string, manifestText: string): Promise<WebDavSyncResult> {
    const endpoints = WebDavSyncService.resolveEndpoints(config);
    const encryptedBackupText = await WebDavSyncCrypto.encrypt(backupText, config.syncPassword);
    let lastError = '';
    for (let index = 0; index < endpoints.length; index += 1) {
      const endpoint = endpoints[index];
      try {
        await WebDavSyncService.ensureCollection(endpoint, config);
        const backupResponse = await WebDavSyncService.putText(
          `${endpoint}${ENCRYPTED_BACKUP_FILE}`,
          encryptedBackupText,
          config,
          'application/json; charset=utf-8',
        );
        await WebDavSyncService.putText(
          `${endpoint}${MANIFEST_FILE}`,
          manifestText,
          config,
          'application/json; charset=utf-8',
        );
        return {
          endpointUrl: endpoint,
          message: 'WebDAV 上传成功。',
          etag: extractEtag(backupResponse),
        };
      } catch (error) {
        lastError = (error as Error).message;
      }
    }
    throw new Error(lastError.length > 0 ? lastError : 'WebDAV 上传失败。');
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
      try {
        currentStep = `步骤3 指令：GET ${endpoint}${ENCRYPTED_BACKUP_FILE}。提示：等待服务器响应。`;
        reportStep(currentStep);
        const encryptedResponse = await WebDavSyncService.getText(`${endpoint}${ENCRYPTED_BACKUP_FILE}`, config);
        const encryptedBackupText = `${encryptedResponse.result}`;
        reportStep(`步骤3 提示：HTTP ${encryptedResponse.responseCode}，已下载 ${encryptedBackupText.length} 字符。`);
        currentStep = '步骤4 指令：解密 backup.enc.json。提示：开始 AES-GCM 解密。';
        reportStep(currentStep);
        const backupText = await WebDavSyncCrypto.decrypt(encryptedBackupText, config.syncPassword, reportStep);
        reportStep(`步骤4 提示：解密成功，明文长度 ${backupText.length} 字符。`);
        return {
          endpointUrl: endpoint,
          backupText,
          etag: extractEtag(encryptedResponse),
        };
      } catch (error) {
        lastError = `${currentStep} 停止：${(error as Error).message}`;
        reportStep(lastError);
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

  private static async putText(url: string, text: string, config: WebDavConfig, contentType: string): Promise<http.HttpResponse> {
    const response = await WebDavSyncService.request(url, http.RequestMethod.PUT, text, config, contentType);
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
      const header: WebDavHeader = contentType.length > 0 ? {
        'Content-Type': contentType,
        Accept: 'application/json,text/plain,*/*',
      } : {
        Accept: 'application/json,text/plain,*/*',
      };
      if (config.username.trim().length > 0) {
        header.Authorization = `Basic ${base64Encode(`${config.username}:${config.password}`)}`;
      }
      if (extraHeader.Depth !== undefined) {
        header.Depth = extraHeader.Depth;
      }
      const options: http.HttpRequestOptions = {
        method: method as http.RequestMethod,
        header,
        expectDataType: http.HttpDataType.STRING,
        readTimeout: 15000,
        connectTimeout: 8000,
        usingCache: false,
        remoteValidation: config.allowUntrustedHttps ? 'skip' : 'system',
      };
      if (body.length > 0) {
        options.extraData = body;
      }
      return await request.request(url, options);
    } catch (error) {
      throw new Error(`WebDAV ${method} 请求失败：${formatThrownError(error)}`);
    } finally {
      request.destroy();
    }
  }
}

function normalizeEndpoint(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return '';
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
  const header = response.header as Record<string, Object>;
  return `${header['ETag'] ?? header['etag'] ?? ''}`;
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
    const code = value.charCodeAt(index);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6));
      bytes.push(0x80 | (code & 0x3f));
    } else {
      bytes.push(0xe0 | (code >> 12));
      bytes.push(0x80 | ((code >> 6) & 0x3f));
      bytes.push(0x80 | (code & 0x3f));
    }
  }
  return bytes;
}
