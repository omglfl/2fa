// 主机回归：执行真实 ArkTS 业务代码，仅替换设备服务；不能代替真机 HUKS 验收。
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const ts = require(process.env.HARMONY_TYPESCRIPT || '/Applications/DevEco-Studio.app/Contents/tools/hvigor/hvigor/node_modules/typescript');
const sourceRoot = path.resolve(__dirname, '../entry/src/main/ets');

function fixture(extraStubs = {}) {
  const values = new Map();
  const events = [];
  const keys = new Map();
  const sessions = new Map();
  let failWrap = false;
  let failFlush = false;
  let missingKeyThrows = false;
  const enumProxy = new Proxy({}, { get: (_, name) => name });
  const huks = {
    HuksTag: enumProxy, HuksKeyAlg: enumProxy, HuksKeySize: enumProxy,
    HuksKeyPurpose: { HUKS_KEY_PURPOSE_ENCRYPT: 1, HUKS_KEY_PURPOSE_DECRYPT: 2 },
    HuksCipherMode: enumProxy, HuksKeyPadding: enumProxy,
    async isKeyItemExist(alias) {
      if (missingKeyThrows && !keys.has(alias)) {
        throw Object.assign(new Error('The entity does Not exist'), { code: 12000011 });
      }
      return keys.has(alias);
    },
    async generateKeyItem(alias) { keys.set(alias, crypto.randomBytes(32)); },
    async initSession(alias, options) {
      if (failWrap) throw new Error('HUKS unavailable');
      assert.ok(keys.has(alias), 'must not replace missing HUKS key on read');
      const props = Object.fromEntries(options.properties.map(p => [p.tag, p.value]));
      const encrypt = props.HUKS_TAG_PURPOSE === 1;
      const cipher = (encrypt ? crypto.createCipheriv : crypto.createDecipheriv)(
        'aes-256-gcm', keys.get(alias), props.HUKS_TAG_NONCE);
      cipher.setAAD(props.HUKS_TAG_ASSOCIATED_DATA);
      if (!encrypt) cipher.setAuthTag(props.HUKS_TAG_AE_TAG);
      const handle = sessions.size + 1;
      sessions.set(handle, { cipher, encrypt });
      return { handle };
    },
    async finishSession(handle, options) {
      const { cipher, encrypt } = sessions.get(handle);
      const output = Buffer.concat([cipher.update(options.inData), cipher.final()]);
      sessions.delete(handle);
      return { outData: new Uint8Array(encrypt ? Buffer.concat([output, cipher.getAuthTag()]) : output) };
    },
    async abortSession(handle) { sessions.delete(handle); },
  };
  const store = {
    async get(k, fallback) { return values.has(k) ? values.get(k) : fallback; },
    async put(k, v) { values.set(k, v); events.push(`put:${k}`); },
    async delete(k) { values.delete(k); events.push(`delete:${k}`); },
    async flush() { if (failFlush) throw new Error('disk full'); events.push('flush'); },
  };
  const cryptoFramework = {
    CryptoMode: { ENCRYPT_MODE: 1, DECRYPT_MODE: 2 },
    createRandom: () => ({ generateRandomSync: length => ({ data: new Uint8Array(crypto.randomBytes(length)) }) }),
    createSymKeyGenerator: () => ({ async convertKey({ data }) {
      return { bytes: Buffer.from(data), clearMem() { this.bytes.fill(0); } };
    } }),
    createCipher() {
      let cipher, encrypt;
      return {
        async init(mode, key, params) {
          encrypt = mode === 1;
          cipher = (encrypt ? crypto.createCipheriv : crypto.createDecipheriv)('aes-256-gcm', key.bytes, params.iv.data);
          cipher.setAAD(params.aad.data);
          if (!encrypt) cipher.setAuthTag(params.authTag.data);
        },
        async update({ data }) { return { data: new Uint8Array(cipher.update(data)) }; },
        async doFinal() {
          const final = cipher.final();
          return { data: new Uint8Array(encrypt ? cipher.getAuthTag() : final) };
        },
      };
    },
  };
  const cache = new Map();
  const stubs = {
    '@kit.ArkData': { preferences: { getPreferences: async () => store } },
    '@kit.CryptoArchitectureKit': { cryptoFramework },
    '@kit.UniversalKeystoreKit': { huks },
  };
  function load(relative) {
    const filename = path.resolve(sourceRoot, relative);
    if (cache.has(filename)) return cache.get(filename);
    const module = { exports: {} };
    cache.set(filename, module.exports);
    const js = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
    }).outputText;
    vm.runInThisContext(`(function(require, module, exports) {${js}\n})`, { filename })(
      id => extraStubs[id] || stubs[id] || load(path.relative(sourceRoot, path.resolve(path.dirname(filename), `${id}.ets`))),
      module, module.exports);
    return module.exports;
  }
  return { load, values, events, keys, setFailWrap: v => failWrap = v,
    setFailFlush: v => failFlush = v, setMissingKeyThrows: v => missingKeyThrows = v };
}

const encryptedKey = 'app_data_v3_encrypted';
const wrappedKey = 'local_store_key_huks_v1';
const legacyKey = 'local_store_key_v1';

test('新存储只持久化 HUKS 包裹密钥和密文，重开能读取 OTP 与密码库', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const data = defaultAppData();
  data.vaultGroups = [{ id: 'group', name: '示例', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  data.vaultLogins = [{ id: 'login', groupId: 'group', title: '登录', username: 'alice', password: 'secret-password', notes: '', linkedOtpAccountId: '', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  data.otpAccounts = [{ id: 'otp', issuer: 'Example', accountName: 'alice', secretBase32: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, counter: 0, periodSeconds: 30, type: 'TOTP', favorite: false, sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  await OtpStore.saveAppData({}, data);
  assert.ok(f.values.has(wrappedKey));
  assert.equal(f.values.has(legacyKey), false);
  assert.equal(JSON.stringify([...f.values]).includes('secret-password'), false);
  assert.equal(JSON.stringify([...f.values]).includes('JBSWY3DPEHPK3PXP'), false);
  assert.deepEqual(await OtpStore.loadAppData({}), data);
});

test('HUKS 查询以 12000011 报告密钥不存在时，首次创建后能读取', async () => {
  const f = fixture();
  f.setMissingKeyThrows(true);
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  assert.deepEqual(await OtpStore.loadAppData({}), defaultAppData());
  assert.equal(f.keys.size, 1);
  assert.ok(f.values.has(wrappedKey));
  assert.equal(f.values.has(legacyKey), false);
});

test('HUKS 查询以 12000011 报告密钥不存在时，旧版密文可迁移', async () => {
  const f = fixture();
  f.setMissingKeyThrows(true);
  const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const key = LocalStoreCrypto.randomKey();
  const data = defaultAppData(); data.webDavConfig.username = 'migration';
  f.values.set(legacyKey, LocalStoreCrypto.encodeKey(key));
  f.values.set(encryptedKey, await LocalStoreCrypto.encrypt(JSON.stringify(data), key));
  assert.deepEqual(await OtpStore.loadAppData({}), data);
  assert.equal(f.values.has(legacyKey), false);
  assert.deepEqual(await OtpStore.loadAppData({}), data);
});

test('旧版本密钥迁移先写入并 flush 包裹密钥，再删除旧密钥，数据不变', async () => {
  const f = fixture();
  const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const key = LocalStoreCrypto.randomKey();
  const data = defaultAppData(); data.webDavConfig.username = 'migration-user';
  f.values.set(legacyKey, LocalStoreCrypto.encodeKey(key));
  f.values.set(encryptedKey, await LocalStoreCrypto.encrypt(JSON.stringify(data), key));
  const ciphertext = f.values.get(encryptedKey);
  assert.deepEqual(await OtpStore.loadAppData({}), data);
  assert.equal(f.values.get(encryptedKey), ciphertext);
  const put = f.events.indexOf(`put:${wrappedKey}`);
  const remove = f.events.indexOf(`delete:${legacyKey}`);
  assert.ok(put >= 0 && remove > put);
  assert.ok(f.events.slice(put + 1, remove).includes('flush'));
});

test('HUKS 或落盘失败时仍可读取旧数据，保存失败且原始数据不变', async () => {
  for (const fault of ['huks', 'disk']) {
    const f = fixture();
    const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
    const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
    const key = LocalStoreCrypto.randomKey();
    f.values.set(legacyKey, LocalStoreCrypto.encodeKey(key));
    f.values.set(encryptedKey, await LocalStoreCrypto.encrypt(JSON.stringify(defaultAppData()), key));
    const oldKey = f.values.get(legacyKey), oldData = f.values.get(encryptedKey);
    if (fault === 'huks') f.setFailWrap(true); else f.setFailFlush(true);
    assert.deepEqual(await OtpStore.loadAppData({}), defaultAppData());
    assert.match(OtpStore.keyProtectionWarning, /密钥保护升级未完成/);
    await assert.rejects(OtpStore.saveAppData({}, defaultAppData()));
    assert.equal(f.values.get(legacyKey), oldKey);
    assert.equal(f.values.get(encryptedKey), oldData);
  }
});

test('缺失或损坏密钥拒绝读取，不重新生成密钥或退回空数据', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  await OtpStore.saveAppData({}, defaultAppData());
  const ciphertext = f.values.get(encryptedKey);
  const wrapped = JSON.parse(f.values.get(wrappedKey));
  const payload = Buffer.from(wrapped.payload, 'base64'); payload[0] ^= 1;
  wrapped.payload = payload.toString('base64'); f.values.set(wrappedKey, JSON.stringify(wrapped));
  await assert.rejects(OtpStore.loadAppData({}));
  f.values.delete(wrappedKey);
  await assert.rejects(OtpStore.loadAppData({}), /密钥缺失/);
  assert.equal(f.values.get(encryptedKey), ciphertext);
});

test('包裹记录损坏但旧密钥仍在时，用已验证的旧密钥读取并修复迁移', async () => {
  const f = fixture();
  const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const data = defaultAppData(); data.webDavConfig.username = 'existing';
  const key = LocalStoreCrypto.randomKey();
  f.values.set(legacyKey, LocalStoreCrypto.encodeKey(key));
  f.values.set(encryptedKey, await LocalStoreCrypto.encrypt(JSON.stringify(data), key));
  f.values.set(wrappedKey, JSON.stringify({ nonce: 'bad', payload: 'bad' }));
  assert.deepEqual(await OtpStore.loadAppData({}), data);
  assert.equal(f.values.has(legacyKey), false);
  assert.deepEqual(await OtpStore.loadAppData({}), data);
});

test('连续保存按入队快照顺序完成，失败后后续保存仍可继续', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const data = defaultAppData(); data.webDavConfig.username = 'first';
  const first = OtpStore.saveAppData({}, data);
  data.webDavConfig.username = 'last';
  const second = OtpStore.saveAppData({}, data);
  data.webDavConfig.username = 'not-saved';
  await Promise.all([first, second]);
  assert.equal((await OtpStore.loadAppData({})).webDavConfig.username, 'last');
  f.setFailFlush(true);
  await assert.rejects(OtpStore.saveAppData({}, data));
  f.setFailFlush(false);
  await OtpStore.saveAppData({}, data);
  assert.equal((await OtpStore.loadAppData({})).webDavConfig.username, 'not-saved');
});

function item(id, created = 100) {
  return { id, operation: 'OTP_UPSERT', operationLabel: '变更', entityType: 'OTP', entityId: 'otp', status: 'PENDING', createdAtEpochSeconds: created, updatedAtEpochSeconds: created, attempts: 0, lastError: '' };
}

test('七天重试边界与上传期间新编辑保留', () => {
  const { expireSyncItems, completeSyncItems } = fixture().load('data/SyncOutboxPolicy.ets');
  const week = 7 * 86400;
  const entries = expireSyncItems([item('expired', 99), item('boundary', 100), item('new', 200)], 100 + week, week);
  assert.deepEqual(entries.map(i => i.status), ['EXPIRED', 'PENDING', 'PENDING']);
  assert.deepEqual(completeSyncItems(entries, ['boundary']).map(i => i.id), ['expired', 'new']);
});

// 从页面提取原方法执行，避免复制一份实现导致测试与真实 UI 行为脱节。
function pageHarness() {
  const f = fixture();
  const policy = f.load('data/SyncOutboxPolicy.ets');
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const methods = ['submitLogin', 'triggerWebDavPush', 'triggerWebDavPull', 'persistWebDavRestore',
    'confirmWebDavPlaintextRestore', 'confirmConflictChoices', 'enqueueSync', 'markSyncFailure',
    'clearUnlockedData', 'triggerWebDavPlaintextRestorePicker'];
  const snippets = methods.map(name => {
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    assert.ok(start >= 0);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const service = { async push() { return { endpointUrl: 'https://example/2fa/', etag: 'tag', message: 'ok' }; },
    async pull() { return { endpointUrl: 'https://example/2fa/', backupText: '{}', etag: 'tag' }; },
    async pullInternalPlaintextBackup() { return { endpointUrl: 'https://example/2fa/', backupText: '{}', etag: 'tag' }; } };
  let saveRestore = async () => {};
  const Page = new Function('completeSyncItems', 'expireSyncItems', 'WebDavSyncService', 'syncOperationLabel',
    'OtpStore', 'getContext', 'defaultAppData', `${js}; return Page;`)(
    policy.completeSyncItems, policy.expireSyncItems, service, x => x,
    { saveAppData: (...args) => saveRestore(...args) }, () => ({}), () => ({ security: {} }));
  const page = new Page();
  let id = 0;
  Object.assign(page, { now: () => 1000, newId: () => `new-${++id}`, async saveAll() { return true; }, toast() {}, webDavOutboxRetrySeconds: () => 604800,
    isForeground: true, unlockedDataGeneration: 0,
    appDataLoaded: true, isUnlocked: true, isWebDavSyncing: false, showConflictDialog: false,
    webDavConfig: { enabled: true, syncPassword: 'password', deviceId: 'device' }, syncOutbox: [item('initial')],
    accounts: [], vaultGroups: [], vaultUrls: [], vaultLogins: [], deletedOtpTombstones: [], deletedVaultTombstones: [],
    ensureWebDavDeviceId: () => 'device', applyRetentionPolicy() {},
    hasActiveBackupData: () => true, currentOtpTombstones: () => [], currentVaultTombstones: () => [],
    createWebDavSyncPayload: () => '{}', createWebDavManifest: () => '{}', updateWebDavSuccess() {},
  });
  return { page, service, setRestoreSave: fn => saveRestore = fn };
}

function linkedOtpHarness() {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const methods = ['normalizeRemotePayloadOtpLinks', 'sanitizeLoginOtpLinks', 'resolveLinkedOtpAccountId', 'copyLogin'];
  const snippets = methods.map(name => {
    const start = source.search(new RegExp(`  private ${name}\\(`));
    assert.ok(start >= 0);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function(`${js}; return Page;`)();
  const page = new Page();
  page.accountSecretHash = account => account.secretBase32;
  return page;
}


function backupPageHarness() {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const methods = ['isEncryptedWebDavBackup', 'createWebDavSyncPayload', 'groupToWebDavJson', 'groupUrlToWebDavJson', 'loginToWebDavJson'];
  const snippets = methods.map(name => {
    const start = source.search(new RegExp(`  private ${name}\\(`));
    assert.ok(start >= 0);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function(`${js}; return Page;`)();
  const page = new Page();
  Object.assign(page, {
    accounts: [], vaultGroups: [], vaultUrls: [], vaultLogins: [],
    epochToIso: value => new Date(value * 1000).toISOString(),
    currentOtpTombstones: () => [], currentVaultTombstones: () => [],
  });
  return page;
}

test('本地恢复识别 Android 通用加密备份与 WebDAV 加密备份', () => {
  const page = backupPageHarness();
  assert.equal(page.isEncryptedWebDavBackup('{"format":"com.liaofl.2fa.backup"}'), true);
  assert.equal(page.isEncryptedWebDavBackup('{"format":"com.liaofl.2fa.webdav-sync"}'), true);
  assert.equal(page.isEncryptedWebDavBackup('{"format":"com.liaofl.2fa.backup.plaintext"}'), false);
});

function localImportHarness(result, save) {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private async confirmLocalImport(');
  assert.ok(start >= 0);
  const snippet = source.slice(start, source.indexOf('\n  private ', start + 1));
  const js = ts.transpileModule(`class Page {${snippet}}`, { compilerOptions: { target: ts.ScriptTarget.ES2020 } }).outputText;
  const Page = new Function('mergeWebDavSnapshot', 'OtpStore', 'getContext', 'defaultAppData', `${js}; return Page;`)(
    () => result, { saveAppData: save }, () => ({}), () => ({ security: {} }));
  const page = new Page();
  const messages = [];
  Object.assign(page, {
    isLocalImportRunning: false, isWebDavSyncing: false, isUnlocked: true, appDataLoaded: true,
    pendingLocalImportText: '{"schema_version":1,"accounts":[],"vault":{}}',
    accounts: [], vaultGroups: [{ id: 'existing' }], vaultUrls: [], vaultLogins: [],
    deletedOtpTombstones: [], deletedVaultTombstones: [], syncOutbox: [], webDavConfig: { enabled: true },
    currentOtpTombstones: () => [], currentVaultTombstones: () => [],
    payloadToWebDavSyncText: JSON.stringify, parseHarmonyBackupPayload: JSON.parse,
    parseWebDavPayload: value => value,
    sortAccounts: value => value, sortGroups: value => value, sortLogins: value => value,
    newId: () => 'import-job', now: () => 100,
    toast: value => messages.push(value),
  });
  return { page, messages };
}
const localImportDelta = { accounts: [], vaultGroups: [{ id: 'added' }], vaultUrls: [], vaultLogins: [] };

test('完整本地导入先保存独立快照，完成前不修改页面或报告成功', async () => {
  let finish, stored;
  const { page, messages } = localImportHarness({ snapshot: localImportDelta, conflicts: [] }, (_ctx, data) => {
    stored = data; return new Promise(resolve => finish = resolve);
  });
  const pending = page.confirmLocalImport();
  assert.deepEqual(page.vaultGroups.map(g => g.id), ['existing']);
  assert.deepEqual(stored.vaultGroups.map(g => g.id), ['existing', 'added']);
  assert.deepEqual(messages, []);
  finish(); await pending;
  assert.deepEqual(page.vaultGroups.map(g => g.id), ['existing', 'added']);
  assert.equal(page.syncOutbox[0].operation, 'BACKUP_IMPORT');
  assert.match(messages[0], /已完成合并导入/);
});

test('完整本地导入保存失败保留页面、队列和待导入内容以便重试', async () => {
  const { page, messages } = localImportHarness({ snapshot: localImportDelta, conflicts: [] }, async () => { throw new Error('disk full'); });
  await page.confirmLocalImport();
  assert.deepEqual(page.vaultGroups.map(g => g.id), ['existing']);
  assert.deepEqual(page.syncOutbox, []);
  assert.ok(page.pendingLocalImportText.length > 0);
  assert.equal(page.isLocalImportRunning, false);
  assert.ok(messages.every(m => !m.includes('已完成')));
});

test('完整本地导入冲突默认保留本地，确认之前不写入', async () => {
  let writes = 0;
  const { page } = localImportHarness({ snapshot: localImportDelta, conflicts: [{ key: 'GROUP:added', title: '恢复分组', local_summary: '已删除', remote_summary: '恢复' }] }, async () => writes++);
  await page.confirmLocalImport();
  assert.equal(writes, 0);
  assert.equal(page.conflictItems[0].choice, 'LOCAL');
  assert.equal(page.isLocalImportConflict, true);
});

test('保存期间锁定后不把导入明文重新放回页面', async () => {
  let finish;
  const { page } = localImportHarness({ snapshot: localImportDelta, conflicts: [] }, () => new Promise(resolve => finish = resolve));
  const pending = page.confirmLocalImport();
  page.isUnlocked = false; page.vaultGroups = [];
  finish(); await pending;
  assert.deepEqual(page.vaultGroups, []);
});

test('鸿蒙 Rust 调用边界通过本地合并共享向量', () => {
  const { execFileSync } = require('node:child_process');
  const root = path.resolve(__dirname, '../../..');
  const vectors = JSON.parse(fs.readFileSync(path.join(root, 'test-vectors/local-backup-merge-cases.json'), 'utf8'));
  const source = fs.readFileSync(path.join(sourceRoot, 'core/RustSyncCore.ets'), 'utf8');
  const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.CommonJS } }).outputText;
  const native = { mergeWebDavSnapshot(local, remote, options) {
    return execFileSync(path.join(root, 'core/rust/target/debug/twofa_core_cli'), ['merge-webdav-snapshot'], {
      input: JSON.stringify({ local: JSON.parse(local), remote: JSON.parse(remote), options: JSON.parse(options) }), encoding: 'utf8',
    });
  } };
  const exports = {};
  new Function('require', 'exports', js)(name => name.endsWith('TwoFaRustNative') ? { default: native } : {
    rustOkValue(text) { const result = JSON.parse(text); if (!result.ok) throw new Error('invalid backup'); return result.value; },
  }, exports);
  for (const c of vectors.cases) {
    const call = () => exports.mergeWebDavSnapshot(JSON.stringify(c.local), JSON.stringify(c.backup), JSON.stringify(c.options));
    if (!c.valid) { assert.throws(call, c.name); continue; }
    const value = call();
    assert.deepEqual(value.conflicts.map(v => v.key), c.expected_conflicts, c.name);
    for (const kind of ['accounts', 'groups', 'urls', 'logins']) {
      assert.deepEqual((kind === 'accounts' ? value.snapshot.accounts : value.snapshot.vault[kind]).map(v => v.id), c.expected_ids[kind], c.name);
    }
  }
});

test('分组软删除保留子账号，彻底删除补齐 URL tombstone', () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const names = ['confirmDeleteGroup', 'permanentlyDeleteGroup'];
  const snippets = names.map(name => {
    const start = source.search(new RegExp(`  private ${name}\\(`));
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function(`${js}; return Page;`)();
  const page = new Page();
  const group = { id: 'group', name: '组', deletedAtEpochSeconds: 0, updatedAtEpochSeconds: 1 };
  const login = { id: 'login', groupId: 'group', deletedAtEpochSeconds: 0, updatedAtEpochSeconds: 1 };
  const url = { id: 'url', groupId: 'group' };
  Object.assign(page, {
    pendingDeleteGroupId: 'group', selectedVaultGroupId: '', vaultGroups: [group], vaultLogins: [login], vaultUrls: [url],
    deletedVaultTombstones: [], now: () => 100, toast() {}, enqueueSync() {}, saveAll() {},
    copyGroup: (value, patch) => ({ ...value, ...patch }),
    saveVault(groups, logins) { this.vaultGroups = groups; this.vaultLogins = logins; },
    upsertVaultTombstone: (items, type, id, deletedAt) => items.concat([{ entityType: type, entityId: id, deletedAtEpochSeconds: deletedAt }]),
  });
  page.confirmDeleteGroup();
  assert.equal(page.vaultGroups[0].deletedAtEpochSeconds, 100);
  assert.equal(page.vaultLogins[0].deletedAtEpochSeconds, 0);
  page.permanentlyDeleteGroup(page.vaultGroups[0]);
  assert.deepEqual([...new Set(page.deletedVaultTombstones.map(item => item.entityType))].sort(), ['GROUP', 'LOGIN', 'URL']);
});

test('完整明文备份不导出已删除分组下的孤立密码账号', () => {
  const page = backupPageHarness();
  page.vaultGroups = [
    { id: 'active', name: '保留', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 },
    { id: 'deleted', name: '回收站', sortIndex: 1, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 2 },
  ];
  page.vaultLogins = [
    { id: 'kept', groupId: 'active', title: '保留', username: 'a', password: 'p', notes: '', linkedOtpAccountId: '', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 },
    { id: 'orphan', groupId: 'deleted', title: '不应导出', username: 'b', password: 'p', notes: '', linkedOtpAccountId: '', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 },
  ];
  const payload = JSON.parse(page.createWebDavSyncPayload(false, 'device'));
  assert.deepEqual(payload.vault.groups.map(group => group.id), ['active']);
  assert.deepEqual(payload.vault.logins.map(login => login.id), ['kept']);
});

test('内网明文备份先二次确认，再通过系统身份验证触发上传', () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  assert.match(source, /Button\('内网明文备份'\)[\s\S]*?\.onClick\(\(\) => this\.showPlaintextWebDavBackupConfirm = true\)/);
  assert.match(source, /if \(this\.isUnlocked && this\.showPlaintextWebDavBackupConfirm\)[\s\S]*?requestSystemAuth\([\s\S]*?'内网明文备份'[\s\S]*?triggerWebDavInternalPlaintextBackup\(\)/);
  assert.match(source, /明文备份会暴露所有 2FA 密钥和账号密码/);
});

test('普通账号保存完成后才提示成功，失败时恢复页面状态', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const names = ['currentAppData', 'applyAppData', 'saveAccounts', 'submitForm'];
  const snippets = names.map(name => {
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function('defaultAppData', `${js}; return Page;`)(() => ({ security: {} }));
  const original = { id: 'otp', issuer: 'Old', accountName: 'user', secretBase32: 'OLD', deletedAtEpochSeconds: 0 };
  const createPage = saved => {
    const page = new Page();
    const messages = [];
    Object.assign(page, {
      accounts: [original], vaultGroups: [], vaultUrls: [], vaultLogins: [], deletedOtpTombstones: [],
      deletedVaultTombstones: [], webDavConfig: {}, syncOutbox: [], isUnlocked: true, appDataLoaded: true,
      localSaveGeneration: 0, editingAccountId: 'otp', pendingDuplicateId: '', showAccountForm: true,
      buildFormAccount: () => ({ ...original, issuer: 'New', secretBase32: 'NEW' }), now: () => 100,
      changedAccountIds: () => ['otp'], sortAccounts: items => items,
      enqueueSync() { this.syncOutbox = [{ id: 'pending' }]; }, saveAll: async () => saved,
      copyAccount: (value, patch) => ({ ...value, ...patch }), resetForm() {}, toast: value => messages.push(value),
    });
    return { page, messages };
  };

  const failed = createPage(false);
  await failed.page.submitForm();
  assert.equal(failed.page.accounts[0].issuer, 'Old');
  assert.deepEqual(failed.page.syncOutbox, []);
  assert.equal(failed.page.showAccountForm, true);
  assert.equal(failed.messages.some(value => value.includes('已保存')), false);

  const succeeded = createPage(true);
  await succeeded.page.submitForm();
  assert.equal(succeeded.page.accounts[0].issuer, 'New');
  assert.equal(succeeded.page.showAccountForm, false);
  assert.deepEqual(succeeded.messages, ['已保存账号。']);
});

test('内网明文备份不改写自动同步成功基线', () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private triggerWebDavInternalPlaintextBackup(');
  const method = source.slice(start, source.indexOf('\n  private ', start + 1));
  assert.doesNotMatch(method, /lastSuccessAtEpochSeconds|lastRemoteEtag|updateWebDavSuccess|saveAll\(/);
});

test('自动同步成功仅确认本次快照，新增编辑继续排队', async () => {
  const { page, service } = pageHarness();
  let complete;
  service.push = () => new Promise(resolve => complete = resolve);
  const upload = page.triggerWebDavPush(true);
  await Promise.resolve();
  assert.equal(page.isWebDavSyncing, true);
  page.syncOutbox.push(item('edited-during-upload', 1000));
  complete({ endpointUrl: 'server', etag: 'tag' });
  await upload;
  assert.deepEqual(page.syncOutbox.map(i => i.id), ['edited-during-upload']);
  assert.equal(page.nextAutoSyncAt, 1005);
  assert.equal(page.isWebDavSyncing, false);
});

test('本地状态未保存时不上传；远端成功但确认落盘失败时保留待同步记录', async () => {
  for (const failAt of [1, 2]) {
    const { page, service } = pageHarness();
    let saves = 0, pushes = 0;
    page.saveAll = async () => ++saves !== failAt;
    service.push = async () => { pushes++; return { endpointUrl: 'server', etag: 'tag', message: 'ok' }; };
    await page.triggerWebDavPush(true);
    assert.equal(pushes, failAt === 1 ? 0 : 1);
    assert.deepEqual(page.syncOutbox.map(i => i.id), ['initial']);
    assert.equal(page.syncOutbox[0].status, 'PENDING');
    assert.equal(page.isWebDavSyncing, false);
  }
});

test('自动失败静默并延迟重试，快照生成异常也会释放同步锁', async () => {
  for (const fault of ['network', 'snapshot']) {
    const { page, service } = pageHarness();
    let toasts = 0; page.toast = () => toasts++;
    if (fault === 'network') service.push = async () => { throw new Error('offline'); };
    else page.createWebDavSyncPayload = () => { throw new Error('snapshot error'); };
    await page.triggerWebDavPush(true);
    assert.equal(page.isWebDavSyncing, false);
    assert.equal(page.nextAutoSyncAt, 1900);
    assert.equal(page.syncOutbox[0].attempts, 1);
    assert.equal(toasts, 0);
  }
});

test('过期记录不自动上传；冲突对话框打开时暂停上传', async () => {
  const { page, service } = pageHarness();
  let calls = 0; service.push = async () => calls++;
  page.now = () => 1000000;
  await page.triggerWebDavPush(true);
  assert.equal(page.syncOutbox[0].status, 'EXPIRED');
  page.syncOutbox = [item('new', 1000000)]; page.showConflictDialog = true;
  await page.triggerWebDavPush(true);
  assert.equal(calls, 0);
});

test('空白新设备即使有旧配置同步队列也不上传空快照', async () => {
  const { page, service } = pageHarness();
  let calls = 0; service.push = async () => { calls++; };
  page.hasActiveBackupData = () => false;
  await page.triggerWebDavPush(true);
  assert.equal(calls, 0);
  assert.deepEqual(page.syncOutbox.map(i => i.id), ['initial']);
});

test('恢复只在本地保存完成后更新页面并报告成功，失败时保留原数据', async () => {
  for (const saved of [true, false]) {
    const { page, setRestoreSave } = pageHarness();
    const logs = [], toasts = [];
    const payload = { accounts: [{ id: 'otp', deletedAtEpochSeconds: 0 }], vaultGroups: [], vaultLogins: [],
      deletedOtpTombstones: [], deletedVaultTombstones: [] };
    let finishSave;
    Object.assign(page, { reportWebDavStep: text => logs.push(text), toast: text => toasts.push(text),
      parseHarmonyBackupPayload: () => payload, normalizeRemotePayloadOtpLinks: p => p,
      buildSyncConflicts: () => [], applyRemotePayload(p) { this.accounts = p.accounts; },
      activeOtpCount() { return this.accounts.length; }, webDavDiagnosticLines: [] });
    setRestoreSave(() => new Promise((resolve, reject) => finishSave = saved ? resolve : reject));
    page.triggerWebDavPull();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(logs.some(line => line.includes('本地写入完成')), false);
    assert.deepEqual(page.accounts, []);
    finishSave(saved ? undefined : new Error('disk full'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(logs.some(line => line.includes('本地写入完成')), saved);
    assert.equal(toasts.some(text => text.includes('已从 WebDAV 同步')), saved);
    assert.equal(page.accounts.length, saved ? 1 : 0);
  }
});

test('内网明文覆盖恢复落盘失败时不清空页面与待同步队列', async () => {
  const { page, setRestoreSave } = pageHarness();
  const old = { id: 'local', deletedAtEpochSeconds: 0 };
  const fresh = { id: 'backup', deletedAtEpochSeconds: 0 };
  page.accounts = [old];
  page.webDavRestoreFolders = [{ name: 'backup_bak', url: 'https://example/2fa/backup_bak/' }];
  page.pendingWebDavRestoreFolderUrl = page.webDavRestoreFolders[0].url;
  page.parseHarmonyBackupPayload = () => ({ accounts: [fresh], vaultGroups: [], vaultUrls: [], vaultLogins: [],
    deletedOtpTombstones: [], deletedVaultTombstones: [] });
  page.replaceLocalPayload = p => { page.accounts = p.accounts; };
  page.reportWebDavStep = () => {};
  setRestoreSave(async () => { throw new Error('disk full'); });
  page.confirmWebDavPlaintextRestore();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(page.accounts, [old]);
  assert.deepEqual(page.syncOutbox.map(i => i.id), ['initial']);
  assert.equal(page.pendingWebDavRestoreFolderUrl, page.webDavRestoreFolders[0].url);
});

test('冲突确认落盘失败时保留选择与待同步队列，允许再次确认', async () => {
  const { page, setRestoreSave } = pageHarness();
  const old = { id: 'local' }, incoming = { id: 'remote' };
  Object.assign(page, { accounts: [old], pendingRemoteAccounts: [incoming], pendingRemoteGroups: [],
    pendingRemoteUrls: [], pendingRemoteLogins: [], pendingRemoteOtpTombstones: [], pendingRemoteVaultTombstones: [],
    pendingPullEndpointUrl: 'server', pendingPullEtag: 'tag', showConflictDialog: true,
    conflictItems: [{ key: 'OTP:remote', choice: 'REMOTE', entityType: 'OTP' }],
    applyRemotePayload(p) { this.accounts = p.accounts; }, clearRemoteAcceptedPendingItems() { this.syncOutbox = []; } });
  setRestoreSave(async () => { throw new Error('disk full'); });
  await page.confirmConflictChoices();
  assert.deepEqual(page.accounts, [old]);
  assert.deepEqual(page.syncOutbox.map(i => i.id), ['initial']);
  assert.equal(page.showConflictDialog, true);
  assert.equal(page.conflictItems[0].choice, 'REMOTE');
});

test('远端空快照不能伪装成恢复成功', async () => {
  const { page } = pageHarness();
  const logs = [];
  Object.assign(page, { reportWebDavStep: text => logs.push(text),
    parseHarmonyBackupPayload: () => ({ accounts: [], vaultGroups: [], vaultLogins: [],
      deletedOtpTombstones: [], deletedVaultTombstones: [] }),
    normalizeRemotePayloadOtpLinks: p => p, applyRemotePayload() { throw new Error('should not apply'); } });
  page.triggerWebDavPull();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(logs.some(line => line.includes('远端快照为空')));
  assert.equal(logs.some(line => line.includes('本地写入完成')), false);
});

test('空白鸿蒙设备保留安卓密码账号的 2FA 关联', () => {
  const page = linkedOtpHarness();
  page.accounts = [];
  const remoteAccount = { id: 'android-otp', secretBase32: 'SECRET', deletedAtEpochSeconds: 0 };
  const remoteLogin = { id: 'login', linkedOtpAccountId: 'android-otp' };
  const payload = { accounts: [remoteAccount], vaultGroups: [], vaultUrls: [], vaultLogins: [remoteLogin],
    deletedOtpTombstones: [], deletedVaultTombstones: [], deviceId: 'android' };
  const normalized = page.normalizeRemotePayloadOtpLinks(payload);
  assert.equal(normalized.vaultLogins[0].linkedOtpAccountId, 'android-otp');
});

test('OTP 去重保留本地 id 时，安卓关联映射到最终本地 OTP', () => {
  const page = linkedOtpHarness();
  const remoteAccount = { id: 'android-otp', secretBase32: 'SAME', deletedAtEpochSeconds: 0 };
  const localAccount = { id: 'harmony-otp', secretBase32: 'SAME', deletedAtEpochSeconds: 0 };
  const remoteLogin = { id: 'login', linkedOtpAccountId: 'android-otp' };
  const result = page.sanitizeLoginOtpLinks([remoteLogin], [remoteAccount], [localAccount]);
  assert.equal(result[0].linkedOtpAccountId, 'harmony-otp');
});

test('同组重复账号需确认覆盖，保留 id；不同组同名不拦截', () => {
  const { page } = pageHarness();
  const existing = { id: 'existing', groupId: 'g', title: 'Alice', username: 'USER', deletedAtEpochSeconds: 0, createdAtEpochSeconds: 100, password: 'old' };
  Object.assign(page, { vaultLogins: [existing], selectedVaultGroupId: 'g', loginTitle: ' alice ', loginUsername: 'user', loginPassword: 'new', loginNotes: 'note', loginOtpId: '', editingLoginId: '', pendingDuplicateLoginId: '', showLoginForm: true,
    saveVault(groups, logins) { this.vaultLogins = logins; }, copyLogin: (login, patch) => ({ ...login, ...patch }) });
  page.submitLogin();
  assert.equal(page.pendingDuplicateLoginId, 'existing');
  assert.equal(page.vaultLogins[0].password, 'old');
  page.submitLogin(true);
  assert.equal(page.vaultLogins.length, 1);
  assert.equal(page.vaultLogins[0].password, 'new');
  assert.equal(page.vaultLogins[0].createdAtEpochSeconds, 100);
  page.selectedVaultGroupId = 'other'; page.editingLoginId = '';
  page.submitLogin();
  assert.equal(page.vaultLogins.length, 2);
});


test('连接测试内网优先、外网兜底；缺目录时创建但不上传备份', async () => {
  const calls = [];
  const f = fixture({
    '@kit.NetworkKit': { http: {
      HttpDataType: { STRING: 0 }, RequestMethod: { PUT: 'PUT', GET: 'GET' },
      createHttp: () => ({
        async request(url, options) {
          calls.push({ url, ...options });
          if (url.includes('internal')) throw new Error('unreachable');
          return { responseCode: options.customMethod === 'PROPFIND' ? (calls.length === 2 ? 404 : 207) : 201, result: '', header: {} };
        }, destroy() {},
      }),
    } },
    '../core/RustSyncCore': { normalizeWebDavRootUrl: value => value, appendWebDavPath: (root, file) => root + file },
    './WebDavSyncCrypto': { WebDavSyncCrypto: {} },
  });
  const { WebDavSyncService } = f.load('data/WebDavSyncService.ets');
  const endpoint = await WebDavSyncService.testConnection({ internalUrl: 'https://internal/2fa/', externalUrl: 'https://external/2fa/', username: 'user', password: 'password', allowUntrustedHttps: false });
  assert.equal(endpoint, 'https://external/2fa/');
  assert.deepEqual(calls.map(c => c.customMethod), ['PROPFIND', 'PROPFIND', 'MKCOL', 'PROPFIND']);
  assert.ok(calls.every(c => c.method === 'GET'));
  assert.ok(calls.every(c => c.remoteValidation === 'system'));
});

test('PROPFIND 401 报告服务端认证方式，请求使用 customMethod 和完整 UTF-8 Basic', async () => {
  const requests = [];
  const f = fixture({
    '@kit.NetworkKit': { http: {
      HttpDataType: { STRING: 0 }, RequestMethod: { PUT: 'PUT', GET: 'GET' },
      createHttp: () => ({
        async request(url, options) {
          requests.push({ url, ...options });
          return { responseCode: 401, result: '', header: { 'WWW-Authenticate': 'Basic realm="WebDAV"' } };
        }, destroy() {},
      }),
    } },
    '../core/RustSyncCore': { normalizeWebDavRootUrl: value => value, appendWebDavPath: (root, file) => root + file },
    './WebDavSyncCrypto': { WebDavSyncCrypto: {} },
  });
  const { WebDavSyncService } = f.load('data/WebDavSyncService.ets');
  const config = { internalUrl: 'https://dav.example/2fa/', externalUrl: '', username: '用户', password: '密🔑码', allowUntrustedHttps: false };
  await assert.rejects(WebDavSyncService.testConnection(config), error => {
    assert.match(error.message, /HTTP 401.*PROPFIND.*Basic.*请求地址和服务器认证配置/);
    assert.equal(error.message.includes(config.password), false);
    return true;
  });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'GET');
  assert.equal(requests[0].customMethod, 'PROPFIND');
  assert.equal(requests[0].header.Authorization,
    `Basic ${Buffer.from(`${config.username}:${config.password}`, 'utf8').toString('base64')}`);
});

test('内网下载成功后解密失败不尝试外网，报告同步密码错误', async () => {
  const requests = [];
  const f = fixture({
    '@kit.NetworkKit': { http: {
      HttpDataType: { STRING: 0 }, RequestMethod: { PUT: 'PUT', GET: 'GET' },
      createHttp: () => ({
        async request(url, options) {
          requests.push(url);
          return { responseCode: 200, result: 'encrypted', header: {} };
        }, destroy() {},
      }),
    } },
    '../core/RustSyncCore': { normalizeWebDavRootUrl: value => value, appendWebDavPath: (root, file) => root + file },
    './WebDavSyncCrypto': { WebDavSyncCrypto: { async decrypt() { throw new Error('authentication tag mismatch'); } } },
  });
  const { WebDavSyncService } = f.load('data/WebDavSyncService.ets');
  await assert.rejects(WebDavSyncService.pull({
    internalUrl: 'https://internal/2fa/', externalUrl: 'https://external/2fa/',
    username: 'user', password: 'webdav', syncPassword: 'backup', allowUntrustedHttps: false,
  }), /步骤4 解密失败.*同步加密密码/);
  assert.deepEqual(requests, ['https://internal/2fa/backup.enc.json']);
});

test('上传期间更换服务器配置，不清除旧请求对应的待同步记录', async () => {
  const { page, service } = pageHarness();
  let complete; service.push = () => new Promise(resolve => complete = resolve);
  const upload = page.triggerWebDavPush(true);
  await Promise.resolve();
  page.webDavConfig = { ...page.webDavConfig, externalUrl: 'https://new-server/2fa/' };
  page.enqueueSync('WEBDAV_CONFIG', '配置变更', 'WEBDAV', 'config');
  complete({ endpointUrl: 'old-server', etag: 'tag' });
  await upload;
  assert.equal(page.syncOutbox.length, 2);
});


test('落盘失败后重读仍返回原快照，不泄漏失败导入的 Preferences 缓存', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const before = defaultAppData();
  await OtpStore.saveAppData({}, before);
  const candidate = defaultAppData();
  candidate.vaultGroups = [{ id: 'failed-import', name: '不应出现', sortIndex: 0,
    createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  f.setFailFlush(true);
  await assert.rejects(OtpStore.saveAppData({}, candidate));
  f.setFailFlush(false);
  const loaded = await OtpStore.loadAppData({});
  assert.equal(loaded.vaultGroups.length, 0);
});

test('锁定清空敏感表单、弹窗及待确认备份，不提前释放正在进行的同步锁', () => {
  const { page } = pageHarness();
  const textFields = ['formSecret', 'formUri', 'loginPassword', 'loginNotes', 'backupText', 'backupPassword',
    'webDavPassword', 'webDavSyncPassword', 'pendingLocalImportText', 'localImportRevision'];
  const dialogs = ['showAccountForm', 'showLoginForm', 'showBackupDialog', 'showWebDavDialog',
    'showWebDavRestoreDialog', 'showPlaintextWebDavBackupConfirm', 'showConflictDialog', 'showSyncDetails'];
  const pendingArrays = ['pendingRemoteAccounts', 'pendingRemoteGroups', 'pendingRemoteUrls',
    'pendingRemoteLogins', 'pendingDuplicateImportAccounts', 'conflictItems', 'webDavRestoreFolders'];
  textFields.forEach(field => page[field] = 'sensitive');
  dialogs.forEach(field => page[field] = true);
  pendingArrays.forEach(field => page[field] = [{ password: 'sensitive' }]);
  page.isWebDavSyncing = true;
  page.clearUnlockedData();
  textFields.forEach(field => assert.equal(page[field], '', field));
  dialogs.forEach(field => assert.equal(page[field], false, field));
  pendingArrays.forEach(field => assert.deepEqual(page[field], [], field));
  assert.equal(page.isUnlocked, false);
  assert.equal(page.appDataLoaded, false);
  assert.equal(page.unlockedDataGeneration, 1);
  assert.equal(page.isWebDavSyncing, true);
});

test('所有业务弹窗和保存遮罩都受解锁状态控制', () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const overlays = source.slice(source.indexOf('      this.FloatingAddButton()', source.indexOf('  build()')),
    source.indexOf('\n    .onTouch', source.indexOf('  build()')));
  const conditions = [...overlays.matchAll(/if \(([\s\S]*?)\) \{/g)].map(match => match[1]);
  assert.ok(conditions.length > 20);
  assert.ok(conditions.every(condition => condition.includes('this.isUnlocked')));
});

test('WebDAV 下载期间锁定或重新解锁，旧回调不解析、不写入、不重建冲突弹窗', async () => {
  for (const relock of [false, true]) {
    const { page, service, setRestoreSave } = pageHarness();
    let complete, report;
    let writes = 0;
    service.pull = (_config, callback) => {
      report = callback;
      return new Promise(resolve => complete = resolve);
    };
    page.reportWebDavStep = text => page.webDavDiagnosticLines.push(text);
    page.parseHarmonyBackupPayload = () => { throw new Error('旧会话不应解析'); };
    setRestoreSave(async () => { writes++; });
    page.triggerWebDavPull();
    page.clearUnlockedData();
    if (relock) {
      page.isUnlocked = true; page.appDataLoaded = true;
      page.accounts = [{ id: 'local-only' }];
    }
    report('旧请求日志');
    complete({ backupText: '{}', endpointUrl: 'server', etag: 'tag' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(writes, 0);
    assert.equal(page.showConflictDialog, false);
    assert.deepEqual(page.webDavDiagnosticLines, []);
    assert.deepEqual(page.accounts.map(account => account.id), relock ? ['local-only'] : []);
    assert.equal(page.isWebDavSyncing, false);
  }
});

test('进入后台但锁定定时器尚未触发时，WebDAV 下载结果也不能提交', async () => {
  const { page, service } = pageHarness();
  let complete;
  service.pull = () => new Promise(resolve => complete = resolve);
  page.reportWebDavStep = () => {};
  page.parseHarmonyBackupPayload = () => { throw new Error('后台不应解析'); };
  page.triggerWebDavPull();
  page.isForeground = false;
  complete({ backupText: '{}', endpointUrl: 'server', etag: 'tag' });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(page.isWebDavSyncing, false);
  assert.deepEqual(page.accounts, []);
});

test('内网明文下载与目录读取期间锁定后重新解锁，旧结果不能写入或打开弹窗', async () => {
  for (const operation of ['restore', 'list']) {
    const { page, service, setRestoreSave } = pageHarness();
    let complete, writes = 0;
    page.webDavConfig.internalUrl = 'https://example/2fa/';
    page.webDavRestoreFolders = [{ name: 'backup_bak', url: 'https://example/2fa/backup_bak/' }];
    page.pendingWebDavRestoreFolderUrl = page.webDavRestoreFolders[0].url;
    page.reportWebDavStep = () => {};
    page.parseHarmonyBackupPayload = () => { throw new Error('旧会话不应解析'); };
    setRestoreSave(async () => { writes++; });
    if (operation === 'restore') {
      service.pullInternalPlaintextBackup = () => new Promise(resolve => complete = resolve);
      page.confirmWebDavPlaintextRestore();
    } else {
      service.listInternalPlaintextBackupFolders = () => new Promise(resolve => complete = resolve);
      page.triggerWebDavPlaintextRestorePicker();
    }
    page.clearUnlockedData();
    page.isUnlocked = true; page.appDataLoaded = true;
    page.accounts = [{ id: 'local-only' }];
    complete(operation === 'restore' ? { backupText: '{}', endpointUrl: 'server', etag: 'tag' } : [{ name: 'backup_bak', url: 'server' }]);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(writes, 0);
    assert.equal(page.showWebDavRestoreDialog, false);
    assert.deepEqual(page.webDavRestoreFolders, []);
    assert.deepEqual(page.accounts.map(account => account.id), ['local-only']);
  }
});

test('恢复保存拒绝使用锁定后的空页面；已开始的保存不能污染重新解锁后的页面', async () => {
  const { page, setRestoreSave } = pageHarness();
  let complete, stored;
  setRestoreSave((_ctx, data) => { stored = data; return new Promise(resolve => complete = resolve); });
  page.clearUnlockedData();
  await assert.rejects(page.persistWebDavRestore({ accounts: [] }, [], 'server', 'tag', false), /恢复已取消/);
  assert.equal(stored, undefined);
  page.isUnlocked = true; page.appDataLoaded = true;
  page.accounts = [{ id: 'local-only' }];
  page.applyRemotePayload = payload => page.accounts = page.accounts.concat(payload.accounts);
  const saving = page.persistWebDavRestore({ accounts: [{ id: 'remote' }] }, [], 'server', 'tag', false);
  assert.deepEqual(stored.otpAccounts.map(account => account.id), ['local-only', 'remote']);
  page.clearUnlockedData();
  page.isUnlocked = true; page.appDataLoaded = true;
  page.accounts = [{ id: 'new-session' }];
  complete(); await saving;
  assert.deepEqual(page.accounts.map(account => account.id), ['new-session']);
});

test('本地备份解密期间锁定并重新解锁，旧明文不进入导入预览', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private importBackupText(');
  const snippet = source.slice(start, source.indexOf('\n  private ', start + 1));
  const js = ts.transpileModule(`class Page {${snippet}}`, { compilerOptions: { target: ts.ScriptTarget.ES2020 } }).outputText;
  let complete;
  const Page = new Function('WebDavSyncCrypto', `${js}; return Page;`)({ decrypt: () => new Promise(resolve => complete = resolve) });
  const page = new Page();
  let previews = 0;
  Object.assign(page, { backupText: '{}', backupPassword: 'password', isUnlocked: true, isForeground: true,
    unlockedDataGeneration: 0, isEncryptedWebDavBackup: () => true, toast() {}, prepareLocalImportPreview() { previews++; } });
  page.importBackupText();
  page.unlockedDataGeneration++;
  page.backupText = ''; page.backupPassword = '';
  complete('sensitive');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(previews, 0);
  assert.equal(page.backupText, '');
});

test('本地导入保存期间重新解锁，旧候选快照不覆盖新会话页面', async () => {
  let complete;
  const { page } = localImportHarness({ snapshot: localImportDelta, conflicts: [] },
    () => new Promise(resolve => complete = resolve));
  page.unlockedDataGeneration = 0;
  const saving = page.confirmLocalImport();
  page.unlockedDataGeneration++;
  page.vaultGroups = [{ id: 'new-session' }];
  page.pendingLocalImportText = 'new-preview';
  complete(); await saving;
  assert.deepEqual(page.vaultGroups.map(group => group.id), ['new-session']);
  assert.equal(page.pendingLocalImportText, 'new-preview');
});
