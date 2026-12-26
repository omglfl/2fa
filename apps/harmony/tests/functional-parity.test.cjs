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
  let failArchive = false;
  const archives = new Map();
  let archivePath = "";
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
    '@kit.ArkTS': { buffer: Buffer },
    '@kit.CoreFileKit': { fileIo: { OpenMode: { CREATE: 1, WRITE_ONLY: 2 },
      accessSync: path => archives.has(path), openSync: path => { archivePath = path; return { fd: 1 }; }, closeSync() {},
      writeSync: (_fd, text) => { archives.set(archivePath, text); return text.length; },
      fsyncSync() { if (failArchive) throw new Error('archive disk full'); events.push('archive:fsync'); } } },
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
  return { load, values, events, keys, archives, setFailArchive: v => failArchive = v, setFailWrap: v => failWrap = v,
    setFailFlush: v => failFlush = v, setMissingKeyThrows: v => missingKeyThrows = v };
}

const encryptedKey = 'app_data_v3_encrypted';
const wrappedKey = 'local_store_key_huks_v1';
const legacyKey = 'local_store_key_v1';

test('新存储只持久化 HUKS 包裹密钥和密文，重开能读取 OTP 与密码库', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const data = defaultAppData();
  Object.assign(data.webDavConfig, { username: 'user', password: 'dav-test-password', syncPassword: '密码  ', enabled: true });
  data.vaultGroups = [{ id: 'group', name: '示例', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  data.vaultLogins = [{ id: 'login', groupId: 'group', title: '登录', username: 'alice', password: 'secret-password', notes: '', linkedOtpAccountId: '', sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  data.otpAccounts = [{ id: 'otp', issuer: 'Example', accountName: 'alice', secretBase32: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, counter: 0, periodSeconds: 30, type: 'TOTP', favorite: false, sortIndex: 0, createdAtEpochSeconds: 1, updatedAtEpochSeconds: 1, deletedAtEpochSeconds: 0 }];
  await OtpStore.saveAppData({}, data);
  assert.ok(f.values.has(wrappedKey));
  assert.equal(f.values.has(legacyKey), false);
  for (const value of ['secret-password', 'dav-test-password', '密码  ']) {
    assert.equal(JSON.stringify([...f.values]).includes(value), false);
  }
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

test('重新读取等待已入队的全部保存，失败后读取最近成功快照', async () => {
  for (const failLastSave of [false, true]) {
    const f = fixture();
    const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
    const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
    await OtpStore.saveAppData({}, defaultAppData());
    const encrypt = LocalStoreCrypto.encrypt;
    let finish, entered;
    const started = new Promise(resolve => entered = resolve);
    let call = 0;
    LocalStoreCrypto.encrypt = async (...args) => {
      if (++call === 1) {
        entered();
        await new Promise(resolve => finish = resolve);
      }
      if (call === 2 && failLastSave) throw new Error('disk full');
      return encrypt(...args);
    };
    const first = defaultAppData(); first.webDavConfig.username = 'first';
    const second = defaultAppData(); second.webDavConfig.username = 'second';
    const saves = Promise.allSettled([OtpStore.saveAppData({}, first), OtpStore.saveAppData({}, second)]);
    await started;
    let readCompleted = false;
    const reading = OtpStore.loadAppData({}).then(data => { readCompleted = true; return data; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(readCompleted, false);
    finish();
    await saves;
    const loaded = await reading;
    assert.equal(loaded.webDavConfig.username, failLastSave ? 'first' : 'second');
    LocalStoreCrypto.encrypt = encrypt;
    await OtpStore.saveAppData({}, loaded);
    assert.equal((await OtpStore.loadAppData({})).webDavConfig.username, loaded.webDavConfig.username);
  }
});

test('旧格式损坏或类型错误拒绝加载并保留原记录，不作为空数据库迁移', async () => {
  for (const raw of ['{broken', '{}', 'null', '[null]', 123]) {
    const f = fixture();
    const { OtpStore } = f.load('data/OtpStore.ets');
    f.values.set('otp_accounts', raw);
    await assert.rejects(OtpStore.loadAppData({}), /旧版账号数据/);
    assert.equal(f.values.get('otp_accounts'), raw);
    assert.equal(f.values.has(encryptedKey), false);
    assert.equal(f.events.includes('delete:otp_accounts'), false);
  }
  const f = fixture();
  const { OtpStore } = f.load('data/OtpStore.ets');
  assert.deepEqual((await OtpStore.loadAppData({})).otpAccounts, []);
  f.values.set('otp_accounts', '[]');
  assert.deepEqual((await OtpStore.loadAppData({})).otpAccounts, []);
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
  const methods = ['submitLogin', 'isActiveLogin', 'triggerWebDavPush', 'triggerWebDavPull', 'persistWebDavRestore',
    'confirmWebDavPlaintextRestore', 'confirmConflictChoices', 'enqueueSync', 'markSyncFailure',
    'clearUnlockedData', 'triggerWebDavPlaintextRestorePicker', 'testWebDavConnection', 'triggerWebDavInternalPlaintextBackup',
    'openWebDavDialog', 'dismissWebDavDialog', 'submitWebDavConfig'];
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
  const Page = new Function('buffer', 'completeSyncItems', 'expireSyncItems', 'WebDavSyncService', 'syncOperationLabel',
    'OtpStore', 'getContext', 'defaultAppData', `${js}; return Page;`)(
    Buffer, policy.completeSyncItems, policy.expireSyncItems, service, x => x,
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
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    assert.notEqual(start, -1, `missing page method ${name}`);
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

test('旧 macOS 明文备份预览与确认都走完整快照路径，保留备注和关联', () => {
  const vectors = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/backup-format-cases.json'), 'utf8'));
  const { input } = vectors.full_sync_plaintext_cases.find(v => v.input.format === 'com.liaofl.2fa.backup.plaintext');
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const snippets = ['dismissBackupDialog', 'prepareLocalImportPreview', 'parseHarmonyBackupPayload', 'parseWebDavPayload',
    'loginFromWebDavJson', 'groupFromWebDavJson', 'groupUrlFromWebDavJson', 'parseEpochSeconds'].map(name => {
    const start = source.indexOf('  private ' + name + '(');
    assert.ok(start >= 0);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule('class Page {' + snippets.join('\n') + '}', {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function('decodePlaintextImport', js + '; return Page;')(text => ({ snapshot: JSON.parse(text).payload }));
  const page = Object.assign(new Page(), { now: () => 100, accountFromJson: item => item });
  page.prepareLocalImportPreview(JSON.stringify(input));
  assert.equal(page.pendingLocalImportOtpCount, 1);
  assert.equal(page.pendingLocalImportGroupCount, 1);
  assert.equal(page.pendingLocalImportLoginCount, 1);
  assert.equal(JSON.parse(page.pendingLocalImportText).format, 'com.liaofl.2fa.webdav-sync.plaintext');
  const data = page.parseHarmonyBackupPayload(page.pendingLocalImportText);
  assert.equal(data.vaultLogins[0].notes, 'macOS note');
  assert.equal(data.vaultLogins[0].linkedOtpAccountId, data.accounts[0].id);
  assert.equal(data.vaultUrls[0].url, 'https://example.com');
  for (const vector of vectors.vault_link_restore_cases) {
    const snapshot = structuredClone(input);
    snapshot.payload.vault.logins[0].linked_otp_account_ids = vector.linked_otp_account_ids;
    if (vector.fits_single_link_store) {
      assert.equal(page.parseHarmonyBackupPayload(JSON.stringify(snapshot)).vaultLogins[0].linkedOtpAccountId,
        vector.linked_otp_account_ids[0] ?? '');
    } else {
      assert.throws(() => page.prepareLocalImportPreview(JSON.stringify(snapshot)), /多个验证码/);
      assert.throws(() => page.parseWebDavPayload(snapshot.payload), /多个验证码/);
    }
  }
  for (const vault of [null, [], { logins: null }, { groups: 'bad' }]) {
    const broken = { ...input, payload: { ...input.payload, vault } };
    assert.throws(() => page.prepareLocalImportPreview(JSON.stringify(broken)), /密码库备份数据损坏/);
  }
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

test('分组软删除保留子账号，彻底删除补齐 URL tombstone', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const names = ['confirmDeleteGroup', 'permanentlyDeleteGroup'];
  const snippets = names.map(name => {
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    assert.notEqual(start, -1, `missing page method ${name}`);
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
    async saveVault(groups, logins) { this.vaultGroups = groups; this.vaultLogins = logins; return true; },
    upsertVaultTombstone: (items, type, id, deletedAt) => items.concat([{ entityType: type, entityId: id, deletedAtEpochSeconds: deletedAt }]),
  });
  await page.confirmDeleteGroup();
  assert.equal(page.vaultGroups[0].deletedAtEpochSeconds, 100);
  assert.equal(page.vaultLogins[0].deletedAtEpochSeconds, 0);
  await page.permanentlyDeleteGroup(page.vaultGroups[0]);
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
  const original = { id: 'otp', issuer: 'Old', accountName: 'user', secretBase32: 'OLD', deletedAtEpochSeconds: 0 };
  const createPage = saved => {
    const { page, messages, setSave } = mutationPageHarness({ otpAccounts: [original] });
    setSave(async () => { if (!saved) throw new Error('disk full'); });
    Object.assign(page, {
      accounts: [original], vaultGroups: [], vaultUrls: [], vaultLogins: [], deletedOtpTombstones: [],
      deletedVaultTombstones: [], webDavConfig: {}, syncOutbox: [], isUnlocked: true, appDataLoaded: true,
      localSaveGeneration: 0, editingAccountId: 'otp', pendingDuplicateId: '', showAccountForm: true,
      buildFormAccount: () => ({ ...original, issuer: 'New', secretBase32: 'NEW' }), now: () => 100,
      changedAccountIds: () => ['otp'], sortAccounts: items => items,
      enqueueSync() { this.syncOutbox = [{ id: 'pending' }]; },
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
  Object.assign(page, { vaultGroups: ['g', 'other'].map(id => ({ id, deletedAtEpochSeconds: 0 })),
    vaultLogins: [existing], selectedVaultGroupId: 'g', loginTitle: ' alice ', loginUsername: 'user', loginPassword: 'new', loginNotes: 'note', loginOtpId: '', editingLoginId: '', pendingDuplicateLoginId: '', showLoginForm: true,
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


test('过期编辑表单不能修改回收站、重新关联已删除验证码或重复其他账号的密钥', async () => {
  const { page, messages, writes } = mutationPageHarness({ otpAccounts: [
    { id: 'deleted', secretBase32: 'OLD', deletedAtEpochSeconds: 1 },
    { id: 'current', secretBase32: 'CURRENT', deletedAtEpochSeconds: 0 },
    { id: 'other', secretBase32: 'OTHER', deletedAtEpochSeconds: 0 },
  ] });
  page.buildFormAccount = () => ({ secretBase32: 'OTHER' });
  page.editingAccountId = 'deleted';
  await page.submitForm();
  assert.match(messages.at(-1), /已删除/);
  page.editingAccountId = 'current';
  await page.submitForm();
  assert.match(messages.at(-1), /已使用/);
  assert.deepEqual(writes, []);

  const form = pageHarness().page;
  let saves = 0;
  Object.assign(form, { accounts: page.accounts, vaultGroups: [{ id: 'g', deletedAtEpochSeconds: 0 }],
    selectedVaultGroupId: 'g', loginTitle: 'title', loginUsername: 'user', loginPassword: 'password',
    loginNotes: '', loginOtpId: 'deleted', editingLoginId: 'owner',
    vaultLogins: [{ id: 'owner', groupId: 'g', deletedAtEpochSeconds: 0, linkedOtpAccountId: '', title: 't', username: 'u' }],
    saveVault: async () => { saves++; return true; }, copyLogin: (item, patch) => ({ ...item, ...patch }) });
  await form.submitLogin();
  form.vaultLogins[0].deletedAtEpochSeconds = 1;
  form.loginOtpId = '';
  await form.submitLogin();
  assert.equal(saves, 0);
  form.vaultLogins[0].deletedAtEpochSeconds = 0;
  form.vaultLogins[0].linkedOtpAccountId = form.loginOtpId = 'deleted';
  await form.submitLogin();
  assert.equal(saves, 1);
});

test('本地导入未确认转移时保留回收站关联，明确选择备份后允许转移', async () => {
  const snapshot = { ...localImportDelta, vaultLogins: [{ id: 'target', linkedOtpAccountId: 'otp' }] };
  let saved;
  const { page, messages } = localImportHarness({ snapshot, conflicts: [] }, async (_, data) => { saved = data; });
  page.vaultLogins = [{ id: 'hidden', linkedOtpAccountId: 'otp', deletedAtEpochSeconds: 1 }];
  page.copyLogin = (item, patch) => ({ ...item, ...patch });
  await page.confirmLocalImport();
  assert.equal(saved, undefined);
  assert.equal(page.vaultLogins[0].linkedOtpAccountId, 'otp');
  assert.match(messages.at(-1), /回收站/);
  page.isLocalImportConflict = true;
  page.localImportRevision = JSON.stringify({ accounts: page.accounts, vaultGroups: page.vaultGroups,
    vaultUrls: page.vaultUrls, vaultLogins: page.vaultLogins, deletedOtpTombstones: [], deletedVaultTombstones: [], deviceId: '' });
  page.conflictItems = [{ key: 'LINK:target', choice: 'REMOTE' }];
  await page.confirmLocalImport();
  assert.deepEqual(saved.vaultLogins.map(l => l.linkedOtpAccountId), ['', 'otp']);
});

test('快照只允许条件创建或覆盖已合并版本，冲突时不写 manifest 且不切换外网', async () => {
  const { cases } = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/webdav-write-cases.json'), 'utf8'));
  for (const item of cases) {
    const calls = [];
    const f = fixture({
      '@kit.NetworkKit': { http: {
        HttpDataType: { STRING: 0 }, RequestMethod: { PUT: 'PUT', GET: 'GET' },
        createHttp: () => ({
          async request(url, options) {
            calls.push({ url, ...options });
            if (options.customMethod === 'PROPFIND') return { responseCode: 207 };
            if (url.endsWith('manifest.json')) return { responseCode: 204 };
            if (options.method === 'PUT') return { responseCode: item.put, header: { ETag: item.put_etag } };
            if (calls.length === 2) return { responseCode: item.get, header: { etag: item.etag } };
            return { responseCode: 200, result: item.readback, header: { Etag: item.readback_etag } };
          }, destroy() {},
        }),
      } },
      '../core/RustSyncCore': { normalizeWebDavRootUrl: value => value, appendWebDavPath: (root, file) => root + file },
      './WebDavSyncCrypto': { WebDavSyncCrypto: { encrypt: async () => 'encrypted' } },
    });
    const { WebDavSyncService } = f.load('data/WebDavSyncService.ets');
    const config = { internalUrl: 'https://internal/2fa/', externalUrl: 'https://external/2fa/', username: 'user',
      lastEndpointUrl: 'https://internal/2fa/', lastRemoteEtag: item.confirmed };
    const push = () => WebDavSyncService.push(config, '{}', '{}');
    if (item.accepted) assert.equal((await push()).etag, item.accepted, item.name);
    else await assert.rejects(push(), /远端快照已变化|强 ETag/, item.name);
    const writes = calls.filter(call => call.method === 'PUT' && call.url.endsWith('backup.enc.json'));
    assert.equal(writes.length, item.condition ? 1 : 0, item.name);
    if (item.condition) {
      assert.equal(writes[0].header['If-None-Match'], item.get === 404 ? '*' : undefined, item.name);
      assert.equal(writes[0].header['If-Match'], item.get === 200 ? item.condition : undefined, item.name);
    }
    assert.equal(calls.filter(call => call.url.endsWith('manifest.json')).length, item.accepted ? 1 : 0, item.name);
    assert.ok(calls.every(call => call.url.startsWith(config.internalUrl)), item.name);
  }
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
  assert.ok(conditions.every(condition => condition.includes('this.isUnlocked') ||
    condition === 'this.showLocalRecoveryDialog && this.isForeground'));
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

test('备份加解密和 WebDAV 同步按共享向量校验 UTF-8 字节，保留首尾空格', async () => {
  const { password_length_cases } = JSON.parse(fs.readFileSync(path.resolve(__dirname,
    '../../../test-vectors/backup-format-cases.json'), 'utf8'));
  const native = {
    encodeEncryptedBackup: (_, password) => ({ document: { password } }),
    decodeEncryptedBackup: (_, password) => ({ payload: { password } }),
  };
  const { WebDavSyncCrypto } = fixture({
    '../core/OtpCore': { rustOkValue: value => value }, '../core/TwoFaRustNative': { default: native },
  }).load('data/WebDavSyncCrypto.ets');
  const { page, service } = pageHarness();
  let pushes = 0;
  service.push = async () => { pushes++; return {}; };
  for (const { password, valid } of password_length_cases) {
    for (const op of ['encrypt', 'decrypt']) {
      if (valid) assert.equal(JSON.parse(await WebDavSyncCrypto[op]('{}', password)).password, password);
      else await assert.rejects(WebDavSyncCrypto[op]('{}', password), /8 个 UTF-8 字节/);
    }
    const before = pushes;
    page.syncOutbox = [item('edit')];
    page.webDavConfig.syncPassword = password;
    await page.triggerWebDavPush(true);
    assert.equal(pushes - before, valid ? 1 : 0);
  }
});

test('WebDAV 配置保存失败保留输入，重试成功后关闭并擦除密码框，留空沿用已存密码', async () => {
  const { page } = pageHarness();
  const messages = [];
  Object.assign(page.webDavConfig, { internalUrl: 'https://example.test/2fa/', externalUrl: '', username: 'user',
    password: 'before', syncPassword: 'previous' });
  page.normalizeWebDavUrl = value => value;
  page.toast = message => messages.push(message);
  page.openWebDavDialog();
  page.webDavPassword = 'new-password';
  page.webDavSyncPassword = '密码  ';
  let calls = 0, finish;
  page.saveAll = () => new Promise(resolve => { calls++; finish = resolve; });
  const saving = page.submitWebDavConfig();
  await page.submitWebDavConfig();
  assert.equal(calls, 1);
  assert.equal(page.showWebDavDialog, true);
  finish(false);
  await saving;
  assert.equal(page.showWebDavDialog, true);
  assert.equal(page.webDavPassword, 'new-password');
  assert.deepEqual(messages, []);
  page.saveAll = async () => true;
  await page.submitWebDavConfig();
  assert.equal(page.showWebDavDialog, false);
  assert.equal(page.webDavPassword, '');
  assert.equal(page.webDavSyncPassword, '');
  page.openWebDavDialog();
  await page.submitWebDavConfig();
  assert.equal(page.webDavConfig.password, 'new-password');
  assert.equal(page.webDavConfig.syncPassword, '密码  ');
});

test('连接测试与内网导出完成时已切换解锁会话，旧地址和错误均不再显示', async () => {
  for (const name of ['testConnection', 'pushInternalPlaintextBackup']) {
    for (const fail of [true, false]) {
      const { page, service } = pageHarness();
      const messages = [];
      Object.assign(page, { reportWebDavStep: m => messages.push(m), toast: m => messages.push(m),
        createInternalPlaintextBackupFolderName: () => 'folder', createOtpAuthBackupText: () => '',
        createOtpAccountsBackupJson: () => '', createWebDavPlaintextBackupText: () => '' });
      page.webDavConfig.internalUrl = 'https://example.test/';
      service[name] = async () => { if (fail) throw new Error('old'); return 'old'; };
      if (name === 'testConnection') page.testWebDavConnection();
      else page.triggerWebDavInternalPlaintextBackup();
      assert.equal(page.isWebDavSyncing, true);
      page.clearUnlockedData();
      page.isUnlocked = true;
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(page.isWebDavSyncing, false);
      assert.deepEqual(messages, []);
    }
  }
});

test('未尝试上传的新增记录不计入上次空队列的失败次数', () => {
  const { page } = pageHarness();
  const original = structuredClone(page.syncOutbox);
  page.markSyncFailure('连接失败', []);
  assert.deepEqual(page.syncOutbox, original);
});

function backupFileHarness() {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const methods = ['openBackupDialog', 'dismissBackupDialog', 'processBackupFile', 'importBackupText',
    'prepareLocalImportPreview', 'isEncryptedWebDavBackup', 'clearUnlockedData'];
  const snippets = methods.map(name => {
    const start = source.search(new RegExp('  private (?:async )?' + name + '\\('));
    assert.ok(start >= 0, name);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule('class Page {' + snippets.join('\n') + '}', {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const writes = [], messages = [], encryptedInputs = [];
  let reads = 0;
  const file = { OpenMode: {}, openSync: () => ({ fd: 1 }), closeSync() {}, fsyncSync() {},
    writeSync(_fd, text) { writes.push(text); return Buffer.byteLength(text); },
    async readText() { reads++; return '{"format":"com.liaofl.2fa.backup"}'; } };
  const picker = { DocumentViewPicker: class {
    select() { return Promise.resolve(['source']); }
    save() { return Promise.resolve(['dest']); }
  }, DocumentSaveOptions: class {}, DocumentSelectOptions: class {} };
  const crypto = {
    async encrypt(text) { encryptedInputs.push(text); return '加密-' + text; },
    async decrypt(_text, password) { if (password !== 'password') throw new Error('密码错误'); return 'otp-text'; },
  };
  const Page = new Function('WebDavSyncCrypto', 'fileIo', 'buffer', 'picker', 'getContext', 'defaultAppData',
    js + '; return Page;')(crypto, file, Buffer, picker, () => ({}), () => ({ webDavConfig: {} }));
  const page = Object.assign(new Page(), { isUnlocked: true, isForeground: true, unlockedDataGeneration: 0,
    backupRequest: 0, hasActiveBackupData: () => true, createBackupFileName: () => 'backup.json',
    createExportJson: () => '当前快照', toast: message => messages.push(message), parseImportText: () => [{}] });
  page.openBackupDialog('export');
  return { page, picker, file, crypto, messages, writes, encryptedInputs, reads: () => reads };
}

test('取消保存后重试只加密一次，纯空格不能触发明文导出，成功后清空草稿', async () => {
  const { page, picker, encryptedInputs, writes } = backupFileHarness();
  page.backupPassword = '        ';
  await page.processBackupFile();
  assert.deepEqual(writes, []);
  const save = picker.DocumentViewPicker.prototype.save;
  picker.DocumentViewPicker.prototype.save = async () => [];
  page.backupPassword = '密码ab';
  await page.processBackupFile();
  assert.deepEqual(writes, []);
  assert.equal(page.backupText, '');
  picker.DocumentViewPicker.prototype.save = save;
  await page.processBackupFile();
  assert.deepEqual(encryptedInputs, ['当前快照']);
  assert.deepEqual(writes, ['加密-当前快照']);
  assert.equal(page.showBackupDialog, false);
  assert.equal(page.backupPassword, '');
});

test('文件选择期间锁定后不自动写入，重新确认加密导出不能退回明文', async () => {
  const { page, writes } = backupFileHarness();
  page.backupPassword = 'password';
  const pending = page.processBackupFile();
  page.clearUnlockedData();
  await pending;
  assert.equal(page.backupPassword, '');
  assert.equal(page.backupFileUri, 'dest');
  assert.equal(page.backupRequiresPassword, true);
  assert.deepEqual(writes, []);
  page.isUnlocked = true;
  page.showBackupDialog = true;
  await page.processBackupFile();
  assert.deepEqual(writes, []);
  page.backupPassword = 'password';
  await page.processBackupFile();
  assert.deepEqual(writes, ['加密-当前快照']);
});

test('加密期间锁定或关闭弹窗，迟到的加密结果不能写文件', async () => {
  for (const cancel of ['clearUnlockedData', 'dismissBackupDialog']) {
    const { page, crypto, writes } = backupFileHarness();
    let complete;
    crypto.encrypt = () => new Promise(resolve => complete = resolve);
    page.backupPassword = 'password';
    const pending = page.processBackupFile();
    await new Promise(resolve => setImmediate(resolve));
    page[cancel]();
    page.isUnlocked = true;
    page.openBackupDialog('export');
    complete('old');
    await pending;
    assert.deepEqual(writes, []);
    assert.equal(page.showBackupDialog, true);
  }
});

test('加密备份密码错误可在原文件上重试，成功后只保留待确认预览', async () => {
  const { page, reads, messages } = backupFileHarness();
  page.openBackupDialog('import');
  await new Promise(resolve => setImmediate(resolve));
  page.backupPassword = 'incorrect';
  await page.importBackupText();
  assert.match(messages.at(-1), /密码错误/);
  assert.equal(page.showBackupDialog, true);
  page.backupPassword = 'password';
  await page.importBackupText();
  assert.equal(reads(), 1);
  assert.equal(page.pendingLocalImportText, 'otp-text');
  assert.equal(page.showBackupDialog, false);
  assert.equal(page.backupPassword, '');
  assert.equal(page.backupText, '');
});

test('文件未写完整或刷新失败不能提示成功，用户可保留当前输入重试', async () => {
  for (const failure of ['writeSync', 'fsyncSync']) {
    const { page, file, messages } = backupFileHarness();
    file[failure] = () => { if (failure === 'writeSync') return 1; throw new Error('disk full'); };
    page.backupPassword = 'password';
    await page.processBackupFile();
    assert.match(messages.at(-1), /保存备份失败/);
    assert.equal(page.showBackupDialog, true);
    assert.equal(page.backupPassword, 'password');
  }
});

test('本地备份解密期间锁定并重新解锁，旧明文不进入导入预览', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private async importBackupText(');
  const snippet = source.slice(start, source.indexOf('\n  private ', start + 1));
  const js = ts.transpileModule(`class Page {${snippet}}`, { compilerOptions: { target: ts.ScriptTarget.ES2020 } }).outputText;
  let complete;
  const Page = new Function('WebDavSyncCrypto', `${js}; return Page;`)({ decrypt: () => new Promise(resolve => complete = resolve) });
  const page = new Page();
  let previews = 0;
  Object.assign(page, { backupText: '{}', backupPassword: 'password', showBackupDialog: true, backupRequest: 0, isUnlocked: true, isForeground: true,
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

function mutationPageHarness(initial = {}) {
  const f = fixture();
  const { defaultAppData } = f.load('data/OtpStore.ets');
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const names = ['saveAll', 'currentAppData', 'applyAppData', 'saveAccounts', 'saveVault', 'submitForm',
    'openUrlForm', 'submitGroupUrl', 'confirmDeleteUrl', 'visibleUrls', 'changedUrlIds', 'addChangedId',
    'copyGroupUrl', 'groupUrlContentEquals', 'mergeUrls', 'hasPendingLocalChange', 'applyRemotePayload',
    'mergeVaultTombstones', 'applyVaultTombstones', 'conflictChoice',
    'applyOtpImportPlan', 'importAndLinkOtpText', 'moveToTrash', 'restoreAccount', 'permanentlyDelete',
    'confirmDeleteGroup', 'restoreGroup', 'permanentlyDeleteGroup', 'moveLoginToTrash', 'confirmDeleteLogin',
    'linkOtpToLogin', 'unlinkOtpFromLogin', 'isActiveLogin', 'availableOtpAccountsForLogin',
    'totalLoginCount', 'linkedLoginsForAccount', 'linkableLoginsForAccount', 'linkedOtpAccount', 'visibleAccounts', 'restoreLogin', 'permanentlyDeleteLogin', 'clearUnlockedData', 'importOtpText'];
  const snippets = names.map(name => {
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    assert.ok(start >= 0, name);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  let save = async () => {};
  const writes = [];
  const Page = new Function('defaultAppData', 'OtpStore', 'getContext', `${js}; return Page;`)(defaultAppData,
    { saveAppData: (_context, data) => { writes.push(structuredClone(data)); return save(data); } }, () => ({}));
  const page = new Page();
  const data = Object.assign(defaultAppData(), initial);
  const messages = [];
  Object.assign(page, { isUnlocked: true, isForeground: true, appDataLoaded: true, localSaveGeneration: 0,
    unlockedDataGeneration: 0, lastSavedAppData: structuredClone(data), now: () => 100,
    applyRetentionPolicy() {}, sortAccounts: items => items, sortGroups: items => items,
    sortLogins: items => items, sortUrls: items => items, changedAccountIds: () => ['otp'],
    changedGroupIds: () => [], changedLoginIds: () => ['login'],
    enqueueSync(operation, _label, entityType, entityId) {
      this.syncOutbox = this.syncOutbox.concat([{ id: `${this.syncOutbox.length}`, operation, entityType, entityId, status: 'PENDING' }]);
    },
    copyAccount: (item, patch) => ({ ...item, ...patch }), copyLogin: (item, patch) => ({ ...item, ...patch }),
    copyGroup: (item, patch) => ({ ...item, ...patch }), accountFromJson: item => item,
    upsertOtpTombstone: (items, account, deletedAt) => items.concat([{ accountId: account.id, deletedAtEpochSeconds: deletedAt }]),
    upsertVaultTombstone: (items, type, id, deletedAt) => items.concat([{ entityType: type, entityId: id, deletedAtEpochSeconds: deletedAt }]),
    removeOtpTombstone: (items, account) => items.filter(item => item.accountId !== account.id),
    removeVaultTombstone: (items, type, id) => items.filter(item => item.entityType !== type || item.entityId !== id),
    toast: message => messages.push(message), selectedVaultGroupId: '', pendingDeleteGroupId: '',
  });
  page.applyAppData(data);
  return { page, messages, writes, setSave: fn => save = fn };
}

test('编辑网站保持顺序，删除只影响目标地址，旧快照不能覆盖待上传编辑或复活已删地址', async () => {
  const group = { id: 'g', name: 'group', deletedAtEpochSeconds: 0 };
  const first = { id: 'first', groupId: 'g', label: 'a', url: 'a.test', sortIndex: 0 };
  const second = { ...first, id: 'second', url: 'b.test', sortIndex: 2 };
  const login = { id: 'login', groupId: 'g' };
  const { page, writes } = mutationPageHarness({ vaultGroups: [group], vaultUrls: [first, second], vaultLogins: [login] });
  Object.assign(page, {
    changedLoginIds: () => [], newId: () => 'last',
    filterAccountsByLocalTombstones: a => a, filterGroupsByLocalTombstones: g => g,
    filterLoginsByLocalTombstones: l => l, mergeAccountsWithChoices: a => a,
    mergeGroupsWithChoices: g => g, mergeLoginsWithChoices: l => l, applyOtpTombstones: a => a,
    mergeOtpTombstones: t => t, sanitizeLoginOtpLinks: l => l,
  });
  const remote = { accounts: [], vaultGroups: [group], vaultUrls: [first, second], vaultLogins: [login],
    deletedVaultTombstones: [], deletedOtpTombstones: [] };
  page.openUrlForm(group, second);
  page.urlLabelInput = ' edited ';
  page.urlValueInput = ' ';
  await page.submitGroupUrl();
  assert.equal(writes.length, 0);
  page.urlValueInput = ' new.test ';
  await page.submitGroupUrl();
  page.applyRemotePayload(remote, []);
  assert.deepEqual(page.vaultUrls, [first, { ...second, label: 'edited', url: 'new.test' }]);
  page.pendingDeleteUrlId = first.id;
  await page.confirmDeleteUrl(first);
  assert.equal(writes.at(-1).syncOutbox.at(-1).operation, 'VAULT_URL_DELETE');
  assert.deepEqual(writes.at(-1).deletedVaultTombstones, [{ entityType: 'URL', entityId: first.id, deletedAtEpochSeconds: 100 }]);
  page.applyRemotePayload(remote, []);
  assert.deepEqual(page.vaultUrls.map(item => item.id), ['second']);
  page.openUrlForm(group);
  page.urlValueInput = 'last.test';
  await page.submitGroupUrl();
  assert.equal(page.vaultUrls.at(-1).sortIndex, 3);
  page.applyRemotePayload({ ...remote, deletedVaultTombstones: [
    { entityType: 'URL', entityId: second.id, deletedAtEpochSeconds: 101 },
  ] }, []);
  assert.deepEqual(page.vaultUrls.map(item => item.id), ['last']);
  assert.deepEqual(page.vaultLogins, [login]);
});

test('网站删除落盘失败回滚地址、墓碑及待同步队列，旧表单不能重建已删地址', async () => {
  const group = { id: 'g', deletedAtEpochSeconds: 0 };
  const url = { id: 'u', groupId: 'g', label: 'example', url: 'example.test', sortIndex: 0 };
  const { page, setSave, writes } = mutationPageHarness({ vaultGroups: [group], vaultUrls: [url] });
  setSave(async () => { throw new Error('disk full'); });
  page.pendingDeleteUrlId = url.id;
  await page.confirmDeleteUrl(url);
  assert.deepEqual(page.vaultUrls, [url]);
  assert.deepEqual(page.deletedVaultTombstones, []);
  assert.deepEqual(page.syncOutbox, []);
  page.openUrlForm(group, url);
  page.vaultUrls = [];
  await page.submitGroupUrl();
  assert.equal(writes.length, 1);
  assert.deepEqual(page.vaultUrls, []);
});

test('连续保存按最后成功快照回滚，全部失败不能保留未落盘编辑', async () => {
  for (const [firstSaved, secondSaved] of [[false, false], [true, false], [false, true], [true, true]]) {
    const { page, setSave, writes } = mutationPageHarness({ otpAccounts: [{ id: 'original' }] });
    const finishes = [];
    setSave(() => new Promise((resolve, reject) => finishes.push(saved => saved ? resolve() : reject(new Error('disk full')))));
    const first = page.saveAccounts([{ id: 'first' }]);
    const second = page.saveAccounts([{ id: 'second' }]);
    finishes[0](firstSaved); await first;
    finishes[1](secondSaved); await second;
    assert.deepEqual(page.accounts.map(account => account.id), [secondSaved ? 'second' : firstSaved ? 'first' : 'original']);
    assert.equal(writes[0].otpAccounts[0].id, 'first');
    assert.equal(writes[1].otpAccounts[0].id, 'second');
    if (!firstSaved && !secondSaved) {
      setSave(async () => {});
      await page.saveVault([{ id: 'new-group' }], []);
      assert.deepEqual(writes[2].otpAccounts.map(account => account.id), ['original']);
    }
  }
});

test('OTP 和密码库交错保存均失败时，列表、关联、tombstone 与队列整体回滚', async () => {
  const { page, setSave } = mutationPageHarness({ otpAccounts: [{ id: 'otp' }], vaultLogins: [{ id: 'login', linkedOtpAccountId: 'otp' }] });
  const original = structuredClone(page.lastSavedAppData);
  const finishes = [];
  setSave(() => new Promise((_resolve, reject) => finishes.push(() => reject(new Error('disk full')))));
  const first = page.saveAccounts([{ id: 'changed' }]);
  page.deletedVaultTombstones = [{ entityType: 'LOGIN', entityId: 'login' }];
  const second = page.saveVault([], [{ id: 'changed-login', linkedOtpAccountId: 'changed' }]);
  finishes[0](); await first;
  finishes[1](); await second;
  assert.deepEqual(page.currentAppData(), original);
});

test('OTP 导入保存结束前不提示成功，失败整体回滚，成功才确认', async () => {
  for (const saved of [false, true]) {
    const { page, messages, setSave } = mutationPageHarness({ otpAccounts: [{ id: 'local' }] });
    let finish;
    setSave(() => new Promise((resolve, reject) => finish = () => saved ? resolve() : reject(new Error('disk full'))));
    const importing = page.applyOtpImportPlan({ accountsToUpsert: [{ id: 'imported' }], importedCount: 1 });
    assert.deepEqual(messages, []);
    finish();
    assert.equal(await importing, saved);
    assert.equal(messages.some(message => message.includes('已导入')), saved);
    assert.deepEqual(page.accounts.map(account => account.id), saved ? ['local', 'imported'] : ['local']);
  }
});

test('扫码创建与关联只有一次写入，失败不留孤立 OTP 或半完成的关联', async () => {
  for (const saved of [false, true]) {
    const login = { id: 'login', groupId: 'g', deletedAtEpochSeconds: 0, linkedOtpAccountId: '' };
    const account = { id: 'new-otp', secretBase32: 'SECRET', deletedAtEpochSeconds: 0 };
    const { page, messages, writes, setSave } = mutationPageHarness({ vaultGroups: [{ id: 'g', deletedAtEpochSeconds: 0 }], vaultLogins: [login] });
    page.parseImportText = () => [account];
    setSave(async () => { if (!saved) throw new Error('disk full'); });
    await page.importAndLinkOtpText('otpauth://', login);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].otpAccounts[0].id, 'new-otp');
    assert.equal(writes[0].vaultLogins[0].linkedOtpAccountId, 'new-otp');
    assert.equal(page.accounts.length, saved ? 1 : 0);
    assert.equal(page.vaultLogins[0].linkedOtpAccountId, saved ? 'new-otp' : '');
    assert.equal(messages.some(message => message.includes('已扫码')), saved);
  }
});

test('软删除、恢复、彻底删除及关联保存失败时不报成功，完整状态恢复', async () => {
  const account = { id: 'otp', issuer: 'Example', secretBase32: 'SECRET', deletedAtEpochSeconds: 0 };
  const group = { id: 'group', name: '组', deletedAtEpochSeconds: 0 };
  const login = { id: 'login', groupId: 'group', title: '账号', deletedAtEpochSeconds: 0, linkedOtpAccountId: 'otp' };
  const actions = [page => page.moveToTrash(account), page => page.restoreAccount(account),
    page => page.confirmDeleteGroup(), page => page.restoreGroup(group), page => page.confirmDeleteLogin(login),
    page => page.restoreLogin(login, true),
    page => page.linkOtpToLogin(account, login), page => page.unlinkOtpFromLogin(account)];
  for (const action of actions) {
    const { page, messages, setSave } = mutationPageHarness({ otpAccounts: [account], vaultGroups: [group],
      vaultLogins: [login], vaultUrls: [{ id: 'url', groupId: 'group' }] });
    const original = structuredClone(page.lastSavedAppData);
    page.pendingDeleteGroupId = 'group';
    setSave(async () => { throw new Error('disk full'); });
    await action(page);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(page.currentAppData(), original);
    assert.ok(messages.length > 0);
    assert.ok(messages.every(message => message.startsWith('保存本地数据失败')));
  }
});

test('彻底删除仅接受当前回收站记录，写入失败保留密码、验证码和分组', async () => {
  for (const [method, field] of [['permanentlyDelete', 'otpAccounts'], ['permanentlyDeleteGroup', 'vaultGroups'],
    ['permanentlyDeleteLogin', 'vaultLogins']]) {
    const deleted = { id: 'fixture', deletedAtEpochSeconds: 90 };
    const h = mutationPageHarness({ [field]: [deleted] });
    h.setSave(async () => { throw new Error('disk full'); });
    await h.page[method](deleted);
    assert.equal(h.writes.length, 1);
    assert.deepEqual(h.page.currentAppData()[field], [deleted]);
    const fresh = mutationPageHarness({ [field]: [{ ...deleted, deletedAtEpochSeconds: 0 }] });
    await fresh.page[method](deleted);
    assert.equal(fresh.writes.length, 0);
    assert.match(fresh.messages[0], /回收站内容已变化/);
  }
});

test('删除分组后搜索和扫码都不能访问或抢占其中的关联，恢复不会复活单独删除的账号', async () => {
  const account = { id: 'otp', issuer: 'test', accountName: 'example', secretBase32: 'CODE', deletedAtEpochSeconds: 0 };
  const group = { id: 'g', deletedAtEpochSeconds: 90 };
  const owner = { id: 'owner', groupId: 'g', title: 'private', username: 'user', notes: '', linkedOtpAccountId: 'otp', deletedAtEpochSeconds: 0 };
  const trashed = { ...owner, id: 'deleted', linkedOtpAccountId: '', deletedAtEpochSeconds: 90 };
  const target = { ...trashed, id: 'new', groupId: 'other', deletedAtEpochSeconds: 0 };
  const { page, writes, messages } = mutationPageHarness({ otpAccounts: [account],
    vaultGroups: [group, { id: 'other', deletedAtEpochSeconds: 0 }], vaultLogins: [owner, trashed, target] });
  page.searchQuery = 'private';
  assert.deepEqual(page.visibleAccounts(), []);
  assert.equal(page.linkableLoginsForAccount('otp').length, 1);
  assert.equal(page.totalLoginCount('g'), 2);
  assert.equal(page.availableOtpAccountsForLogin('new').length, 0);
  page.parseImportText = () => [account];
  await page.importAndLinkOtpText('otpauth://', target);
  assert.match(messages[0], /已关联其他账号/);
  await page.linkOtpToLogin(account, target);
  assert.equal(writes.length, 0);
  page.restoreGroup(group);
  assert.equal(page.visibleAccounts().length, 1);
  assert.equal(page.vaultLogins[1].deletedAtEpochSeconds, 90);
  page.accounts = [{ ...account, deletedAtEpochSeconds: 91 }];
  assert.equal(page.linkedOtpAccount(owner), undefined);
});

function clipboardHarness() {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private copySensitiveText(');
  const snippet = source.slice(start, source.indexOf('\n  private ', start + 1));
  const js = ts.transpileModule(`class Page {${snippet}}`, { compilerOptions: { target: ts.ScriptTarget.ES2020 } }).outputText;
  const timers = [];
  let current, reads = 0, clears = 0, version = 0;
  const data = (text, mime = 'text/plain', count = 1) => ({
    getPrimaryText: () => text, getPrimaryMimeType: () => mime, getRecordCount: () => count,
    getProperty: () => ({}), setProperty: p => assert.equal(p.shareOption, 'local'),
  });
  const board = { setDataSync(value) { current = value; version++; }, getChangeCount() { return version; },
    async getData() { reads++; if (current instanceof Error) throw current; return current; },
    clearDataSync() { clears++; current = data(''); version++; } };
  const Page = new Function('pasteboard', 'setTimeout', `${js}; return Page;`)(
    { getSystemPasteboard: () => board, createData: (mime, text) => data(text, mime), MIMETYPE_TEXT_PLAIN: 'text/plain', ShareOption: { LOCALDEVICE: 'local' } },
    (callback, delay) => { assert.equal(delay, 30000); timers.push(callback); });
  const page = new Page();
  page.clipboardWriteGeneration = 0; page.toast = () => {}; page.isUnlocked = true; page.isForeground = true;
  return { page, board, data, timers, replace: value => { current = value; version++; }, counts: () => ({ reads, clears }) };
}

test('剪贴板不读取内容，仅清理本次复制，保留其余应用写入及版本不可用的内容', async () => {
  for (const replacement of ['original', 'other', 'same', 'rich', 'multiple', 'error']) {
    const h = clipboardHarness();
    h.page.copySensitiveText('123456', '验证码');
    await Promise.resolve();
    if (replacement === 'same') h.replace(h.data('123456'));
    if (replacement === 'other') h.replace(h.data('其他应用内容'));
    if (replacement === 'rich') h.replace(h.data('123456', 'text/html'));
    if (replacement === 'multiple') h.replace(h.data('123456', 'text/plain', 2));
    if (replacement === 'error') h.board.getChangeCount = () => { throw new Error('unavailable'); };
    h.timers[0]();
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(h.counts(), { reads: 0, clears: replacement === 'original' ? 1 : 0 });
  }
});

test('本应用连续复制相同内容，旧定时器不能清掉新内容', () => {
  const h = clipboardHarness();
  h.page.copySensitiveText('same', '密码');
  h.page.copySensitiveText('same', '密码');
  h.timers[0]();
  assert.deepEqual(h.counts(), { reads: 0, clears: 0 });
  h.timers[1]();
  assert.deepEqual(h.counts(), { reads: 0, clears: 1 });
});

function lifecyclePageHarness() {
  const { defaultAppData } = fixture().load('data/OtpStore.ets');
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const names = ['loadAppData', 'clearUnlockedData', 'onForegroundChanged', 'startCameraScan',
    'startGalleryScan', 'startSystemAuth', 'requestAppUnlock', 'scheduleAppUnlock'];
  const snippets = names.map(name => {
    const start = source.search(new RegExp(`  private (?:async )?${name}\\(`));
    assert.ok(start >= 0, name);
    return source.slice(start, source.indexOf('\n  private ', start + 1));
  });
  let finishLoad, finishCamera, finishPicker, finishDecode, authCallback;
  const messages = [], imports = [], linkedImports = [], timers = [];
  const js = ts.transpileModule(`class Page {${snippets.join('\n')}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const Page = new Function('OtpStore', 'getContext', 'defaultAppData', 'expireSyncItems',
    'scanBarcode', 'photoAccessHelper', 'detectBarcode', 'userAuth', 'setTimeout', `${js}; return Page;`)(
    { loadAppData: () => new Promise((resolve, reject) => finishLoad = { resolve, reject }), keyProtectionWarning: '' },
    () => ({}), defaultAppData, items => items,
    { startScanForResult: () => new Promise((resolve, reject) => finishCamera = { resolve, reject }) },
    { PhotoViewPicker: class { select() { return new Promise((resolve, reject) => finishPicker = { resolve, reject }); } },
      PhotoSelectOptions: class {}, PhotoViewMIMETypes: { IMAGE_TYPE: 'image' } },
    { decode: () => new Promise((resolve, reject) => finishDecode = { resolve, reject }) },
    { getUserAuthInstance: () => ({ on(_event, cb) { authCallback = cb; }, off() {}, start() {} }),
      UserAuthResultCode: { SUCCESS: 0 } }, callback => timers.push(callback));
  const page = new Page();
  Object.assign(page, { isForeground: true, isUnlocked: true, appDataLoaded: true, appDataLoading: false, backupFileUri: '',
    unlockedDataGeneration: 0, isAuthPromptVisible: false, now: () => 100, webDavOutboxRetrySeconds: () => 604800,
    sortAccounts: x => x, sortGroups: x => x, sortUrls: x => x, sortLogins: x => x,
    toast: x => messages.push(x), unlockPromptTimerId: -1, createAuthChallenge: () => new Uint8Array([1]),
    importOtpText: text => imports.push(text), importAndLinkOtpText: (text, login) => linkedImports.push({ text, login }) });
  return { page, messages, imports, linkedImports, defaultAppData, timers,
    load: () => finishLoad, camera: () => finishCamera, picker: () => finishPicker, decode: () => finishDecode,
    auth: () => authCallback };
}

test('加载期间进入后台立即失效会话，返回前台后旧加载成功或失败都不能发布', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  assert.match(source, /@StorageLink\('twofaForeground'\) @Watch\('onForegroundChanged'\)/);
  for (const success of [false, true]) {
    const h = lifecyclePageHarness();
    const data = h.defaultAppData(); data.otpAccounts = [{ id: 'old', secretBase32: 'SECRET' }];
    h.page.loadAppData(true);
    h.page.isForeground = false; h.page.onForegroundChanged();
    assert.equal(h.page.isUnlocked, false);
    h.page.isForeground = true;
    if (success) h.load().resolve(data); else h.load().reject(new Error('old load error'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(h.page.isUnlocked, false);
    assert.equal(h.page.appDataLoaded, false);
    assert.deepEqual(h.page.accounts, []);
    assert.equal(h.page.lastSavedAppData, undefined);
    assert.deepEqual(h.messages, []);
    assert.equal(h.page.appDataLoading, false);
    h.page.loadAppData(true); h.load().resolve(data);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(h.page.isUnlocked, true);
    assert.deepEqual(h.page.accounts, data.otpAccounts);
  }
});

test('后台不发起解锁；旧系统认证成功不能解锁或触发敏感操作', () => {
  const h = lifecyclePageHarness();
  let requests = 0, accepted = 0;
  h.page.requestSystemAuth = () => requests++;
  h.page.isUnlocked = false; h.page.isForeground = false;
  h.page.requestAppUnlock(); assert.equal(requests, 0);
  h.page.isForeground = true;
  h.page.startSystemAuth('test', 'failed', () => accepted++, { authTypes: [], trustLevel: 1 }, () => {});
  h.page.isForeground = false; h.page.onForegroundChanged(); h.page.isForeground = true;
  h.auth().onResult({ result: 0 });
  assert.equal(accepted, 0);
  assert.equal(h.page.isAuthPromptVisible, false);
  assert.equal(h.page.isUnlocked, false);
});

test('取消首轮解锁后不循环弹窗，仍允许手动重试', () => {
  const { page, timers } = lifecyclePageHarness();
  let calls = 0;
  page.isUnlocked = false;
  page.requestSystemAuth = () => calls++;
  page.scheduleAppUnlock();
  timers.shift()();
  page.scheduleAppUnlock();
  assert.equal(timers.length, 0);
  assert.equal(calls, 1);
  page.requestAppUnlock();
  assert.equal(calls, 2);
});

test('旧认证回调迟到不会关闭新认证', () => {
  const h = lifecyclePageHarness();
  let successes = 0;
  const start = () => h.page.startSystemAuth('test', 'failed', () => successes++, { authTypes: [], trustLevel: 1 }, () => {});
  start();
  const stale = h.auth();
  h.page.clearUnlockedData();
  start();
  stale.onResult({ result: 0 });
  assert.equal(h.page.isAuthPromptVisible, true);
  assert.equal(successes, 0);
  h.auth().onResult({ result: 0 });
  assert.equal(h.page.isAuthPromptVisible, false);
  assert.equal(successes, 1);
});

test('相机结果跨锁定会话失效，不能普通导入或关联；当前会话仍正常导入', async () => {
  for (const target of [undefined, { id: 'login' }]) {
    const h = lifecyclePageHarness();
    h.page.startCameraScan(target);
    h.page.clearUnlockedData(); h.page.isUnlocked = true; h.page.appDataLoaded = true;
    h.camera().resolve({ originalValue: 'secret QR' });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(h.imports, []); assert.deepEqual(h.linkedImports, []);
    h.page.startCameraScan(target); h.camera().resolve({ originalValue: 'current QR' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(h.imports.length + h.linkedImports.length, 1);
  }
});

test('图库选择和二维码解码各自检查会话，后台或重新解锁后旧结果均丢弃', async () => {
  for (const stage of ['picker', 'decode']) {
    const h = lifecyclePageHarness(); h.page.startGalleryScan();
    if (stage === 'decode') {
      h.picker().resolve({ photoUris: ['image'] });
      await new Promise(resolve => setImmediate(resolve));
    }
    h.page.isForeground = false; h.page.onForegroundChanged();
    h.page.isForeground = true; h.page.isUnlocked = true; h.page.appDataLoaded = true;
    if (stage === 'picker') h.picker().resolve({ photoUris: ['image'] });
    else h.decode().resolve([{ originalValue: 'old QR' }]);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(h.imports, []);
    if (stage === 'picker') assert.equal(h.decode(), undefined);
  }
  const h = lifecyclePageHarness(); h.page.startGalleryScan();
  h.picker().resolve({ photoUris: ['image'] }); await new Promise(resolve => setImmediate(resolve));
  h.decode().resolve([{ originalValue: 'current QR' }]); await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(h.imports, ['current QR']);
});

test('锁定状态下直接 OTP 导入不解析明文、不保留账号或待确认数据', async () => {
  const { page, writes } = mutationPageHarness(); page.clearUnlockedData();
  page.parseImportText = () => { throw new Error('must not parse'); };
  assert.equal(await page.importOtpText('secret QR'), false);
  assert.deepEqual(page.accounts, []);
  assert.deepEqual(page.pendingDuplicateImportAccounts, []);
  assert.deepEqual(writes, []);
});

test('旧账号保存完成后不能关闭、重置或提示新解锁会话的表单', async () => {
  const { page, messages, setSave } = mutationPageHarness();
  let finish; setSave(() => new Promise(resolve => finish = resolve));
  Object.assign(page, { editingAccountId: '', showAccountForm: true,
    buildFormAccount: () => ({ id: 'saved', secretBase32: 'SECRET' }),
    resetForm() { this.formIssuer = ''; } });
  const submitted = page.submitForm();
  page.clearUnlockedData(); page.isUnlocked = true; page.appDataLoaded = true;
  page.showAccountForm = true; page.formIssuer = 'new input';
  finish(); await submitted;
  assert.equal(page.showAccountForm, true);
  assert.equal(page.formIssuer, 'new input');
  assert.deepEqual(messages, []);
  assert.deepEqual(page.accounts, []);
  assert.equal(page.lastSavedAppData, undefined);
});

test('旧密码库保存完成返回未提交，不能驱动新会话的表单操作', async () => {
  const { page, messages, setSave } = mutationPageHarness();
  let finish; setSave(() => new Promise(resolve => finish = resolve));
  const saved = page.saveVault([{ id: 'old' }], [], undefined, 'old success');
  page.clearUnlockedData(); page.isUnlocked = true; page.appDataLoaded = true;
  page.showLoginForm = true; page.loginPassword = 'new input';
  finish(); assert.equal(await saved, false);
  assert.equal(page.showLoginForm, true);
  assert.equal(page.loginPassword, 'new input');
  assert.deepEqual(messages, []);
});

test('读取失败的完整恢复先加密归档再替换，缺失 HUKS 密钥也可重新读取恢复数据', async () => {
  const f = fixture();
  const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
  const { LocalStoreCrypto } = f.load('data/LocalStoreCrypto.ets');
  const original = defaultAppData(); original.otpAccounts = [];
  await OtpStore.saveAppData({}, original);
  f.values.set(encryptedKey, 'corrupted-original');
  const before = Object.fromEntries(f.values);
  f.keys.clear();
  await assert.rejects(OtpStore.loadAppData({}));
  const restored = defaultAppData(); restored.webDavConfig.deviceId = 'restored';
  f.events.length = 0;
  const file = await OtpStore.recoverUnreadableAppData({ filesDir: '/private/app' }, restored, () => true);
  assert.ok(f.events.indexOf('archive:fsync') < f.events.indexOf(`put:${encryptedKey}`));
  const archive = JSON.parse(f.archives.get(file));
  assert.equal(archive.version, 1);
  assert.equal(f.archives.get(file).includes('corrupted-original'), false);
  const archiveKey = await LocalStoreCrypto.unwrapKey(archive.wrapped_key);
  const recoveredOriginal = JSON.parse(await LocalStoreCrypto.decrypt(archive.encrypted_store, archiveKey));
  assert.equal(recoveredOriginal[encryptedKey], before[encryptedKey]);
  assert.equal(recoveredOriginal[wrappedKey], before[wrappedKey]);
  assert.equal((await OtpStore.loadAppData({})).webDavConfig.deviceId, 'restored');
  assert.equal(f.values.get(legacyKey), undefined);
});

test('归档失败、恢复会话过期或落盘失败都保留原始加密数据和密钥', async () => {
  for (const fault of ['archive', 'session', 'flush', 'key']) {
    const f = fixture();
    const { OtpStore, defaultAppData } = f.load('data/OtpStore.ets');
    await OtpStore.saveAppData({}, defaultAppData());
    f.values.set(encryptedKey, 'broken');
    const oldEncrypted = f.values.get(encryptedKey), oldWrapped = f.values.get(wrappedKey);
    f.setFailArchive(fault === 'archive'); f.setFailFlush(fault === 'flush'); f.setFailWrap(fault === 'key');
    let checks = 0;
    await assert.rejects(OtpStore.recoverUnreadableAppData({ filesDir: '/private/app' }, defaultAppData(),
      () => fault !== 'session' || ++checks < 2));
    assert.equal(f.values.get(encryptedKey), oldEncrypted, fault);
    assert.equal(f.values.get(wrappedKey), oldWrapped, fault);
  }
});

test('锁定及重新解锁后旧上传成功或失败都不能修改新会话状态或提示', async () => {
  for (const success of [false, true]) {
    const { page, service } = pageHarness();
    let finish, reject; service.push = () => new Promise((resolve, fail) => { finish = resolve; reject = fail; });
    let saves = 0, messages = []; page.saveAll = async () => { saves++; return true; };
    page.toast = text => messages.push(text);
    const task = page.triggerWebDavPush();
    await new Promise(resolve => setImmediate(resolve));
    page.clearUnlockedData();
    page.isUnlocked = true; page.appDataLoaded = true; page.isForeground = true;
    page.webDavConfig = { enabled: true, syncPassword: 'newpassword' };
    page.syncOutbox = [item('initial')]; page.nextAutoSyncAt = 7777;
    if (success) finish({ endpointUrl: 'old', etag: 'old' }); else reject(new Error('old error'));
    await task;
    assert.equal(saves, 1);
    assert.equal(page.syncOutbox[0].attempts, 0);
    assert.equal(page.nextAutoSyncAt, 7777);
    assert.equal(page.webDavConfig.syncPassword, 'newpassword');
    assert.deepEqual(messages, []);
    assert.equal(page.isWebDavSyncing, false);
  }
});

test('排队保存期间锁定使上传失效，不开始远端请求', async () => {
  const { page, service } = pageHarness();
  let saved, pushes = 0;
  page.saveAll = () => new Promise(resolve => saved = resolve);
  service.push = async () => { pushes++; };
  const task = page.triggerWebDavPush(true);
  page.clearUnlockedData(); saved(true); await task;
  assert.equal(pushes, 0);
  assert.equal(page.isWebDavSyncing, false);
});

test('异常恢复拒绝 OTP-only，预览不写入，确认后等待归档保存完成才解锁', async () => {
  const source = fs.readFileSync(path.join(sourceRoot, 'pages/Index.ets'), 'utf8');
  const start = source.indexOf('  private async recoverLocalBackup(');
  const snippet = source.slice(start, source.indexOf('\n  private ', start + 1));
  const js = ts.transpileModule(`class Page {${snippet}}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  const f = fixture(); const { defaultAppData } = f.load('data/OtpStore.ets');
  let writes = 0, finish, saved, canRecover;
  const Page = new Function('defaultAppData', 'OtpStore', 'getContext', 'WebDavSyncCrypto', 'decodePlaintextImport',
    `${js}; return Page;`)(defaultAppData, { recoverUnreadableAppData(_context, data, guard) {
      writes++; saved = data; canRecover = guard; return new Promise(resolve => finish = resolve);
    } }, () => ({}), {}, text => ({ snapshot: JSON.parse(text).payload }));
  const payload = { accounts: [{ id: 'otp' }], vaultGroups: [{ id: 'group' }], vaultUrls: [],
    vaultLogins: [{ id: 'login', linkedOtpAccountId: 'otp' }], deletedOtpTombstones: [], deletedVaultTombstones: [] };
  const page = new Page(); const messages = []; let loads = 0;
  Object.assign(page, { localReadError: true, showLocalRecoveryDialog: true, isForeground: true,
    unlockedDataGeneration: 0, isLocalRecoveryRunning: false, localRecoveryPreview: '',
    isEncryptedWebDavBackup: () => false, parseHarmonyBackupPayload: () => payload,
    payloadToWebDavSyncText: value => JSON.stringify(value), parseWebDavPayload: value => value,
    sanitizeLoginOtpLinks: logins => logins, newId: () => 'recovery', now: () => 100,
    toast: text => messages.push(text), loadAppData: () => loads++ });
  page.backupText = JSON.stringify({ accounts: [] });
  await page.recoverLocalBackup(); assert.equal(writes, 0); assert.equal(page.localRecoveryPreview, '');
  assert.ok(messages[0].includes('完整备份'));
  page.backupText = JSON.stringify({ schema_version: 1, accounts: [], vault: { groups: [], urls: [], logins: [] } });
  await page.recoverLocalBackup();
  assert.equal(writes, 0); assert.equal(page.pendingLocalImportOtpCount, 1);
  assert.equal(page.pendingLocalImportGroupCount, 1); assert.equal(page.pendingLocalImportLoginCount, 1);
  const task = page.recoverLocalBackup(true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes, 1); assert.equal(loads, 0); assert.equal(page.localReadError, true);
  assert.equal(canRecover(), true); assert.equal(saved.vaultLogins[0].linkedOtpAccountId, 'otp');
  finish('/private/app/archive.json'); await task;
  assert.equal(loads, 1); assert.equal(page.localReadError, false);
  assert.equal(page.localRecoveryPreview, ''); assert.equal(page.backupText, '');
  assert.equal(page.isLocalRecoveryRunning, false);
});
