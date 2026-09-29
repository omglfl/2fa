import { SyncOutboxItem } from '../model/OtpModels';

// 过期判断独立于网络结果，离线或未发起请求时也不能无限延长重试窗口。
export function expireSyncItems(items: SyncOutboxItem[], now: number, retrySeconds: number): SyncOutboxItem[] {
  return items.map((item: SyncOutboxItem): SyncOutboxItem => {
    if (item.status !== 'PENDING' || now - item.createdAtEpochSeconds <= retrySeconds) {
      return item;
    }
    return {
      id: item.id, operation: item.operation, operationLabel: item.operationLabel,
      entityType: item.entityType, entityId: item.entityId, status: 'EXPIRED',
      createdAtEpochSeconds: item.createdAtEpochSeconds, updatedAtEpochSeconds: now,
      attempts: item.attempts, lastError: item.lastError,
    };
  });
}

// 只确认此次上传捕获的记录；请求期间的新编辑必须留给下一次同步。
export function completeSyncItems(items: SyncOutboxItem[], uploadedIds: string[]): SyncOutboxItem[] {
  return items.filter((item: SyncOutboxItem): boolean => uploadedIds.indexOf(item.id) < 0);
}
