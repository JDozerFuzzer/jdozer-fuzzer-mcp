import { Injectable, OnModuleDestroy, OnModuleInit, Logger } from '@nestjs/common';
import { Redis } from 'ioredis';
import { JDozerKeyManager } from './jdozer-key.manager';

@Injectable()
export class RedisService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private client: Redis;
  private subscriber: Redis;

  onModuleInit() {
    this.client = new Redis({ host: 'localhost', port: 6379 });
    this.subscriber = new Redis({ host: 'localhost', port: 6379 });

    this.client.on('connect', () => this.logger.log('Redis client connected'));
    this.client.on('error', (err) => this.logger.error('Redis client error', err));
    this.subscriber.on('connect', () => this.logger.log('Redis subscriber connected'));
    this.subscriber.on('error', (err) => this.logger.error('Redis subscriber error', err));
  }

  onModuleDestroy() {
    this.client?.disconnect();
    this.subscriber?.disconnect();
  }

  // ─── SCAN Helper ────────────────────────────────────────────────
  /**
   * Scans Redis keys matching a pattern using cursor-based iteration.
   * Returns all matching keys.
   */
  async scanKeys(pattern: string, count = 200): Promise<string[]> {
    const keys: string[] = [];
    let cursor = '0';

    do {
      const [nextCursor, results] = await this.client.scan(cursor, 'MATCH', pattern, 'COUNT', count);
      cursor = nextCursor;
      keys.push(...results);
    } while (cursor !== '0');

    return keys.sort();
  }

  /**
   * Scans Redis keys with pagination support.
   * Returns a page of keys and total count.
   */
  async scanKeysPaginated(
    pattern: string,
    limit: number,
    offset: number,
  ): Promise<{ keys: string[]; total: number }> {
    const allKeys = await this.scanKeys(pattern);
    const total = allKeys.length;
    const keys = allKeys.slice(offset, offset + limit);
    return { keys, total };
  }

  // ─── Generic Data Access ────────────────────────────────────────

  /**
   * Get value for a single key (assumes JSON string storage).
   */
  async getRecord(key: string): Promise<any | null> {
    const raw = await this.client.get(key);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return raw;
    }
  }

  /**
   * Get multiple records by keys in a single pipeline call.
   */
  async getRecordsBatch(keys: string[]): Promise<Array<{ key: string; data: any }>> {
    if (keys.length === 0) return [];

    const pipeline = this.client.pipeline();
    keys.forEach((k) => pipeline.get(k));
    const results = await pipeline.exec();

    return keys.map((key, i) => {
      const raw = results?.[i]?.[1] as string | null;
      let data: any = null;
      if (raw) {
        try {
          data = JSON.parse(raw);
        } catch {
          data = raw;
        }
      }
      return { key, data };
    });
  }

  // ─── Fuzzer Instances ───────────────────────────────────────────

  async listFuzzerInstances(): Promise<string[]> {
    const allKeys = await this.scanKeys(JDozerKeyManager.getAllFuzzersPattern());
    // Root keys are exactly JDF:{uuid} (2 parts)
    return allKeys
      .filter((k) => {
        const parsed = JDozerKeyManager.parseKey(k);
        return parsed.type === 'ROOT';
      });
  }

  async getFuzzerInstance(fuzzerId: string): Promise<any | null> {
    const key = JDozerKeyManager.getFuzzerKey(fuzzerId);
    return this.getRecord(key);
  }

  // ─── Operations ─────────────────────────────────────────────────

  async listOperations(fuzzerId: string): Promise<string[]> {
    return this.scanKeys(JDozerKeyManager.getOperationsPattern(fuzzerId));
  }

  async getOperation(fuzzerId: string, operationId: string): Promise<any | null> {
    const key = JDozerKeyManager.getOperationKey(fuzzerId, operationId);
    return this.getRecord(key);
  }

  // ─── Fuzzing Records (FZZ) ─────────────────────────────────────

  async getFuzzingRecords(
    fuzzerId: string,
    operationId?: string,
    limit = 50,
    offset = 0,
  ): Promise<{ records: Array<{ key: string; data: any }>; total: number }> {
    const pattern = JDozerKeyManager.getFuzzingPattern(fuzzerId, operationId);
    const { keys, total } = await this.scanKeysPaginated(pattern, limit, offset);
    const records = await this.getRecordsBatch(keys);
    return { records, total };
  }

  async getFuzzingRecord(fuzzerId: string, operationId: string, caseId: string): Promise<any | null> {
    const key = JDozerKeyManager.getFuzzingKey(fuzzerId, operationId, caseId);
    return this.getRecord(key);
  }

  // ─── Audit Records (AUD) ───────────────────────────────────────

  async getAuditRecords(
    fuzzerId: string,
    operationId?: string,
    limit = 50,
    offset = 0,
  ): Promise<{ records: Array<{ key: string; data: any }>; total: number }> {
    const pattern = JDozerKeyManager.getAuditPattern(fuzzerId, operationId);
    const { keys, total } = await this.scanKeysPaginated(pattern, limit, offset);
    const records = await this.getRecordsBatch(keys);
    return { records, total };
  }

  async getAuditRecord(fuzzerId: string, operationId: string, caseId: string): Promise<any | null> {
    const key = JDozerKeyManager.getAuditKey(fuzzerId, operationId, caseId);
    return this.getRecord(key);
  }

  // ─── Attack Vectors (VEC) ──────────────────────────────────────

  async getAttackVectors(limit = 50, offset = 0): Promise<{ records: Array<{ key: string; data: any }>; total: number }> {
    const pattern = JDozerKeyManager.getVectorsPattern();
    const { keys, total } = await this.scanKeysPaginated(pattern, limit, offset);
    const records = await this.getRecordsBatch(keys);
    return { records, total };
  }

  async getAttackVector(vectorId: number): Promise<any | null> {
    const key = JDozerKeyManager.getVectorKey(vectorId);
    return this.getRecord(key);
  }

  // ─── Counting ──────────────────────────────────────────────────

  async countKeys(pattern: string): Promise<number> {
    const keys = await this.scanKeys(pattern);
    return keys.length;
  }

  async getFuzzerStats(fuzzerId: string): Promise<{
    operations: number;
    fuzzingRecords: number;
    auditRecords: number;
  }> {
    const [operations, fuzzingRecords, auditRecords] = await Promise.all([
      this.countKeys(JDozerKeyManager.getOperationsPattern(fuzzerId)),
      this.countKeys(JDozerKeyManager.getFuzzingPattern(fuzzerId)),
      this.countKeys(JDozerKeyManager.getAuditPattern(fuzzerId)),
    ]);
    return { operations, fuzzingRecords, auditRecords };
  }

  // ─── Filtered Queries ──────────────────────────────────────────

  /**
   * Retrieve FZZ records filtered by HTTP status code.
   */
  async getFuzzingRecordsByStatusCode(
    fuzzerId: string,
    statusCode: number,
    operationId?: string,
    limit = 50,
  ): Promise<Array<{ key: string; data: any }>> {
    const pattern = JDozerKeyManager.getFuzzingPattern(fuzzerId, operationId);
    const allKeys = await this.scanKeys(pattern);
    const allRecords = await this.getRecordsBatch(allKeys);
    return allRecords
      .filter((r) => r.data?.response?.statusCode === statusCode)
      .slice(0, limit);
  }

  /**
   * Retrieve AUD records filtered by severity level.
   */
  async getAuditRecordsBySeverity(
    fuzzerId: string,
    severity: string,
    operationId?: string,
    limit = 50,
  ): Promise<Array<{ key: string; data: any }>> {
    const pattern = JDozerKeyManager.getAuditPattern(fuzzerId, operationId);
    const allKeys = await this.scanKeys(pattern);
    const allRecords = await this.getRecordsBatch(allKeys);
    return allRecords
      .filter((r) => {
        // Check schemas array for severity match
        const schemas = r.data?.schemas || [];
        return schemas.some((s: any) => s.severity === severity);
      })
      .slice(0, limit);
  }

  /**
   * Retrieve AUD records filtered by vulnerability category (from vectors).
   */
  async getAuditRecordsByCategory(
    fuzzerId: string,
    category: string,
    operationId?: string,
    limit = 50,
  ): Promise<Array<{ key: string; data: any }>> {
    const pattern = JDozerKeyManager.getAuditPattern(fuzzerId, operationId);
    const allKeys = await this.scanKeys(pattern);
    const allRecords = await this.getRecordsBatch(allKeys);
    return allRecords
      .filter((r) => {
        const vectors = r.data?.vectors || [];
        return vectors.some((v: any) => v.category === category);
      })
      .slice(0, limit);
  }

  // ─── Pub/Sub ───────────────────────────────────────────────────

  async publish(channel: string, message: any): Promise<void> {
    const payload = typeof message === 'string' ? message : JSON.stringify(message);
    await this.client.publish(channel, payload);
    this.logger.log(`Published message to ${channel}`);
  }

  subscribe(channel: string, callback: (channel: string, message: string) => void): void {
    this.subscriber.subscribe(channel, (err) => {
      if (err) {
        this.logger.error(`Failed to subscribe to ${channel}`, err);
      } else {
        this.logger.log(`Subscribed to ${channel}`);
      }
    });
    this.subscriber.on('message', callback);
  }
}
