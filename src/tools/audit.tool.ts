import { Injectable } from '@nestjs/common';
import { Tool } from '@rekog/mcp-nest';
import type { Context } from '@rekog/mcp-nest';
import { z } from 'zod';
import { RedisService } from '../redis/redis.service';

/**
 * MCP Tools for accessing JDozerFuzzer audit records (AUD).
 * Each AUD record contains the post-processing analysis results: validation findings,
 * security vulnerabilities (with CWE/OWASP references), evidence, and remediation guidance.
 */
@Injectable()
export class AuditTool {
  constructor(private readonly redis: RedisService) {}

  @Tool({
    name: 'get_audit_records',
    description:
      'Fetch a paginated list of audit records (AUD) for a fuzzer instance. ' +
      'Each audit record contains validation findings (schemas), security findings (vectors) ' +
      'with severity, CWE, OWASP references, evidence, and remediation guidance. ' +
      'Optionally filter by operationId.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().optional().describe('Filter by OpenAPI operation'),
      limit: z.number().min(1).max(100).default(20).describe('Number of records to fetch'),
      offset: z.number().min(0).default(0).describe('Pagination offset'),
    }),
  })
  async getAuditRecords(
    { fuzzerId, operationId, limit, offset }: { fuzzerId: string; operationId?: string; limit: number; offset: number },
    _context: Context,
  ) {
    const result = await this.redis.getAuditRecords(fuzzerId, operationId, limit, offset);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              operationId: operationId || 'all',
              pagination: { limit, offset, total: result.total },
              records: result.records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_audit_record_detail',
    description:
      'Get the complete detail of a single audit record (AUD). ' +
      'Contains: ' +
      '- schemas[]: validation findings (type, severity, title, messages, recommendation) ' +
      '- vectors[]: security findings (category, subcategory, severity, CWE, OWASP, confidence, evidence, remediation)',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().min(1).describe('OpenAPI operation identifier'),
      caseId: z.string().uuid().describe('UUID of the test case'),
    }),
  })
  async getAuditRecordDetail(
    { fuzzerId, operationId, caseId }: { fuzzerId: string; operationId: string; caseId: string },
    _context: Context,
  ) {
    const data = await this.redis.getAuditRecord(fuzzerId, operationId, caseId);
    return {
      content: [
        {
          type: 'text' as const,
          text: data
            ? JSON.stringify(data, null, 2)
            : `AUD record not found: fuzzerId=${fuzzerId}, operationId=${operationId}, caseId=${caseId}`,
        },
      ],
    };
  }

  @Tool({
    name: 'get_audit_records_by_severity',
    description:
      'Filter audit records by finding severity level. ' +
      'Severity levels: LOW, MEDIUM, HIGH, CRITICAL. ' +
      'This searches in the "schemas" array of each audit record for matching severity. ' +
      'Use this to quickly find the most critical findings across a test run.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).describe('Severity level to filter by'),
      operationId: z.string().optional().describe('Optional: filter by specific operation'),
      limit: z.number().min(1).max(100).default(20).describe('Maximum number of results'),
    }),
  })
  async getAuditRecordsBySeverity(
    { fuzzerId, severity, operationId, limit }: { fuzzerId: string; severity: string; operationId?: string; limit: number },
    _context: Context,
  ) {
    const records = await this.redis.getAuditRecordsBySeverity(fuzzerId, severity, operationId, limit);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              filter: { severity, operationId: operationId || 'all' },
              total: records.length,
              records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_audit_records_by_category',
    description:
      'Filter audit records by vulnerability category from security findings (vectors). ' +
      'Categories: XSS, SQLi, DoS, XXE, SSRF, PathTraversal, CommandInjection, LDAPi, NoSQLi, TypeConfusion, AuthBypass, IDOR. ' +
      'Use this to find all findings related to a specific type of vulnerability.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      category: z
        .enum(['XSS', 'SQLi', 'DoS', 'XXE', 'SSRF', 'PathTraversal', 'CommandInjection', 'LDAPi', 'NoSQLi', 'TypeConfusion', 'AuthBypass', 'IDOR'])
        .describe('Vulnerability category'),
      operationId: z.string().optional().describe('Optional: filter by specific operation'),
      limit: z.number().min(1).max(100).default(20).describe('Maximum number of results'),
    }),
  })
  async getAuditRecordsByCategory(
    { fuzzerId, category, operationId, limit }: { fuzzerId: string; category: string; operationId?: string; limit: number },
    _context: Context,
  ) {
    const records = await this.redis.getAuditRecordsByCategory(fuzzerId, category, operationId, limit);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              filter: { category, operationId: operationId || 'all' },
              total: records.length,
              records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'list_audit_keys',
    description:
      'List only the Redis keys (without fetching data) of audit records. ' +
      'Useful for understanding volume and distribution before fetching full records.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().optional().describe('Filter by operation'),
      limit: z.number().min(1).max(500).default(100).describe('Maximum number of keys'),
      offset: z.number().min(0).default(0).describe('Pagination offset'),
    }),
  })
  async listAuditKeys(
    { fuzzerId, operationId, limit, offset }: { fuzzerId: string; operationId?: string; limit: number; offset: number },
    _context: Context,
  ) {
    const pattern = operationId
      ? `JDF:${fuzzerId}:AUD:${operationId}:*`
      : `JDF:${fuzzerId}:AUD:*`;
    const { keys, total } = await this.redis.scanKeysPaginated(pattern, limit, offset);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              operationId: operationId || 'all',
              pagination: { limit, offset, total },
              keys,
            },
            null,
            2,
          ),
        },
      ],
    };
  }
}
